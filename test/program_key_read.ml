(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module V = Octra_vm
module M = V.Program_vm
module S = Octra_core.Store_irmin
module P = V.Program

let addr c = "oct" ^ String.make 44 c
let stored = addr '1' and other = addr '2'
let fresh = addr '5'
let owner = if Array.length Sys.argv = 3 then Sys.argv.(2) else addr '3'
let run = Lwt_main.run
let need reason value = if not value then failwith reason

let compile n =
  let out = V.Oct_compile.compile (Printf.sprintf {|
program ReadKey {
  public view fn read(key: address): int {
    let pk = fhe_load_pk(key)
    return %d
  }
  public view fn relay(who: address, key: address): int {
    return to_int(call(who, "read", key))
  }
}
|} n) in
  match out.error with None -> out.bytecode | Some why -> failwith why

let source_key () =
  let text = "program Reader { public view fn read(key: address): int { let pk = fhe_load_pk(key) return 1 } }" in
  let out = V.Oct_compile.compile_program text in
  Option.iter failwith out.error;
  let raw = Option.get out.program_envelope in
  (match V.Oct_compile.admit_program_source text raw with Ok _ -> () | Error why -> failwith why);
  raw

let put ?(check = "binary") store address raw =
  let code_hash = Digestif.SHA256.(to_hex (digest_string raw)) in
  run (S.deploy_program store ~address ~owner ~ctype:"CUSTOM" ~version:"archive"
    ~check ~code_hash ~bytecode_b64:(Base64.encode_exn raw))

let check ctx store address caller key expected =
  let args = [`String key] and limit = 100_000_000 in
  let exec f = f ~journal:(V.Program_journal.create ()) store address "read" args caller Z.zero in
  let verify name (r : P.exec_result) =
    if expected then need (name ^ ": " ^ Option.value r.error ~default:"unexpected result")
      (r.success && r.return_value = Some (M.VInt Z.one))
    else need (name ^ ": expected registry read refusal, got " ^ Option.value r.error ~default:"success")
      (not r.success && List.exists (fun e -> e.M.event = "Require" && e.contract = address &&
        e.values = [M.VString ("fhe pubkey not available: " ^ key)]) r.events) in
  verify "call" (exec (P.execute_call ~trusted:[] ~depth:0 ~ctx ~limit));
  verify "worker call" (run (exec (P.execute_call_async ~trusted:[] ~depth:0 ~ctx ~limit)));
  verify "view" (P.execute_view_call ~ctx ~limit store address "read" args caller);
  verify "worker view" (run (P.view_async ~ctx ~limit store address "read" args caller))

let nested store matches =
  let profile = V.Program_rpc.{epoch = 1; slots = false; archived_image = Some matches;
    program_bytes = true; program_xcalls = false; wallet_keys = true; point_ops = true;
    math = false; object_cost = false; int_work = V.Int_work.Active;
    fhe_work = Prior; proof_exec = Prior; proof_key = Prior; wasm_float = Prior} in
  let ctx () = V.Program_rpc.make_view_ctx ~trusted:[] ~profile ~store ~ledger:(Octra_core.Ledger.create store)
    ~get_fhe_pubkey:(fun _ -> failwith "unregistered key read") () in
  let check parent child expected =
    let args = [`String child; `String owner] in
    let verify (result : P.exec_result) =
      let events = List.filter_map (fun e -> match e.M.values with
        | [M.VString s] when String.length s < 256 -> Some (e.event ^ ": " ^ s)
        | _ -> Some e.event) result.events in
      need ("nested key result differs: " ^ Option.value result.error ~default:"returned" ^ " " ^ String.concat "; " events)
        (result.success = expected && (not expected || result.return_value = Some (M.VInt Z.one))) in
    verify (P.execute_view_call ~ctx:(ctx ()) store child "read" [`String owner] parent);
    verify (P.execute_view_call ~ctx:(ctx ()) store parent "relay" args owner);
    verify (run (P.view_async ~ctx:(ctx ()) store parent "relay" args owner)) in
  check other stored true;
  check stored other true;
  check stored fresh true

let seed key raw path =
  let module O = Octra_core.Program_origin in
  let store = run (S.open_store ~fresh:true path) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    run (S.begin_epoch_batch store);
    put store stored raw;
    run (S.set_account store owner {Octra_core.Ledger_types.empty_account with balance = Z.one});
    run (S.set_meta store "last_epoch" "1");
    run (S.commit_epoch_batch store "opening");
    let root = run (S.state_hash store) and commit = Option.get (run (S.get_commit_hash store)) in
    let limit = 1_000_000 in
    let proof, names = run (O.produce store ~epoch:1 ~limit ~root ~commit) |> Result.get_ok in
    need "opening catalog differs" (names = [stored]);
    let images = O.images ~limit ~epoch:1 ~root proof |> Result.get_ok in
    run (S.begin_epoch_batch store);
    put store other raw;
    put ~check:"source" store fresh (source_key ());
    run (S.store_opening_key store ~address:owner ~digest:(S.pvac_hash key) key);
    run (S.commit_epoch_batch store "test key and new Program");
    O.matches images, run (S.state_hash store))

let wallet_priority ctx store key =
  let digest = S.pvac_hash key and root = run (S.state_hash store) in
  run (S.store_opening_key store ~address:owner ~digest key);
  need "repeat publication changed root" (run (S.state_hash store) = root);
  let snapshot = run (S.capture_read_snapshot store) |> Result.get_ok in
  let different = "different public key bytes" in
  let refused f = try f (); false with Failure _ | Invalid_argument _ -> true in
  need "published key replaced" (refused (fun () ->
    run (S.store_opening_key store ~address:owner ~digest:(S.pvac_hash different) different)));
  need "different blob accepted" (refused (fun () -> run (S.store_opening_key store ~address:owner ~digest different)));
  need "refused publication changed root" (run (S.state_hash store) = root);
  run (S.set_pvac_pubkey store owner key);
  check ctx store fresh other owner false;
  check ctx store stored other owner false;
  let pinned = {ctx with get_fhe_pubkey = (fun addr -> P.run_s (M.stored_key ~snapshot store addr))} in
  check pinned store fresh other owner true;
  run (S.set_pvac_pubkey store owner different);
  need "wallet key did not take precedence" (run (S.program_pubkey store owner) = Some different);
  run (S.delete_pvac_pubkey store owner);
  check ctx store fresh other owner false;
  need "removed wallet key revealed prior publication" (run (S.program_pubkey store owner) = None);
  need "pinned read followed current wallet key" (run (S.program_pubkey ~snapshot store owner) = Some key)

let entry_allowed store root =
  let head = Octra_core.Head_manifest.{schema_version = 3; generation = 1; epoch_id = 1;
    state_root = root; ledger_state_root = Some root; irmin_commit = run (S.get_commit_hash store);
    txid_hi = 0L; txlog_seg = None; txlog_off = None; epochlog_off = None; commit_id = "public key test";
    ts = 0.; quorum_cert_hash = None; epoch_index_hash = None; epoch_index_root = None} in
  match run (Octra_core.Wallet_entry.pin store ~head:(fun () -> Some head) ~epoch:2L owner) with
  | Ok stable -> need "wallet entry parent changed" (stable 2L)
  | Error why -> failwith ("publication blocked first wallet entry: " ^ why)

let scenario key path =
  let matches, root = seed key (compile 1) path in
  let store = run (S.open_store path) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    need "cold root differs" (run (S.state_hash store) = root);
    let ledger = Octra_core.Ledger.create store in
    need "published key registered the wallet" (run (Octra_core.Ledger.get_pvac_key_hash ledger owner) = None);
    entry_allowed store root;
    let get_fhe_pubkey who = P.run_s (M.stored_key store who) in
    let ctx = {M.default_ctx with wallet_keys = true; scalar_work = true; point_ops = true;
      archived_image = Some matches; get_fhe_pubkey} in
    check {ctx with wallet_keys = false} store stored other owner true;
    check {ctx with archived_image = None} store stored other owner true;
    check ctx store other stored owner true;
    check ctx store fresh stored owner true;
    check ctx store fresh stored (addr '4') false;
    check ctx store stored other (addr '4') false;
    check ctx store stored other owner true;
    nested store matches;
    need "key read changed state" (run (S.state_hash store) = root);
    wallet_priority ctx store key)

let () =
  let key = In_channel.with_open_bin Sys.argv.(1) In_channel.input_all in
  Test_workspace.with_dir "program-key" (scenario key);
  print_endline "event = program_key_read status = pass"