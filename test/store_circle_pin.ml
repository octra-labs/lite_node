(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_core
module S = C.Store_irmin
module H = C.Head_manifest

let need ok why = if not ok then failwith why
let sha raw = Digestif.SHA256.(digest_string raw |> to_hex)
let run = Lwt_main.run

let invoke binary args =
  let command = binary, Array.of_list (binary :: args) in
  run (Lwt_process.with_process_full ~timeout:30. command (fun p ->
    let open Lwt.Syntax in
    let* out, err = Lwt.both (Lwt_io.read p#stdout) (Lwt_io.read p#stderr) in
    let+ status = p#status in status, out, err))

let output = function
  | Unix.WEXITED 0, data, _ -> data
  | _, _, why -> failwith why

let rejected why = function
  | Unix.WEXITED 2, "", err ->
    let diagnostic = Printf.sprintf "event = store_copy status = refused reason = %S\n"
      (Printexc.to_string (Failure why)) in
    need (err = diagnostic) ("unexpected refusal: " ^ err)
  | _ -> failwith ("expected refusal: " ^ why)

let check binary root ~write ~files =
  let source = Filename.concat root "stopped-circles" and offline = Filename.concat root "head-only" in
  Unix.mkdir source 0o700; Unix.mkdir offline 0o700;
  let id c = C.Crypto.Address.address_from_pubkey (Base64.encode_exn (String.make 32 c)) in
  let a = id 'a' and b = id 'b' in
  let store = run (S.open_store (Filename.concat source "irmin_store")) in
  let commit, ledger = Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    run (S.begin_epoch_batch store);
    let save addr path value = run (S.write store ("circles" :: addr :: path) value) in
    let bytes = Octra_vm.Bytecode.encode [|Octra_vm.Contract_vm.STOP|] in
    let install addr runtime image =
      save addr ["runtime"] runtime; save addr ["program"; "code_b64"] (Base64.encode_exn image) in
    install a "octb" bytes; install b "octb" (String.make 1_048_576 'x');
    install (id 'c') "wasm_v1" bytes; save (id 'd') ["runtime"] "octb";
    run (S.set_meta store "last_epoch" "41"); run (S.commit_epoch_batch store "circle opening");
    Option.get (run (S.get_commit_hash store)), Option.get (run (S.get_head_hash store))) in
  let index = sha "epoch index" in
  let folded ledger_state_root = C.Epoch_index_commitment.folded_state_root
    ~ledger_state_root ~epoch_index_root:index in
  let head = H.{schema_version = 3; generation = 41; epoch_id = 41; state_root = folded ledger;
    ledger_state_root = Some ledger; irmin_commit = Some commit; txid_hi = 9L; txlog_seg = None;
    txlog_off = None; epochlog_off = None; commit_id = "circle-opening"; ts = 1.;
    quorum_cert_hash = None; epoch_index_hash = Some (sha "epoch"); epoch_index_root = Some index} in
  let pin dir value = let bytes = H.to_json value in write (H.path dir) bytes; sha bytes in
  let pinned = pin source head in
  let before = files source in
  let produce digest = invoke binary ["--circle-origin"; source; digest] in
  let proof = output (produce pinned) in
  need (proof = output (produce pinned) && String.length proof < 16_384) "proof changed or contained image data";
  rejected "HEAD digest differs" (produce (sha "another HEAD"));
  let compact = Filename.concat root "compact-circles" in
  Unix.mkdir compact 0o700;
  ignore (output (invoke binary ["--head"; source; Filename.concat compact "irmin_store"; pinned]));
  need (pin compact head = pinned && output (invoke binary ["--circle-origin"; compact; pinned]) = proof)
    "compact store proof differs";
  need (files source = before) "Circle proof production changed source";
  let file = Filename.concat offline "proof" in
  let verify head = invoke binary ["--check-circle-origin"; offline; pin offline head; file] in
  write file proof;
  let names = Yojson.Safe.from_string (output (verify head)) in
  need (names = `List (List.map (fun id -> `String id) (List.sort String.compare [a; b])))
    "independent Circle directory differs";
  rejected "circle origin proof differs" (verify {head with epoch_id = 42});
  let wrong = String.make (String.length ledger) '0' in
  rejected "circle origin root differs" (verify {head with ledger_state_root = Some wrong; state_root = folded wrong});
  write file (Base64.encode_exn "not a proof");
  rejected "invalid circle origin proof" (verify head);
  need (not (Sys.file_exists (Filename.concat offline "irmin_store"))) "checking required a local store"