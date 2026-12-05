(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Source_case

module A = Program_sites
module J = Yojson.Safe.Util
module VM = V.Program_vm

let source = {|program Reader {
  state { last: string }
  public fn read(who: address): string {
    let value = call(who, "get_state")
    self.last = to_string(value)
    return self.last
  }
  public view fn saved(): string { return self.last }
}|}

let request addr name output = `Assoc ["source", `String source; "calls", `List [
  `Assoc ["address", `String addr; "method", `String name; "inputs", `List []; "output", `String output]]]

let relay = {|program RelayReader {
  state { last: string }
  public fn ask(mid: address, leaf: address): string {
    let result = call(mid, "read", leaf)
    self.last = to_string(result)
    return self.last
  }
  public view fn saved(): string { return self.last }
}|}

let next_reader rules store ~mid ~owner nonce =
  let input = `Assoc ["source", `String relay; "calls", `List [
    `Assoc ["address", `String mid; "method", `String "read"; "inputs", `List [`String "address"]; "output", `String "string"]]] in
  let rpc = A.compile_at ~rules store input |> Result.map_error (fun err ->
    Option.fold ~none:err.C.Rpc.message ~some:J.to_string err.data) |> A.get in
  let image = J.(member "program_envelope" rpc |> to_string) |> Base64.decode_exn in
  V.Program.addr_from_code image owner nonce, J.(member "deploy_payload" rpc |> to_string)

let open_at ?(readonly = false) path f =
  let store = run (S.open_store ~readonly path) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () -> f store)

let check ~wrong ~author (old, rules, height, profile) archive addr =
  let key, public, owner = identity 52 in
  let proof = C.Tx_signature.assigned (Some rules) ~chain_id:A.network ~epoch:(Int64.of_int height) |> A.get in
  let check_tx store path nonce target operation payload params success =
    let tx = transaction ~timestamp:10. ~public ~sender:owner ~target ~nonce ~fee:1_000_000 ~operation ~payload ~params
      |> fun tx -> C.Tx_signature.sign proof tx key in
    let (ok, reason), receipt, balance, n = A.execute ~live:author ~rules ~height ~owner ~path store tx in
    need ("archived call outcome: " ^ reason) (ok = success && Option.is_some receipt && nonce = n &&
      balance = Z.sub initial (Z.mul (Z.of_int nonce) tx.ou));
    Printf.printf "event = archived_tx author = %b success = %b nonce = %d balance = %s\n%!"
      author ok n (Z.to_string balance) in
  Test_workspace.with_dir "stored-site" (fun dir ->
    let path = Filename.concat dir "ledger" in
    open_at ~readonly:true archive (fun store ->
      let pin = Option.get (run (S.get_commit_hash store)) in
      ignore (run (S.create_compact_store store ~expected_commit:pin ~target:path) |> A.get));
    let parent, expected = open_at path (fun store ->
      run (S.begin_epoch_batch store);
      let ledger = C.Ledger.create store in
      C.Ledger.add_account_with_pubkey ledger owner initial public |> unwrap;
      run (C.Ledger.flush_dirty_lwt ledger);
      Option.iter (fun raw -> run (S.set_meta store C.Reward_profile.key raw)) profile;
      run (S.commit_epoch_batch store "archive reader");
      let profile = V.Program_rpc.view_profile rules ~epoch:height |> Result.map_error R.fault_message |> A.get in
      let ctx = V.Program_rpc.make_view_ctx ~profile ~trusted:[] ~store ~ledger ~get_fhe_pubkey:(fun _ -> None) () in
      let direct = V.Program.execute_view_call ~ctx store addr "get_state" [] owner in
      let value = Option.get direct.return_value in
      let kind = match value with VM.VString _ -> "string" | VInt _ -> "int" | _ -> failwith "unexpected archived return kind" in
      let kind = if wrong then "bool" else kind in
      let input = request addr "get_state" kind in
      need "prior table admitted stored ABI" (Result.is_error (A.compile_at ~rules:old store input));
      need "archive reader admitted a missing method" (Result.is_error (A.compile_at ~rules store (request addr "absent" kind)));
      let rpc = A.compile_at ~rules store input |> Result.map_error (fun e -> e.C.Rpc.message) |> A.get in
      let image = J.(member "program_envelope" rpc |> to_string) |> Base64.decode_exn in
      need "old verifier admitted stored capabilities" (Result.is_error (V.Code_check.decode_program_source ~point_ops:true image));
      let parent = V.Program.addr_from_code image owner 1 in
      let replacement = V.Program_journal.create () in
      V.Program_journal.add_upgrade replacement {address = addr; expected_code_hash = "";
        code_hash = sha image; bytecode_b64 = Base64.encode_exn image; owner; ctype = "CUSTOM"; check = "binary"; version = ""};
      let tx = transaction ~timestamp:10. ~public ~sender:owner ~target:parent ~nonce:1 ~fee:1_000_000
        ~operation:T.ProgramDeploy ~payload:J.(member "deploy_payload" rpc |> to_string) ~params:(`List [])
        |> fun tx -> C.Tx_signature.sign proof tx key in
      need "signed deploy ignored a replacement of the opening image"
        (Program_link_input.check_signed ~rules ~epoch:height ~store ~journal:replacement ~scalar:true ~limit:(link_limit rules ~epoch:height tx) tx
          = Error "stored Program differs from opening");
      check_tx store path 1 parent T.ProgramDeploy J.(member "deploy_payload" rpc |> to_string) (`List []) true;
      parent, VM.to_string value) in
    open_at path (fun store ->
      let cells address = run (S.get_tree_hash_at_path store ["contracts";address;"storage"]) in
      let before = cells parent, cells addr in
      check_tx store path 2 parent T.ProgramExec "read" (`List [`String addr]) (not wrong);
      let get_saved = V.Program.execute_view_call ~ctx:VM.{default_ctx with slots = true; point_ops = true} store parent "saved" [] owner in
      let saved = Option.map VM.to_string get_saved.return_value in
      need "archived return or storage differs" (if wrong then before = (cells parent, cells addr)
        else saved = Some expected && snd before = cells addr);
      let outer, payload = next_reader rules store ~mid:parent ~owner 3 in
      check_tx store path 3 outer T.ProgramDeploy payload (`List []) true;
      let prior = cells outer, cells parent, cells addr in
      check_tx store path 4 outer T.ProgramExec "ask" (`List [`String parent; `String addr]) (not wrong);
      let output = V.Program.execute_view_call ~ctx:VM.{default_ctx with slots = true; point_ops = true} store outer "saved" [] owner in
      need "nested archived state or return differs" (if wrong then prior = (cells outer, cells parent, cells addr)
        else Option.map VM.to_string output.return_value = Some expected && snd before = cells addr);
      let root = run (S.state_hash store) in
      Printf.printf "event = stored_result wrong_type = %b value_sha256 = %s root = %s\n%!" wrong (sha expected) root;
      root))