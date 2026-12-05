(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Source_case

module VM = V.Program_vm
module P = V.Program_journal
module Input = Program_link_input
module J = Yojson.Safe.Util

let counter = {|program Counter {
  state { n: int }
  constructor() { self.n = 0 }
  public fn bump(): int { self.n = self.n + 1 return self.n }
  public view fn current(): int { return self.n }
}|}

let pair = {|program Pair {
  public fn measure(left: address, right: address): int {
    let first = call(left, "bump")
    let second = call(right, "bump")
    let again = call(left, "current")
    return to_int(first) + to_int(second) + to_int(again)
  }
}|}

let get = function Ok value -> value | Error reason -> failwith reason

let domain = "rehearsal.sites"
let network = "octra-mainnet"

let policy ?call_stamp ?factory () =
  Compute_table_case.rules ~chain_id:network ~root:(sha "sites") ~tx_domain:domain ?call_stamp ?factory ~deploy_capacity:5_000_000
    ~extra:["program_source";"program_result";"tx_envelope";"proof_exec";"scalar_work";"circle";"wasm_compute";"fhe_work";"program_records"] false

let compile_at ?(rules = policy ~call_stamp:V.Source_stamp.id ()) store request =
  Program_read_rpc.compile_params_at ~rules ~store ~chain_id:(R.chain_id rules) ~epoch:0 (`List [request]) |> run

let packets head_path roster before prior after digest =
  let read path = In_channel.with_open_bin path In_channel.input_all in
  let head = read head_path in
  let voters = J.member "opening_set_hash" (Yojson.Safe.from_file roster) |> J.to_string in
  let load path sha256 =
    let (trust,_),_ = Opening_release.sealed_files ~predecessor:(`Stopped voters) ~sha256 ~head (read path) |> get in
    Option.get trust.rules in
  let height = (C.Head_record.of_json head).epoch_id + 1 in
  let old = load before prior and fresh = load after digest in
  need "sealed sites selected at wrong height" (R.program_xcalls fresh ~epoch:(height-1) = Ok Prior &&
    R.program_xcalls fresh ~epoch:height = Ok Active && R.program_xcalls old ~epoch:height = Ok Prior);
  let profile = J.(member "profile" (Yojson.Safe.from_file after) |> to_string) in
  ignore (C.Reward_profile.decode_at (Some fresh) ~chain_id:network ~epoch:height profile |> get);
  old, fresh, height, Some profile

let rebuilt ~independent ~old ~rules store path request =
  let prior = compile_at ~rules:old store request in
  need "prior table accepted multiple call sites" (prior = Error (C.Rpc.invalid_params "linked input fields differ"));
  let rpc = compile_at ~rules store request |> Result.map_error (fun e -> e.C.Rpc.message) |> get in
  let built = J.member "linked_program" rpc in
  let pin = Option.get (run (S.get_commit_hash store)) in
  let compact = Filename.concat (Filename.dirname path) "compact" in
  ignore (run (S.create_compact_store store ~expected_commit:pin ~target:compact) |> get);
  let bytes = Yojson.Safe.to_string built in
  need "independent compiler produced different calls"
    (independent path request = bytes && independent compact request = bytes);
  Printf.printf "event = call_package bytes = %d sha256 = %s\n%!" (String.length bytes) (sha bytes);
  built, J.(member "deploy_payload" rpc |> to_string)

let execute ~live ~rules ~height ~owner ~path store tx =
  let ledger = C.Ledger.create store in
  let fold = Set_rule.bind rules ~chain_id:network ~parent:None ~epoch:height |> get in
  let backend = E.make_live_backend ~rules ~fold ~math:true store ledger in
  let env = {(environment tx.T.timestamp owner) with E.chain_id = network; epoch_id = height;
    prev_state_root = run (S.state_hash store)} in
  let signing = C.Tx_signature.assigned (Some rules) ~chain_id:network ~epoch:(Int64.of_int height) |> get in
  C.Tx_staging.clear ();
  Fun.protect ~finally:C.Tx_staging.clear (fun () ->
    (match ingress ~rules ~signing ~at:height ~now:(fun () -> tx.timestamp) ledger tx with
     | Ok _ -> () | Error err -> failwith ("signed RPC refused: " ^ err.C.Rpc.message));
    let queued = C.Tx_staging.ready_epoch_txs ~capacity:C.Tx_staging.max_ou_per_epoch ~accept:(fun _ -> true)
      ~confirmed_nonce:(fun who -> Option.map (fun (a : C.Ledger_types.account) -> a.nonce) (C.Ledger.find_opt ledger who)) in
    need "queued signed transaction differs" (List.map T.hash queued = [T.hash tx]);
    let picked = Consensus_proposal.cap ~limits queued in
    need "proposal did not keep the signed transaction" (List.map T.hash picked.txs = [T.hash tx]);
    let at = Int64.of_int height in
    need "operation not assigned at execution height" (C.Tx_envelope.permits_tx ~rules ~chain_id:network ~epoch:at tx);
    (match bundle ~rules ledger env picked.txs, R.opening_prices rules with
     | Ok _, None -> ()
     | Error (Consensus_proposal.Invalid_tx_envelope "verification fee parent differs"), Some _ ->
       Printf.printf "event = proposal_fee_parent missing = true height = %d\n%!" height
     | Error why, _ -> Consensus_proposal.log_reject ~epoch_id:at why; failwith "signed proposal body refused"
     | Ok _, Some _ -> failwith "proposal admitted without its fee parent"));
  run (S.begin_epoch_batch store);
  let outcome, receipt = if live then sender ~rules (Filename.dirname path) backend env tx
    else validator backend env tx in
  let account = C.Ledger.find ledger owner in
  run (C.Ledger.flush_dirty_lwt ledger);
  run (S.commit_epoch_batch store "program operation");
  outcome, receipt, account.balance, account.nonce

let measured ~async ~rules ~height ~owner ~parent ~left ~right ~commit ~count ~value store =
  let run_call a b =
    let journal = P.create () in
    let ctx = Consensus_epoch_vm_shell.make_live_program_ctx ~rules:(Some rules)
      ~scalar_work:true ~slots:true
      {value_journal = V.Value_journal.create ~balance:(fun _ -> Z.zero); program_journal = journal;
       store; trusted_program_keys = V.Program_trust.empty; get_fhe_pubkey = (fun _ -> None);
       proof_mode = R.Active; fhe_work = R.Active; proof_exec = R.Active; proof_key = R.Active;
       vm_bytes = R.Active; wasm_float = R.Active; math = true; object_cost = true;
       current_epoch = height; epoch_time_ms = 10L; tree_hash = run (S.state_hash store); node_id = parent; tx_hash = ""} in
    let params = [`String a; `String b] in
    let r = if async then run (V.Program.execute_call_async ~ctx ~journal store parent "measure" params owner Z.zero)
      else V.Program.execute_call ~ctx ~journal store parent "measure" params owner Z.zero in
    commit store journal; r in
  need "initial counters differ" (count left = value 0 && count right = value 0);
  let refused = run_call left left in
  need "second site accepted first site's target or retained a write"
    (not refused.success && count left = value 0 && count right = value 0);
  let accepted = run_call left right in
  Printf.printf "event = call_sites async = %b success = %b result = %s left = %s right = %s reason = %s\n%!"
    async accepted.success (Option.fold ~none:"none" ~some:VM.to_string accepted.return_value)
    (Option.fold ~none:"none" ~some:VM.to_string (count left)) (Option.fold ~none:"none" ~some:VM.to_string (count right))
    (Option.value ~default:"none" accepted.error);
  need "different sites selected the wrong method or target"
    (accepted.success && accepted.return_value = value 3 && count left = value 1 && count right = value 1)

let paid_calls ~async ~rules ~height ~owner ~path ~public ~parent ~signature ~key ~left ~right ~(target : V.Program_package.compiled) ~count ~value store =
  let paid nonce to_ expected =
    let tx = transaction ~timestamp:10. ~public ~sender:owner ~target:parent ~nonce ~fee:1_000_000
      ~operation:T.ProgramExec ~payload:"measure" ~params:(`List [`String left; `String to_])
      |> fun tx -> C.Tx_signature.sign signature tx key in
    let (ok, why), receipt, balance, n = execute ~live:async ~rules ~height ~owner ~path store tx in
    Printf.printf "event = paid_call author = %b success = %b nonce = %d balance_raw = %s reason = %s\n%!"
      async ok n (Z.to_string balance) why;
    need "call outcome differs from receipt or charged balance" (ok = expected &&
      Option.fold ~none:false ~some:(fun row -> J.(member "success" row |> to_bool) = ok) receipt &&
      n = nonce && balance = Z.sub initial (Z.mul (Z.of_int nonce) tx.ou)) in
  paid 2 left false;
  need "paid refusal retained a write" (count left = value 1 && count right = value 1);
  paid 3 right true;
  need "paid call missed a target" (count left = value 2 && count right = value 2);
  let next = compile (counter ^ "\n") in
  need "replacement must have identical executable and a different image"
    (next.result.bytecode = target.result.bytecode && next.envelope <> target.envelope);
  run (S.begin_epoch_batch store);
  run (S.upgrade_program store ~address:right ~expected_code_hash:(sha target.envelope)
    ~code_hash:(sha next.envelope) ~version:V.Oct_compile.lang_version ~owner ~ctype:"CUSTOM"
    ~check:"source" ~bytecode_b64:(Base64.encode_exn next.envelope)) |> get;
  run (S.commit_epoch_batch store "installed target changed");
  paid 4 right false;
  need "changed target retained a write" (count left = value 2 && count right = value 2)

let check ?(swap = false) ?(tables = policy (), policy ~call_stamp:V.Source_stamp.id (), 8, None) ~independent async =
  let old, rules, height, profile = tables in
  let key, public, owner = identity 52 in
  let target = compile counter in
  let admitted = V.Code_check.decode_program_source ~point_ops:true target.envelope
    |> Result.map_error V.Code_check.error_message |> get in
  let address n = V.Program.addr_from_code target.envelope owner n in
  let left = address 1 and right = address 2 in
  let input address method_name = `Assoc ["address", `String address; "method", `String method_name;
    "target_package", `String (Base64.encode_exn target.package)] in
  let first, second = if swap then right, left else left, right in
  let request = `Assoc ["source", `String pair; "calls", `List [input first "bump"; input second "bump"; input left "current"]] in
  let ctx = VM.{default_ctx with proof_exec = R.Active; scalar_work = true; point_ops = true} in
  let dir f = Test_workspace.with_dir "program-sites" (fun root -> f (Filename.concat root "state")) in
  dir (fun path ->
    let opened ?(at = path) f = let store = run (S.open_store at) in
      Fun.protect ~finally:(fun () -> run (S.close store)) (fun () -> f store) in
    let commit store journal =
      run (S.begin_epoch_batch store);
      V.Program_store.stage store journal;
      Option.iter (fun raw -> run (S.set_meta store C.Reward_profile.key raw)) profile;
      run (S.set_meta store "last_epoch" (string_of_int (height - 1)));
      run (S.commit_epoch_batch store "program sites") in
    let built, payload = opened (fun store ->
      let ledger = C.Ledger.create store in
      C.Ledger.add_account_with_pubkey ledger owner initial public |> unwrap;
      run (C.Ledger.flush_dirty_lwt ledger);
      let journal = P.create () in
      List.iter (fun nonce ->
        let result, receipt = V.Program.deploy ~ctx ~journal ~admitted store owner "CUSTOM"
          [||] target.envelope nonce in
        need "counter deployment failed" (result = address nonce && receipt.success)) [1;2];
      commit store journal;
      rebuilt ~independent ~old ~rules store path request) in
    let image = Base64.decode_exn (J.member "caller_image" built |> J.to_string) in
    let parent = V.Program.addr_from_code image owner 1 in
    let signature = C.Tx_signature.assigned (Some rules) ~chain_id:network ~epoch:(Int64.of_int height) |> get in
    need "expected rehearsal domain" (match signature with Scoped (_, d) -> String.starts_with ~prefix:"rehearsal." d | _ -> false);
    let signed = transaction ~timestamp:10. ~public ~sender:owner ~target:parent ~nonce:1 ~fee:1_000_000
      ~operation:T.ProgramDeploy ~payload ~params:(`List [])
      |> fun tx -> C.Tx_signature.sign signature tx key in
    let cold = Filename.concat (Filename.dirname path) "deployed" in
    opened (fun store ->
      let journal = P.create () in
      let before = run (Tx_view.payload_check ~at:(old, Int64.of_int height) ~limits:Tx_view.payload_limits signed) in
      need "prior RPC accepted the linked deploy payload" (Result.is_error before);
      need "prior table accepted signed multi-site payload" (Input.check_signed ~rules:old
        ~epoch:height ~store ~journal ~scalar:true ~limit:(link_limit old ~epoch:height signed) signed = Error "linked input fields differ");
      let changed = P.create () in
      P.add_upgrade changed P.{address = right; expected_code_hash = sha target.envelope; code_hash = sha image;
        bytecode_b64 = Base64.encode_exn image; owner; ctype = "CUSTOM"; check = "source"; version = "1"};
      need "deployment missed changed second target" (Input.check_signed ~rules
        ~epoch:height ~store ~journal:changed ~scalar:true ~limit:(link_limit rules ~epoch:height signed) signed
        = Error "installed image differs from source package");
      let (ok, reason), receipt, balance, nonce = execute ~live:async ~rules ~height ~owner ~path store signed in
      need ("linked deployment refused: " ^ reason) ok;
      need "linked deployment effects differ" (Option.is_some receipt && run (S.program_exists store parent)
        && balance = Z.sub initial signed.ou && nonce = 1);
      Printf.printf "event = linked_deploy author = %b balance_raw = %s nonce = %d root = %s\n%!"
        async (Z.to_string balance) nonce (run (S.state_hash store));
      if not async then
        let expected_commit = Option.get (run (S.get_commit_hash store)) in
        ignore (run (S.create_compact_store store ~expected_commit ~target:cold) |> get));
    opened ~at:(if async then path else cold) (fun store ->
      let count addr = (V.Program.execute_view_call ~ctx store addr "current" [] owner).return_value in
      let value n = Some (VM.VInt (Z.of_int n)) in
      measured ~async ~rules ~height ~owner ~parent ~left ~right ~commit ~count ~value store;
      paid_calls ~async ~rules ~height ~owner ~path ~public ~parent ~signature ~key ~left ~right ~target ~count ~value store;
      let root = run (S.state_hash store) in
      Printf.printf "event = call_root async = %b root = %s\n%!" async root;
      root))