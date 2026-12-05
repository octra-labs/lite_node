(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Source_case

module Sites = Program_sites
module J = Yojson.Safe.Util

let payer = {|program Payer {
  state { count: int }
  constructor() { self.count = 0 }
  public fn pay(to: address): int {
    self.count += 1
    require(transfer(to, 7), "payment refused")
    return self.count
  }
  public view fn current(): int { return self.count }
  public fn make_child(code: string): int {
    let child = deploy(code, 7)
    return 7
  }
}|}

let forwarder = {|program Forwarder {
  public fn forward(target: address, to: address, keep: bool): int {
    let n = call(target, "pay", to)
    require(keep, "cancel payment")
    return to_int(n)
  }
  public fn create(target: address, code: string, keep: bool): int {
    let n = call(target, "make_child", code)
    require(keep, "cancel creation")
    return to_int(n)
  }
}|}

let key, public, owner = identity 52
let _, _, payee = identity 53
let height = 8
let ctx = V.Program_vm.{default_ctx with proof_exec = R.Active; scalar_work = true; point_ops = true}

let opened path act =
  let store = run (S.open_store path) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () -> act store)

let check_value store address moved =
  let ledger = C.Ledger.create store in
  let balance who = (C.Ledger.find ledger who).balance in
  let view = V.Program.execute_view_call ~ctx store address "current" [] owner in
  need "nested state or payment differs" (view.success &&
    view.return_value = Some (V.Program_vm.VInt (Z.of_int moved)) &&
    Z.equal (balance address) (Z.of_int (50 - 7 * moved)) &&
    Z.equal (balance payee) (Z.of_int (20 + 7 * moved)))

let prepare store rules =
  let target = compile payer and ledger = C.Ledger.create store in
  let address = V.Program.addr_from_code target.envelope owner 1 in
  C.Ledger.add_account_with_pubkey ledger owner initial public |> unwrap;
  List.iter (fun (who, n) -> C.Ledger.add_account ledger who (Z.of_int n) |> unwrap) [address,50; payee,20];
  run (C.Ledger.flush_dirty_lwt ledger);
  let admitted = V.Code_check.decode_program_source ~point_ops:true target.envelope
    |> Result.map_error V.Code_check.error_message |> Sites.get in
  let journal = V.Program_journal.create () in
  let deployed, receipt = V.Program.deploy ~ctx ~journal ~admitted store owner "CUSTOM" [||] target.envelope 1 in
  need "payer setup refused" (receipt.success && deployed = address);
  run (S.begin_epoch_batch store);
  V.Program_store.stage store journal;
  run (S.set_meta store "last_epoch" (string_of_int (height - 1)));
  run (S.commit_epoch_batch store "funded Program");
  let request = `Assoc ["source", `String forwarder; "method", `String "pay"; "address", `String address;
    "target_package", `String (Base64.encode_exn target.package)] in
  need "old compile path changed" (Sites.compile_at ~rules:(Sites.policy ()) store request =
    Error (C.Rpc.invalid_params "method effects exceed permission: transfer"));
  let site name = `Assoc ["method", `String name; "address", `String address;
    "target_package", `String (Base64.encode_exn target.package)] in
  let request = `Assoc ["source", `String forwarder; "calls", `List [site "pay"; site "make_child"]] in
  let rpc = Sites.compile_at ~rules store request |> Result.map_error (fun err ->
    Option.fold ~none:err.C.Rpc.message ~some:Yojson.Safe.to_string err.data) |> Sites.get in
  let image = J.(member "linked_program" rpc |> member "caller_image" |> to_string) |> Base64.decode_exn in
  address, V.Program.addr_from_code image owner 1, J.(member "deploy_payload" rpc |> to_string)

let prior_return dir address bytes =
  let ctx = V.Program_vm.default_ctx in
  opened (Filename.concat dir "prior") (fun store ->
    let journal = V.Program_journal.create () in
    let spawned = V.Program.deploy_internal ~journal ~ctx ~depth:2 ~params:[V.Program_vm.VInt (Z.of_int 7)]
      store ~deployer:address ~bytecode_raw:bytes ~nonce:0 |> Sites.get in
    run (S.begin_epoch_batch store);
    V.Program_store.stage store journal;
    run (S.commit_epoch_batch store "old child");
    let r = V.Program.execute_view_call ~ctx store spawned.spawned_addr "current" [] owner in
    need "prior binary child returned unexpected data" (r.success && r.return_value = Some (V.Program_vm.VString "7"));
    r.return_value)

let check_child store address bytes prior mark expected =
  let child = V.Program.addr_from_code bytes address 0 in
  need "child existence differs" (run (S.program_exists store child) = expected);
  need "next child exists without a successful creation"
    (not (run (S.program_exists store (V.Program.addr_from_code bytes address 1))));
  if expected then begin
    let meta = Option.get (run (S.get_program_meta store child)) in
    let view = V.Program.execute_view_call ~ctx store child "current" [] owner in
    need "linked child owner or creation rule differs" (meta.owner = address && meta.check = mark);
    let cells = fields store child in
    need "constructed field differs" (List.assoc_opt "n" cells = Some "7");
    need "child view differs from prior constructor" (view.success && view.return_value = prior)
  end

let check live =
  let rules = Sites.policy ~factory:true ~call_stamp:V.Source_stamp.id () in
  let mark = Option.get (Program_child.key (Some rules) ~epoch:height) in
  let signing = C.Tx_signature.assigned (Some rules) ~chain_id:Sites.network ~epoch:(Int64.of_int height) |> Sites.get in
  Test_workspace.with_dir "program-value-call" (fun dir ->
    let path = Filename.concat dir "state" and compact = Filename.concat dir "before" in
    let address, parent, payload = opened path (fun store ->
      let inputs = prepare store rules in
      let expected_commit = Option.get (run (S.get_commit_hash store)) in
      ignore (run (S.create_compact_store store ~expected_commit ~target:compact) |> Sites.get);
      inputs) in
    let signed ?(target = parent) nonce operation payload params =
      transaction ~timestamp:10. ~public ~sender:owner ~target ~nonce ~fee:1_000_000 ~operation ~payload ~params
      |> fun tx -> C.Tx_signature.sign signing tx key in
    let call n keep = signed n T.ProgramExec "forward" (`List [`String address; `String payee; `Bool keep]) in
    let child = compile {|program Child { state { n: int } constructor(n: int) { self.n = n }
      public view fn current(): int { return self.n } }|} in
    let bytes = child.result.bytecode in
    let prior = prior_return dir address bytes in
    let create n keep = signed n T.ProgramExec "create" (`List [`String address; `String (Base64.encode_exn bytes); `Bool keep]) in
    let old_call = signed ~target:(V.Program.addr_from_code bytes address 0) 6 T.LegacyCall "current" (`List []) in
    let transactions = [signed 1 T.ProgramDeploy payload (`List []),None,0,false; call 2 true,None,1,false;
      call 3 false,Some "cancel payment",1,false; create 4 false,Some "cancel creation",1,false;
      create 5 true,None,1,true; old_call,None,1,true] in
    let replay path =
      let roots = opened path (fun store ->
        check_value store address 0;
        List.map (fun ((tx : T.t), refusal, moved, created) ->
          let pass = Option.is_none refusal in
          let (ok, why), result, balance, n = Sites.execute ~live ~rules ~height ~owner ~path store tx in
          let row = Option.get result in
          need ("payment outcome differs: " ^ why) (ok = pass && J.(member "success" row |> to_bool) = pass);
          need "signed payment charged incorrectly" (n = tx.nonce && Z.equal balance (Z.sub initial (Z.mul tx.ou (Z.of_int n))));
          Option.iter (fun why_outer -> need ("did not reach outer refusal: " ^ why)
            (why = "execution reverted [" ^ why_outer ^ "]")) refusal;
          check_value store address moved;
          check_child store address bytes prior mark created;
          let root = run (S.state_hash store) in
          Printf.printf "event = linked_effect author = %b nonce = %d operation = %s success = %b child = %b owner_raw = %s root = %s\n%!"
            live n (T.op_type_to_string tx.op_type) ok created (Z.to_string balance) root;
          root) transactions) in
      opened path (fun store ->
        check_value store address 1;
        check_child store address bytes prior mark true;
        need "nested payment root changed on reopen" (run (S.state_hash store) = List.hd (List.rev roots)));
      roots in
    let roots = replay path in
    need "nested payment roots from compact state differ" (replay compact = roots);
    roots)