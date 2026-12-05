(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Source_case

module Pay = Program_value_call
module Sites = Program_sites
module J = Yojson.Safe.Util

let exact_effects () =
  let module Link = Octra_node_runtime.Program_link in
  let module Flow = V.Program_type_flow in
  let target = {|program Effects {
    state { n: int }
    public fn pay(to: address): int {
      self.n += 1
      require(transfer(to, 7), "refused")
      return self.n
    }
    public fn mark(to: address): int { checkpoint() commit() return 1 }
  }|} in
  let limit = Z.of_int 5_000_000 and encoded = Base64.encode_exn (compile target).envelope in
  let check name expected =
    let t = Link.installed_method ~target:Pay.owner ~name ~inputs:["address"] ~output:"int" ~limit encoded |> Sites.get in
    let source = Printf.sprintf {|program Relay {
      public fn forward(target: address, to: address): int { return to_int(call(target, "%s", to)) }
    }|} name in
    let image = Link.compile_caller ~persist:true [t] ~limit source |> Sites.get in
    let read slots = V.Code_check.decode_program_source ~slots ~point_ops:true image in
    need "prior reader accepted new call effects" (Result.is_error (read false));
    let code = read true |> Result.map_error V.Code_check.error_message |> Sites.get in
    let capabilities = match V.Code_check.profile code with
      | Program {xcalls=[site]; _} -> List.map Flow.capability_name site.capabilities
      | _ -> failwith "expected one checked call" in
    need "linked capabilities differ from target effects" (List.sort String.compare capabilities = expected) in
  check "pay" ["emit";"storage_read";"storage_write";"transfer"];
  check "mark" ["journal"]

let relay = {|program Relay {
  public fn route(mid: address, target: address, to: address, keep: bool): int {
    let n = call(mid, "forward", target, to, true)
    require(keep, "cancel relay")
    return 1
  }
}|}

let inputs = ["address"; "address"; "bool"]
let request mid args output =
  `Assoc ["source", `String relay; "calls", `List [`Assoc ["address", `String mid;
    "method", `String "forward"; "inputs", `List (List.map (fun v -> `String v) args); "output", `String output]]]

let apply ~live ~rules ~height ~owner ~path store (tx : T.t) pass =
  let (ok, why), receipt, balance, n = Sites.execute ~live ~rules ~height ~owner ~path store tx in
  let success = J.(member "success" (Option.get receipt) |> to_bool) in
  need ("nested outcome differs: " ^ why) (ok = pass && success = pass);
  need "nested transaction fee or nonce differs" (n = tx.nonce && balance = Z.sub initial (Z.mul tx.ou (Z.of_int n)));
  let root = run (S.state_hash store) in
  Printf.printf "event = nested_tx author = %b nonce = %d success = %b sender_raw = %s root = %s\n%!"
    live n ok (Z.to_string balance) root;
  why, root

let change_leaf store leaf =
  let original = compile Pay.payer and changed = compile (Pay.payer ^ "\n") in
  run (S.begin_epoch_batch store);
  run (S.upgrade_program store ~address:leaf ~expected_code_hash:(sha original.envelope)
    ~code_hash:(sha changed.envelope) ~version:V.Oct_compile.lang_version ~owner:Pay.owner ~ctype:"CUSTOM"
    ~check:"source" ~bytecode_b64:(Base64.encode_exn changed.envelope)) |> Sites.get;
  run (S.commit_epoch_batch store "new inner image")

let run_chain live =
  let rules = Sites.policy ~factory:true ~call_stamp:V.Source_stamp.id () in
  let height = Pay.height and owner = Pay.owner in
  let signature = C.Tx_signature.assigned (Some rules) ~chain_id:Sites.network ~epoch:(Int64.of_int height) |> Sites.get in
  let signed target nonce operation payload params =
    transaction ~timestamp:10. ~public:Pay.public ~sender:owner ~target ~nonce ~fee:1_000_000 ~operation ~payload ~params
    |> fun tx -> C.Tx_signature.sign signature tx Pay.key in
  Test_workspace.with_dir "program-nested" (fun dir ->
    let path = Filename.concat dir "state" and snapshot = Filename.concat dir "before" in
    let leaf, mid, middle = Pay.opened path (fun store ->
      let initial = Pay.prepare store rules in
      let expected_commit = Option.get (run (S.get_commit_hash store)) in
      ignore (run (S.create_compact_store store ~expected_commit ~target:snapshot) |> Sites.get);
      initial) in
    let replay path = Pay.opened path (fun store ->
      let apply = apply ~live ~rules ~height ~owner ~path store in
      let _, first = apply (signed mid 1 T.ProgramDeploy middle (`List [])) true in
      let compile args output = Sites.compile_at ~rules store (request mid args output) |> Result.map_error (fun err ->
        Option.fold ~none:err.C.Rpc.message ~some:J.to_string err.data) in
      let deploy nonce output =
        let rpc = compile inputs output |> Sites.get in
        let image = J.(member "linked_program" rpc |> member "caller_image" |> to_string) |> Base64.decode_exn in
        let parent = V.Program.addr_from_code image owner nonce in
        let _, root = apply (signed parent nonce T.ProgramDeploy J.(member "deploy_payload" rpc |> to_string) (`List [])) true in
        parent, root in
      let parent, second = deploy 2 "int" in
      need "different checked input types accepted" (compile ["int";"address";"bool"] "int" = Error "checked input types differ");
      let invoke to_ n keep = signed to_ n T.ProgramExec "route" (`List [`String mid; `String leaf; `String Pay.payee; `Bool keep]) in
      let why, outer = apply (invoke parent 3 false) false in
      need ("nested call did not reach outer refusal: " ^ why) (why = "execution reverted [cancel relay]");
      Pay.check_value store leaf 0;
      let _, paid = apply (invoke parent 4 true) true in
      Pay.check_value store leaf 1;
      let wrong, fifth = deploy 5 "bool" in
      let _, mismatch = apply (invoke wrong 6 true) false in
      Pay.check_value store leaf 1;
      change_leaf store leaf;
      let _, last = apply (invoke parent 7 true) false in
      Pay.check_value store leaf 1;
      [first; second; outer; paid; fifth; mismatch; last]) in
    let roots = replay path in
    need "nested compact replay differs" (replay snapshot = roots);
    Pay.opened path (fun store ->
      Pay.check_value store leaf 1;
      need "nested cold root differs" (run (S.state_hash store) = List.hd (List.rev roots)));
    roots)