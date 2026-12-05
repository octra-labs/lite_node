(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module A = Opening_payment
module C = Octra_core
module N = Octra_node_runtime
module X = C.Epoch_exec
module S = C.Store_irmin
module G = C.Rule_graph
module Tx = C.Transaction
open Lwt.Syntax

let checked result = Result.map_error G.fault_message result |> A.ok

let select graph store members parent origin =
  let header = parent.Octra_consensus.C_types.certificate.header in
  let inspect view ledger =
    let* result = A.execute graph store members None 11 header.ts origin view ledger [] in
    let root = A.applied [] result in
    let* state = S.capture_read_snapshot view in
    let head = A.ok state in
    A.require "payment archive preview differs" (head.epoch_id = 11L && head.state_root = root);
    if A.raw root = header.proposed_state_root then Lwt.return_ok None else
    let at, digest = N.Consensus_profile.payment_archive_hash graph |> A.ok in
    A.require "payment archive opening epoch differs" (at = 11);
    let path = ["meta"; X.execution_meta_key] in
    let record = X.execution_marker_to_string {epoch = at; profile = digest} |> A.ok in
    let* active = S.Store.Tree.find head.tree path in
    let* tree = S.Store.Tree.add head.tree path record in
    let other = Irmin.Type.to_string S.Store.Hash.t (S.Store.Tree.hash tree) in
    A.require "payment archive records overlap" (Option.is_some active && active <> Some record && A.raw root <> A.raw other);
    if A.raw other = header.proposed_state_root then Lwt.return_ok (Some (other, digest))
    else Lwt.return_error "signed opening has no matching profile" in
  C.State_preview.with_state ~base_store:store ~expected_prev_root:origin ~epoch_id:11
    ~proposal_id:parent.certificate.proposal_id inspect |> A.run |> A.ok

let execute ~remember graph members parent child txs wire digest origin first_root store ledger =
  let read ~chain_id ~epoch =
    if chain_id <> A.chain || epoch < 10 || epoch > 12 then invalid_arg "outside signed payment interval";
    if epoch = 10 then None else Some digest in
  let first, env = A.context graph store members None 11 parent.Octra_consensus.C_types.certificate.header.ts origin store ledger in
  let* applied = X.run ~backend:{first with execution_profile = read} ~env ~txs:[] ~process_tx:X.process_standard_tx in
  A.require "signed opening ledger differs" (A.applied [] applied = first_root);
  let* () = if remember then S.tag_epoch store 11 else Lwt.return_unit in
  let* found = S.capture_read_snapshot store in
  let snapshot = A.ok found in
  let epoch = 12 and chain_id = A.chain in
  let prior = Some parent in
  let backend, env = A.context graph store members prior epoch child.Octra_consensus.C_types.certificate.header.ts first_root store ledger in
  let policy = Option.get (G.table_quorum graph) in
  let authority clock = C.Reward_assignment.certified_snapshot snapshot ~clock ~policy ~epoch:11 ~state_root:first_root
    ~proposal:parent.certificate.proposal_id ~set_hash:(Octra_consensus.C_config.validator_set_hash members) parent in
  let fold = N.Set_rule.bind graph ~chain_id ~parent:prior ~epoch |> A.ok in
  let ctx = fold epoch |> A.ok in
  let settings = N.Consensus_profile.result_env ~rules:graph ~chain_id (fun _ -> None) |> A.ok in
  let activation_epoch = C.Private_result_policy.activation_epoch_of settings |> A.ok in
  let result_policy = C.Private_result_policy.for_epoch ~activation_epoch in
  let backend = {backend with X.fold; proof_mode = ctx.standard_mode; math = ctx.math; execution_profile = read;
    private_result_policy = result_policy; closing_source = Some {quorum_at = Some policy;
      parent = (fun clock -> Lwt_result.map (fun active -> active, None) (authority clock))}} in
  let gate = C.Preverify_commit.create (C.Preverify_commit.receipts_of_strings wire |> A.ok) in
  let limits = N.Startup_runtime_limits.private_limits {int_value = N.Env.int_value; opt = Sys.getenv_opt} in
  let transition = C.Private_transition.create ~rules:(Some graph) ~preverify:(Some gate) ~ledger ~epoch_id:epoch
    ~registered:ctx.registered ~keyed:(ctx.proof_key = G.Active) ~math:ctx.math ~proof_mode:ctx.standard_mode
    ~owner_migration_mode:(G.owner_migration graph ~epoch |> checked) ~cipher_mode:(G.cipher_migration graph ~epoch |> checked)
    ~field_policy:(C.Private_ledger.fields_at graph ~epoch |> checked) ~result_policy:(result_policy epoch)
    ~limits:{max_fhe = limits.max_fhe_per_epoch; max_stealth = limits.max_stealth_per_epoch}
    ~legacy_replay:(fun ~epoch:_ ~address:_ ~cipher:_ -> failwith "unexpected historical cipher") in
  let reward = N.Consensus_reward_attribution.resolve_for_epoch ~rules:graph ~chain_id ~epoch_id:12L
    ~proposer_addr:env.proposer_addr ~validator_pubkeys:env.validator_pubkeys prior |> A.ok in
  let process_tx ~backend ~env tx =
    let+ value = C.Private_transition.process transition ~backend ~env tx in
    Result.map (fun fee -> X.Confirmed fee) value in
  let* result = X.run_transition_rewarded ~reward ~preverify:gate ~backend ~env ~txs ~process_tx in
  let root = A.applied txs result in
  let fees = List.fold_left (fun total tx -> Z.add total tx.Tx.ou) Z.zero txs in
  A.require "signed archive fees differ" ((A.ok result).artifacts.confirmed_fees = fees);
  A.require "signed archive child differs" (A.raw root = child.certificate.header.proposed_state_root);
  Lwt.return_ok (root, List.map fst (A.ok result).artifacts.confirmed)

let journal data txs =
  let module D = C.Store_chaindata in
  let sink = N.Consensus_epoch_apply_sender.live_tx_sink {
    chaindata = data; current_epoch = (fun () -> 12); pending_tx_saves = ref [];
    total_tx_count = ref 0; confirmed_fees = ref Z.zero; paid_fees = ref []; processed_hashes = ref []} in
  D.begin_batch data;
  (try List.iter sink.confirm txs; D.commit_batch data with error -> D.abort_batch data; raise error);
  List.iter (fun tx -> match D.get_tx_by_hash data (Tx.hash tx) with
    | Some (12, _) -> ()
    | _ -> failwith "signed payment missing from journal") txs

let recover ~inspect ~expected graph dir store members parent origin (first_root, digest) =
  let path = Filename.concat dir in
  let child, txs = Opening_chain.read (path "cipher-block") in
  let wire = Yojson.Safe.from_file (path "cipher-receipts") |> Yojson.Safe.Util.to_list |> List.map Yojson.Safe.Util.to_string in
  A.verify ~receipts:wire graph members (Some parent) 12 first_root child txs;
  A.require "expected signed payment pair" (List.length txs = 2
    && List.exists (fun tx -> tx.Tx.op_type = Tx.EncryptOp) txs && List.exists (fun tx -> tx.Tx.op_type = Tx.DecryptOp) txs
    && List.for_all (fun tx -> tx.Tx.ou = Z.of_int 3000 && C.Tx_envelope.permits_tx ~rules:graph ~chain_id:A.chain ~epoch:12L tx) txs);
  C.Tx_envelope.check_outcome ~rules:graph ~chain_id:A.chain ~epoch:12L ~receipts:wire txs |> A.ok;
  let apply remember view ledger =
    let* result = execute ~remember graph members parent child txs wire digest origin first_root view ledger in
    let root, confirmed = A.ok result in
    A.require "historical full payment root differs" (root = expected);
    Lwt.return_ok (root, confirmed) in
  let preview = C.State_preview.with_state ~base_store:store ~expected_prev_root:origin ~epoch_id:12
    ~proposal_id:child.certificate.proposal_id (apply false) |> A.run |> A.ok in
  A.require "payment archive moved opening" (A.run (S.state_hash store) = origin);
  let output = path (Filename.basename store.S.store_path ^ "-journal") in
  Unix.mkdir output 0o700;
  let data = C.Store_chaindata.open_chaindata ~rules:graph output in
  Fun.protect ~finally:(fun () -> C.Store_chaindata.close data) (fun () ->
    let actual, confirmed = A.run (apply true store (C.Ledger.create store)) |> A.ok in
    A.require "historical payment copy differs" ((actual, confirmed) = preview && A.run (S.state_hash store) = actual);
    inspect store members 3000 1200;
    journal data confirmed;
    A.run (S.tag_epoch store 12);
    Printf.printf "event = signed_payment_replay first = %s last = %s confirmed = %d\n%!" first_root actual (List.length confirmed))