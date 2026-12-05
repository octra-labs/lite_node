(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

let ok = function Ok value -> value | Error reason -> failwith reason
let require reason value = if not value then failwith reason

let members ?compute ~recorded ~refused ~rules ~store ~ledger ~data ~reward ~parent ~closing_source ~gate ~max_fhe
    ~ledger_root ~parent_root ~(env : Octra_core.Epoch_exec.env) ~set txs =
  let module C = Octra_core in
  let module N = Octra_node_runtime in
  let open Lwt.Syntax in
  let epoch = env.epoch_id and chain_id = env.chain_id in
  let pending = ref [] and fees = ref Z.zero and paid = ref [] in
  let rejections = ref [] in
  let voting_set = epoch, set in
  let processed = ref [] in
  let notify order = function
    | C.Epoch_exec.Confirmed _ -> ()
    | Rejected_after_fee row -> rejections := (C.Transaction.Budgeted order, row.reason) :: !rejections in
  let* applied = N.Consensus_epoch_apply_shared.run_members ?compute ?parent_commit:parent ~closing_source ~voting_set ~notify
    ~preverify:gate {
      ledger; store; chaindata = data; rules; program_trust = Octra_vm.Program_trust.empty;
      wallet_addr = env.proposer_addr; pre_state_hash = ledger_root;
      standard_env = (fun () -> env); current_epoch = (fun () -> epoch); consensus_mode = true;
      max_fhe_per_epoch = max_fhe; max_stealth_per_epoch = 1; max_stealth_defer = 0; stealth_inline_verify_allowed = true;
      fhe_in_epoch_counter = ref 0; stealth_in_epoch_counter = ref 0; stealth_defer_count = Hashtbl.create 1;
      pending_tx_saves = pending; total_tx_count = ref 0; confirmed_fees = fees; paid_fees = paid;
      processed_hashes = processed; short = Fun.id; log_shared = (fun ~tx_count:_ -> ()); fatal = failwith;
      exit = (fun () -> failwith "live close stopped"); notify_new_account = ignore; notify_confirmed = (fun _ _ -> ());
      notify_rejected = (fun tx reason -> rejections := (C.Transaction.Exact tx, reason) :: !rejections);
      legacy_replay = (fun ~epoch:_ ~address:_ ~cipher:_ ->
        failwith "unexpected cipher"); private_result_policy = (fun _ -> C.Private_result_policy.Recoverable)} txs in
  N.Consensus_epoch_apply_sender.save_live_rejections ~chaindata:data ~epoch_id:epoch ~ts:env.epoch_ts
    ~processed_hashes:processed ~notify_rejected:(fun _ _ -> ()) recorded |> ok;
  let members = List.rev !pending and paid = List.rev !paid in
  let confirmed = List.filter (fun tx -> not (List.mem_assoc tx refused)) (C.Transaction.request_order txs) in
  require "live rejections differ" (List.rev !rejections = refused);
  require "live close lost signed marks" (members = confirmed
    && !(applied.deferred_stealth_txs) = []);
  let effects = N.Consensus_epoch_apply_finalize.node_effects ~rules ~voting_set ?closing:applied.closing
    {store; ledger; get_meta = (fun key -> C.Ledger.run_s (C.Store_irmin.get_meta store key))} in
  let+ settled = N.Consensus_epoch_apply_finalize.run effects {
    tree_ref = ref (C.Tree.create ~epoch_id:epoch ~parent_commit:parent_root);
    chain_id; epoch_id = epoch; epoch_ts = env.epoch_ts; epoch_start = Unix.gettimeofday ();
    proposer_addr = env.proposer_addr; validator_addr = env.proposer_addr; validator_pubkeys = env.validator_pubkeys;
    active_validators = env.validator_addrs; reward; ready_state_root_at = Option.get env.ready_state_root_at;
    ready_max_lag = env.ready_max_lag; confirmed_fees = !fees; paid_fees = paid; confirmed_txs = members;
    deferred_count = 0; short = Fun.id} in
  confirmed, !fees, settled

let apply ?compute ~recorded ~refused ~rules ~store ~ledger ~data ~reward ~parent ~closing_source ~gate ~max_fhe
    ~ledger_root ~parent_root ~env ~set txs =
  let open Lwt.Syntax in
  let exact tx = Octra_core.Transaction.Exact tx in
  let+ confirmed, fees, settled = members ?compute ~recorded ~refused:(List.map (fun (tx, why) -> exact tx, why) refused)
    ~rules ~store ~ledger ~data ~reward ~parent ~closing_source ~gate ~max_fhe ~ledger_root ~parent_root ~env ~set
    (List.map exact txs) in
  List.map (function Octra_core.Transaction.Exact tx -> tx | Budgeted _ -> failwith "unexpected priced payment") confirmed, fees, settled