(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_core
module N = Octra_node_runtime
module Data = C.Store_chaindata
module Pool = C.Tx_staging

let history ?(readonly = false) dir read =
  let db = Data.open_chaindata ~readonly (Filename.concat dir "chaindata") in
  Fun.protect ~finally:(fun () -> Data.close db) (fun () -> read db)

let lookup dir ledger params = history ~readonly:true dir (fun db ->
  Lwt_main.run (N.History_read_rpc.transaction ~find_drop:(fun _ -> None)
    ~account_nonce:(fun addr -> Option.map (fun a -> a.C.Ledger.nonce) (C.Ledger.find_opt ledger addr)) db ~params))

let validator ~parent ~chain_id ~(head : C.Head_manifest.t) ~store ledger =
  let height = head.epoch_id + 1 and epoch = Int64.of_int head.epoch_id in
  let state = Lwt_main.run (N.Reward_pool.read_state ~parent ~store ~head:(fun () -> Some head) ~chain_id head) in
  if not (N.Reward_pool.timed state) then failwith "missing committed reward profile";
  let runtime = N.Node_rest_facade.{swarm_ref = ref None;
    signing = (fun () -> C.Tx_signature.at ~chain_id ~epoch:(Int64.succ epoch));
    duty = (fun () -> Ok {cfg = Octra_core.Set_fold.participating; point = Some (epoch, C.Rule_graph.Active); marks = true}); reward_state = (fun () -> state);
    proof_mode = C.Resource_lanes.queue_after None ~chain_id;
    pin_duty = Test_workspace.no_duty_read;
    check_ingress = Test_workspace.without_table (C.Tx_envelope.check_compute ~settle:(C.Rule_graph.settle_at ~chain_id ~epoch:height)
      (C.Rule_graph.vm_bytes_at ~chain_id ~epoch:height));
    queue_head = (fun () -> Some epoch);
    preverify_admit = (fun tx -> if tx.C.Transaction.op_type = C.Transaction.ValidatorBond then Ok ()
      else Error "operator gate only admits bonds");
    save_drops = (function [] -> () | _ -> failwith "unexpected pool eviction");
    find_drop = (fun _ -> None); drops_by_addr = (fun _ ~limit:_ ~offset:_ -> [])} in
  if Sys.getenv_opt "OCTRA_CONSENSUS_MODE" <> Some "bft" then failwith "operator ingress must be BFT enabled";
  N.Node_rest_facade.validate_and_submit_tx runtime ledger

let persist dir ~epoch ~hash ~txid records =
  let tx, fee = match records with
    | [tx, fee] when C.Transaction.hash tx = hash && fee = tx.ou -> tx, fee
    | _ -> failwith "execution record differs from certified bond" in
  history dir (fun db ->
    if Int64.succ (Data.next_txid db) <> txid
      then failwith "certified transaction count differs from history";
    let sender = N.Consensus_epoch_apply_sender.live_tx_sink {
      chaindata = db; current_epoch = (fun () -> epoch); pending_tx_saves = ref [];
      total_tx_count = ref 0; confirmed_fees = ref Z.zero; paid_fees = ref []; processed_hashes = ref []} in
    Data.begin_batch db;
    try sender.confirm_paid tx ~fee; Data.commit_batch db
    with error -> Data.abort_batch db; raise error);
  Pool.remove_processed [hash];
  history ~readonly:true dir (fun db ->
    match Data.get_tx_by_hash db hash with
    | Some (at, raw) when at = epoch && C.Transaction.parse_raw_json raw = Some tx -> ()
    | _ -> failwith "reopened history differs from executed bond")