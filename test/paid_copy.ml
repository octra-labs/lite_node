(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Core = Octra_core
module C = Octra_consensus.C_types
module N = Octra_node_runtime
module H = Core.Head_manifest
module S = Core.Store_irmin
module X = Core.Epoch_exec

let run = Lwt_main.run
let require why test = if not test then failwith why
let get = function Ok value -> value | Error why -> failwith why

let trust packet = N.Opening_release.read (Recovery_case.read packet) |> get

let read_store dir use =
  let store = run (S.open_store ~readonly:true (Filename.concat dir "irmin_store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () -> use store)

let apply ~votes ~members dir original packet =
  let trust = trust packet in
  let rules = Option.get trust.rules and chain_id = trust.chain in
  let head = Option.get (H.load dir) and saved = Option.get (H.load original) in
  require "expected paid history" (saved.epoch_id = 12 && (head.epoch_id = 11 || head.epoch_id = 12));
  let record = Reward_journal.read_close ~dir:original ~chain_id ~rules saved in
  let record = if votes then record else
    {record with finality = {record.finality with finalize = {record.finality.finalize with precommits = []}}} in
  let signed = record.finality.finalize.header in
  let raw = N.Consensus_epoch_apply_guard.raw32_of_pre_root in
  require "signed payout head differs" (record.epoch_id = 12L && signed.proposed_state_root = raw saved.state_root);
  let set = read_store dir (fun store ->
    let view = run (S.capture_read_snapshot_epoch store ~epoch_id:(Int64.pred record.epoch_id)) |> get in
    members (fun key -> S.Store.Tree.find view.tree ["meta"; key]) (Int64.to_int record.epoch_id) trust.validators) in
  let execute ~txs ~receipts_json ~proposer_info ~reward ~epoch_ts ~validator_set ~parent_commit =
    let open Lwt.Syntax in
    let* store = S.open_store (Filename.concat dir "irmin_store") in
    Lwt.finalize (fun () ->
      let ledger = Core.Ledger.create store in
      let producer = Option.get proposer_info in
      let rows = validator_set.C.validators in
      let env = X.{chain_id; epoch_id = 12; epoch_ts; proposer_addr = producer.Core.Epochlog.creator_addr;
        validator_addrs = List.map (fun v -> v.C.address) rows;
        validator_pubkeys = List.map (fun v -> v.C.address, Base64.encode_exn v.pubkey) rows;
        prev_state_root = head.state_root; ready_max_lag = 0;
        ready_state_root_at = Some (fun at -> Lwt.return (if at = head.epoch_id then Some head.state_root else None))} in
      Reward_journal.apply_close ~certified:signed.proposed_state_root ~receipts:receipts_json ~dir ~head ~rules
        ~store ~ledger ~reward ~parent:parent_commit ~env ~set:validator_set ~proposer:producer txs)
      (fun () -> S.close store) in
  let root, index, next = Reward_journal.recover ~rpc:true ~dir ~rules ~chain_id ~set ~set_epoch:record.epoch_id
    ~parent:head ~record execute in
  require "paid replay differs" (root = saved.state_root && Some index = saved.epoch_index_root && next = Int64.succ saved.txid_hi)

let amounts ~accounts dir packet =
  let head = Option.get (H.load dir) and trust = trust packet in
  let rules = Option.get trust.rules in
  require "paid head missing" (head.epoch_id = 12);
  let record = Reward_journal.read_close ~dir ~rules ~chain_id:trust.chain head in
  read_store dir (fun store ->
    let read key = run (S.get_meta store key) |> Option.get in
    accounts store (Core.Ledger.create store) record.creator_addr;
    let profile = Core.Reward_profile.decode ~chain_id:trust.chain (read Core.Reward_profile.key) |> get in
    let money = Core.Reward_cycle.decode profile.policy (read Core.Reward_payout.money_key) |> get in
    let period = Option.get money.period in
    require "paid cursor differs" (period.id = 1L && period.closed = 0);
    let cursor = Digestif.SHA256.(to_hex (digest_string (read Core.Reward_ready.meta_key))) in
    Printf.printf "event = paid_copy epoch = %d root = %s period = %Ld closed = %d cursor = %s supply = %s reserve = %s\n%!"
      head.epoch_id head.state_root period.id period.closed cursor (Z.to_string (Option.get (Octra_core.Reward_cycle.total money))) (Z.to_string money.remaining))