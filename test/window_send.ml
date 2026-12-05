(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module N = Octra_node_runtime
module H = K.Head_manifest
module Pool = K.Tx_staging
module Tx = K.Transaction
let now = Mtime_clock.now_ns
let need reason condition = if not condition then failwith reason

let work ~dir ~rules ~chain_id ~parent ~store ~ledger ~head ~address ~key signers =
  let height () = Option.map (fun h -> h.H.epoch_id) (head ()) in
  let target = Int64.succ (Int64.of_int (Option.get (height ()))) in
  let runtime state : N.Node_rest_facade.runtime = {
    signing = (fun () -> K.Tx_signature.at ~chain_id ~epoch:target);
    check_ingress = N.Node_rest_facade.check_ingress rules ~head:height;
    duty = (fun () -> N.Duty_rules.read rules ~lifecycle:true (height ()));
    pin_duty = Test_workspace.no_duty_read;
    queue_head = (fun () -> Option.map Int64.of_int (height ()));
    proof_mode = K.Resource_lanes.queue_after (Some rules) ~chain_id;
    reward_state = (fun () -> state); swarm_ref = ref None;
    preverify_admit = (fun tx -> if K.Preverify_queue.needs_preverify tx then Error "unexpected proof input" else Ok ());
    save_drops = (fun rows -> need "window submission evicted another transaction" (rows = []));
    find_drop = (fun _ -> None); drops_by_addr = (fun _ ~limit:_ ~offset:_ -> [])} in
  let start i =
    let open Lwt.Syntax in
    let who = address i in
    let directory = Filename.concat dir ("sender-" ^ string_of_int i) in
    Unix.mkdir directory 0o700;
    let submitted, reply = Lwt.wait () in
    let at = ref None in
    let send tx =
      let enter = now () in
      let* state = N.Reward_pool.read_with ~rules parent ~store ~head ~chain_id in
      let result = N.Node_rest_facade.add_tx_to_staging ~relay:false ~bft_mode:true (runtime state) ledger tx in
      let staged = now () in
      let hash = match result with Ok hash -> hash | Error reason -> failwith reason in
      need "window did not enter staging" (Pool.find_by_hash hash = Some tx && tx.from = who && hash = Tx.hash tx);
      need "window sender posted twice" (Lwt.is_sleeping submitted);
      Lwt.wakeup_later reply (hash, Option.get !at, enter, staged);
      Lwt.return_ok () in
    let owner = N.Ready_sender.start_wallet_with ~rules parent ~control:N.Ready_sender.reward_only ~chain_id ~store ~head
      ~address:who ~key:(key i) ~directory ~now_ms:(fun () ->
        if Option.is_none !at then at := Some (now ());
        Z.of_int 249000) ~send ~warn:(fun reason ->
          if Lwt.is_sleeping submitted then Lwt.wakeup_later_exn reply (Failure reason)) in
    Lwt.finalize (fun () -> Lwt_unix.with_timeout 10. (fun () -> submitted)) (fun () -> N.Ready_sender.shutdown owner) in
  need "window staging was not empty" (Pool.staging_size () = 0);
  let sent = Lwt_main.run (Lwt_list.map_p start signers) in
  let picked = Pool.ready_epoch_txs ~accept:(fun tx -> tx.Tx.op_type = Tx.ValidatorReady) ~capacity:Pool.max_ou_per_epoch
    ~confirmed_nonce:(fun who -> Option.map (fun (row : K.Ledger_types.account) -> row.nonce) (K.Ledger.find_opt ledger who))
    |> Tx.consensus_order in
  let hashes = List.sort String.compare (List.map (fun (hash, _, _, _) -> hash) sent) in
  need "selected marks differ from sent marks" (List.sort String.compare (List.map Tx.hash picked) = hashes);
  picked, sent