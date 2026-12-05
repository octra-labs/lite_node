(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module H = Octra_core.Head_manifest
module S = Octra_core.Store_irmin
module J = Octra_node_runtime.Consensus_join_rpc
let run = Lwt_main.run

let serve ~at ~rules ~chain_id ~environment ~initial ~expected dir records =
  let store = run (S.open_store (Filename.concat dir "irmin_store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let module D = Octra_core.Store_chaindata in
    let data = D.open_chaindata ~rules (Filename.concat dir "chaindata") in
    Fun.protect ~finally:(fun () -> D.close data) (fun () ->
      let report = run (Octra_core.Startup_recovery.recover ~data_dir:dir ~chaindata:data ~store) in
      if report.irmin_last_epoch_before <> at || not report.eic_checked then failwith "source recovery differs");
    let ledger = Octra_core.Ledger.create_from_store store in
    List.iter (fun (r : J.record) ->
      let head = Option.get (H.load dir) in
      let set = expected store (head.epoch_id + 1) initial in
      let apply ~txs ~receipts_json ~proposer_info ~reward ~epoch_ts ~validator_set ~parent_commit =
        let proposer = Option.get proposer_info in
        let env = environment head proposer.Octra_core.Epochlog.creator_addr epoch_ts validator_set in
        Reward_journal.apply_close ~certified:r.finality.finalize.header.proposed_state_root ~receipts:receipts_json
          ~dir ~head ~rules ~store ~ledger ~reward ~parent:parent_commit ~env ~set:validator_set ~proposer txs in
      let root, _, _ = Reward_journal.recover ~rpc:false ~dir ~rules ~chain_id ~set ~parent:head ~record:r apply in
      if root <> r.state_root then failwith "observer source root differs") records)

let records rows =
  let module W = Octra_consensus.C_codec in
  rows |> List.map (fun (r : J.record) ->
    `Assoc ["state_root", `String r.state_root; "tx_hashes", `List (List.map (fun h -> `String h) r.tx_hashes);
      "receipts_json", `List (List.map (fun body -> `String body) r.receipts_json);
      "finalize", `String (Base64.encode_exn (W.encode_finalize r.finality.finalize));
      "validator_set", `String (Base64.encode_exn (W.encode_validator_set r.finality.validator_set))])
  |> (fun values -> Yojson.Safe.to_string (`List values))