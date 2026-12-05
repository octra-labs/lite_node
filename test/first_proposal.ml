(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module N = Octra_node_runtime
module P = N.Consensus_proposal
module Parent = N.Consensus_parent_commit
module G = Octra_core.Rule_graph
module H = Octra_core.Head_manifest
module D = Octra_core.Store_chaindata
module C = Octra_consensus.C_types

let ok = function Ok x -> x | Error why -> failwith why
let need why value = if not value then failwith why

let run ~make ~verify ~limits dir pin =
  let bytes = H.contents dir in
  let raw = In_channel.with_open_bin (Filename.concat dir "opening.json") In_channel.input_all in
  let rules = ok (N.Opening_release.stopped ~sha256:pin ~head:bytes raw) in
  let s = Option.get (G.stopped_parent rules) in
  let epoch = Int64.succ (Int64.of_int s.head.epoch_id) and chain_id = G.chain_id rules in
  let data = D.open_chaindata ~readonly:true (Filename.concat dir "chaindata") in
  Fun.protect ~finally:(fun () -> D.close data) (fun () ->
    let source = ok (Parent.create ~rules ~chain_id ~data_dir:dir ~chaindata:data (fun _ -> None)) in
    let ordinary = ok (Parent.create ~chain_id ~data_dir:dir ~chaindata:data (fun _ -> None)) in
    need "unassigned parent was accepted" (Result.is_error (Parent.proposal ordinary ~epoch_id:epoch));
    need "parent remained optional after opening" (Result.is_error (Parent.verify source ~epoch_id:(Int64.succ epoch) None));
    need "first parent was not assigned" (ok (Parent.proposal source ~epoch_id:epoch) = None);
    let before = N.Consensus_epoch_apply_guard.raw32_of_pre_root in
    let root = before s.head.state_root and ledger = H.ledger_state_root s.head in
    let leader = (C.leader_of s.voters ~epoch_id:epoch ~round:0).address in
    let pubkeys _ = List.map (fun (v : C.validator_info) -> v.address, Base64.encode_exn v.pubkey) s.voters.validators in
    let build (deps : P.make_proposal_deps) = Lwt_main.run (P.make_proposal ~rules
      {deps with parent_commit = Parent.proposal source; proposer = (fun () -> leader); validator_pubkeys = pubkeys;
        next_txid = (fun () -> D.next_txid data); head_txid_hi = (fun () -> Some s.head.txid_hi)}
      ~chain_id ~root_to_raw32:before ~limits ~epoch_id:epoch) in
    let deps = make s.head ledger in
    let plan = Option.to_result ~none:"first proposal was not built" (build deps) |> ok in
    need "first proposal did not sign the release" (plan.header.prev_state_root = s.previous && plan.parent_commit = None);
    let wire = C.{chain_id; epoch_id = epoch; round = 0; valid_round = None; header = plan.header;
      tx_hashes = plan.tx_hashes; parent_commit = plan.parent_commit; proposer = leader; signature = ""} in
    let check ?(actual = Some ledger) header =
      let deps : P.verify_proposal_deps = verify s.head (before ledger) root in
      Lwt_main.run (P.verify_proposal ~rules {deps with root_to_raw32 = before; validator_pubkeys = pubkeys;
        read_opening_ledger_root = (fun () -> Lwt.return actual);
        verify_parent_commit = Parent.verify source; next_txid = (fun () -> D.next_txid data);
        head_txid_hi = (fun () -> Some s.head.txid_hi)} ~chain_id {wire with header}) in
    need "first proposal was not accepted" (check plan.header = Octra_consensus.C_driver.Proposal_accept);
    let changed = String.mapi (fun i c -> if i <> String.length ledger - 1 then c else if c = '0' then '1' else '0') ledger in
    need "ledger suffix did not change independently" (changed <> ledger && before changed = before ledger);
    List.iter (fun actual -> need "different opening ledger was accepted"
      (check ~actual plan.header = Octra_consensus.C_driver.Proposal_reject)) [None; Some (before ledger); Some changed];
    let prior = {plan.header with prev_state_root = root} in
    need "first proposal accepted the truncated root" (check prior = Octra_consensus.C_driver.Proposal_reject);
    let frozen = N.Consensus_bundle_cache.{header = prior; tx_hashes = []; txs = []; receipts_json = []} in
    need "first proposal reused another parent" (build {deps with frozen_bundle = (fun _ -> Some frozen)} = None);
    need "different full HEAD was accepted" (build {deps with cached_head = (fun () -> Some {s.head with generation = s.head.generation + 1})} = None);
    let payload = Octra_net.Oce1.encode (fun buf -> Octra_consensus.C_codec.encode_epoch_header buf plan.header) in
    Out_channel.with_open_bin (Filename.concat dir "header") (fun ch -> output_string ch payload))