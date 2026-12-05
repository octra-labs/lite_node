(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module X = K.Epoch_exec
module S = K.Store_irmin
module V = K.Validator_registry
module C = Octra_consensus.C_types
module Q = Octra_consensus.C_hash
module E = Mirage_crypto_ec.Ed25519

let run = Lwt_main.run
let get = Opening_chain.get
let need = Opening_chain.require
let z = Z.of_int
let public key = Base64.encode_exn (E.pub_to_octets (E.pub_of_priv key))
let address key = K.Crypto.Address.address_from_pubkey (public key)

let vote key chain_id epoch_id proposal_id =
  let row = C.{chain_id; epoch_id; round = 0; vote_type = Precommit; proposal_id; validator = address key; signature = ""} in
  {row with signature = E.sign ~key (Q.vote_sign_bytes row)}

let certified ?parent_ts ?(votes = Fun.id) ~path ~dir ~rules ~epoch ~stamp ~proposer ~voters ~signers db ~previous ~included ~height =
  let chain_id = K.Rule_graph.chain_id rules in
  let stop = Option.get (K.Rule_graph.stopped_parent rules) in
  let prior = height - 1 and index_root = String.make 64 'd' in
  let snap = run (S.capture_read_snapshot db) |> get in
  let root = K.Epoch_index_commitment.folded_state_root ~ledger_state_root:snap.state_root ~epoch_index_root:index_root in
  let id = Int64.of_int prior in
  let prev_state_root, last = match previous with None -> stop.previous, stop.head.txid_hi
    | Some (p : C.parent_commit) -> p.certificate.header.proposed_state_root, p.certificate.header.txid_hi in
  let header = Octra_node_runtime.Consensus_proposal.build_header ~chain_id ~epoch_id:id ~prev_state_root
    ~creator_addr:proposer ~ts:(Option.value ~default:(stamp +. float_of_int (prior - epoch)) parent_ts)
    ~proposed_state_root:(Opening_chain.raw root)
    ~parent_commit_hash:(Q.parent_commit_hash_opt previous) ~next_txid:(Int64.succ last) ~head_txid_hi:(Some last)
    ~receipts_json:[] ~final_hashes:(List.map K.Transaction.hash included) in
  let proposal_id = Q.proposal_id header in
  let parent = C.{validator_set = voters; certificate = {chain_id; epoch_id = id; header; proposal_id;
    commit_round = 0; precommits = votes (List.map (fun key -> vote key chain_id id proposal_id) signers)}} in
  let module Pool = Octra_node_runtime.Reward_pool in
  let policy () = K.Rule_graph.table_quorum rules in
  let closing_source = match path with
    | `Replay -> Pool.replay_parent ~rules snap (policy ()) ~height:prior ~state_root:root ~index_root parent
      ~epoch:height ~root (Some parent)
    | `Node ->
      let index_hash = String.make 64 'c' in
      let head = {stop.head with epoch_id = prior; state_root = root; ledger_state_root = Some snap.state_root;
        irmin_commit = Some snap.commit_hash; epoch_index_root = Some index_root; epoch_index_hash = Some index_hash;
        ts = header.ts; txid_hi = header.txid_hi} in
      let hash = Octra_consensus.C_config.validator_set_hash parent.validator_set in
      let floor = K.History_floor.create ~rules:(Some rules) ~chain_id ~epoch:prior ~state_root:root
        ~ledger_state_root:snap.state_root ~txid_hi:header.txid_hi ~config_hash:(String.make 64 'a')
        ~validator_set_hash:Digestif.SHA256.(to_hex (of_raw_string hash)) ~epoch_index_hash:index_hash
        ~epoch_index_root:index_root ~parent_commit:parent |> get in
      run (S.tag_epoch db prior);
      let read = Pool.closing_reader ~rules:(Some rules) ~store:db ~policy ~chain_id ~data_dir:dir
        ~read_floor:(fun () -> Ok (Some floor)) in
      Pool.block_parent ~policy read ~head:(fun () -> Some head) ~epoch:height ~root (Some parent) in
  snap, root, parent, closing_source

let check ~accepted ~path ~dir ~rules ~(terms : K.Reward_profile.t) ~epoch ~stamp ~donor ~operators ~amount ~deposits =
  let chain_id = K.Rule_graph.chain_id rules and voters = terms.context.validators in
  let keys = List.map (fun (v : C.validator_info) -> v.address, Base64.encode_exn v.pubkey) voters.validators in
  let proposer = fst (List.hd keys) in
  let outside = List.filter (fun key -> address key <> proposer) operators in
  let charged = z 1001 and initial = z 12894 in
  let scope = K.Tx_signature.assigned (Some rules) ~chain_id ~epoch:(Int64.of_int epoch) |> get in
  let report key nonce =
    let sign name = vote key chain_id (Int64.of_int epoch) (Digestif.SHA256.(to_raw_string (digest_string name))) in
    let proof = Octra_consensus.C_evidence.vote_conflict (sign "first proposal") (sign "other proposal") |> Option.get in
    let tx = K.Transaction.{from = address donor; to_ = address key; amount = Z.zero; nonce; ou = charged;
      timestamp = stamp +. 1.; signature = ""; public_key = Some (public donor);
      message = Some (K.Validator_evidence.message proof); op_type = ValidatorEvidence; encrypted_data = None} in
    let tx = K.Tx_signature.sign scope tx (Base64.encode_exn (E.priv_to_octets donor)) in
    let tx = K.Transaction.of_yojson (K.Transaction.to_yojson tx) |> get in
    get (K.Tx_signature.check scope tx); tx in
  let reports = [report (List.nth outside 0) 8; report (List.nth outside 1) 9] in
  let use f = let db = run (S.open_store (Filename.concat dir "store")) in
    Fun.protect ~finally:(fun () -> run (S.close db)) (fun () -> f db) in
  let block ?(old_parent = false) ?(old_child = false) db ~previous ~included ~height ~shift ~txs =
    let prior = height - 1 in
    let signers = List.filter (fun k -> not (List.exists (fun tx -> tx.K.Transaction.to_ = address k) reports)) operators in
    let survivors = C.weights_of_set voters |> List.filter (fun (v, _) -> List.exists (fun k -> address k = v.C.address) signers)
      |> C.make_weighted_validator_set |> get in
    let current = if accepted && prior >= epoch + 2 then survivors else voters in
    let snap, root, parent, closing_source = certified ~path ~dir ~rules ~epoch ~stamp ~proposer
      ~voters:(if old_parent then voters else current) ~signers db ~previous ~included ~height in
    let stop = Option.get (K.Rule_graph.stopped_parent rules) in
    if accepted && prior >= epoch + 2 && not old_parent then begin
      let module Pool = Octra_node_runtime.Reward_pool in
      let read key = S.read_snapshot snap ["meta"; key] in
      let pool parent = run (Pool.load_parent ~rules ~parent ~read ~balance:(S.get_balance ~snapshot:snap db)
        ~finalized:(K.Reward_assignment.finalized_snapshot snap) ~epoch:prior terms.context (run (read K.Reward_ready.meta_key))) in
      need "pool ignored the confirmed waiting roster"
        (match pool (fun clock -> Lwt_result.map fst (closing_source.parent clock)) with
        | Ok (Pool.Unopened (_, at, _)) -> at = Int64.of_int height | _ -> false);
      let former _ = Lwt.return (K.Reward_time.authority ~since:(K.Rule_graph.successor_height stop) voters) in
      need "pool used a former waiting roster" (pool former = Error "unbonded parent authority differs")
    end;
    let fold = Octra_node_runtime.Set_rule.bind rules ~chain_id ~epoch:height ~parent:(Some parent) |> get in
    let module U = K.Validator_set_update in
    let next = if old_child then voters else match run (S.get_meta db U.pending_meta_key) with
      | Some raw -> let row = U.of_string raw |> get in
        if row.activate_epoch = Int64.of_int height && Option.is_some row.eviction then U.validator_set row |> get else current
      | None -> current in
    let members = List.map (fun (v : C.validator_info) -> v.address, Base64.encode_exn v.pubkey) next.validators in
    let ledger = K.Ledger.create db in
    let backend = X.make_live_backend ~rules ~fold ~voting_set:(height, next) ~closing_source db ledger in
    let env = X.{chain_id; epoch_id = height; epoch_ts = stamp +. float_of_int (height - epoch);
      proposer_addr = proposer; validator_pubkeys = members; validator_addrs = List.map fst members; prev_state_root = root;
      ready_max_lag = 0; ready_state_root_at = None} in
    let process_tx ~backend ~env tx =
      let open Lwt.Syntax in
      let* result = X.process_standard_tx ~backend ~env tx in
      match result with
      | Ok _ when shift && tx.nonce = 9 ->
        let* raw = S.get_meta db "emission_remaining" in
        let+ () = backend.set_meta "emission_remaining" (Z.to_string (Z.succ (Z.of_string (Option.get raw)))) in result
      | _ -> Lwt.return result in
    parent, run (X.run ~backend ~env ~txs ~process_tx) in
  let height = epoch + 1 in
  if accepted then use (fun db ->
    let root = run (S.state_hash db) in
    let _, result = block db ~previous:None ~included:deposits ~height ~shift:true ~txs:reports in
    need "unmatched bond burn changed committed state"
      (result = Error (Printexc.to_string (Failure "reward principal transition differs")) &&
        run (S.state_hash db) = root && run (S.get_batch_tree_hash db) = None));
  let previous, first = use (fun db -> block db ~previous:None ~included:deposits ~height ~shift:false ~txs:reports) in
  let first = get first in
  need "old and assigned bond burn paths differ" (if accepted then first.artifacts.rejected = []
    && List.length first.artifacts.confirmed = 2 && first.artifacts.confirmed_fees = z 2002
    else first.artifacts.confirmed = [] && first.artifacts.confirmed_fees = Z.zero
      && List.exists (fun (r : X.tx_reject) -> r.reason = "total supply is unavailable") first.artifacts.rejected);
  let count = if accepted then 2 else 0 in
  let room = Z.add initial (Z.add (Z.mul (z count) amount) (z (count * 921))) in
  let verify db height =
    let read = S.get_meta db and balance = S.get_balance db in
    let rows = run (read V.meta_key) |> Option.get |> V.of_string |> get in
    let reporter = run (S.get_account db (address donor)) |> Option.get in
    need "reopened bond retirement differs" (run (read "total_supply") = None
      && run (read "emission_remaining") = Some (Z.to_string room)
      && List.length (V.slashes rows) = count && List.length (V.entries rows) = 7 - count
      && V.burned_at rows ~epoch:(Int64.of_int (epoch + 1)) = Z.mul (z count) amount
      && run (balance V.escrow_address) = Z.mul (z (7 - count)) amount &&
      reporter.balance = z (2021 - count * 1001) && reporter.nonce = 7 + count &&
      run (balance proposer) = z (1120 + count * 80 + List.assoc proposer (List.mapi (fun i k -> address k, i + 1) operators)));
    let restart read = run (K.Reward_restart.check rules ~read ~balance ~epoch:height ~stamp:(stamp +. float_of_int (height - epoch))) in
    get (restart read);
    if accepted && height >= epoch + 2 then begin
      let absent = "validator_penalty:" ^ address (List.hd outside) in
      need "restart ignored a missing eviction penalty"
        (restart (fun key -> if key = absent then Lwt.return_none else read key)
          = Error "waiting eviction lacks a recorded penalty")
    end in
  use (fun db -> need "evidence block root differs" (first.post_state_root = run (S.state_hash db)); verify db height);
  Printf.printf "event = reopened_bond_retirement reports = %d principal = %s reserve = %s fees = %s root = %s\n%!"
    count (Z.to_string (Z.mul (z count) amount)) (Z.to_string room) (Z.to_string first.artifacts.confirmed_fees) first.post_state_root;
  if accepted then begin
    let included = List.map fst first.artifacts.confirmed in
    let refuse label root db why result =
      need label (result = Error (Printexc.to_string (Failure why))
        && run (S.state_hash db) = root && run (S.get_batch_tree_hash db) = None) in
    use (fun db -> let _, answer = block ~old_child:true db ~previous:(Some previous) ~included
      ~height:(height + 1) ~shift:false ~txs:[] in
      refuse "former waiting roster changed committed state" first.post_state_root db "reward election members differ" answer);
    let previous, last = use (fun db -> block db ~previous:(Some previous) ~included
      ~height:(height + 1) ~shift:false ~txs:[report (List.hd outside) 10]) in
    let last = get last in
    need "repeated bond retirement was paid" (last.artifacts.confirmed = [] && last.artifacts.confirmed_fees = Z.zero
      && List.exists (fun (r : X.tx_reject) -> r.reason = "validator bond not found") last.artifacts.rejected);
    use (fun db -> need "reopened successor differs" (last.post_state_root = run (S.state_hash db)); verify db (height + 1));
    let following = use (fun db ->
      let follow old_parent = block ~old_parent db ~previous:(Some previous) ~included:[] ~height:(height + 2)
        ~shift:false ~txs:[] |> snd in
      refuse "former certificate changed committed state" last.post_state_root db "reward parent members differ" (follow true);
      get (follow false)) in
    use (fun db -> need "waiting term differs after reopen" (following.post_state_root = run (S.state_hash db)); verify db (height + 2));
    Printf.printf "event = bond_retirement reader = %s principal = %s fee_burn = 1842 room = %s successor = %s following = %s\n%!"
      (if path = `Node then "node" else "replay") (Z.to_string (Z.mul (z 2) amount)) (Z.to_string room)
      last.post_state_root following.post_state_root;
    [first.post_state_root; last.post_state_root; following.post_state_root]
  end else [first.post_state_root]