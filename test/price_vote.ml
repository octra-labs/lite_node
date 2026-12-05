(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module C = Octra_consensus
module N = Octra_node_runtime
module P = N.Consensus_proposal

let check ~owners ~voter ~controls ~run_many ~capture ~rules ~fees ~head ~members ~parent ~limits ~bytes (offer : C.C_types.propose) =
  let header = offer.header and current = ref true and asks = ref 0 in
  let hashes, wires, receipts = bytes in
  let raw = Opening_payment.raw in
  let served = ref bytes and signed = ref true in
  let keys = List.map (fun (m : C.C_types.validator_info) -> m.address, Base64.encode_exn m.pubkey) members.C.C_types.validators in
  let unexpected () = failwith "unexpected method vote dependency" in
  let need = Opening_payment.require in
  let deps : P.verify_proposal_deps = {
    current = (fun () -> !current); now = (fun () -> header.ts); previous_epoch_ts = (fun _ -> Some head.K.Head_record.ts);
    quarantine_active = (fun () -> false); quarantine_reason = unexpected; mark_quarantine = (fun _ -> unexpected ());
    prev_root_streak = (fun () -> 0); set_prev_root_streak = ignore; state_root_streak = (fun () -> 0); set_state_root_streak = ignore;
    limits; layera_diag_live = (fun () -> false); layera_env_diag_context = unexpected; layera_diag_context = (fun ~validator_addrs:_ -> unexpected ());
    wait_prev_root = {read_root = (fun () -> Lwt.return (raw head.state_root)); replay_stashed = unexpected; sleep = (fun _ -> unexpected ())};
    max_prev_root_wait_tries = 0; prev_root_wait_delay_seconds = 0.; quarantine_mismatch_threshold = 1;
    staging_txs = (fun () -> []); cached_bundle = (fun ~header:_ -> None); driver_available = (fun () -> true);
    validate_preverify_once = (fun ~state_root ~tx_hashes items ->
      need "method worker input differs" (state_root = K.Head_record.ledger_state_root head && tx_hashes = List.map K.Transaction.hash items);
      run_many items);
    validate_bundle = (fun ~header ~expected_hashes r -> Result.to_option (N.Consensus_bundle_validation.proposal ~rules ~header ~expected_hashes r));
    query_bundle = (fun ~epoch_id ~proposal_id ~validate ->
      incr asks;
      Price_wire.query ~owners ~members ~author:offer.proposer ~voter ~body:!served ~signed:!signed ~epoch_id ~proposal_id ~validate);
    store_bundle = (fun ~proposal_id:_ ~tx_hashes:_ ~txs:_ ~receipts_json:_ -> unexpected ());
    public_key_for_tx = (fun tx -> tx.K.Transaction.public_key);
    verify_address_pubkey = (fun ~addr ~pubkey -> K.Crypto.Address.verify_address_pubkey addr pubkey);
    verify_tx_signature = (fun ~signing tx ~pubkey -> K.Tx_signature.verify signing tx pubkey);
    validator_pubkeys = (fun _ -> keys); read_local_ledger_root = (fun () -> Lwt.return (K.Head_record.ledger_state_root head));
    read_opening_ledger_root = unexpected; preview = (fun _ -> unexpected ());
    prev_eic_root = (fun () -> Option.value head.epoch_index_root ~default:K.Epoch_index_commitment.genesis_root);
    next_txid = (fun () -> Int64.succ head.txid_hi); head_txid_hi = (fun () -> Some head.txid_hi);
    root_to_raw32 = raw; set_proposal = (fun _ _ -> unexpected ()); share_txs = (fun _ -> unexpected ());
    verify_parent_commit = (fun ~epoch_id previous -> if epoch_id = Int64.succ (Int64.of_int head.epoch_id) && previous = parent then Ok ()
      else Error "method vote parent differs");
  } in
  let saved = ref None and cache = N.Consensus_bundle_cache.create ~cap:1 and changed = ref false in
  let bundle = N.Consensus_bundle_cache.node_runtime ~rules cache in
  let methods = P.{capture = (fun req -> let open Lwt.Syntax in let+ result = capture req in
      if !changed then current := false; result);
    lookup = N.Consensus_bundle_cache.peek_raw cache; remember = (fun ~proposal_id ~tx_hashes ~txs ~receipts_json ->
      need "wrong method was saved" (proposal_id = C.C_hash.proposal_id header);
      bundle.restore_members ~proposal_id ~tx_hashes ~txs ~receipts_json;
      saved := N.Consensus_bundle_cache.peek_raw cache proposal_id)} in
  let vote (p : C.C_types.propose) = First_wallet.with_head head (fun () ->
    Lwt_main.run (P.verify_proposal ~methods ~rules ~fees deps ~chain_id:Opening_payment.chain p)) in
  let attempt header =
    let row = {offer with C.C_types.header} in
    let signature = Mirage_crypto_ec.Ed25519.sign ~key:(List.assoc offer.proposer owners) (C.C_hash.propose_sign_bytes row) in
    vote {row with signature} in
  let none () = !saved = None && (N.Consensus_bundle_cache.stats cache).stores = 0 in
  if controls then begin
    signed := false;
    need "unverified peer reached the vote" (vote offer = C.C_driver.Proposal_wait && none ());
    signed := true;
    served := hashes, wires, "missing receipt" :: receipts;
    need "other receipts reached the vote" (vote offer = C.C_driver.Proposal_wait && none ());
    served := bytes;
    need "other root reached the vote"
      (attempt {header with proposed_state_root = String.make 32 'x'} = C.C_driver.Proposal_reject && none ());
    let notes = Opening_payment.ok (K.Tx_outcome.Signed.split receipts) in
    (match notes.rejections with
     | [] -> ()
     | first :: rest ->
       let altered = K.Tx_outcome.Signed.encode notes.preverify ({first with reason = "other method result"} :: rest) in
       served := hashes, wires, altered;
       need "other paid result reached the vote"
         (attempt {header with receipt_root = C.C_hash.receipt_root altered} = C.C_driver.Proposal_reject && none ());
       served := bytes);
    changed := true;
    need "old round published a method" (vote offer = C.C_driver.Proposal_wait && none ());
    changed := false; current := true
  end;
  let before = !asks in
  need "stock voter did not accept the fetched method" (vote offer = C.C_driver.Proposal_accept && !asks = before + 1);
  need "verified method bytes differ" (!saved = Some bytes);
  need "cached method queried a peer" (vote offer = C.C_driver.Proposal_accept && !asks = before + 1 && !saved = Some bytes);
  Printf.printf "event = method_peer_vote epoch = %Ld received = 1 cached = 1 controls = %b\n%!" header.epoch_id controls;
  Option.get !saved