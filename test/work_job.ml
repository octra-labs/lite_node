(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module W = Work_history
module C = Octra_consensus.C_types
module P = Octra_consensus.Resource_compute_protocol
module Cert = Octra_consensus.Resource_compute_certificate
module Anchor = Octra_bootstrap.Sync_anchor
module R = Octra_node_runtime.Compute_record
module Engine = Octra_node_runtime.Resource_compute_provider_engine
module Bill = Octra_core.Compute_bill
module X = Octra_core.Epoch_exec
module D = Octra_core.Compute_funding
module S = Octra_core.Store_irmin
module Tx = Octra_core.Transaction

let ok = W.ok
let need = W.need

let run ~timed ~directory ~store ~initial ~index ~(origin : Anchor.origin) ~trusted ~finalize ~validators ~members
    ~offer ~capabilities ~commitments ~reveals ~(call : P.call) ~key ~provider ~sign ~deps ~limits ~program_at ~load_model ~output =
  let chain_id = origin.chain_id and payer = call.request.caller in
  let header = P.header call |> ok and id = Cert.request_id call.request in
  let terms = D.prepare_until ~expires_epoch:500L ~call ~target:D.escrow ~nonce:1L |> ok in
  let permission = D.authorize terms ~signature:(Octra_consensus.C_hash.sign_ed25519 ~priv_raw:key ~msg:(D.sign_bytes terms)) |> ok in
  let signed tx = Octra_core.Tx_signature.sign (Network chain_id) tx (Base64.encode_exn key) in
  let tx op_type nonce amount ou message =
    let tx = Tx.{from = payer; to_ = D.escrow; amount; nonce; ou; timestamp = float_of_int (7 + nonce);
      signature = ""; public_key = Some (Base64.encode_exn call.caller_public_key); message = Some message;
      encrypted_data = None; op_type} in
    signed tx in
  let fund = tx ComputeFund 1 (Z.of_int64 terms.amount) (Z.of_int 1_000_000) (D.encode_request ~header permission) in
  let parent = C.{certificate = certificate_of_finalize finalize; validator_set = validators} in
  let packet = if timed then Work_opening.make directory store ~index_hash:(fst W.opening_index) ~index ~initial parent else "prior" in
  let rules, _ = W.policy ~directory ~anchor:(W.head store index) ~packet parent in
  let policy = Option.get (Octra_core.Rule_graph.table_quorum rules) in
  let head (record : Compute_paid_block.Wire.catchup_epoch_record) =
    let proof = Option.get record.finality in
    let encoded = Anchor.make ~steps:[] ~finalize:proof.finalize ~validator_set:proof.validator_set |> Anchor.encode in
    Anchor.verify_origin ~policy ~max_bytes:65536 ~trusted ~chain_id ~epoch_id:record.epoch_id ~state_root:record.state_root
      ~set_root:(Octra_consensus.C_config.validator_set_hash validators) encoded |> ok in
  let proof store epoch =
    W.run (S.tag_epoch store (Int64.to_int epoch));
    W.run (S.merkle_proof_at_epoch store (Int64.to_int epoch) (D.deposit_path id)) |> ok in
  let verify (at : Anchor.origin) index_root (p : S.merkle_proof) =
    R.verify_funding ~origin ~head:at ~epoch:at.epoch_id ~header ~offer ~capabilities ~commitments ~reveals
      ~max_bytes:1_048_576 ~ledger_root:p.ledger_state_root ~index_root ~proof:p.proof in
  let before store index =
    need "work order already funded" (verify origin index (proof store origin.epoch_id) = Error "compute deposit is absent from state") in
  let invoice store mid record =
    let at = head record in
    let p = proof store at.epoch_id in
    need "work accepted another funding index" (verify at index p = Error "state proof root differs");
    let chosen, held = verify at mid p |> ok in
    need "work funding witness differs" (List.length chosen.members = 4 && held.request_id = id
      && held.opened_epoch = at.epoch_id && held.paid = None && held.returned_epoch = None && D.terms held.permission = terms);
    let reply node sign =
      let value = Compute_provider_case.deliver ~deps ~limits ~call ~node ~sign None in
      need "work result differs from expected cells" (value.output_json = output);
      value in
    let witnesses = List.filteri (fun i _ -> i < 2) members in
    let results = reply provider sign :: List.map (fun ((m : C.validator_info), key) ->
      reply m.address (Mirage_crypto_ec.Ed25519.sign ~key)) witnesses in
    let measured = match W.run (Engine.replay_loaded ~limits ~deps ~program_at ~load_model
        [call, Octra_node_runtime.Compute_settle.request call]) with
      | Ok [value] -> value
      | Ok _ -> failwith "work meter count differs"
      | Error reason -> failwith (Octra_core.Circle_wasm_host.error_message reason) in
    let votes = List.map (fun value -> value.P.vote) results in
    let bill = R.verify_bill ~origin ~epoch:at.epoch_id ~header ~offer ~capabilities ~commitments ~reveals ~votes ~measured |> ok in
    let record = R.{offer; capabilities; commitments; reveals; call; results; validators = Some validators} in
    let raw = Bill.encode_request ~fuel:100000 [R.encode record] in
    let pay = tx ComputeSettle 2 Z.zero (Bill.fee raw) raw in
    let attempts = if not timed then [] else
      let again nonce ou = signed {pay with nonce; ou; signature = ""} in
      [again 3 (Z.succ pay.ou); again 4 (Z.succ initial)] in
    need "work fixed vector charge differs" (measured.steps = 378L && bill.charged = Z.of_int 756);
    pay, attempts, Z.of_int 756, bill.root in
  let after_pay store index record =
    let at = head record in
    need "paid work still authorizes execution" (verify at index (proof store at.epoch_id) = Error "compute deposit paid") in
  let env = X.{chain_id; epoch_id = 7; epoch_ts = 7.; proposer_addr = finalize.header.creator_addr;
    validator_addrs = List.map (fun v -> v.C.address) validators.validators;
    validator_pubkeys = List.map (fun v -> v.C.address, Base64.encode_exn v.C.pubkey) validators.validators;
    prev_state_root = W.head store index; ready_state_root_at = None; ready_max_lag = 0} in
  W.check ~timed ~packet ~directory ~store ~env ~initial ~index ~parent ~members ~provider ~fund ~id ~before ~invoice ~after_pay