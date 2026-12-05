(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_core
module D = C.Store_chaindata
module T = C.Transaction

let ( let* ) = Result.bind

let read db id =
  match D.read_tx_at_txid db id with
  | None -> Error "founder transaction missing"
  | Some (hash, epoch, raw) ->
    try
      let* req = C.Tx_payload.read_request ~exact:C.Tx_payload.decode_final (Yojson.Safe.from_string raw) in
      if T.request_id req <> hash then Error "founder transaction hash differs"
      else Ok (epoch, req)
    with Yojson.Json_error why -> Error why

let first db ~address ~pubkey ~bond =
  let* block = D.checked_epoch_header db (Int64.to_int bond) in
  let* last = D.epoch_txid_hi block in
  let rec find id =
    if id > last then Error "founder bond not found" else
    let* epoch, req = read db id in
    if Int64.of_int epoch <> bond then Error "founder bond height differs" else
    match req with
    | T.Exact tx when tx.from = address && tx.op_type = T.ValidatorBond ->
      let* p = C.Validator_registry.bond_payload_of_message tx.message in
      if tx.to_ = C.Validator_registry.escrow_address && p.consensus_pubkey_b64 = pubkey then Ok (id, tx.nonce)
      else Error "founder bond identity differs"
    | _ -> find (Int64.succ id) in
  find block.start_txid

let pending ~unmarked db ~(head : C.Head_manifest.t) ~chain ~address ~pubkey ~bond ~nonce =
  let* id, first_nonce = first db ~address ~pubkey ~bond in
  let finish n last =
    if n <> nonce then Error "founder nonce history incomplete" else
    match last with None -> Ok true | Some (epoch, ready) -> unmarked epoch ready in
  let rec visit prev n last ids =
    match ids with
    | [] ->
      let ids = C.Chaindata_index.addr_chunk db.D.index address ~after:(Some prev) ~limit:32 in
      begin match ids with
      | id :: _ when id <= prev -> Error "founder transaction order differs"
      | [] -> finish n last
      | _ -> visit prev n last ids
      end
    | id :: _ when id > head.txid_hi ->
      finish n last
    | id :: rest ->
      let* epoch, req = read db id in
      if id <= prev || Int64.of_int epoch < bond || epoch > head.epoch_id then Error "founder history differs" else
      let from, next = match req with T.Exact t -> t.from, t.nonce | Budgeted t -> t.from, t.nonce in
      if from <> address then visit id n last rest
      else if n = max_int || next <> n + 1 || next > nonce then Error "founder nonce history incomplete" else
      match req with
      | T.Exact tx when tx.op_type = T.ValidatorReady && tx.to_ = address
        && C.Tx_payload.bonded_message ~chain_id:chain tx.message ->
        let* ready = C.Validator_registry.ready_payload_of_message tx.message in
        if ready.consensus_pubkey_b64 <> pubkey then Error "founder receipt key differs"
        else if ready.head_epoch < bond || not (C.Validator_ready_policy.delivery
          ~epoch:(Int64.of_int epoch) ~head:ready.head_epoch) then Error "founder receipt reference differs"
        else visit id next (Some (Int64.of_int epoch, ready)) rest
      | _ -> visit id next last rest in
  if id > head.txid_hi || first_nonce > nonce then Error "founder bond exceeds committed head"
  else visit id first_nonce None []

let delivery ~allowed ~head =
  let rec check age =
    age > C.Validator_ready_policy.window ||
    (allowed (Int64.add (Int64.succ head) age) && check (Int64.succ age)) in
  head >= 0L && head < Int64.sub Int64.max_int C.Validator_ready_policy.window && check 0L

let nonce_at ~store ~(head : C.Head_manifest.t) address =
  let* root = Option.to_result ~none:"committed ledger root unavailable" head.ledger_state_root in
  let* snapshot = C.Exec_resource.await (C.Store_irmin.capture_read_snapshot_at store
    ~epoch_id:(Int64.of_int head.epoch_id) ~state_root:root) in
  let* raw = Option.to_result ~none:"founder committed account unavailable"
    (C.Exec_resource.await (C.Store_irmin.read_snapshot snapshot (C.Store_irmin.account_data_path address))) in
  let* account = C.Account_pack.data raw in
  match account with C.Account_pack.Old a | Parts (a, _) -> Ok a.nonce

let allows rules ~address state source =
  let epoch = Int64.to_int source in
  if Int64.of_int epoch <> source then Error "founder participation height differs" else
  match C.Rule_graph.set_fold rules ~epoch, Set_rule.policy rules epoch with
  | Ok Prior, Ok _ -> Ok true
  | Ok Active, Ok p ->
    let cfg, start, mode = match p.standard_mode with
      | Active -> C.Set_terms.fold (Some rules) ~epoch, Set_rule.profile_start rules, p.live_mode
      | Prior -> C.Set_fold.standard, Set_rule.start rules, p.ready_ref_mode in
    Ok (mode = Prior || C.Set_fold.allows cfg ~start ~source ~address state)
  | _ -> Error "founder participation rules unavailable"

let unmarked rules store db address epoch (ready : C.Validator_registry.ready_payload) =
  let at = Int64.to_int ready.head_epoch in
  let* block = D.checked_epoch_header db at in
  if block.id <> at || block.state_root <> ready.state_root then Error "founder receipt root differs" else
  let _, index_root = D.get_epoch_index_commitment db at in
  let* snapshot = C.Exec_resource.await (C.Store_irmin.capture_read_snapshot_at ?index_root store
    ~epoch_id:ready.head_epoch ~state_root:ready.state_root) in
  let* raw = Option.to_result ~none:"founder historic duty unavailable"
    (C.Exec_resource.await (C.Store_irmin.read_snapshot snapshot ["meta"; C.Set_fold.meta_key])) in
  let* state = C.Set_fold.of_string raw in
  Result.map not (allows rules ~address state epoch)

let check ~rules ~store ~db ~head ~address ~pubkey bond =
  let* state = C.Exec_resource.await (Status_read_rpc.duty_state ~store ~head) in
  let allowed at = allows rules ~address state at = Ok true in
  if not (delivery ~allowed ~head:(Int64.of_int head.epoch_id)) then Ok None else
  let* nonce = nonce_at ~store ~head address in
  let* send = pending ~unmarked:(unmarked rules store db address) db ~head
    ~chain:(C.Rule_graph.chain_id rules) ~address ~pubkey ~bond ~nonce in
  Ok (if send then Some bond else None)