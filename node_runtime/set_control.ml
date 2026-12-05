(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

let eligible ?(pulse = false) ?(paid = false) ?cfg ~marks ~mode ~head ~bonded_epoch ~snapshot tx =
  if head < 0L then Set_post.Paused
  else if Octra_core.Tx_staging.duty_expired ?cfg ~marks ~mode ~head:(Some head) tx then
    Set_post.Expired
  else match Octra_core.Validator_registry.ready_payload_of_message tx.Octra_core.Transaction.message with
    | Error _ -> Set_post.Expired
    | Ok ready when ready.head_epoch > head -> Set_post.Paused
    | Ok ready ->
      match snapshot with
      | Ok snapshot when Int64.of_int snapshot.Status_read_rpc.head_epoch = head ->
        let claim = paid && Octra_core.Tx_payload.paid_claim ?cfg ~chain_id:snapshot.chain_id tx.message in
        if pulse && not claim && (snapshot.duty = None
          || not (Octra_core.Tx_payload.bonded_message ?cfg ~chain_id:snapshot.chain_id tx.message)) then Set_post.Expired
        else begin match snapshot.entry with
        | None -> Set_post.Expired
        | Some entry when entry.bonded_epoch <> bonded_epoch
                              || entry.exit_epoch <> None -> Set_post.Expired
        | Some _ when pulse && mode = Octra_core.Rule_graph.Active ->
          let current = ready.head_epoch = head in
          let expected = if current then snapshot.head_proposal_id else List.assoc_opt ready.head_epoch snapshot.recent in
          (match expected, ready.head_proposal_id with
           | _, None -> Set_post.Expired
           | None, Some _ -> Set_post.Paused
           | Some wanted, Some signed when signed <> wanted || current && ready.state_root <> snapshot.state_root ->
             Set_post.Replaced
           | Some _, Some _ -> Set_post.Eligible)
        | Some _ -> Set_post.Eligible
        end
      | _ -> if pulse then Set_post.Paused else Set_post.Eligible

let delivery_at ~rules ~signing ~timed ~head ~bonded_epoch ~snapshot tx =
  let module G = Octra_core.Rule_graph in
  match head with
  | Some h when h >= 0 && h < max_int ->
    if Result.is_error (Octra_core.Tx_signature.check_active (signing ()) [tx]) then Set_post.Expired else
    let epoch = h + 1 in
    begin match G.ready_exec rules ~epoch, G.duty_marks rules ~epoch with
    | Ok mode, Ok marks -> eligible ~pulse:(timed epoch) ~paid:(G.paid_marks (Some (rules, Int64.of_int epoch)))
      ~cfg:(Octra_core.Set_terms.duty (Some rules) ~epoch) ~marks:(marks = G.Active) ~mode ~head:(Int64.of_int h) ~bonded_epoch ~snapshot tx
    | _ -> Set_post.Paused
    end
  | _ -> Set_post.Paused

let generation ?sets ~address ~pubkey ~head entry =
  if head < 0 || head = max_int then Error "enrollment head differs" else
  match (entry : Octra_core.Validator_entry.entry option) with
  | None -> Ok None
  | Some entry when entry.exit_epoch <> None -> Ok None
  | Some entry when entry.address <> address || Base64.encode_exn entry.pubkey <> pubkey ->
    Error "bond identity differs"
  | Some entry when Z.sign entry.bond <= 0 || entry.bonded_epoch < 0L
    || entry.bonded_epoch > Int64.of_int head ->
    Error "bond differs from committed head"
  | Some entry ->
    match sets with
    | None -> Ok (Some entry.bonded_epoch)
    | Some sets ->
      match Enroll_members.of_values ~head_epoch:(Int64.of_int head) ~address ~pubkey sets with
      | Error _ as error -> error
      | Ok None -> Error "committed validator set is unavailable"
      | Ok (Some group) ->
        Ok (if group.active || group.activate_epoch = Some (Int64.succ (Int64.of_int head))
          then None else Some entry.bonded_epoch)

let qualifying ~address ~pubkey ~epoch (snapshot : Status_read_rpc.enrollment_snapshot) =
  if epoch <= 0 || snapshot.head_epoch <> epoch - 1 then Error "enrollment head differs" else
  Result.map Option.is_some (generation ~sets:snapshot.sets ~address ~pubkey ~head:snapshot.head_epoch snapshot.entry)

let first_bond members ~address ~pubkey ~head entry =
  Result.map (fun bond ->
    match Octra_consensus.C_types.pubkey_of_addr members address, entry with
    | Some key, Some row when Base64.encode_exn key = pubkey && row.Octra_core.Validator_entry.ready_epoch = None -> bond
    | _ -> None) (generation ~address ~pubkey ~head entry)

let enrollment_views ~first ~address ~pubkey ~epoch (snapshot : Status_read_rpc.enrollment_snapshot) =
  let silent = {snapshot with duty = None} in
  let both result = result, result in
  if epoch <= 0 || snapshot.head_epoch <> epoch - 1 then both (Error "enrollment head differs")
  else if snapshot.sets <> (None, None) then
    both (Result.map (fun waiting -> if waiting then snapshot else silent) (qualifying ~address ~pubkey ~epoch snapshot))
  else match generation ~address ~pubkey ~head:snapshot.head_epoch snapshot.entry with
    | Error _ as error -> both error
    | Ok None -> both (Ok silent)
    | Ok (Some at) ->
      match first () with
      | Ok (Some found) when found = at -> both (Ok snapshot)
      | Ok None -> both (Ok silent)
      | Ok (Some _) -> both (Error "enrollment bond changed")
      | Error why -> Ok silent, Error why

let bonded ~control ~address ~pubkey snapshot =
  match snapshot with
  | Error _ as error -> error
  | Ok { Status_read_rpc.entry = None; _ } -> Ok false
  | Ok { Status_read_rpc.entry = Some entry; chain_id; _ } ->
    if entry.Octra_core.Validator_entry.exit_epoch <> None then Ok false
    else
      Octra_core.Validator_control.status control Octra_core.Validator_intent.{
        chain_id; address; pubkey; bonded_epoch = entry.bonded_epoch;
      }
      |> Result.map Option.is_none