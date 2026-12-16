(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type action = Offer of string | Accept | Renounce

let renounced = "renounced"

let state_refusal = "owner_state_refused"

let operation = function Transaction.ProgramOwner | CircleOwner -> true | _ -> false

let parse (tx : Transaction.t) =
  if not (Z.equal tx.amount Z.zero) || Option.is_some tx.encrypted_data then Error "owner change requires only a message"
  else match tx.message with
  | None -> Error "owner change message missing"
  | Some raw ->
    try match Json_tree.read raw with
      | `Assoc ["offer", `String address] when Crypto.is_octra_address address -> Ok (Offer address)
      | `Assoc ["accept", `Bool true] -> Ok Accept
      | `Assoc ["renounce", `Bool true] -> Ok Renounce
      | _ -> Error "owner change message differs"
    with Yojson.Json_error _ -> Error "owner change message differs"

let transition ~owner ~pending ~signer action =
  if owner = renounced then Error "ownership has been renounced" else
  match action with
  | Offer _ | Renounce when signer <> owner -> Error "only the owner can change ownership"
  | Offer next -> Ok (owner, if next = owner then None else Some next)
  | Accept when pending = Some signer -> Ok (signer, None)
  | Accept -> Error "only the pending owner can accept"
  | Renounce -> Ok (renounced, None)

let active graph ~epoch op =
  let ( let* ) = Result.bind in
  if not (Rule_graph.table_started graph ~epoch:(Int64.of_int epoch)) then Ok false
  else
    let* scalar = Rule_graph.scalar_work graph ~epoch in
    let* rights = match op with
      | Transaction.ProgramOwner -> Rule_graph.program_calls graph ~epoch
      | CircleOwner -> Rule_graph.circle_code graph ~epoch
      | _ -> Ok Rule_graph.Prior in
    if scalar <> Active || rights <> Active then Ok false
    else if Rule_graph.prices_at graph ~epoch = None then Ok true
    else Result.map (( = ) Rule_graph.Active) (Rule_graph.circle_write graph "circle_slot_policy_put" ~epoch)

let prepare store graph ~epoch (tx : Transaction.t) action =
  let open Lwt.Syntax in
  let read_rule = function Ok mode -> mode | Error _ -> raise (Exec_resource.Unavailable Host) in
  let target = tx.to_ in
  let load () = match tx.op_type with
    | ProgramOwner when read_rule (Rule_graph.stored_program graph ~epoch target) = Active ->
      Lwt.return_error Program_message.stopped
    | ProgramOwner ->
      let+ meta = Store_irmin.get_program_meta store target in
      begin match meta with
      | None -> Error "program not found"
      | Some meta ->
        let root = ["contracts"; target] in
        Ok (root, meta.owner, fun owner -> Store_irmin.write store (root @ ["meta"])
          (Store_irmin.program_meta_json {meta with owner}))
      end
    | CircleOwner ->
      let+ info = Store_irmin.get_circle_info store target in
      begin match info with
      | None -> Error "circle does not exist"
      | Some info ->
        let root = ["circles"; target] in
        Ok (root, info.owner, Store_irmin.write store (root @ ["owner"]))
      end
    | _ -> Lwt.return_error "owner change operation required" in
  let* loaded = load () in
  match loaded with
  | Error _ as error -> Lwt.return error
  | Ok (root, owner, put) ->
    let path = root @ ["pending_owner"] in
    let+ pending = Store_irmin.read store path in
    Result.map (fun (next, waiting) () ->
      let* () = if next = owner then Lwt.return_unit else put next in
      if waiting = pending then Lwt.return_unit else Store_irmin.set_optional_string store path waiting)
      (transition ~owner ~pending ~signer:tx.from action)