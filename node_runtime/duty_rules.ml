(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module G = Octra_core.Rule_graph

type t = {cfg : Octra_core.Set_fold.cfg; point : (int64 * G.mode) option; marks : bool}

let empty = {cfg = Octra_core.Set_fold.participating; point = None; marks = false}

let guarded ~head ~current ~history =
  let saved = ref None in
  fun ~epoch (claim : Octra_core.Validator_registry.ready_payload) ->
    match head () with
    | Some (h : Octra_core.Head_manifest.t) when h.epoch_id >= 0 && h.epoch_id < max_int
        && epoch = Int64.succ (Int64.of_int h.epoch_id) ->
      let witness = ref None in
      let stable () = head () = Some h && Option.fold ~none:true ~some:(fun valid -> valid ()) !witness in
      let rows = match !saved with Some (prior, rows) when prior = h -> rows | _ -> [] in
      let read height = match List.assoc_opt height rows with
        | Some value -> Ok (Some value)
        | None ->
          let found = if height = Int64.pred epoch then
            Result.map (fun (id, guard) -> witness := guard; Some id) (current ~claim h)
            else Result.map (fun state -> Option.map (fun f -> Text.raw_to_hex f.Octra_core.Set_fold.proposal_id)
              (Octra_core.Set_fold.find_final height state)) (history h) in
          if not (stable ()) then Error "validator duty head changed"
          else Result.map (fun value ->
            if Option.is_none !witness then Option.iter (fun id -> saved := Some (h, (height, id) :: rows)) value;
            value) found in
      Result.map (fun () -> stable) (Octra_core.Validator_ready_policy.check_reference ~epoch
        ~head:claim.head_epoch ~proposal:claim.head_proposal_id ~read)
    | _ -> Error "validator duty head differs"

let reference ~head ~current ~history =
  guarded ~head ~history ~current:(fun ~claim:_ h -> Result.map (fun id -> id, None) (current h))

let batch graph epoch =
  Result.map (fun (_, marks) -> marks = G.Active)
    (G.ready_modes (Some graph) ~chain_id:(G.chain_id graph) epoch)

let for_epoch graph ~head epoch =
  if not (G.has_table graph) then batch graph epoch else
  match head () with
  | Some height when height >= 0 && height < max_int && Int64.of_int (height + 1) = epoch ->
    batch graph epoch
  | _ -> Error "validator duty head differs"

let read graph ~lifecycle head =
  let assigned = G.has_table graph in
  match head with
  | Some height when height >= 0 && height < max_int ->
    let epoch = height + 1 in
    let ( let* ) = Result.bind in
    let* marks = batch graph (Int64.of_int epoch) in
    let cfg = Octra_core.Set_terms.duty (Some graph) ~epoch in
    let read rule = Result.map_error G.fault_message (rule graph ~epoch) in
    let point =
      if not assigned && not lifecycle then Ok None else
      let* ready = read G.ready_exec in
      if ready = G.Active then Ok (Some (Int64.of_int height, ready)) else
      let* reference = read G.ready_ref in
      Ok (if reference = G.Active then Some (Int64.of_int height, G.Prior) else None) in
    begin match point with
    | Error _ when not assigned -> Ok {cfg; point = None; marks}
    | _ -> Result.map (fun point -> {cfg; point; marks}) point
    end
  | _ when assigned -> Error "validator duty head unavailable"
  | _ -> Ok empty