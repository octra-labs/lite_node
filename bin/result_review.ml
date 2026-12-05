(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module N = Octra_node_runtime
module G = Octra_core.Rule_graph
module P = Octra_core.Private_result_policy
module K = Octra_bootstrap.State_sync_checkpoint
module Names = Map.Make (String)

let ( let* ) = Result.bind
let digest data = Digestif.SHA256.(to_hex (digest_string data))

let image path expected =
  if not (K.lower_hex 64 expected) then Error "invalid historical binary digest" else
  let fd = Unix.openfile path [Unix.O_RDONLY; Unix.O_NONBLOCK; Unix.O_CLOEXEC] 0 in
  let ch = Unix.in_channel_of_descr fd in
  Fun.protect ~finally:(fun () -> close_in_noerr ch) (fun () ->
    let info = Unix.fstat fd in
    if info.st_kind <> Unix.S_REG || info.st_size = 0 then Error "historical binary is not a regular image"
    else if Octra_bootstrap.State_sync_journal.hash_channel (Bytes.create 65536) ch <> expected
    then Error "historical binary digest differs" else Ok ())

let fields names = function
  | `Assoc rows -> Result.map (fun () -> rows) (K.exact_fields names rows)
  | _ -> Error "historical record is not an object"

let pinned path expected check =
  if not (K.lower_hex 64 expected) then Error "invalid input digest" else
  Octra_bootstrap.State_sync_manifest.load_limited (fun raw ->
    if digest raw <> expected then Error "input digest differs" else check raw) path

let settings = function
  | `Assoc rows ->
    List.fold_left (fun acc (name, value) ->
      let* current = acc in
      if Names.mem name current then Error "duplicate profile setting" else
      let* raw = K.string_value value in
      Ok (Names.add name raw current)) (Ok Names.empty) rows
  | _ -> Error "historical settings are missing"

let observation chain at head assigned expected row =
  let* rows = fields ["epoch"; "ready"; "settings"; "mode"] row in
  if List.assoc "epoch" rows <> `Int expected then Error "historical sample height differs" else
  let* ready = K.string_value (List.assoc "ready" rows) in
  let* values = settings (List.assoc "settings" rows) in
  let seen = ref Names.empty in
  let read key = let raw = Names.find_opt key values in
    Option.iter (fun _ -> seen := Names.add key () !seen) raw; raw in
  match read P.env_name with
  | None | Some "" -> Error "historical private result epoch missing"
  | Some _ ->
    let* old = P.activation_epoch_of read in
    let* () = N.Consensus_profile.validate read in
    let* _, actual = N.Consensus_profile.ready_inputs ~chain_id:chain read in
    if Names.cardinal !seen <> Names.cardinal values then Error "unknown historical setting"
    else if actual <> ready then Error "historical settings differ from recorded digest"
    else if expected = head && ready <> assigned then Error "opening readiness differs from history"
    else if expected = head && old <> at then Error "opening epoch differs from history"
    else if List.assoc "mode" rows <> `String (if expected < old then "legacy" else "recoverable")
    then Error "historical observation differs from settings"
    else if (expected >= old) <> (P.for_epoch ~activation_epoch:at expected = P.Recoverable)
    then Error "historical private result mode differs"
    else Ok ()

let check path hash archive pin binary =
  try pinned path hash (fun raw ->
    let* trust = N.Opening_release.read raw in
    let* graph = Option.to_result ~none:"opening table missing" trust.rules in
    let* at = Option.to_result ~none:"opening private result epoch missing" (G.result_epoch graph) in
    let* ready = Option.to_result ~none:"opening readiness missing" (G.ready_config_hash graph) in
    let* plan = Option.to_result ~none:"opening height missing" (G.standard_activation graph) in
    let source = Yojson.Safe.(from_string raw |> Util.member "head" |> Util.to_string) in
    pinned archive pin (fun record ->
      let* info = fields ["chain"; "head_sha256"; "binary_sha256"; "observations"] (Yojson.Safe.from_string record) in
      let head = plan.anchor_epoch in
      if List.assoc "chain" info <> `String trust.chain then Error "historical network differs"
      else if List.assoc "head_sha256" info <> `String (digest source) then Error "historical HEAD differs" else
      let* binary_hash = K.string_value (List.assoc "binary_sha256" info) in
      let* () = image binary binary_hash in
      let dates = (if at = 0 then [] else [at - 1]) @ (if at <= head then [at] else []) in
      let dates = List.sort_uniq Int.compare (head :: dates) in
      match List.assoc "observations" info with
      | `List rows when List.length rows = List.length dates ->
        let* () = List.fold_left2 (fun acc height row ->
          let* () = acc in observation trust.chain at head ready height row) (Ok ()) dates rows in
        Ok (head, at)
      | _ -> Error "historical samples missing"))
  with Yojson.Json_error _ | Yojson.Safe.Util.Type_error _ -> Error "invalid history input"
    | Failure why | Invalid_argument why -> Error why
    | Sys_error _ | Unix.Unix_error _ -> Error "historical input unreadable"