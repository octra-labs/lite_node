(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module G = Octra_core.Rule_graph
module M = Octra_bootstrap.State_sync_manifest

type t = Assigned of Sync_cert.trust | Historical of string * G.t option

let ( let* ) = Result.bind

let create ~chain ~rules opening =
  match opening with
  | None when chain = Opening_release.chain -> Error "mainnet rule plan missing"
  | None -> Ok (Historical (chain, rules))
  | Some trust ->
    match trust.Sync_cert.rules, rules with
    | Some release, Some local when chain = Opening_release.chain && chain = trust.chain
      && G.chain_id release = chain && G.chain_id local = chain && G.has_table release
      && G.table_hash release = G.table_hash local && G.balance_record release <> None
      && G.table_changes release = G.table_changes local
      && G.balance_record release = G.balance_record local
      && G.ready_config_hash release = G.ready_config_hash local -> Ok (Assigned trust)
    | _ -> Error "snapshot release rules differ"

let configured name reason =
  match Sys.getenv_opt name with
  | None -> Error reason
  | Some text -> String.split_on_char ',' text |> List.map String.trim
    |> List.filter (fun key -> key <> "") |> M.validator_set_of_entries

let validators = function
  | Assigned trust -> Ok trust.validators
  | Historical _ -> configured "OCTRA_VALIDATORS" "state sync validators are not configured"

let opening_voters = function
  | Assigned trust -> Result.map Option.some (Octra_bootstrap.Sync_anchor.raw_validator_set trust.validators)
  | Historical _ -> Ok None

let exporters = function
  | Assigned trust -> Ok trust.exporters
  | Historical _ -> configured "OCTRA_STATE_SYNC_EXPORTERS" "state sync exporters are not configured"

let local_config () =
  match Sys.getenv_opt "OCTRA_CONSENSUS_CONFIG_HASH" with
  | None -> Error "state sync config hash is not configured"
  | Some text ->
    let value = String.trim text in
    if String.length value = 32 then Ok (M.raw_to_hex value)
    else if M.is_lower_hex_64 value then Ok value else Error "consensus config hash has invalid encoding"

let config = function
  | Assigned trust -> Ok trust.config
  | Historical _ -> local_config ()

let certificate source () =
  match source with
  | Assigned trust -> Ok trust
  | Historical (chain, rules) ->
    let* validators = validators source in
    let* exporters = exporters source in
    let* config = config source in
    Ok Sync_cert.{chain; rules; validators; exporters; config}