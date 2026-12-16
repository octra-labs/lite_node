(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module G = Octra_core.Rule_graph
module M = Octra_bootstrap.State_sync_manifest

type t = Sync_cert.trust

let create ~chain ~rules opening =
  match opening with
  | None -> Error "mainnet rule plan missing"
  | Some trust ->
    match trust.Sync_cert.rules, rules with
    | Some release, Some local when chain = Opening_release.chain && chain = trust.chain
      && G.chain_id release = chain && G.chain_id local = chain && G.has_table release
      && G.table_hash release = G.table_hash local && G.balance_record release <> None
      && G.table_changes release = G.table_changes local
      && G.balance_record release = G.balance_record local
      && G.ready_config_hash release = G.ready_config_hash local -> Ok trust
    | _ -> Error "snapshot release rules differ"

let validators (trust : t) = Ok trust.validators

let opening_voters (trust : t) =
  Result.map Option.some (Octra_bootstrap.Sync_anchor.raw_validator_set trust.validators)

let exporters (trust : t) = Ok trust.exporters

let local_config () =
  match Sys.getenv_opt "OCTRA_CONSENSUS_CONFIG_HASH" with
  | None -> Error "state sync config hash is not configured"
  | Some text ->
    let value = String.trim text in
    if String.length value = 32 then Ok (M.raw_to_hex value)
    else if M.is_lower_hex_64 value then Ok value else Error "consensus config hash has invalid encoding"

let config (trust : t) = Ok trust.config

let certificate (trust : t) () = Ok trust