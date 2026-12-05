(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_consensus.C_types
module G = Octra_core.Rule_graph
module Client = Octra_bootstrap.State_sync_client
module M = Octra_bootstrap.State_sync_manifest

let ( let* ) = Result.bind

let members entries (assigned : C.validator_set) =
  if entries = [] then Ok () else
  let* supplied = M.validator_set_of_entries entries in
  let keys set = List.map (fun (v : C.validator_info) -> v.address, v.pubkey) set.C.validators |> List.sort compare in
  if keys supplied = keys assigned then Ok () else Error "snapshot signer list differs from release"

let release opening env ~chain ~config ~validators ~exporters =
  let* trust = Lazy.force opening in
  let* graph = Option.to_result ~none:"snapshot release table missing" trust.Sync_cert.rules in
  if chain <> trust.chain || G.chain_id graph <> chain || config <> trust.config then Error "snapshot release differs"
  else if G.balance_record graph = None then Error "snapshot continuation missing" else
  let* () = members validators trust.validators in
  let* () = members exporters trust.exporters in
  let name = "OCTRA_PVAC_MIGRATION_ROOT" in
  let configured = env name in
  let env key = if key = name then configured else env key in
  let* keys, ready = Consensus_profile.ready_inputs ~rules:graph ~chain_id:chain env in
  if G.ready_config_hash graph <> Some ready then Error "snapshot ready configuration differs" else
  let* migration = match configured with
    | None | Some "" -> Ok None
    | Some root when M.is_lower_hex_64 root -> Ok (Some root)
    | Some _ -> Error "snapshot migration root is invalid" in
  let* profile = Consensus_profile.execution_reader trust.rules env in
  Ok (Client.{rules = trust.rules; profile = Some profile; migration; validators = trust.validators; exporters = trust.exporters}, keys)

let select ?migration opening env ~chain ~config ~validators ~exporters =
  if chain = Opening_release.chain then
    let* inputs, _ = release opening env ~chain ~config ~validators ~exporters in
    if Option.is_some migration && migration <> inputs.migration then Error "snapshot migration root differs from release"
    else Ok inputs
  else
    let* validators = M.validator_set_of_entries validators in
    let* exporters = M.validator_set_of_entries exporters in
    Ok Client.{rules = None; profile = None; migration; validators; exporters}

let main opening = Client.main ~select:(fun ~migration -> select ?migration opening Sys.getenv_opt) ()