(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module D = Octra_core.Store_chaindata
module G = Octra_core.Rule_graph
module N = Octra_node_runtime

let get = function Ok x -> x | Error why -> failwith why

let read dir names =
  let chain_id = "octra-devnet-9871-cluster" in
  let head = Option.get (Octra_core.Head_manifest.load dir) in
  let epoch = head.epoch_id + 1 in
  let data = D.open_chaindata ~readonly:true (Filename.concat dir "chaindata") in
  Fun.protect ~finally:(fun () -> D.close data) (fun () ->
    let floor = get (D.history_floor data) in
    let _, ready_config_hash = get (N.Consensus_profile.ready_inputs ~chain_id Sys.getenv_opt) in
    let graph, _ = get (N.Startup_store_shell.startup_rules ~chain_id ~ready_config_hash
      ~data_dir:dir ~floor data) in
    let checks = G.startup_checks graph in
    let outcome name =
      let rule = List.find (fun (rule : G.check) -> rule.name = name) checks in
      let value = match G.check_start rule ~epoch with
        | Error fault -> `Assoc ["error", `String (G.fault_message fault)]
        | Ok (G.Awaiting plan) -> `Assoc ["awaiting", `Int plan.anchor_epoch; "activation", `Int plan.activation_epoch]
        | Ok (G.Checked G.Active) -> `String "active"
        | Ok (G.Checked G.Prior) -> `String "prior" in
      name, value in
    `Assoc (("epoch", `Int epoch) :: List.map outcome names))