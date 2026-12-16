(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

let network = function
  | "octra-mainnet" -> Some Octra_core.Rule_graph.{
      anchor_epoch = 50; anchor_state_root = String.make 64 'a'; activation_epoch = 100}
  | chain -> Octra_core.Rule_graph.tx_network_activation_for_chain chain

let () = match Array.to_list Sys.argv |> List.tl with
  | "--opening-case" :: args ->
    let opening () = Ok (Some Control_command.{chain = "octra-mainnet"; first = 100; signing = Octra_core.Tx_signature.Scoped ("octra-mainnet", "rehearsal.operator")}) in
    Control_command.main ~args ~opening ~network ()
  | "--full-case" :: args ->
    let opening () = Ok (Some Control_command.{chain = "octra-mainnet"; first = 100; signing = Octra_core.Tx_signature.Scoped ("octra-mainnet", "rehearsal.operator")}) in
    Control_command.main ~args ~opening ~priced:(fun _ -> Ok true) ~network ()
  | "--successor-case" :: args ->
    let opening () = Ok (Some Control_command.{chain = "octra-mainnet"; first = 100; signing = Octra_core.Tx_signature.Scoped ("octra-mainnet", "rehearsal.operator")}) in
    let priced = function Some epoch -> Ok (epoch >= 105) | None -> Ok false in
    Control_command.main ~args ~opening ~priced ~network ()
  | "--local-case" :: args ->
    Control_command.main ~args ~priced:(fun _ -> Ok true) ~network:Octra_core.Rule_graph.tx_network_activation_for_chain ()
  | args -> Control_command.main ~args ~network ()