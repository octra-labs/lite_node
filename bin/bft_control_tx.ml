(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

let opening () =
  let module N = Octra_node_runtime in
  let module G = Octra_core.Rule_graph in
  match N.Opening_release.configured () with
  | false -> Ok None
  | true ->
    let ( let* ) = Result.bind in
    let* trust = Lazy.force N.Opening_release.assigned in
    match Option.bind trust.rules (fun graph -> Option.map (fun (plan, _) ->
      let first = plan.G.activation_epoch in
      Control_command.{chain = trust.chain; first; signing = Octra_core.Tx_signature.of_graph graph})
      (G.signing_plan graph)) with
    | None -> Error "operator signing domain is not assigned"
    | Some row -> Ok (Some row)

let priced target =
  let module N = Octra_node_runtime in
  let module F = Octra_core.Fee_opening in
  match N.Opening_release.configured () with
  | false -> Ok false
  | true ->
    let ( let* ) = Result.bind in
    let* trust = Lazy.force N.Opening_release.assigned in
    match trust.rules with
    | None -> Ok false
    | Some rules -> F.full_held rules target

let () = Control_command.main ~opening ~priced ~network:Octra_core.Rule_graph.tx_network_activation_for_chain ()