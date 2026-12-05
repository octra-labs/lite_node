(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

let opening () =
  let module N = Octra_node_runtime in
  let module G = Octra_core.Rule_graph in
  match N.Opening_blob.archive with
  | None -> Ok None
  | Some _ ->
    let ( let* ) = Result.bind in
    let* trust = Lazy.force N.Opening_release.assigned in
    match Option.bind trust.rules G.signing_plan with
    | None -> Error "operator signing domain is not assigned"
    | Some (plan, domain) -> Ok (Some Control_command.{chain = trust.chain; first = plan.activation_epoch; domain})

let priced target =
  let module N = Octra_node_runtime in
  let module F = Octra_core.Fee_opening in
  match N.Opening_blob.archive with
  | None -> Ok false
  | Some _ ->
    let ( let* ) = Result.bind in
    let* trust = Lazy.force N.Opening_release.assigned in
    match trust.rules with
    | None -> Ok false
    | Some rules -> F.full_held rules target

let () = Control_command.main ~opening ~priced ~network:Octra_core.Rule_graph.tx_network_activation_for_chain ()