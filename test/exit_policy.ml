(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module N = Octra_node_runtime
module G = Octra_core.Rule_graph

let trust () =
  let sha256, predecessor = Option.get N.Opening_blob.archive in
  let raw = In_channel.with_open_bin (Sys.getenv "OCTRA_JOIN_RULES") In_channel.input_all in
  let trust, _ = N.Opening_release.sealed ~predecessor ~sha256 raw |> N.Join_rules.get in
  let identity = Sys.getenv "OCTRA_JOIN_IDENTITY" |> Yojson.Safe.from_string in
  let field name = Yojson.Safe.Util.(identity |> member name |> to_string) in
  N.Join_rules.demand (field "chain" = trust.chain && field "config" = trust.config
    && Sys.getenv "OCTRA_JOIN_DIGEST" = sha256) "exit network differs";
  trust

let () =
  let release = lazy (trust ()) in
  let rules () = Option.get (Lazy.force release).rules in
  let opening () =
    let graph = rules () in
    let plan, _ = Option.get (G.signing_plan graph) in
    Ok (Some Control_command.{chain = (Lazy.force release).chain; first = plan.activation_epoch;
      signing = Octra_core.Tx_signature.of_graph graph})
  in
  let priced target = Octra_core.Fee_opening.full_held (rules ()) target in
  match Array.to_list Sys.argv with
  | [_; "--join-policy"; height] ->
    N.Join_policy.describe (Lazy.force release) (int_of_string height)
    |> Yojson.Safe.to_string |> print_endline
  | _ -> Control_command.main ~opening ~priced ~network:G.tx_network_activation_for_chain ()