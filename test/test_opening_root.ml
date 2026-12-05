(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_core
module G = C.Rule_graph
module H = C.Head_manifest
module P = Opening_pair
module J = Yojson.Safe
module Peer = Octra_node_runtime.Consensus_profile

let require why value = if not value then failwith why
let ok = function Ok value -> value | Error why -> failwith why
let digest = Opening_chain.digest
let wire head = P.table head

let check sample stopped =
  let json = J.from_file sample in
  let field name = J.Util.(member name json |> to_string) in
  let ready = field "ready" and profile = field "profile" in
  let chain_id = P.chain in
  let initial = H.of_json (field "head") in
  let commit text =
    let head = H.of_json text in
    P.payment_record ~head_bytes:text head ~wire ~ready ~profile ~payments:false in
  let open_rules text pin =
    let head = H.of_json text in
    C.Opening_rules.read ~chain_id ~head:text ~profile ~table:(wire head) ~ready_config_hash:ready
      ~encrypt:false ~decrypt:false ~renew:false ~continuation_hash:pin in
  let restored graph height root =
    G.restore_ready graph ~chain_id ~ready_config_hash:ready ~root_at:(fun at ->
      require "another height requested" (height = at); G.Root root) in
  let read text =
    let head = H.of_json text in
    let graph = ok (open_rules text (commit text)) in
    let graph = ok (restored graph head.epoch_id head.state_root) in
    let at = head.epoch_id + 1 in
    let plan = Option.get (G.validator_quorum_activation graph) in
    require "opening anchor differs" (plan.anchor_epoch = head.epoch_id && plan.activation_epoch = at
      && plan.anchor_state_root = head.state_root);
    let profile = ok (Peer.assigned_profile (Some graph) ~chain_id ~height:(Int64.of_int head.epoch_id)
      (fun _ -> None)) in
    let hash epoch = Peer.peer_hash ?profile ~chain_id ~epoch (fun _ -> None) in
    require "opening accepted different HEAD bytes" (Result.is_error (open_rules (text ^ " ") (commit text)));
    graph, hash head.epoch_id, hash at in
  let prefix = String.make 64 'b' in
  let text root = H.to_json {initial with state_root = root} in
  let full = prefix ^ String.make 63 'a' in
  let short, before, short_profile = read (text prefix) in
  let left, first, left_profile = read (text (full ^ "1")) in
  let right, second, right_profile = read (text (full ^ "2")) in
  require "parent profile changed" (before = first && first = second);
  require "opening profiles omit root bytes" (left_profile <> right_profile && short_profile <> left_profile);
  require "distinct tables share identity" (G.table_hash left <> G.table_hash right);
  List.iter (fun (graph, root) -> require "another root accepted" (Result.is_error (restored graph initial.epoch_id root)))
    [left, full ^ "2"; left, prefix; short, full ^ "1"];
  List.iter (fun root -> let raw = text root in
    require "invalid opening root format accepted" (open_rules raw (commit raw) = Error "continuation root format"))
    [String.make 63 'a'; String.make 65 'a'; String.make 127 'a'; String.make 129 'a'; full ^ "G"; full ^ "A"];
  Option.iter (fun (path, pin) ->
    let raw = In_channel.with_open_bin path In_channel.input_all in
    require "stopped HEAD digest differs" (digest raw = pin);
    let head = H.of_json raw in
    let _, _, _ = read raw in
    Printf.printf "event = opening_head height = %d root_digits = %d sha256 = %s\n%!"
      head.epoch_id (String.length head.state_root) pin) stopped;
  print_endline "status = pass test = opening_root"

let () = match Array.to_list Sys.argv with
  | [_; sample] -> check sample None
  | [_; sample; path; pin] -> check sample (Some (path, pin))
  | _ -> invalid_arg "expected opening sample and optional stopped HEAD with digest"