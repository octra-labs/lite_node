(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module S = K.Store_irmin
module T = K.Transaction
module Circle = K.Circles
module N = Octra_node_runtime

let run = Lwt_main.run
let require = Opening_chain.require
let ok = Opening_chain.get
let wire ?(calls = false) ?(shared = false) head =
  let extra = ["circle"; "wasm_compute"; "scalar_work"; "vm_bytes"; "proof_exec"] in
  let extra = if calls then "circle_batch" :: extra else extra in
  Opening_pair.table ~extra head ^ Octra_net.Oce1.(encode (fun buf ->
    if calls then put_string buf "circle_calls";
    put_string buf "circle_code";
    if shared then put_string buf "shared_calls"))

let images file =
  let first = In_channel.with_open_bin file In_channel.input_all in
  Base64.encode_exn first, Base64.encode_exn (first ^ "\000\002\001r")

let policy first = Circle.{runtime = Wasm; code_b64 = Some first; privacy_class = Public;
  browser_mode = Native_sealed; resource_mode = Public_resources; policy_hash = None;
  members_root = None; export_policy = None; limits = default_limits}

let verify store owner (first, second) prior author =
  let addr = Circle.circle_id_of_deploy ~deployer:owner ~nonce:3 (policy first) in
  let info = run (S.get_circle_info store addr) |> Option.get in
  require "installed Circle image differs" (info.version = 2L && info.owner = owner
    && info.code_hash = Circle.sha256_hex (Base64.decode_exn second)
    && run (S.get_circle_program_code_b64 store addr) = Some second);
  let costs = List.map (fun image -> 16 * String.length image) [first; second] in
  let total = List.fold_left (+) 0 costs in
  let burned = List.fold_left (fun n fee -> n + (fee + 4) / 5) 0 costs in
  let tip addr n = if addr = owner then n else 0 in
  let account = run (S.get_account store owner) |> Option.get in
  require "Circle payer differs" (account.nonce = 4 && Z.equal account.balance
    (Z.of_int (2023000 + tip prior 480 - total + tip author ((total - burned) / 10))));
  let supply = Z.of_int (9073800 - burned) in
  let amount name = run (S.get_meta store name) |> Option.get |> Z.of_string in
  require "Circle fees changed backing" (amount "total_supply" = supply
    && amount "emission_remaining" = Z.sub K.Denomination.max_supply supply
    && Z.add (run (S.sum_balances store)) (Z.of_int 600000) = supply)

let prepare file ~key ~address ~dir ~rules ~store ~ledger ~(head : K.Head_manifest.t) ~parent set =
  let owner = address 2 and first, second = images file in
  let target = Circle.circle_id_of_deploy ~deployer:owner ~nonce:3 (policy first) in
  let signing = K.Tx_signature.assigned (Some rules) ~chain_id:(K.Rule_graph.chain_id rules)
    ~epoch:(Int64.of_int (head.epoch_id + 1)) |> ok in
  let signed nonce op_type code message =
    let signer = key 2 in
    let public = Mirage_crypto_ec.Ed25519.(pub_of_priv signer |> pub_to_octets) in
    let tx = T.{from = owner; to_ = target; nonce; op_type; amount = Z.zero;
      timestamp = head.ts +. 1.; ou = Z.of_int (16 * String.length code); public_key = Some (Base64.encode_exn public);
      signature = ""; encrypted_data = None; message = Some (K.Json_tree.write message)} in
    K.Tx_signature.sign signing tx (Mirage_crypto_ec.Ed25519.priv_to_octets signer |> Base64.encode_exn) in
  let txs = [signed 3 T.CircleDeploy first (Circle.yojson_of_deploy_payload (policy first));
    signed 4 T.CircleProgramUpdate second (Circle.yojson_of_program_update_payload {code_b64 = second})] in
  List.iter (fun tx -> K.Tx_signature.check signing tx |> ok) txs;
  let shell, request = Proof_request.request ~dir rules store ledger set (Some parent) head (head.ts +. 1.) txs in
  let planned = run (N.Consensus_proposal_preview_shell.prepare shell ~catch_exn:true request) |> ok in
  List.iter (fun (row : K.Epoch_exec.tx_reject) -> failwith row.reason) planned.execution.artifacts.rejected;
  require "Circle preview skipped code" (List.map fst planned.execution.artifacts.confirmed = txs);
  Some ("circle_code", (txs, Proof_request.receipt planned), fun written prior author ->
    require "Circle preview and live roots differ" (K.Head_manifest.ledger_state_root written = planned.execution.post_state_root);
    verify store owner (first, second) prior author)

let inspect file dir owner prior author root =
  let store = run (S.open_store ~readonly:true (Filename.concat dir "irmin_store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    require "reopened Circle root differs" (run (S.state_hash store) = root);
    verify store owner (images file) prior author)