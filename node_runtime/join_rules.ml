(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module B = Octra_bootstrap
module A = B.Sync_anchor
module M = B.State_sync_manifest
module C = Octra_consensus
module K = Octra_core
module E = K.Epoch_exec
module G = K.Rule_graph
module J = Yojson.Safe.Util

let get = function Ok value -> value | Error reason -> failwith reason
let demand value reason = if not value then failwith reason
let string obj field = J.member field obj |> J.to_string
let names obj field = J.member field obj |> J.to_list |> List.map J.to_string
let flag obj field = J.member field obj |> J.to_bool
let exact fields obj = get (B.State_sync_checkpoint.exact_fields fields (J.to_assoc obj))
let unbase text =
  let raw = Base64.decode_exn text in
  demand (Base64.encode_exn raw = text) "encoding differs";
  raw

type network = {
  height : int;
  root : string;
  cursor : int64;
  config : string;
  keys : string list;
  exporters : string list;
}

let chain = "octra-mainnet"

let network row =
  exact ["height"; "root"; "cursor"; "config"; "keys"; "exporters"; "chain"] row;
  demand (string row "chain" = chain) "network differs";
  let height = J.member "height" row |> J.to_int in
  let root = string row "root" in
  let cursor = Int64.of_string (string row "cursor") in
  let config = string row "config" in
  let keys = names row "keys" in
  let exporters = names row "exporters" in
  demand (height > 0 && height < Int32.to_int Int32.max_int && cursor >= 0L) "network position";
  demand (M.is_lower_hex_64 root && M.is_lower_hex_64 config) "network hash";
  demand (keys <> [] && exporters <> []) "network members";
  {height; root; cursor; config; keys; exporters}

let first_set net obj =
  let base = get (M.validator_set_of_entries net.keys) |> A.raw_validator_set |> get in
  let voters = C.C_codec.decode_validator_set (unbase (string obj "set")) in
  demand (base.validators = voters.validators && voters.weighted && voters.authors = None) "first members differ";
  let weights = List.map snd voters.weights |> List.sort_uniq Z.compare in
  demand (List.length weights = 1 && Z.sign (List.hd weights) > 0) "first weights differ";
  voters

let origin net obj =
  let voters = first_set net obj in
  let trusted = get (A.encoded_validator_set voters) in
  let raw = unbase (string obj "final") in
  let finalize = C.C_codec.decode_finalize raw in
  demand (C.C_codec.encode_finalize finalize = raw) "finality encoding differs";
  let epoch_id = Int64.of_int net.height in
  let state_root = Digestif.SHA256.(to_raw_string (of_hex net.root)) in
  let set_root = C.C_config.validator_set_hash voters in
  let encoded = A.make ~steps:[] ~finalize ~validator_set:voters |> A.encode in
  let first = get (A.verify_origin ~max_bytes:1048576 ~trusted ~chain_id:chain ~epoch_id ~state_root ~set_root encoded) in
  demand (finalize.parent_commit = None && finalize.header.txid_hi = net.cursor) "first position differs";
  first, finalize

let metadata first obj =
  let keys = [E.execution_meta_key; K.Reward_profile.key; "last_epoch"; "current_epoch"] in
  let proofs = J.member "proofs" obj in
  exact keys proofs;
  let ledger_root = string obj "ledger" and index_root = string obj "index" in
  demand (String.length ledger_root = 128) "first ledger size";
  let read key =
    let proof = string proofs key in
    let result = get (A.read_state ~max_bytes:1048576 ~origin:first ~ledger_root ~index_root ~path:["meta"; key] ~proof) in
    key, get (Option.to_result ~none:"first metadata missing" result) in
  List.map read keys

let graph net obj profile =
  let text = string obj in
  let proof name = Some (M.manifest_limit, text name) in
  let head = text "head" and table = unbase (text "table") in
  let rules = get (K.Opening_rules.read_catalogs ~chain_id:chain ~head ~profile ~table
    ~circles:(proof "circle_images") ~directory:(proof "programs") ~ready_config_hash:net.config
    ~encrypt:(flag obj "encrypt") ~decrypt:(flag obj "decrypt") ~renew:(flag obj "renew")
    ~continuation_hash:(text "record")) in
  let plan = get (Option.to_result ~none:"opening not active" (G.validator_quorum_activation rules)) in
  demand (plan.activation_epoch = net.height && plan.anchor_epoch + 1 = net.height) "first height differs";
  rules

let check_members rules epoch_id voters =
  let policy = get (Option.to_result ~none:"membership policy missing" (G.table_quorum rules)) in
  demand (G.table_started rules ~epoch:epoch_id) "membership policy not active";
  let checked = get (C.C_types.checked_validator_set_for_epoch ~policy ~chain_id:chain ~epoch_id voters) in
  demand (C.C_config.validator_set_hash checked = C.C_config.validator_set_hash voters) "first set differs"

let confirm net obj (first : A.origin) (final : C.C_types.finalize) rows =
  let profile = List.assoc K.Reward_profile.key rows in
  let reward = get (K.Reward_profile.decode ~chain_id:chain profile) in
  let voters = reward.context.validators in
  demand (C.C_config.validator_set_hash voters = C.C_config.validator_set_hash first.validators) "first reward members differ";
  let view = graph net obj profile in
  check_members view first.epoch_id voters;
  let rules = get (G.bind_stopped view ~head:(string obj "head") ~sha256:(string obj "predecessor") ~voters) in
  let stop = get (Option.to_result ~none:"first parent missing" (G.stopped_parent rules)) in
  get (K.Opening_successor.header stop final.header);
  let validators = get (A.encoded_validator_set voters) in
  let listed = get (M.validator_set_of_entries net.exporters) in
  demand (listed.validators = validators.validators) "initial exporters differ";
  let exporters = validators in
  let trust = Sync_cert.{chain; config = net.config; rules = Some rules; validators; exporters} in
  let env _ = None in
  let _, ready = get (Consensus_profile.ready_inputs ~rules ~chain_id:chain env) in
  demand (G.ready_config_hash rules = Some ready && ready = net.config) "snapshot ready configuration differs";
  let profile = get (Consensus_profile.execution_reader trust.rules env) in
  let verdict = E.check_execution_read ~profile ~chain_id:chain ~epoch:net.height
    (fun name -> Lwt.return (List.assoc_opt name rows)) in
  (match Lwt.state verdict with
  | Lwt.Return result -> get result
  | Lwt.Fail error -> raise error
  | Lwt.Sleep -> failwith "execution read incomplete");
  trust

let verify local obj =
  let net = network local in
  exact ["chain"; "set"; "final"; "ledger"; "index"; "proofs"; "head"; "table"; "circle_images";
    "programs"; "record"; "encrypt"; "decrypt"; "renew"; "predecessor"] obj;
  demand (string obj "chain" = chain) "response network differs";
  let first, final = origin net obj in
  let rows = metadata first obj in
  confirm net obj first final rows