(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Depth = Octra_net.Json_depth
module Gossip = Octra_net.P2p_tx_gossip
module Oce1 = Octra_net.Oce1
module Rpc = Octra_core.Rpc
module T = Octra_core.Transaction
module Archive = Octra_core.Tx_archive
module Outcome = Octra_core.Tx_outcome
module N = Octra_node_runtime
module Plan = Octra_node_runtime.P2p_tx_plan
module Range = Octra_bootstrap.Range_part
module Manifest = Octra_bootstrap.State_sync_manifest
module C = Octra_consensus.C_types
module Codec = Octra_consensus.C_codec
module Join = Octra_node_runtime.Consensus_join_rpc

let reason = "json depth exceeds limit = 64"

let require ok why = if not ok then failwith why

let contains text part =
  let size = String.length part in
  let rec at pos = pos + size <= String.length text && (String.sub text pos size = part || at (pos + 1)) in
  at 0

let nested n = String.make n '[' ^ String.make n ']'

let objects n = String.concat "" (List.init n (fun _ -> "{\"a\":")) ^ "1" ^ String.make n '}'

let deep = nested 2_000_000

let rec tree_depth = function
  | `List items -> 1 + List.fold_left (fun top item -> max top (tree_depth item)) 0 items
  | `Assoc fields -> 1 + List.fold_left (fun top (_, item) -> max top (tree_depth item)) 0 fields
  | _ -> 0

let check_pure () =
  require (Depth.limit = 64) "depth limit differs";
  require (Depth.check (nested 64) = Ok ()) "array at limit refused";
  require (Depth.check (nested 65) = Error reason) "array above limit passed";
  require (Depth.check (objects 64) = Ok ()) "object at limit refused";
  require (Depth.check (objects 65) = Error reason) "object above limit passed";
  require (Depth.check ("[\"" ^ String.make 500 '[' ^ "\\\"" ^ String.make 500 '{' ^ "\"]") = Ok ())
    "brackets in a string counted";
  require (Depth.check ("[\"\\\\\"," ^ nested 64 ^ "]") = Error reason) "escaped backslash hid a quote";
  require (Depth.check ("[/*]]]]*/" ^ nested 64 ^ "]") = Error reason) "closers in a block comment counted";
  require (Depth.check ("[//]]]]\n" ^ nested 64 ^ "]") = Error reason) "closers in a line comment counted";
  require (Depth.check ("[/*" ^ String.make 500 '[' ^ "*/]") = Ok ()) "openers in a block comment counted";
  require (Depth.check ("[//" ^ String.make 500 '{' ^ "\n]") = Ok ()) "openers in a line comment counted";
  require (Depth.check deep = Error reason) "deep text passed";
  require (match Depth.read deep with _ -> false | exception Yojson.Json_error why -> why = reason)
    "deep text reached the parser"

let scalars = [|`String "[[{"; `String "]\"}"; `String "\\"; `String "/*]*/"; `String "a"; `Int 7; `Bool true; `Null|]

let rec make depth =
  if depth = 0 then scalars.(Random.int (Array.length scalars))
  else
    let child = make (depth - 1) in
    let items = match Random.int 3 with
      | 0 -> [child]
      | 1 -> [make (Random.int (min depth 3)); child]
      | _ -> [child; make (Random.int (min depth 3))] in
    if Random.bool () then `List items
    else `Assoc (List.mapi (fun index item -> Printf.sprintf "k%d]" index, item) items)

let gap buf =
  match Random.int 5 with
  | 0 -> Buffer.add_string buf "/* ]]}} */"
  | 1 -> Buffer.add_string buf "// ]}\n"
  | 2 -> Buffer.add_char buf ' '
  | _ -> ()

let rec print buf json =
  gap buf;
  match json with
  | `List items ->
    Buffer.add_char buf '[';
    List.iteri (fun index item -> if index > 0 then Buffer.add_char buf ','; print buf item) items;
    gap buf;
    Buffer.add_char buf ']'
  | `Assoc fields ->
    Buffer.add_char buf '{';
    List.iteri (fun index (name, item) ->
      if index > 0 then Buffer.add_char buf ',';
      gap buf;
      Buffer.add_string buf (Yojson.Safe.to_string (`String name));
      gap buf;
      Buffer.add_char buf ':';
      print buf item) fields;
    gap buf;
    Buffer.add_char buf '}'
  | scalar -> Buffer.add_string buf (Yojson.Safe.to_string scalar)

let check_model () =
  Random.init 3;
  List.iter (fun index ->
    let depth = if index < 2 then 64 + index else Random.int 101 in
    let json = make depth in
    let buf = Buffer.create 256 in
    print buf json;
    let raw = Buffer.contents buf in
    require (Yojson.Safe.equal (Yojson.Safe.from_string raw) json) "generated text differs from its tree";
    require (tree_depth json = depth) "generated depth differs";
    require (Depth.check raw = (if depth <= 64 then Ok () else Error reason))
      (Printf.sprintf "depth verdict differs depth = %d" depth))
    (List.init 2000 Fun.id)

let on_thread f =
  let box = ref (Error "thread did not finish") in
  Thread.join (Thread.create (fun () -> box := (try Ok (f ()) with error -> Error (Printexc.to_string error))) ());
  !box

let check_thread () =
  require (on_thread (fun () -> tree_depth (Depth.read deep)) = Error (Printexc.to_string (Yojson.Json_error reason)))
    "deep text reached the parser on a thread";
  require (on_thread (fun () -> tree_depth (Depth.read (nested 64))) = Ok 64) "limit text failed on a thread"

let pattern = {|[{"k":"a\"]["},/*]*/1],|}

let filled size = String.init size (fun index -> pattern.[index mod String.length pattern])

let spent text =
  let before = Gc.minor_words () in
  ignore (Sys.opaque_identity (Depth.check text));
  Gc.minor_words () -. before

let timed text =
  let once () =
    let start = Unix.gettimeofday () in
    ignore (Sys.opaque_identity (Depth.check text));
    Unix.gettimeofday () -. start in
  List.fold_left (fun best _ -> Float.min best (once ())) infinity (List.init 5 Fun.id)

let check_cost () =
  let small = filled 1_000_000 and large = filled 16_000_000 in
  require (Depth.check large = Ok ()) "long text refused";
  require (spent "[]" = spent large) "scan allocation grows with the text";
  require (spent (nested 65) = spent deep) "refusal allocation grows with depth";
  let ratio = timed large /. timed small in
  require (ratio < 64.) (Printf.sprintf "scan time is not linear ratio = %.1f" ratio);
  ratio

let body id = "{\"jsonrpc\":\"2.0\",\"method\":\"node_status\",\"params\":[],\"id\":" ^ id ^ "}"

let shown = function Ok _ -> "ok" | Error why -> why

let check_rpc () =
  let refusal = Error {Rpc.parse_error with data = Some (`String reason)} in
  let answer text = match Rpc.parse_body text with
    | Error {Rpc.data = Some (`String why); _} -> why
    | Error error -> error.Rpc.message
    | Ok _ -> "ok" in
  require (Rpc.parse_body (body (nested 64)) = refusal) "RPC body above limit passed";
  require (Rpc.parse_body (body deep) = refusal) ("deep RPC body passed found = " ^ answer (body deep));
  (match Rpc.parse_body (body (nested 63)) with
   | Ok (`Single request) -> require (tree_depth request.Rpc.id = 63) "RPC id at limit differs"
   | _ -> failwith "RPC body at limit refused");
  let request = Cohttp.Request.make ~meth:`POST (Uri.of_string "http://127.0.0.1/rpc") in
  let _, reply = Lwt_main.run (N.Rpc_http.handle_rpc_post
    ~process:(fun meta raw -> N.Rpc_dispatch.process_body meta raw () []) request (Cohttp_lwt.Body.of_string (body deep))) in
  let replied = Yojson.Safe.from_string (Lwt_main.run (Cohttp_lwt.Body.to_string reply)) in
  require (replied = `Assoc ["jsonrpc", `String "2.0";
    "error", `Assoc ["code", `Int (-32700); "message", `String "parse error"; "data", `String reason]; "id", `Null])
    "RPC reply differs"

let hash = String.make 64 'a'

let gossip text = Gossip.encode (Gossip.Tx {hash; tx_json = text})

let check_gossip () =
  let answer text =
    match Gossip.decode (gossip text) with
    | Gossip.Tx _ -> "tx"
    | Gossip.Inv _ | Gossip.Get _ -> "control"
    | exception Gossip.Refused refusal -> refusal.reason in
  require (answer (nested 65) = reason) "gossip above limit passed";
  require (answer deep = reason) ("deep gossip passed found = " ^ answer deep);
  require (Gossip.decode (gossip (nested 64)) = Gossip.Tx {hash; tx_json = nested 64}) "gossip at limit refused";
  let plan text = Plan.plan ~has:(fun _ -> false) (gossip text) in
  require (plan (nested 65) = Plan.Refuse {hash; reason}) "gossip refusal planned as legacy";
  require (plan (nested 64) = Plan.Receive {hash; tx_json = nested 64}) "gossip at limit not received";
  require (not (Gossip.is_control (gossip (nested 65)) || Gossip.is_light (gossip (objects 65))))
    "deep gossip taken as control or light";
  let legacy text = Oce1.encode (fun buf -> Oce1.put_string buf text) in
  require (Gossip.is_light (legacy (objects 64))) "light gossip at limit refused";
  require (not (Gossip.is_light (legacy (objects 65)))) "light gossip above limit passed"

let sample = T.{from = "oct_from"; to_ = "oct_to"; amount = Z.of_int 5; nonce = 1; ou = Z.of_int 1000;
  timestamp = 1.5; signature = "c2ln"; public_key = None; message = None; op_type = Standard; encrypted_data = None}

let wire = T.request_bytes (T.Exact sample)

let padded depth = String.sub wire 0 (String.length wire - 1) ^ ",\"pad\":" ^ nested (depth - 1) ^ "}"

let check_bundle () =
  let id = T.request_id (T.Exact sample) in
  let members text = Result.map (List.map T.request_id) (N.Consensus_bundle_validation.members ~hashes:[id] [text]) in
  require (members (padded 65) = Error reason) "bundle above limit passed";
  require (members deep = Error reason) ("deep bundle passed found = " ^ shown (members deep));
  require (members (padded 64) = Ok [id]) "bundle at limit refused"

let check_archive () =
  let index json = Result.map T.request_id
    (Archive.index_request ~scope:(fun _ -> Ok None) ~public_key_of:(fun _ -> None) ~hash:(T.hash sample) ~json) in
  require (index (padded 65) = Error reason) "archive above limit passed";
  require (index deep = Error reason) ("deep archive passed found = " ^ shown (index deep));
  require (index (padded 64) = Error "transaction encoding mismatch") "archive at limit differs";
  require (index wire = Ok (T.hash sample)) "archive wire refused"

let check_receipt () =
  let refused text = contains (shown (Outcome.parse text)) reason in
  require (refused (nested 65)) "receipt above limit passed";
  require (refused deep) ("deep receipt passed found = " ^ shown (Outcome.parse deep));
  require (Outcome.parse (nested 64) = Ok (Outcome.Preverify (nested 64))) "receipt at limit refused"

let check_submit () =
  let accepted = ref 0 in
  let validate _ = incr accepted; Lwt.return (Ok (T.hash sample)) in
  let send params = Lwt_main.run (N.Submit_rpc.private_transfer ~validate params) in
  let refusal = Error (Rpc.malformed_tx reason) in
  require (send (`List [`String (padded 65)]) = refusal) "private transfer above limit passed";
  require (send (`List [`String deep]) = refusal) "deep private transfer passed";
  require (send (`List [`String (padded 64)]) = send (`List [Yojson.Safe.from_string (padded 64)]))
    "private transfer at limit differs";
  require (!accepted = 2) (Printf.sprintf "private transfer at limit not validated count = %d" !accepted)

let field text =
  let encoder = Pbrt.Encoder.create () in
  Pbrt.Encoder.string text encoder;
  Pbrt.Encoder.key 1 Pbrt.Bytes encoder;
  Pbrt.Encoder.to_bytes encoder

let check_grpc () =
  let submit text = N.Grpc_proto.decode_submit (field text) in
  require (submit (objects 65) = Error reason) "gRPC above limit passed";
  require (submit deep = Error reason) ("deep gRPC passed found = " ^ shown (submit deep));
  require (submit (objects 64) = Ok (Yojson.Safe.from_string (objects 64))) "gRPC at limit differs"

let catchup_record text : Codec.catchup_epoch_record = {Codec.epoch_id = 1L; prev_state_root = ""; state_root = ""; tx_list_hash = "";
  tx_hashes = [T.hash sample]; txs_json = [text]; receipt_root = ""; receipts_json = []; epoch_ts = 0.;
  creator_addr = ""; commit_round = 0; reward_source = None; finality = None}

let check_catchup () =
  let answer text = shown (N.Consensus_catchup_shell.validate_record ~chain_id:"octra-devnet"
    ~expected_validator_set_hash:"" ~prev_eic:"" ~start_txid:0L ~head_before_record:0 (catchup_record text)) in
  require (contains (answer (padded 65)) reason) "catch-up above limit passed";
  require (contains (answer deep) reason) ("deep catch-up passed found = " ^ answer deep);
  require (not (contains (answer wire) "parse failed")) ("catch-up wire not parsed found = " ^ answer wire);
  require (answer (padded 64) = answer wire) "catch-up at limit differs"

let header : C.epoch_header = {C.proto_version = 0; chain_id = ""; epoch_id = 1L; prev_state_root = "";
  tx_list_hash = ""; receipt_root = ""; proposed_state_root = ""; parent_commit_hash = ""; creator_addr = "";
  txid_hi = 0L; ts = 0.}

let finalize : C.finalize = {C.chain_id = ""; epoch_id = 1L; commit_round = 0; header; proposal_id = "";
  precommits = []; parent_commit = None}

let validator_set : C.validator_set = {C.validators = []; weights = []; n = 0; f = 0; quorum = 0; total_weight = Z.zero;
  quorum_weight = Z.zero; weighted = false; authors = None}

let join_record text : Join.record = {Join.epoch_id = 1L; prev_state_root = ""; state_root = ""; tx_list_hash = "";
  tx_hashes = [T.hash sample]; txs_json = [text]; receipts_json = []; receipt_root = ""; epoch_ts = 0.;
  creator_addr = ""; commit_round = 0;
  reward_source = {C.reward_proposer_addr = ""; reward_proposer_public_key = None; reward_members = []};
  finality = {Codec.finalize; validator_set}}

let check_join () =
  let cursor : Join.cursor = {Join.epoch = 1L; prev_root = ""; eic = ""; txid = 0L} in
  let answer text =
    match Join.prepare_record ~chain_id:"octra-devnet" ~expected_validator_set_hash:"" ~cursor (join_record text) with
    | _ -> "ok"
    | exception error -> Printexc.to_string error in
  let refusal = Printexc.to_string (Yojson.Json_error reason) in
  require (answer (padded 65) = refusal) "join wire above limit passed";
  require (answer deep = refusal) ("deep join wire passed found = " ^ answer deep);
  require (not (contains (answer wire) "bad tx_json")) ("join wire not parsed found = " ^ answer wire);
  require (answer (padded 64) = answer wire) "join wire at limit differs"

let served body =
  let open Lwt.Syntax in
  let socket = Lwt_unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  let* () = Lwt_unix.bind socket (Unix.ADDR_INET (Unix.inet_addr_loopback, 0)) in
  Lwt_unix.listen socket 1;
  let port = match Lwt_unix.getsockname socket with Unix.ADDR_INET (_, port) -> port | _ -> failwith "listener address differs" in
  let server =
    let* client, _ = Lwt_unix.accept socket in
    let close () = Lwt.return_unit in
    let input = Lwt_io.of_fd ~close ~mode:Lwt_io.input client in
    let output = Lwt_io.of_fd ~close ~mode:Lwt_io.output client in
    let rec drain () =
      let* line = Lwt_io.read_line_opt input in
      match line with Some "" | None -> Lwt.return_unit | Some _ -> drain () in
    Lwt.finalize (fun () ->
      let* () = drain () in
      let* () = Lwt_io.write output (Printf.sprintf
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s"
        (String.length body) body) in
      Lwt_io.flush output)
      (fun () -> Lwt_unix.close client) in
  let fetch = Lwt.catch
    (fun () -> Lwt.map Result.ok (Join.http_get_json (Printf.sprintf "http://127.0.0.1:%d" port)))
    (function Join.Fetch_retry why -> Lwt.return (Error why) | error -> Lwt.fail error) in
  Lwt.finalize (fun () -> fetch) (fun () ->
    Lwt.cancel server;
    let* () = Lwt.catch (fun () -> server) (fun _ -> Lwt.return_unit) in
    Lwt_unix.close socket)

let check_body () =
  let answer text = Lwt_main.run (served text) in
  require (contains (shown (answer (objects 65))) reason) "join body above limit passed";
  require (contains (shown (answer deep)) reason) ("deep join body passed found = " ^ shown (answer deep));
  require (answer (objects 64) = Ok (Yojson.Safe.from_string (objects 64))) "join body at limit differs"

let part_size = 3_000_000

let parts raw =
  let count = (String.length raw + part_size - 1) / part_size in
  let digest = Digestif.SHA256.(to_hex (digest_string raw)) in
  List.init count (fun index ->
    let data = String.sub raw (index * part_size) (min part_size (String.length raw - index * part_size)) in
    {Range.hash = digest; index; count; data = Base64.encode_exn data})

let wide core = "[" ^ core ^ ",\"" ^ String.make (max 1 (Range.body_max - String.length core)) 'a' ^ "\"]"

let check_range () =
  let join core = Range.join (parts (wide core)) in
  require (join (nested 64) = Error reason) "range parts above limit passed";
  require (join deep = Error reason) ("deep range parts passed found = " ^ shown (join deep));
  require (join (nested 63) = Ok (Yojson.Safe.from_string (wide (nested 63)))) "range parts at limit differ"

let check_manifest () =
  require (Manifest.parse_certificate_string (nested 65) = Error reason) "certificate above limit passed";
  require (Manifest.parse_certificate_string deep = Error reason)
    ("deep certificate passed found = " ^ shown (Manifest.parse_certificate_string deep));
  require (Manifest.parse_draft_string (objects 65) = Error reason) "draft above limit passed";
  require (Manifest.parse_certificate_string (nested 64)
    = Manifest.parse_certificate_json (Yojson.Safe.from_string (nested 64))) "certificate at limit differs"

let places = ["rpc", check_rpc; "gossip", check_gossip; "bundle", check_bundle; "archive", check_archive;
  "receipt", check_receipt; "submit", check_submit; "grpc", check_grpc; "catchup", check_catchup;
  "join", check_join; "body", check_body; "range", check_range; "manifest", check_manifest]

let () =
  check_thread ();
  check_pure ();
  check_model ();
  let ratio = check_cost () in
  let failed = List.filter_map (fun (name, check) ->
    Printf.eprintf "event = place name = %s\n%!" name;
    match check () with
    | () -> None
    | exception Failure why ->
      Printf.eprintf "status = fail place = %s reason = %s\n%!" name why;
      Some name) places in
  if failed <> [] then exit 1;
  Printf.printf "status = pass test = json_depth limit = %d places = %d ratio = %.1f\n%!"
    Depth.limit (List.length places) ratio