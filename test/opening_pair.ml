(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module G = Octra_core.Rule_graph
module W = Octra_net.Oce1
module Head = Octra_core.Head_manifest
module S = Octra_core.Store_irmin
module P = Octra_core.Reward_profile

let chain = "octra-mainnet"
let ok = Opening_chain.get
let both = "cda93b42800bd3c75325d889f4f76904bfe803ba91d46ff38f3f4301e1fc182e"
let renewed = "28b71c169195fee388cef51dd5458212a38ad1deece4561060532c4a6ab01b36"
let own = "1b012a888d1791a07c3cedfbea889d160e0693b7f547dac8cb4fce8deef53c5d"
let paid = "4e5ca4d1d6a4a2d7d40b8ac6d37606fdfebc5da8385bdc570ff8a70e428f0c28"
let ready = String.make 64 'c'

let table ?private_work ?result_epoch ?first_output ?(wallet_outputs = false) ?(wallet_entry = false) ?(extra = []) ?(reverse = false) ?(timed = true) ?(omit = false) ?(work = false) ?(public_debit = false) head =
  let plan = G.create ~chain_id:chain ~root_at:(fun _ -> G.Missing) in
  let names = G.startup_checks plan |> List.map (fun (r : G.check) -> r.name) |> List.sort String.compare in
  let names = if omit then List.filter ((<>) "stake") names else names in
  let active = ["validator_quorum"; "stake"; "seatless"; "standard"; "math"; "proof_key"; "cipher_migration"] in
  let active = extra @ (if work then "vm_bytes" :: "settle" :: active else active) in
  W.encode (fun buf ->
    W.put_string buf chain;
    W.put_u64 buf (Int64.of_int head.Head.epoch_id);
    W.put_string buf head.state_root;
    let first = Int64.of_int (head.epoch_id + 1) in
    W.put_u64 buf first;
    W.put_option W.put_u64 buf (Some first);
    W.put_list (fun buf name ->
      W.put_string buf name;
      W.put_bool buf (List.mem name active || timed && name = "epoch_time")) buf (if reverse then List.rev names else names);
    if public_debit then W.put_string buf "public_debit";
    Option.iter (fun n -> W.put_string buf "first_output"; W.put_u64 buf n) first_output;
    if wallet_outputs then W.put_string buf "wallet_outputs";
    if wallet_entry then W.put_string buf "wallet_entry";
    Option.iter (fun at -> W.put_string buf "private_result_epoch"; W.put_u64 buf (Int64.of_int at)) result_epoch;
    Option.iter (fun n -> W.put_string buf "private_work"; W.put_u64 buf n) private_work)

let payment_record ?head_bytes head ~wire ~ready ~profile ~payments =
  let head_bytes = match head_bytes with Some value -> value | None -> Head.to_json head in
  let wire = wire head in
  let sum = Opening_chain.digest in
  let digest = Octra_net.Hash_domain.hash_hex "octra:continuation_rules" wire in
  Octra_net.Hash_domain.hash_encoded_hex "octra:balance_continuation" (fun b ->
    W.put_string b chain; W.put_u64 b (Int64.of_int head.epoch_id);
    W.put_string b (sum head_bytes); W.put_string b head.state_root; W.put_u64 b (Int64.of_int (head.epoch_id + 1));
    W.put_string b digest; W.put_string b ready; W.put_string b (sum profile); W.put_bool b payments; W.put_bool b payments)

let snapshot ?(payments = false) ?(wire = fun head -> table head) head ~ready ~profile ~config ~validators ~exporters =
  let record = payment_record head ~wire ~ready ~profile ~payments in
  let head_bytes = Head.to_json head and wire = wire head in
  let encode set = Octra_consensus.C_codec.encode_validator_set set |> Base64.encode_exn in
  Yojson.Safe.to_string (`Assoc ["chain", `String chain; "head", `String head_bytes; "profile", `String profile;
    "table", `String (Base64.encode_exn wire); "ready", `String ready; "record", `String record;
    "encrypt", `Bool payments; "decrypt", `Bool payments; "config", `String config;
    "validators", `String (encode validators); "exporters", `String (encode exporters)])

let result_check at head ~ready ~profile ~config ~validators ~exporters =
  let module N = Octra_node_runtime in
  let module R = Octra_core.Private_result_policy in
  let require = Opening_chain.require in
  let make ?(pin = ready) epoch = snapshot ~payments:true ~wire:(fun parent -> table ~result_epoch:epoch parent) head
    ~ready:pin ~profile ~config ~validators ~exporters in
  let read epoch = N.Opening_release.read (make epoch) in
  let trust = read at |> ok in
  let rules = Option.get trust.rules in
  let absent name = if name = R.env_name then None else Sys.getenv_opt name in
  let env = N.Consensus_profile.result_env ~rules ~chain_id:chain absent |> ok in
  let activation_epoch = R.activation_epoch_of env |> ok in
  let mode = R.for_epoch ~activation_epoch in
  let module P = N.Consensus_profile in
  let historical name = if name = R.env_name then Some (string_of_int at) else absent name in
  let advertised = P.assigned_profile (Some rules) ~chain_id:chain ~height:(Int64.of_int head.Head.epoch_id) absent |> ok |> Option.get in
  let prior = P.peer_hash ~profile:advertised ~chain_id:chain ~epoch:head.epoch_id absent in
  require "historical peer profile differs" (prior = P.compat_hash historical && prior <> P.compat_hash absent);
  require "private result modes differ"
    (G.result_epoch rules = Some at && mode (at - 1) = R.Legacy && mode at = R.Recoverable);
  require "private result network accepted"
    (Result.is_error (N.Consensus_profile.result_env ~rules ~chain_id:"other" absent));
  let invalid name = if name = R.env_name then Some "abc" else absent name in
  require "invalid private result epoch accepted"
    (match N.Consensus_profile.result_env ~rules ~chain_id:chain invalid with
     | Error why -> why = R.env_name ^ " must be an integer" | Ok _ -> false);
  let select value = N.Snapshot_inputs.select (lazy (Ok value)) absent ~chain ~config ~validators:[] ~exporters:[] in
  require "historical ready hash differs" (Result.is_ok (select trust));
  let root = Opening_chain.digest "history records" and different = Opening_chain.digest "other records" in
  let with_history key = if key = "OCTRA_PVAC_MIGRATION_ROOT" then Some root else absent key in
  let _, pin = P.ready_inputs ~rules ~chain_id:chain with_history |> ok in
  let opened_release = lazy (N.Opening_release.read (make ~pin at)) in
  let choose ?migration env = N.Snapshot_inputs.select ?migration opened_release env ~chain ~config ~validators:[] ~exporters:[] in
  require "assigned history root not inherited" ((choose with_history |> ok).migration = Some root);
  require "same history root refused" ((choose ~migration:root with_history |> ok).migration = Some root);
  require "other history root accepted" (choose ~migration:different with_history = Error "snapshot migration root differs from release");
  require "command supplied missing profile input" (choose ~migration:root absent = Error "snapshot ready configuration differs");
  let entries set = List.map (fun (v : Octra_consensus.C_types.validator_info) -> v.address ^ ":" ^ v.pubkey)
    set.Octra_consensus.C_types.validators in
  let legacy = N.Snapshot_inputs.select ~migration:root (lazy (failwith "unexpected release lookup")) absent
    ~chain:"octra-devnet" ~config ~validators:(entries trust.validators) ~exporters:(entries trust.exporters) |> ok in
  require "historical migration root lost" (legacy.migration = Some root);
  require "other schedule matched historical config" (select (read (at - 1) |> ok) = Error "snapshot ready configuration differs");
  let fields epoch = Yojson.Safe.(from_string (make epoch) |> Util.to_assoc) in
  let other = List.assoc "table" (fields (at - 1)) in
  let changed = ("table", other) :: List.remove_assoc "table" (fields at) in
  require "changed schedule kept opening commitment"
    (N.Opening_release.read (Yojson.Safe.to_string (`Assoc changed)) = Error "balance continuation hash differs");
  require "future private result epoch accepted" (read (head.Head.epoch_id + 2) = Error "private result epoch outside opening");
  List.iter (fun epoch -> require "private result endpoint differs"
    (Option.bind (read epoch |> ok).rules G.result_epoch = Some epoch)) [0; head.epoch_id + 1]

let files path =
  let rec scan path = match (Unix.lstat path).Unix.st_kind with
    | Unix.S_DIR -> Sys.readdir path |> Array.to_list |> List.concat_map (fun n -> scan (Filename.concat path n))
    | Unix.S_REG ->
      let hash = In_channel.with_open_bin path (fun ch ->
        let buffer = Bytes.create 65536 in
        let rec read hash = match input ch buffer 0 (Bytes.length buffer) with
          | 0 -> Digestif.SHA256.(to_hex (get hash))
          | count -> read (Digestif.SHA256.feed_bytes hash ~off:0 ~len:count buffer) in
        read (Digestif.SHA256.init ())) in
      [path, hash]
    | _ -> failwith "unexpected opening file" in
  List.sort compare (scan path)

let release target head profile set =
  let module R = Octra_node_runtime.Opening_release in
  let module C = Octra_consensus.C_types in
  let encode set = Octra_consensus.C_codec.encode_validator_set set |> Base64.encode_exn in
  let exporter = C.make_validator_set [List.hd set.C.validators] in
  let head_bytes = Head.to_json head in
  let fields = ["chain", `String chain; "head", `String head_bytes; "profile", `String profile;
    "table", `String (Base64.encode_exn (table head)); "ready", `String ready; "record", `String both;
    "encrypt", `Bool true; "decrypt", `Bool true; "config", `String (Opening_chain.digest "checkpoint");
    "validators", `String (encode set); "exporters", `String (encode exporter)] in
  let read rows = R.read (Yojson.Safe.to_string (`Assoc rows)) in
  let trust = read fields |> ok in
  let graph = Option.get trust.rules in
  let encoded set = Octra_bootstrap.Sync_anchor.encoded_validator_set set |> ok in
  Opening_chain.require "opening release lost its assignment" (G.balance_record graph = Some both
    && trust.validators = encoded set && trust.exporters = encoded exporter && trust.chain = chain);
  let refuse rows why = match read rows with
    | Ok _ -> failwith "other opening release accepted"
    | Error got -> Opening_chain.require ("opening refusal differs: " ^ got) (got = why) in
  let replace key value = (key, value) :: List.remove_assoc key fields in
  let flag = "renew", `Bool true in
  let epoch = head.epoch_id + 1 in
  let with_renewal = flag :: replace "record" (`String renewed) in
  let assigned = (read with_renewal |> ok).rules |> Option.get in
  let only = ("record", `String own) :: ("encrypt", `Bool false) :: ("decrypt", `Bool false) :: flag
    :: List.filter (fun (name, _) -> not (List.mem name ["record"; "encrypt"; "decrypt"])) fields in
  let alone = (read only |> ok).rules |> Option.get in
  Opening_chain.require "wallet renewal permission differs"
    (G.balance_mode graph ~epoch `Renew = G.Prior && G.balance_mode assigned ~epoch:head.epoch_id `Renew = G.Prior
    && G.balance_mode assigned ~epoch `Renew = G.Active && G.balance_record assigned = Some renewed
    && G.balance_mode alone ~epoch `Renew = G.Active && G.balance_profile alone = G.balance_profile graph
    && G.balance_mode alone ~epoch `Encrypt = G.Prior && G.balance_mode alone ~epoch `Decrypt = G.Prior);
  refuse (flag :: fields) "balance continuation hash differs";
  refuse (List.remove_assoc "renew" with_renewal) "balance continuation hash differs";
  refuse (flag :: with_renewal) "opening release fields differ";
  refuse (("renew", `Bool false) :: fields) "invalid opening renewal";
  refuse (("renew", `String "true") :: fields) "invalid opening renewal";
  refuse (replace "head" (`String (head_bytes ^ "\n"))) "balance continuation hash differs";
  refuse (replace "chain" (`String "other")) "opening release network differs";
  refuse (replace "table" (`String (Base64.encode_exn (table ~omit:true head)))) "opening table count differs";
  let work = replace "table" (`String (Base64.encode_exn (table ~work:true head))) in
  refuse (("record", `String paid) :: List.remove_assoc "record" work) "work settlement requires a funded opening";
  refuse (replace "profile" (`String "[]")) "invalid reward profile";
  refuse (("record", `String both) :: fields) "opening release fields differ";
  let voter = List.hd set.validators in
  let wrong = C.make_validator_set [{voter with pubkey = (List.nth set.validators 1).pubkey}] in
  List.iter (fun name -> refuse (replace name (`String (encode wrong))) "signer address does not match public key")
    ["validators"; "exporters"];
  Out_channel.with_open_bin target (fun out -> output_string out (Yojson.Safe.to_string (`Assoc fields)))

let windows ~prices tool input dir =
  let json = Yojson.Safe.from_file input in
  let field name = Yojson.Safe.Util.(member name json |> to_string) in
  let head = Head.of_json (field "head") in
  let source = P.decode ~chain_id:chain (field "profile") |> ok in
  let set = source.context.validators in
  let packet wire profile = snapshot ~wire head
    ~ready:(field "ready") ~profile ~config:(field "config") ~validators:set ~exporters:set in
  let make timed = packet (fun parent -> table ~timed parent) in
  let clock = Octra_core.Reward_time.schedule ~chain_id:chain ~origin_ms:Z.zero
    ~window_ms:(Z.of_int 1000) ~grace_ms:(Z.of_int 150) ~skew_ms:(Z.of_int 100) ~windows:4
    |> ok |> Octra_core.Reward_time.finalized_clock in
  let policy = Octra_core.Reward_cycle.decode_policy ~clock (Octra_core.Reward_cycle.encode_policy source.policy) |> ok in
  let terms = P.encode {context = {clock; validators = set}; policy} in
  let path = Filename.concat dir "opening.json" in
  let check raw ?(hash = Opening_chain.digest raw) skew delay code expected =
    Out_channel.with_open_bin path (fun out -> output_string out raw);
    let args = [|tool; "--window"; path; hash; skew; delay|] in
    let status, text = Lwt_main.run (Lwt_process.with_process_full ~timeout:20. (tool, args) (fun child ->
      let open Lwt.Syntax in
      let* out, err = Lwt.both (Lwt_io.read child#stdout) (Lwt_io.read child#stderr) in
      let+ status = child#status in status, out ^ err)) in
    Opening_chain.require ("clock review differs: " ^ text) (status = Unix.WEXITED code && text = expected ^ "\n");
    Opening_chain.require "clock review changed package" (In_channel.with_open_bin path In_channel.input_all = raw) in
  let supplied raw skew delay room fits =
    let number = string_of_int in
    check raw (number skew) (number delay) (if fits then 0 else 2)
      (Printf.sprintf "event = reward_window status = %s room_ms = %d sha256 = %s error_ms = %d delay_ms = %d"
        (if fits then "feasible" else "no_window") room (Opening_chain.digest raw) skew delay) in
  let refuse raw ?hash skew delay reason = check raw ?hash skew delay 2
    (Printf.sprintf "event = reward_window status = refused reason = %S" reason) in
  let raw = make true terms in
  supplied raw 100 449 1 true;
  supplied raw 100 450 0 false;
  supplied raw 100 451 (-1) false;
  supplied raw 0 449 1 true;
  supplied (make true (field "profile")) 2000 0 (-68000) false;
  refuse raw "101" "0" "clock error exceeds schedule";
  refuse raw "-1" "0" "invalid clock measurement";
  refuse raw "100" "-1" "invalid clock measurement";
  refuse "null" "0" "0" "mainnet rule plan missing";
  refuse (make false terms) "100" "449" "reward windows not assigned";
  refuse raw ~hash:(Opening_chain.digest (make false terms)) "100" "449" "opening file digest differs";
  let money = "window money" and amounts = "window amounts" in
  let ledger parent = table parent ^ W.encode (fun buf ->
    List.iter (W.put_string buf) ["opening_ledger"; String.make 128 'e'; Opening_chain.digest money; Opening_chain.digest amounts]) in
  List.iter (fun (wire, why) ->
    let raw = packet wire terms in
    Opening_chain.require "clock check opened node startup" (Octra_node_runtime.Opening_release.read raw = Error why);
    supplied raw 100 449 1 true;
    supplied raw 100 450 0 false;
    supplied raw 100 451 (-1) false;
    refuse raw ~hash:(Opening_chain.digest terms) "100" "449" "opening file digest differs";
    let fields = Yojson.Safe.Util.to_assoc (Yojson.Safe.from_string raw) in
    let other = Yojson.Safe.to_string (`Assoc (("exporters", `String "%%%") :: List.remove_assoc "exporters" fields)) in
    refuse other "100" "449" "invalid opening base64")
    [prices, "verification fees are not released"; ledger, "opening ledger is not released"];
  let funded draft money amounts registry =
    let rows = ["money", `String money; "amounts", `String amounts; "registry", registry] in
    let fields = Yojson.Safe.Util.to_assoc (Yojson.Safe.from_string draft) in
    Yojson.Safe.to_string (`Assoc (("funding", `Assoc rows) :: fields)) in
  let draft = packet ledger terms in
  let complete = funded draft money amounts `Null in
  supplied complete 100 449 1 true;
  let marked value =
    let fields = Yojson.Safe.Util.to_assoc (Yojson.Safe.from_string complete) in
    Yojson.Safe.to_string (`Assoc (("predecessor", value) :: fields)) in
  supplied (marked (`String "stopped_ledger")) 100 449 1 true;
  refuse (marked (`String "other")) "100" "449" "opening predecessor differs";
  refuse (marked `Null) "100" "449" "opening predecessor differs";
  supplied complete 100 450 0 false;
  supplied complete 100 451 (-1) false;
  refuse (funded draft amounts amounts `Null) "100" "449" "reward opening record differs";
  refuse (funded draft money money `Null) "100" "449" "opening amounts digest differs";
  refuse (funded draft money amounts (`Int 0)) "100" "449" "invalid opening registry";
  refuse (funded raw money amounts `Null) "100" "449" "opening ledger is not assigned";
  refuse complete ~hash:(Opening_chain.digest draft) "100" "449" "opening file digest differs";
  Opening_chain.require "funded clock check opened node startup"
    (Octra_node_runtime.Opening_release.read complete = Error "opening release fields differ");
  let fields = Yojson.Safe.Util.to_assoc (Yojson.Safe.from_string raw) in
  let changed = Yojson.Safe.to_string (`Assoc (("profile", `String (field "profile")) :: List.remove_assoc "profile" fields)) in
  refuse changed "100" "449" "balance continuation hash differs";
  print_endline "status = pass test = window_inputs"

let check tool dir head funded unopened profile opening expected =
  let run = Lwt_main.run in
  let path = Filename.concat dir in
  let write name raw = Out_channel.with_open_bin (path name) (fun ch -> output_string ch raw) in
  let inputs prior = files (path prior) @ files (path "copy") in
  let args ?amounts_hash prior pin =
    let raw = In_channel.with_open_bin (Head.path (path prior)) In_channel.input_all in
    let amounts = Opening_chain.amounts chain raw in
    write "amounts" amounts;
    let hash = Option.value amounts_hash ~default:(Opening_chain.digest amounts) in
    [path prior; path "copy"; path "opening"; pin; path "terms"; chain; path "amounts"; hash] in
  let invoke prior args code line =
    let before = inputs prior in
    let cmd = tool, Array.of_list (tool :: args) in
    let status, output = run (Lwt_process.with_process_full ~timeout:30. cmd (fun child ->
      let open Lwt.Syntax in
      let* out, err = Lwt.both (Lwt_io.read child#stdout) (Lwt_io.read child#stderr) in
      let+ status = child#status in status, out ^ err)) in
    Opening_chain.require ("opening verdict differs for " ^ prior ^ ": expected " ^ line ^ " received " ^ output)
      (status = Unix.WEXITED code && List.mem line (String.split_on_char '\n' output));
    Opening_chain.require "opening inspection changed files" (inputs prior = before) in
  let assigned ?(prior = "old") ?(seal = expected) ?amounts_hash ?(config = ready) scope pin why =
    let cmd = "--check-preparation" :: args ?amounts_hash prior seal @ [path "rules"; config; scope; pin] in
    match why with
    | None -> invoke prior cmd 0 ("event = opening_preparation status = checked root = " ^ unopened ^ " record = " ^ pin)
    | Some reason -> invoke prior cmd 2 (Printf.sprintf "event = store_copy status = refused reason = %S"
        (Printexc.to_string (Failure reason))) in
  write "terms" profile;
  write "opening" opening;
  write "rules" (table head);
  let differs = Some "balance continuation hash differs" in
  List.iter (fun (scope, pin) -> assigned scope pin None) [
    "closed", "df5d0820c1f28c989d6c9067b6bbbf7d81ca131d42550a2f043b292c0fbfff77";
    "encrypt", "d26219b14d46963de1691c5fffd16d4dfa65858b6385b31126b1ad94f6687106";
    "decrypt", "bd339032c12f5be9ee7489654ad3aa43a9e8244302c4784c8a632c413fde210a";
    "both", both; "renew", own; "both+renew", renewed;
    "encrypt+renew", "bd2e6c5eb9c51d6f490e7bbc9294e73a3432103b9bc321897a7da20e84062012";
    "decrypt+renew", "8954a8015c65f3ab7c58fe5564ffe7fc3c71679603272591a768d9a2ddaa7614"];
  write "rules" (table ~work:true head);
  assigned "both" paid (Some "work settlement requires a funded opening");
  write "rules" (table head);
  assigned "both" renewed differs;
  assigned "both+renew" both differs;
  assigned "encrypt" both differs;
  assigned ~config:(String.make 64 'b') "both" both differs;
  assigned ~seal:(String.make 64 '0') "both" both (Some "reward opening record differs");
  assigned ~amounts_hash:(String.make 64 '0') "both" both (Some "opening amounts digest differs");
  write "rules" (table head ^ W.encode (fun b -> W.put_string b "other"));
  assigned "both" both (Some "opening table suffix differs");
  write "rules" (table ~omit:true head);
  assigned "both" both (Some "opening table count differs");
  write "rules" (table ~reverse:true head);
  assigned "both" both (Some "rule table hash differs");
  write "rules" (table {head with state_root = String.make 64 'c'});
  assigned "both" both (Some "opening table parent differs");
  write "rules" (table ~timed:false head);
  assigned "closed" "3ac1cf6a6025fdf33a3ea8b35aa96a684dec66a3000b3a63a5ce8298d14650de" None;
  assigned "both" both differs;
  assigned "renew" "fd9b6a31bb0c442e4ae111aeebc9f2c3676e82aa86ecb680d0df703a15f22de5" (Some "private opening requires timed rewards");
  assigned "both" "cfca4d15b208521a630a2eb53bfd04b8daedc52543b6599665cfc2f764b20129"
    (Some "private opening requires timed rewards");
  write "rules" (table head);
  let source = P.decode ~chain_id:chain profile |> ok in
  let module C = Octra_consensus.C_types in
  let validators = C.weights_of_set source.context.validators |> List.mapi (fun i (member, weight) ->
    member, if i = 0 then Z.succ weight else weight) |> C.make_weighted_validator_set |> ok in
  write "terms" (P.encode {source with context = {source.context with validators}});
  assigned "both" both differs;
  write "terms" profile;
  let prior = "other-head" in
  Unix.mkdir (path prior) 0o700;
  let db = run (S.open_store ~readonly:true (path "old/irmin_store")) in
  Fun.protect ~finally:(fun () -> run (S.close db)) (fun () ->
    let expected_commit = Option.get (run (S.get_commit_hash db)) in
    ignore (run (S.create_compact_store db ~expected_commit ~target:(Filename.concat (path prior) "irmin_store")) |> ok));
  let swapped bytes =
    Out_channel.with_open_bin (Head.path (path prior)) (fun ch -> output_string ch bytes);
    let new_record = Opening_chain.opening_record ~terms:(Opening_chain.digest profile) chain bytes funded unopened in
    let seal = Opening_chain.digest new_record in
    write "opening" new_record;
    invoke prior ("--check-opening" :: args prior seal) 0 ("event = reward_opening status = checked root = " ^ unopened);
    assigned ~prior ~seal "both" both differs in
  swapped (Head.to_json {head with generation = head.generation + 1});
  swapped (Head.to_json head ^ "\n");
  write "opening" opening;
  assigned "both" both None;
  print_endline "event = opening_pair status = passed scopes = 8"