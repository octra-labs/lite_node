(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Transaction = Octra_core.Transaction
module Runtime_text = Text
module C_types = Octra_consensus.C_types
module Range_part = Octra_bootstrap.Range_part

exception Fetch_retry of string
exception Journal_error of exn

type apply =
  txs:Transaction.t list ->
  receipts_json:string list ->
  proposer_info:Octra_core.Epochlog.proposer_info option ->
  reward:Consensus_reward_attribution.t ->
  epoch_ts:float ->
  validator_set:C_types.validator_set ->
  parent_commit:C_types.parent_commit option ->
  unit Lwt.t

type head = {
  epoch : int64;
  root : string;
}

type record = {
  epoch_id : int64;
  prev_state_root : string;
  state_root : string;
  tx_list_hash : string;
  tx_hashes : string list;
  txs_json : string list;
  receipts_json : string list;
  receipt_root : string;
  epoch_ts : float;
  creator_addr : string;
  commit_round : int;
  reward_source : Octra_consensus.C_types.reward_source;
  finality : Octra_consensus.C_codec.catchup_finality;
}

type range =
  | Retry
  | Missing
  | Records of record list

type synced = {
  epoch : int64;
  root : string;
  count : int;
}

type outcome =
  | Synced of synced
  | Leader_behind of {
      local_head : int64;
      leader_head : int64;
    }
  | Source_unavailable of {
      phase : string;
      error : string;
    }

type sync_plan =
  | Fetch_range of int64
  | Ready of {
      ready_epoch : int64;
      state_root : string;
    }
  | Local_ahead of {
      local_head : int64;
      leader_head : int64;
    }
  | Root_mismatch of {
      local_root : string;
      leader_root : string;
      epoch : int64;
    }

type cursor = {
  epoch : int64;
  prev_root : string;
  eic : string;
  txid : int64;
}

type prepared = {
  record : record;
  txs : Transaction.t list;
  expected_eic : string;
  next_cursor : cursor;
  epoch_int : int;
  proposer_info : Octra_core.Epochlog.proposer_info option;
  reward : Consensus_reward_attribution.t;
}

type ready_marker = {
  path : string;
  staged_path : string;
  payload : Yojson.Safe.t;
  ready_epoch : int64;
  state_root : string;
  records_verified : int;
}

type ready_marker_config = {
  data_dir : string;
  consensus_role : string;
  chain_id : string;
  validator : string;
  validator_pubkey : string;
  priv_b64 : string;
  generated_at : unit -> float;
}

type ready_marker_write_deps = {
  write_text : path:string -> contents:string -> unit;
  rename : src:string -> dst:string -> unit;
  sync_dir : path:string -> unit;
  log_written : ready_marker -> unit;
}

type apply_deps = {
  chain_id : string;
  expected_validator_set_hash : int64 -> (string, string) result;
  current_epoch : unit -> int;
  put_proposer : int -> Octra_core.Epochlog.proposer_info -> unit;
  put_root : int -> string -> unit;
  stage_finality : prepared -> prepared;
  promote_finality : unit -> unit;
  apply : apply;
  root : unit -> string;
  eic : unit -> string option;
}

type run_deps = {
  fetch_head : string -> Yojson.Safe.t Lwt.t;
  fetch_range :
    string ->
    from_epoch:int64 ->
    max_epochs:int ->
    Yojson.Safe.t Lwt.t;
  local_next : unit -> int64;
  local_root : unit -> string;
  cursor : from_epoch:int64 -> cursor;
  apply_range : cursor:cursor -> record list -> (cursor * int) Lwt.t;
  write_ready :
    base:string ->
    ready_epoch:int64 ->
    state_root:string ->
    records_verified:int ->
    unit;
  sleep : float -> unit Lwt.t;
  log_start : base:string -> unit;
  log_applied : applied:int -> unit;
  log_retry : phase:string -> delay:float -> error:string -> unit;
}

type node_deps = {
  chain_id : string;
  expected_validator_set_hash : int64 -> (string, string) result;
  fetch_json : string -> Yojson.Safe.t Lwt.t;
  current_epoch : unit -> int;
  local_root : unit -> string;
  cursor : from_epoch:int64 -> cursor;
  put_proposer : int -> Octra_core.Epochlog.proposer_info -> unit;
  put_root : int -> string -> unit;
  stage_finality : prepared -> prepared;
  promote_finality : unit -> unit;
  apply : apply;
  local_eic : unit -> string option;
  write_ready :
    base:string ->
    ready_epoch:int64 ->
    state_root:string ->
    records_verified:int ->
    unit;
  sleep : float -> unit Lwt.t;
  now : unit -> float;
}

type node_runtime_deps = {
  env : string -> string option;
  expected_validator_set_hash : int64 -> (string, string) result;
  fetch_json : string -> Yojson.Safe.t Lwt.t;
  current_epoch : unit -> int;
  head : unit -> Octra_core.Head_manifest.t option;
  next_txid : unit -> int64;
  put_proposer : int -> Octra_core.Epochlog.proposer_info -> unit;
  put_root_raw : int -> string -> unit;
  put_final : epoch:int -> validator_set:Octra_consensus.C_types.validator_set -> Octra_consensus.C_types.finalize -> unit;
  write_entry : Octra_consensus.Finality_log.entry -> unit;
  apply : apply;
  sleep : float -> unit Lwt.t;
  now : unit -> float;
  data_dir : string;
  consensus_role : string;
  chain_id : string;
  validator : string;
  validator_pubkey : string;
  priv_b64 : string;
}

type node_runtime_wiring = {
  env : string -> string option;
  expected_validator_set_hash : int64 -> (string, string) result;
  fetch_json : string -> Yojson.Safe.t Lwt.t;
  current_epoch : unit -> int;
  head : unit -> Octra_core.Head_manifest.t option;
  next_txid : unit -> int64;
  finality : Consensus_finality_state.callbacks;
  write_entry : Octra_consensus.Finality_log.entry -> unit;
  apply : apply;
  sleep : float -> unit Lwt.t;
  now : unit -> float;
  data_dir : string;
  consensus_role : string;
  chain_id : string;
  validator : string;
  validator_pubkey : string;
  priv_b64 : string;
}

let configured_base = function
  | Some s when String.trim s <> "" -> Some (String.trim s)
  | _ -> None

let first_source = function
  | None -> None
  | Some raw ->
    raw
    |> String.split_on_char ','
    |> List.find_map (fun source -> configured_base (Some source))

let source_list = function
  | None -> []
  | Some raw ->
    raw
    |> String.split_on_char ','
    |> List.filter_map (fun source -> configured_base (Some source))

let configured_sources env =
  let sources =
    source_list (env "OCTRA_JOIN_RPC")
    @ source_list (env "OCTRA_STATE_SYNC_SOURCES")
  in
  List.fold_left
    (fun unique source ->
      if List.mem source unique then unique else unique @ [source])
    []
    sources

let configured_join env =
  match configured_sources env with
  | [] -> None
  | source :: _ -> Some source

let normalize_base s =
  if String.length s > 0 && s.[String.length s - 1] = '/' then
    String.sub s 0 (String.length s - 1)
  else
    s

let root_hex64 s =
  if String.length s > 64 then String.sub s 0 64 else s

let local_root_from_head = function
  | Some h -> root_hex64 h.Octra_core.Head_manifest.state_root
  | None -> ""

let base_eic_root_from_head = function
  | Some h ->
    (match h.Octra_core.Head_manifest.ledger_state_root,
           h.Octra_core.Head_manifest.epoch_index_root with
     | Some _, Some root -> root
     | _ -> Octra_core.Epoch_index_commitment.genesis_root)
  | None -> Octra_core.Epoch_index_commitment.genesis_root

let local_eic_from_head = function
  | Some h -> h.Octra_core.Head_manifest.epoch_index_root
  | None -> None

let head_url base =
  base ^ "/state-sync/head"

let range_url ?part ?hash base ~from_epoch ~max_epochs =
  let fields =
    [
      "from_epoch", [Int64.to_string from_epoch];
      "max_epochs", [string_of_int max_epochs];
    ]
  in
  let fields =
    match part with
    | None -> fields
    | Some index -> fields @ ["part", [string_of_int index]]
  in
  let fields = match hash with
    | None -> fields
    | Some value -> fields @ ["sha256", [value]] in
  base ^ "/state-sync/range?" ^ Uri.encoded_of_query fields

let read_http_body body =
  let open Lwt.Syntax in
  let stream = Cohttp_lwt.Body.to_stream body in
  let buffer = Buffer.create 4096 in
  let rec read total =
    let* chunk = Lwt_stream.get stream in
    match chunk with
    | None -> Lwt.return (Buffer.contents buffer)
    | Some value ->
      let length = String.length value in
      if length > Range_part.body_max - total then
        Lwt.fail (Fetch_retry "HTTP response exceeds join limit")
      else begin
        Buffer.add_string buffer value;
        read (total + length)
      end
  in
  read 0

let http_get_json ?(timeout = 20.0) url =
  let module Net = Cohttp_lwt_unix.Net in
  let module Connection = Cohttp_lwt_unix.Connection in
  Lwt_switch.with_switch (fun switch ->
    let read () =
      let open Lwt.Syntax in
      let uri = Uri.of_string url in
      let ctx = Lazy.force Net.default_ctx in
      let* endpoint = Net.resolve ~ctx uri in
      Lwt_switch.check (Some switch);
      let* connection = Connection.connect ~ctx ~persistent:false endpoint in
      Lwt_switch.add_hook (Some switch) (fun () ->
        Connection.close connection;
        Lwt.return_unit);
      let* resp, body = Connection.call connection `GET uri in
      let code = Cohttp.Response.status resp |> Cohttp.Code.code_of_status in
      let* body_s = read_http_body body in
      Lwt_switch.check (Some switch);
      if code < 200 || code >= 300 then
        Lwt.fail
          (Fetch_retry
             (Printf.sprintf "GET %s failed HTTP %d: %s" url code body_s))
      else
        try Lwt.return (Octra_net.Json_depth.read body_s)
        with exn ->
          Lwt.fail
            (Fetch_retry
               (Printf.sprintf "GET %s returned invalid JSON: %s"
                  url (Printexc.to_string exn)))
    in
    Lwt_unix.with_timeout timeout read)

let fetch_range_json fetch_json base ~from_epoch ~max_epochs =
  let open Lwt.Syntax in
  let get ?part ?hash () =
    fetch_json (range_url ?part ?hash base ~from_epoch ~max_epochs)
  in
  let* first_json = get () in
  match Range_part.view first_json with
  | Error error -> Lwt.fail (Fetch_retry error)
  | Ok (Range_part.Full json) -> Lwt.return json
  | Ok (Range_part.Part first) when first.index <> 0 ->
    Lwt.fail (Fetch_retry "range first part index is invalid")
  | Ok (Range_part.Part first) when first.count > Range_part.part_max ->
    Lwt.fail (Fetch_retry "range part count exceeds limit")
  | Ok (Range_part.Part first) ->
    let rec collect index parts =
      if index = first.count then
        match Range_part.join (List.rev parts) with
        | Ok json -> Lwt.return json
        | Error error -> Lwt.fail (Fetch_retry error)
      else
        let* json = get ~part:index ~hash:first.hash () in
        match Range_part.view json with
        | Ok (Range_part.Part part) when part.index = index
            && part.count = first.count && part.hash = first.hash ->
          collect (index + 1) (part :: parts)
        | Ok (Range_part.Part _) ->
          Lwt.fail (Fetch_retry "range part identity does not match")
        | Ok (Range_part.Full _) ->
          Lwt.fail (Fetch_retry "range part response is incomplete")
        | Error error -> Lwt.fail (Fetch_retry error)
    in
    collect 1 [first]

let retry_delay failures =
  let shift = min 4 (max 0 failures) in
  min 15.0 (float_of_int (1 lsl shift))

let fetch call =
  let open Lwt.Syntax in
  Lwt.catch
    (fun () ->
      let* json = call () in
      Lwt.return (Ok json))
    (fun exn ->
      match exn with
      | Lwt.Canceled
      | Out_of_memory
      | Stack_overflow
      | Sys.Break -> Lwt.fail exn
      | Journal_error _ -> Lwt.fail exn
      | Fetch_retry error -> Lwt.return (Error error)
      | _ -> Lwt.return (Error (Printexc.to_string exn)))

let decode call =
  try Ok (call ()) with
  | Out_of_memory
  | Stack_overflow
  | Sys.Break as exn -> raise exn
  | exn -> Error (Printexc.to_string exn)

let int64_field json name =
  let module U = Yojson.Safe.Util in
  match json |> U.member name with
  | `String s -> Int64.of_string s
  | `Int i -> Int64.of_int i
  | `Intlit s -> Int64.of_string s
  | _ -> failwith ("join rpc missing " ^ name)

let string_field json name =
  let module U = Yojson.Safe.Util in
  json |> U.member name |> U.to_string

let string_list_field json name =
  let module U = Yojson.Safe.Util in
  json |> U.member name |> U.to_list |> List.map U.to_string

let optional_string_list_field json name =
  try string_list_field json name with _ -> []

let optional_root_field json name default_value =
  try root_hex64 (string_field json name) with _ -> default_value

let optional_string_field json name default_value =
  try string_field json name with _ -> default_value

let optional_int_field json name default_value =
  let module U = Yojson.Safe.Util in
  try json |> U.member name |> U.to_int with _ -> default_value

let epoch_ts_field json =
  let module U = Yojson.Safe.Util in
  let epoch_ts = json |> U.member "epoch_ts" |> U.to_number in
  match Octra_consensus.Epoch_time.of_seconds epoch_ts with
  | Ok _ -> epoch_ts
  | Error error -> failwith ("join epoch timestamp: " ^ error)

let reward_source_field json =
  let module U = Yojson.Safe.Util in
  match
    Octra_consensus.C_reward_source.of_yojson
      (json |> U.member "reward_source")
  with
  | Ok source -> source
  | Error error -> failwith ("join reward source: " ^ error)

let finality_field json =
  let module U = Yojson.Safe.Util in
  let value = json |> U.member "finality" in
  let finalize =
    value
    |> U.member "finalize"
    |> U.to_string
    |> Base64.decode_exn
    |> Octra_consensus.C_codec.decode_finalize
  in
  let validator_set =
    value
    |> U.member "validator_set"
    |> U.to_string
    |> Base64.decode_exn
    |> Octra_consensus.C_codec.decode_validator_set
  in
  Octra_consensus.C_codec.{ finalize; validator_set }

let parse_head json =
  {
    epoch = int64_field json "head_epoch";
    root = root_hex64 (string_field json "state_root");
  }

let parse_record json =
  {
    epoch_id = int64_field json "epoch_id";
    prev_state_root = root_hex64 (string_field json "prev_state_root");
    state_root = root_hex64 (string_field json "state_root");
    tx_list_hash = root_hex64 (string_field json "tx_list_hash");
    tx_hashes = string_list_field json "tx_hashes";
    txs_json = string_list_field json "txs_json";
    receipts_json = optional_string_list_field json "receipts_json";
    receipt_root =
      optional_root_field
        json
        "receipt_root"
        (Runtime_text.raw_to_hex (Octra_consensus.C_hash.receipt_root []));
    epoch_ts = epoch_ts_field json;
    creator_addr = optional_string_field json "creator_addr" "";
    commit_round = optional_int_field json "commit_round" 0;
    reward_source = reward_source_field json;
    finality = finality_field json;
  }

let parse_range ~from_epoch json =
  let module U = Yojson.Safe.Util in
  let status = json |> U.member "status" |> U.to_string in
  if status = "not_found" then
    Missing
  else if status <> "ok" then
    failwith (Printf.sprintf "join range status = %s from = %Ld" status from_epoch)
  else
    match json |> U.member "records" |> U.to_list |> List.map parse_record with
    | [] -> Retry
    | records -> Records records

let sync_plan ~local_next ~local_root (head : head) =
  let local_head = Int64.sub local_next 1L in
  if Int64.compare local_next head.epoch > 0 then
    if Int64.compare local_head head.epoch > 0 then
      Local_ahead { local_head; leader_head = head.epoch }
    else if local_root <> head.root then
      Root_mismatch {
        local_root;
        leader_root = head.root;
        epoch = head.epoch;
      }
    else
      Ready { ready_epoch = local_head; state_root = local_root }
  else
    Fetch_range local_next

let parse_tx tx_json =
  match Octra_net.Json_depth.read tx_json |> Octra_core.Tx_payload.decode_final with
  | Ok tx -> tx
  | Error e -> failwith ("join bad tx_json: " ^ e)

let tx_list_hash tx_hashes =
  Octra_net.Hash_domain.hash "octra:tx_list:v1" (String.concat "" tx_hashes)
  |> Runtime_text.raw_to_hex

let receipt_root receipts_json =
  Octra_consensus.C_hash.receipt_root receipts_json |> Runtime_text.raw_to_hex

let raw_hash name value =
  match Octra_net.Oce1.hash32_bytes value with
  | Ok raw -> raw
  | Error reason ->
    failwith (Printf.sprintf "join %s: %s" name reason)

let wire_record (record : record) =
  Octra_consensus.C_codec.{
    epoch_id = record.epoch_id;
    prev_state_root = raw_hash "prev_state_root" record.prev_state_root;
    state_root = raw_hash "state_root" record.state_root;
    tx_list_hash = raw_hash "tx_list_hash" record.tx_list_hash;
    tx_hashes = record.tx_hashes;
    txs_json = record.txs_json;
    receipt_root = raw_hash "receipt_root" record.receipt_root;
    receipts_json = record.receipts_json;
    epoch_ts = record.epoch_ts;
    creator_addr = record.creator_addr;
    commit_round = record.commit_round;
    reward_source = Some record.reward_source;
    finality = Some record.finality;
  }

let range_response ~source ~from_epoch ~max_epochs = function
  | Records records when max_epochs > 0 && List.length records <= max_epochs ->
    let records = List.map wire_record records in
    let next_epoch =
      match List.rev records with
      | last :: _ -> Some (Int64.succ last.Octra_consensus.C_codec.epoch_id)
      | [] -> None
    in
    Some Octra_consensus.C_driver.{
      responder_addr = source;
      request_id = "http:" ^ Int64.to_string from_epoch;
      status = "ok";
      records;
      next_epoch;
    }
  | Retry
  | Missing
  | Records _ -> None

let http_fetch ~timeout ~budget fetch_json use =
  Lwt_switch.with_switch (fun switch ->
    let get url =
      let open Lwt.Syntax in
      Lwt_switch.check (Some switch);
      let* json = Lwt_unix.with_timeout timeout (fun () -> fetch_json url) in
      Lwt_switch.check (Some switch);
      Lwt.return json in
    Lwt.catch
      (fun () -> Lwt_unix.with_timeout budget (fun () -> use get))
      (function
        | Lwt_unix.Timeout ->
          Octra_log.warn "catchup" "event = http_deadline seconds = %g" budget;
          Lwt.return_none
        | exn -> Lwt.fail exn))

let source_health = Sync_sources.create ()

let http_range ?(health = source_health) ?(fetch_json = fun url -> http_get_json url) ?(timeout = 20.0)
    ?(budget = 25.0)
    env ~from_epoch ~max_epochs ~validate =
  let open Lwt.Syntax in
  let started = Mtime_clock.elapsed_ns () in
  http_fetch ~timeout ~budget fetch_json (fun get ->
  let sources = List.map normalize_base (configured_sources env) in
  let ready, paused = Sync_sources.plan health Range sources in
  let rec next paused = function
    | [] when paused <> [] -> next [] paused
    | [] -> Lwt.return_none
    | base :: rest ->
      let source = normalize_base base in
      let elapsed =
        Int64.to_float (Int64.sub (Mtime_clock.elapsed_ns ()) started)
        /. 1_000_000_000. in
      let left = max 0.0 (budget -. elapsed) in
      let source_seconds = left /. float_of_int (List.length rest + List.length paused + 1) in
      let ticket = Sync_sources.start health Range source in
      let* result =
        fetch (fun () ->
          Lwt_unix.with_timeout source_seconds (fun () ->
            let* json = fetch_range_json get source ~from_epoch ~max_epochs in
            let status = match json with
              | `Assoc fields -> List.assoc_opt "status" fields |> Option.value ~default:`Null
              | _ -> `Null in
            if status = `String "busy" then raise (Fetch_retry "state_sync_range_busy");
            let parsed = try Some (parse_range ~from_epoch json) with
              | Failure _ | Yojson.Safe.Util.Type_error _ -> None in
            Lwt.return
              (Option.bind parsed (range_response
                 ~source
                 ~from_epoch
                 ~max_epochs))))
      in
      match result with
      | Ok (Some response) when validate response ->
        Sync_sources.finish health ticket Good;
        Lwt.return_some response
      | Ok _ ->
        Sync_sources.finish health ticket Neutral;
        Octra_log.info "catchup"
          "event = range_http_next from = %Ld source = %s"
          from_epoch source;
        next paused rest
      | Error error ->
        Sync_sources.finish health ticket (Sync_sources.error error);
        Octra_log.warn "catchup"
          "event = range_http_unavailable from = %Ld source = %s error = %s"
          from_epoch source error;
        next paused rest
  in
  next paused ready)

let proved_head ?policy ~chain_id ~validator_hash (head : head) (record : record) =
  if record.epoch_id <> head.epoch || record.state_root <> head.root then
    false
  else
    let txid = record.finality.finalize.header.txid_hi in
    Int64.compare txid Int64.max_int < 0
    && Result.is_ok
         (Octra_consensus.C_catchup.verify_record_finality ?policy
            ~chain_id
            ~expected_validator_set_hash:(validator_hash head.epoch)
            ~expected_txid:(Int64.succ txid)
            (wire_record record))

let prefix_head ?policy ~chain_id ~validator_hash ~after records =
  let rec next epoch root best = function
    | [] -> best
    | (record : record) :: rest ->
      let head = { epoch = record.epoch_id; root = record.state_root } in
      if record.epoch_id <> epoch
         || (match root with Some value -> record.prev_state_root <> value | None -> false)
         || not (proved_head ?policy ~chain_id ~validator_hash head record) then
        best
      else
        next (Int64.succ epoch) (Some record.state_root) (Some epoch) rest
  in
  next (Int64.succ after) None None records

let http_head ?policy ?(health = source_health) ?(fetch_json = fun url -> http_get_json url) ?(timeout = 20.0)
    ?(budget = 25.0)
    env ~chain_id ~validator_hash ~after =
  let open Lwt.Syntax in
  let started = Mtime_clock.elapsed_ns () in
  let best = ref None in
  let sources = List.map normalize_base (configured_sources env) in
  let ready, paused = Sync_sources.plan health Head sources in
  let* _ = http_fetch ~timeout ~budget fetch_json (fun get ->
  let range source ~from_epoch ~max_epochs =
    fetch (fun () ->
      let* json = fetch_range_json get source ~from_epoch ~max_epochs in
      match decode (fun () -> parse_range ~from_epoch json) with
      | Ok parsed -> Lwt.return parsed
      | Error _ -> Lwt.fail (Fetch_retry "invalid JSON range"))
  in
  let read ~seconds source =
    let ticket = Sync_sources.start health Head source in
    let* result =
      fetch (fun () -> Lwt_unix.with_timeout seconds (fun () ->
        let source = normalize_base source in
        let* json = get (head_url source) in
        let head = match decode (fun () -> parse_head json) with
          | Ok head -> head
          | Error _ -> raise (Fetch_retry "invalid JSON head") in
        if Int64.compare head.epoch 0L < 0
           || Int64.compare head.epoch after <= 0
           || Int64.compare head.epoch (Int64.of_int max_int) > 0 then
          Lwt.return_none
        else
          let* proof = range source ~from_epoch:head.epoch ~max_epochs:1 in
          match proof with
          | Ok (Records [record]) when proved_head ?policy ~chain_id ~validator_hash head record ->
            Lwt.return_some head.epoch
          | Ok _ | Error _ ->
            let max_epochs = Int64.min 16L (Int64.sub head.epoch after) |> Int64.to_int in
            let* prefix = range source ~from_epoch:(Int64.succ after) ~max_epochs in
            let epoch =
              match prefix with
              | Ok (Records records) when List.length records <= max_epochs ->
                prefix_head ?policy ~chain_id ~validator_hash ~after records
              | Ok _ | Error _ -> None
            in
            Lwt.return epoch))
    in
    match result with
    | Ok epoch ->
      Sync_sources.finish health ticket (if epoch = None then Neutral else Good);
      Lwt.return epoch
    | Error error ->
      Sync_sources.finish health ticket (Sync_sources.error error);
      Octra_log.warn "catchup"
        "event = head_http_unavailable source = %s error = %s"
        source error;
      Lwt.return_none
  in
  let run ~share sources = Lwt_list.iter_p (fun source ->
    let elapsed = Int64.to_float (Int64.sub (Mtime_clock.elapsed_ns ()) started)
      /. 1_000_000_000. in
    let seconds = max 0. (budget -. elapsed) /. share in
    let* head = read ~seconds source in
    best := (match !best, head with
      | None, value | value, None -> value
      | Some left, Some right -> Some (Int64.max left right));
    Lwt.return_unit) sources in
  let* () = run ~share:(if paused = [] then 1. else 2.) ready in
  let* () = if !best = None then run ~share:1. paused else Lwt.return_unit in
  Lwt.return !best) in
  Lwt.return !best

let prepare_record ?rules ~chain_id ~expected_validator_set_hash ~cursor record =
  if record.epoch_id < 0L || record.epoch_id >= Int64.of_int max_int then
    failwith "join epoch is out of range";
  if record.epoch_id <> cursor.epoch then
    failwith
      (Printf.sprintf
         "join epoch break expected = %Ld got = %Ld"
         cursor.epoch
         record.epoch_id);
  if record.prev_state_root <> cursor.prev_root then
    failwith
      (Printf.sprintf
         "join root break epoch = %Ld expected_prev = %s got = %s"
         record.epoch_id
         cursor.prev_root
         record.prev_state_root);
  let txs = List.map parse_tx record.txs_json in
  let policy = match Octra_core.Tx_envelope.quorum_at ?rules ~chain_id record.epoch_id with
    | Ok value -> value | Error error -> failwith error in
  begin match Octra_core.Tx_envelope.check_outcome ?rules ~chain_id
                ~epoch:record.epoch_id ~receipts:record.receipts_json txs with
  | Ok () -> ()
  | Error error -> failwith ("join transaction envelope: " ^ error)
  end;
  let parsed_hashes = List.map Transaction.hash txs in
  if parsed_hashes <> record.tx_hashes then
    failwith (Printf.sprintf "join tx hash mismatch epoch = %Ld" record.epoch_id);
  if tx_list_hash record.tx_hashes <> record.tx_list_hash then
    failwith (Printf.sprintf "join tx_list_hash mismatch epoch = %Ld" record.epoch_id);
  if receipt_root record.receipts_json <> record.receipt_root then
    failwith (Printf.sprintf "join receipt_root mismatch epoch = %Ld" record.epoch_id);
  let reward =
    match Consensus_reward_attribution.of_source record.reward_source with
    | Error error -> failwith ("join reward source: " ^ error)
    | Ok reward ->
      match
        Consensus_reward_attribution.prove_finality ?rules ?policy
          ~validator_set:record.finality.validator_set
          record.finality.finalize
          reward
      with
      | Ok verified -> verified
      | Error error -> failwith ("join reward binding: " ^ error)
  in
  let partition =
    match
      Octra_core.Tx_outcome.decode_final
        ~confirmed:txs
        record.receipts_json
    with
    | Stdlib.Ok value -> value
    | Stdlib.Error e ->
      failwith
        (Printf.sprintf
           "join outcome mismatch epoch = %Ld reason = %s"
           record.epoch_id
           e)
  in
  (match Octra_core.Preverify_receipt_policy.check ?rules ~chain_id
           ~rejections:partition.rejections
           ~epoch_id:(Int64.to_int record.epoch_id)
           ~receipts:partition.preverify
           txs with
   | Stdlib.Ok () -> ()
   | Stdlib.Error e ->
     failwith
       (Printf.sprintf
          "join preverify mismatch epoch = %Ld reason = %s"
          record.epoch_id
          e));
  let _, expected_eic =
    Octra_core.Epoch_index_commitment.next_root_from_hashes
      ~prev:cursor.eic
      ~epoch_id:(Int64.to_int record.epoch_id)
      ~start_txid:cursor.txid
      record.tx_hashes
  in
  let next_cursor = {
    epoch = Int64.add record.epoch_id 1L;
    prev_root = record.state_root;
    eic = expected_eic;
    txid = Int64.add cursor.txid (Int64.of_int (List.length record.tx_hashes));
  } in
  begin
    match
      Octra_consensus.C_catchup.verify_record_finality ?policy
        ~chain_id
        ~expected_validator_set_hash
        ~expected_txid:next_cursor.txid
        (wire_record record)
    with
    | Error error -> failwith ("join " ^ error)
    | Ok _ -> ()
  end;
  let proposer_info =
    match
      Consensus_epoch_apply_proposer.proposer_from_finalized
        record.finality.finalize
    with
    | Some proposer -> Some proposer
    | None -> failwith "join finality proposer is missing"
  in
  let epoch_int = Int64.to_int record.epoch_id in
  {
    record;
    txs;
    expected_eic;
    next_cursor;
    epoch_int;
    proposer_info;
    reward;
  }

let finality_entry ~chain_id prepared =
  let finalize = prepared.record.finality.finalize in
  if finalize.Octra_consensus.C_types.chain_id <> chain_id then
    failwith "join finality chain mismatch";
  Octra_consensus.Finality_log.of_finalize finalize

let apply_prepared (deps : apply_deps) prepared =
  let open Lwt.Syntax in
  if prepared.epoch_int <> deps.current_epoch () then
    failwith
      (Printf.sprintf
         "join local epoch mismatch local = %d record = %d"
         (deps.current_epoch ())
         prepared.epoch_int);
  let prepared = deps.stage_finality prepared in
  let record = prepared.record in
  Option.iter (deps.put_proposer prepared.epoch_int) prepared.proposer_info;
  deps.put_root prepared.epoch_int record.state_root;
  let* () =
    deps.apply
      ~txs:prepared.txs
      ~receipts_json:record.receipts_json
      ~proposer_info:prepared.proposer_info
      ~reward:prepared.reward
      ~epoch_ts:record.epoch_ts
      ~validator_set:record.finality.validator_set
      ~parent_commit:record.finality.finalize.parent_commit
  in
  let root = deps.root () in
  if root <> record.state_root then
    failwith
      (Printf.sprintf
         "join post-apply root mismatch epoch = %Ld local = %s leader = %s"
         record.epoch_id
         root
         record.state_root);
  if deps.eic () <> Some prepared.expected_eic then
    failwith
      (Printf.sprintf
         "join post-apply EIC mismatch epoch = %Ld"
         record.epoch_id);
  deps.promote_finality ();
  Lwt.return_unit

let apply_records ?rules (deps : apply_deps) ~cursor records =
  let open Lwt.Syntax in
  Lwt_list.fold_left_s
    (fun (cursor, count) record ->
      let expected_validator_set_hash =
        match deps.expected_validator_set_hash record.epoch_id with
        | Ok hash -> hash
        | Error error -> failwith error
      in
      let prepared =
        prepare_record ?rules
          ~chain_id:deps.chain_id
          ~expected_validator_set_hash
          ~cursor
          record
      in
      let* () = apply_prepared deps prepared in
      Lwt.return (prepared.next_cursor, count + 1))
    (cursor, 0)
    records

let run_catchup (deps : run_deps) base =
  let open Lwt.Syntax in
  let base = normalize_base base in
  deps.log_start ~base;
  let max_failures = 3 in
  let unavailable ~phase ~error =
    Lwt.return (Source_unavailable { phase; error })
  in
  let rec retry ~phase ~records_verified ~failures error =
    if failures + 1 >= max_failures then
      unavailable ~phase ~error
    else
      let delay = retry_delay failures in
      deps.log_retry ~phase ~delay ~error;
      let* () = deps.sleep delay in
      loop ~records_verified ~failures:(failures + 1)
  and loop ~records_verified ~failures =
    let local_next = deps.local_next () in
    let* fetched_head = fetch (fun () -> deps.fetch_head base) in
    match fetched_head with
    | Error error ->
      retry ~phase:"head" ~records_verified ~failures error
    | Ok head_json ->
      begin
        match decode (fun () -> parse_head head_json) with
        | Error error ->
          retry ~phase:"head_decode" ~records_verified ~failures error
        | Ok head ->
          match sync_plan ~local_next ~local_root:(deps.local_root ()) head with
      | Local_ahead p ->
        Lwt.return
          (Leader_behind {
             local_head = p.local_head;
             leader_head = p.leader_head;
           })
      | Root_mismatch p ->
        unavailable
          ~phase:"head_root"
          ~error:
            (Printf.sprintf
               "local = %s source = %s epoch = %Ld"
               p.local_root
               p.leader_root
               p.epoch)
      | Ready p ->
        if records_verified > 0 then
          deps.write_ready
            ~base
            ~ready_epoch:p.ready_epoch
            ~state_root:p.state_root
            ~records_verified;
        Lwt.return
          (Synced {
             epoch = p.ready_epoch;
             root = p.state_root;
             count = records_verified;
           })
      | Fetch_range from_epoch ->
        let* fetched_range =
          fetch (fun () -> deps.fetch_range base ~from_epoch ~max_epochs:16)
        in
        begin
          match fetched_range with
          | Error error ->
            retry ~phase:"range" ~records_verified ~failures error
          | Ok range_json ->
            match decode (fun () -> parse_range ~from_epoch range_json) with
            | Error error ->
              retry ~phase:"range_decode" ~records_verified ~failures error
            | Ok Retry ->
              retry
                ~phase:"range_empty"
                ~records_verified
                ~failures
                "source returned no records"
            | Ok Missing ->
              retry
                ~phase:"range_missing"
                ~records_verified
                ~failures
                "source has no signed range"
            | Ok (Records records) ->
              let* applied_result =
                fetch (fun () ->
                  deps.apply_range ~cursor:(deps.cursor ~from_epoch) records)
              in
              begin
                match applied_result with
                | Error error ->
                  retry ~phase:"range_verify" ~records_verified ~failures error
                | Ok (_, applied) ->
                  deps.log_applied ~applied;
                  loop
                    ~records_verified:(records_verified + applied)
                    ~failures:0
              end
        end
      end
  in
  loop ~records_verified:0 ~failures:0

let node_apply_deps (deps : node_deps) =
  ({
    chain_id = deps.chain_id;
    expected_validator_set_hash = deps.expected_validator_set_hash;
    current_epoch = deps.current_epoch;
    put_proposer = deps.put_proposer;
    put_root = deps.put_root;
    stage_finality = deps.stage_finality;
    promote_finality = deps.promote_finality;
    apply = deps.apply;
    root = deps.local_root;
    eic = deps.local_eic;
  } : apply_deps)

let run_node_catchup ?rules ?(budget = 25.0) (deps : node_deps) base =
  let open Lwt.Syntax in
  let apply_deps = node_apply_deps deps in
  let request use =
    let* result = http_fetch ~timeout:20.0 ~budget deps.fetch_json (fun get ->
      let* json = use get in
      Lwt.return_some json) in
    match result with
    | Some json -> Lwt.return json
    | None -> Lwt.fail (Fetch_retry "HTTP request expired") in
  let run_deps = {
    fetch_head = (fun base -> request (fun get -> get (head_url base)));
    fetch_range = (fun base ~from_epoch ~max_epochs ->
      request (fun get -> fetch_range_json get base ~from_epoch ~max_epochs));
    local_next = (fun () -> Int64.of_int (deps.current_epoch ()));
    local_root = deps.local_root;
    cursor = deps.cursor;
    apply_range = (fun ~cursor records ->
      apply_records ?rules apply_deps ~cursor records);
    write_ready = deps.write_ready;
    sleep = deps.sleep;
    log_start = (fun ~base ->
      Octra_log.info "join"
        "RPC catchup start leader = %s local_next = %d"
        base
        (deps.current_epoch ()));
    log_applied = (fun ~applied ->
      Octra_log.info "join"
        "applied catchup records = %d next_epoch = %d"
        applied
        (deps.current_epoch ()));
    log_retry = (fun ~phase ~delay ~error ->
      Octra_log.warn "join"
        "RPC catchup retry phase = %s delay_sec = %.0f error = %s"
        phase
        delay
        error);
  } in
  let* outcome = run_catchup run_deps base in
  begin
    match outcome with
    | Synced _ ->
        Octra_log.info "join"
          "RPC catchup complete local_next = %d"
          (deps.current_epoch ())
    | Leader_behind p ->
        Octra_log.warn "join"
          "event = join_source_stale local_head = %Ld source_head = %Ld action = continue_unattested"
          p.local_head
          p.leader_head
    | Source_unavailable p ->
        Octra_log.warn "join"
          "event = join_source_unavailable phase = %s error = %s action = continue_unattested"
          p.phase
          p.error
  end;
  Lwt.return outcome

let ready_marker ~data_dir ~consensus_role ~leader_rpc ~chain_id ~validator
    ~validator_pubkey ~priv_b64 ~ready_epoch ~state_root ~records_verified
    ~generated_at =
  let priv_raw_full = Base64.decode_exn priv_b64 in
  let priv_raw =
    if String.length priv_raw_full >= 32 then String.sub priv_raw_full 0 32
    else priv_raw_full
  in
  let sign_payload =
    Printf.sprintf
      "octra:observer-ready:v1|%s|%s|%Ld|%s|%d"
      chain_id
      validator
      ready_epoch
      state_root
      records_verified
  in
  let signature =
    Octra_consensus.C_hash.sign_ed25519 ~priv_raw ~msg:sign_payload
    |> Base64.encode_exn
  in
  let path = Filename.concat data_dir "ready_to_vote.json" in
  {
    path;
    staged_path = path ^ ".staged";
    ready_epoch;
    state_root;
    records_verified;
    payload =
      Octra_bootstrap.State_sync.observer_ready_marker_json
        ~consensus_role
        ~leader_rpc
        ~chain_id
        ~validator
        ~validator_pubkey
        ~ready_epoch
        ~state_root
        ~records_verified
        ~sign_payload
        ~signature
        ~generated_at;
  }

let ready_marker_payload_text marker =
  Yojson.Safe.pretty_to_string marker.payload ^ "\n"

let write_ready_marker_with deps marker =
  deps.write_text ~path:marker.staged_path ~contents:(ready_marker_payload_text marker);
  deps.rename ~src:marker.staged_path ~dst:marker.path;
  deps.sync_dir ~path:marker.path;
  deps.log_written marker

let write_text_file ~path ~contents =
  let oc = open_out_bin path in
  Fun.protect
    ~finally:(fun () -> close_out_noerr oc)
    (fun () ->
      output_string oc contents;
      flush oc;
      Unix.fsync (Unix.descr_of_out_channel oc))

let sync_dir ~path =
  let fd = Unix.openfile (Filename.dirname path) [Unix.O_RDONLY] 0 in
  Fun.protect
    ~finally:(fun () -> Unix.close fd)
    (fun () -> Unix.fsync fd)

let log_ready_marker marker =
  Octra_log.info "join"
    "READY_TO_VOTE_MARKER written path = %s epoch = %Ld root = %s records = %d"
    marker.path
    marker.ready_epoch
    marker.state_root
    marker.records_verified

let write_ready_marker
    (config : ready_marker_config)
    ~base
    ~ready_epoch
    ~state_root
    ~records_verified =
  let marker =
    ready_marker
      ~data_dir:config.data_dir
      ~consensus_role:config.consensus_role
      ~leader_rpc:base
      ~chain_id:config.chain_id
      ~validator:config.validator
      ~validator_pubkey:config.validator_pubkey
      ~priv_b64:config.priv_b64
      ~ready_epoch
      ~state_root
      ~records_verified
      ~generated_at:(config.generated_at ())
  in
  write_ready_marker_with
    {
      write_text = write_text_file;
      rename = (fun ~src ~dst -> Unix.rename src dst);
      sync_dir;
      log_written = log_ready_marker;
    }
    marker

let node_deps_of_runtime ?rules (deps : node_runtime_deps) =
  let journal action =
    try
      begin match Sync_mark.read ~data_dir:deps.data_dir ~chain:deps.chain_id with
      | Sync_mark.Ready need when need.Sync_need.cause = Sync_need.Conflict ->
        failwith "finality conflict requires signed recovery"
      | Sync_mark.Invalid reason -> failwith reason
      | Sync_mark.Ready _ | Sync_mark.Missing -> ()
      end;
      action ()
    with exn -> raise (Journal_error exn)
  in
  let ready_marker_config = {
    data_dir = deps.data_dir;
    consensus_role = deps.consensus_role;
    chain_id = deps.chain_id;
    validator = deps.validator;
    validator_pubkey = deps.validator_pubkey;
    priv_b64 = deps.priv_b64;
    generated_at = deps.now;
  } in
  {
    chain_id = deps.chain_id;
    expected_validator_set_hash = deps.expected_validator_set_hash;
    fetch_json = deps.fetch_json;
    current_epoch = deps.current_epoch;
    local_root = (fun () -> local_root_from_head (deps.head ()));
    cursor = (fun ~from_epoch ->
      let head = deps.head () in
      match Octra_core.Opening_successor.range_base rules ~epoch:from_epoch ~head:(fun () -> head)
        ~physical:root_hex64 ~wire:Runtime_text.raw_to_hex (local_root_from_head head) with
      | Error reason -> failwith reason
      | Ok prev_root -> {epoch = from_epoch; prev_root; eic = base_eic_root_from_head head; txid = deps.next_txid ()});
    put_proposer = deps.put_proposer;
    put_root = (fun epoch root ->
      deps.put_root_raw epoch (Runtime_text.hex_to_raw32_lossy root));
    stage_finality = (fun prepared ->
      let finality = prepared.record.finality in
      journal (fun () ->
      Consensus_finality_journal.guard deps.data_dir finality.finalize (fun () ->
      let saved = Consensus_finality_journal.stage ?rules deps.data_dir
        ~chain_id:deps.chain_id ~validator_set:finality.validator_set
        ~bundle:Consensus_finality_journal.{
          tx_hashes = prepared.record.tx_hashes;
          txs = List.map (fun tx -> Octra_core.Transaction.Exact tx) prepared.txs;
          receipts_json = prepared.record.receipts_json;
        } finality.finalize in
      let prepared = { prepared with
        record = { prepared.record with
          finality = { finality with finalize = saved };
          commit_round = saved.commit_round };
        proposer_info = Consensus_epoch_apply_proposer.proposer_from_finalized saved;
      } in
      let entry = finality_entry ~chain_id:deps.chain_id prepared in
      Octra_consensus.Finality_log.check_write deps.data_dir entry;
      deps.write_entry entry;
      if Option.is_some (Octra_core.Rule_graph.first_parent rules ~epoch:saved.epoch_id) then
        deps.put_final ~epoch:prepared.epoch_int ~validator_set:finality.validator_set saved;
      prepared)));
    promote_finality = (fun () ->
      journal (fun () -> Consensus_finality_journal.promote ?rules deps.data_dir));
    apply = deps.apply;
    local_eic = (fun () -> local_eic_from_head (deps.head ()));
    write_ready = write_ready_marker ready_marker_config;
    sleep = deps.sleep;
    now = deps.now;
  }

let node_runtime_deps (deps : node_runtime_wiring) =
  {
    env = deps.env;
    expected_validator_set_hash = deps.expected_validator_set_hash;
    fetch_json = deps.fetch_json;
    current_epoch = deps.current_epoch;
    head = deps.head;
    next_txid = deps.next_txid;
    put_proposer = deps.finality.store_proposer;
    put_final = deps.finality.store_finalized_with_set;
    put_root_raw = (fun epoch root ->
      deps.finality.store_expected_root ~epoch ~root);
    write_entry = deps.write_entry;
    apply = deps.apply;
    sleep = deps.sleep;
    now = deps.now;
    data_dir = deps.data_dir;
    consensus_role = deps.consensus_role;
    chain_id = deps.chain_id;
    validator = deps.validator;
    validator_pubkey = deps.validator_pubkey;
    priv_b64 = deps.priv_b64;
  }

let run_configured_node_catchup ?rules (deps : node_runtime_deps) =
  let open Lwt.Syntax in
  let network = Startup_process_shell.network_config ~env:deps.env in
  let sources = configured_sources deps.env in
  let rec recover sources =
    match deps.head () with
    | None -> Lwt.fail_with "join recovery requires committed head"
    | Some head when deps.current_epoch () <> head.epoch_id + 1 ->
      Lwt.fail_with "join recovery head differs from runtime"
    | Some head ->
      Consensus_finality_journal.resume_join ?rules
        ~chain_id:deps.chain_id ~set_hash:deps.expected_validator_set_hash
        ~head:head.epoch_id
        ~root:(Runtime_text.hex_to_raw32_lossy head.state_root)
        ~txid:head.txid_hi deps.data_dir;
      fetch sources
  and fetch = function
    | [] when network.consensus_port <= 0
              && Consensus_finality_journal.pending deps.data_dir ->
      Lwt.fail_with "join sources did not complete pending finality"
    | [] ->
      Octra_log.warn "join"
        "event = join_sources_unavailable action = continue_unattested";
      Lwt.return_none
    | base :: rest ->
      let* outcome = run_node_catchup ?rules (node_deps_of_runtime ?rules deps) base in
      match outcome with
      | Synced _ when Consensus_finality_journal.pending deps.data_dir -> run rest
      | Synced _ as synced -> Lwt.return_some synced
      | Leader_behind _
      | Source_unavailable _ -> run rest
  and run sources =
    match Sync_mark.read ~data_dir:deps.data_dir ~chain:deps.chain_id with
    | Sync_mark.Invalid reason -> Lwt.fail_with reason
    | Sync_mark.Ready need ->
      Octra_log.warn "join"
        "event = join_deferred cause = %s action = recover"
        (Sync_need.label need.cause);
      Lwt.return_none
    | Sync_mark.Missing when Consensus_finality_journal.pending deps.data_dir ->
      if network.consensus_port <= 0 then recover sources
      else begin
        Octra_log.info "join"
          "event = join_deferred cause = pending_finality action = recover";
        Lwt.return_none
      end
    | Sync_mark.Missing ->
      fetch sources
  in
  match sources with
  | [] -> Lwt.return_none
  | sources -> run sources

let run_configured_node_wiring ?rules deps =
  run_configured_node_catchup ?rules (node_runtime_deps deps)