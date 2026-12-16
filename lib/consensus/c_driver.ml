(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Frame = Octra_net.P2p_frame
module VoteKeys = Set.Make (struct
  type t = string * C_types.vote_type
  let compare = Stdlib.compare
end)

type resource_committee_config = {
  activation_delay : int;
  committee_size : int;
  minimum_weight : int64;
  fraud_window : int64;
  future_window : int64;
  pubkey_of_node : string -> string option;
  source_seed_for_epoch : int64 -> Resource_attestation_flow.epoch_seed option;
  on_committee_selected : Resource_attestation_flow.committee_snapshot -> unit Lwt.t;
}

type scheduled_validator_set_config = {
  activate_epoch : int64;
  validator_set : C_types.validator_set;
  fingerprint : string;
  eviction : C_types.eviction option;
}

type proposal_plan = {
  header : C_types.epoch_header;
  tx_hashes : string list;
  parent_commit : C_types.parent_commit option;
}

type proposal_verdict =
  | Proposal_accept
  | Proposal_wait
  | Proposal_reject

type config = {
  chain_id : string;
  my_addr : string;
  sign_fn : string -> string;
  verify_fn : string -> string -> string -> bool;
  role_can_vote : unit -> bool;
  can_vote : unit -> bool;
  execute_fn : C_types.propose -> bool;
  verify_proposal : C_types.propose -> proposal_verdict Lwt.t;
  verify_parent_commit :
    epoch_id:int64 ->
    C_types.parent_commit option ->
    (unit, string) result;
  on_finalized :
    validator_set:C_types.validator_set ->
    C_types.finalize ->
    unit Lwt.t;
  make_proposal : int64 -> proposal_plan option Lwt.t;
  before_precommit_broadcast :
    epoch_id:int64 -> round:int -> proposal_id:string ->
    proposed_state_root:string -> txid_hi:int64 ->
    proposal_wire:string -> vote_wire:string -> bool Lwt.t;
  lookup_epoch_root : int64 -> string option;
  local_head_epoch : unit -> int64;
  lookup_bundle : string -> (string list * string list * string list) option;
  lookup_catchup_range :
    from_epoch:int64 -> max_epochs:int ->
    [ `Ok of C_codec.catchup_epoch_record list * int64 option
    | `NotFound
    | `Internal of string ];
  on_resource_attestation : Resource_attestation_flow.gossip -> unit Lwt.t;
  scheduled_validator_set_config : scheduled_validator_set_config option;
  load_scheduled_validator_set_config :
    unit -> scheduled_validator_set_config option Lwt.t;
  resource_committee_config : resource_committee_config option;
}

type epoch_root_response_record = {
  responder_addr : string;
  responder_head_epoch : int64;
  state_root : string option;
}

type epoch_root_wait =
  | Source_agreement
  | Consensus_quorum
  | Collection_window

type root_weights = {
  epoch_id : int64;
  stamp : string;
  weight : string -> Z.t option;
  agrees : count:int -> weight:Z.t -> bool;
  ahead : Z.t -> bool;
  required : configured:int -> int;
  attested : required:int -> count:int -> weight:Z.t -> bool;
}

module Root_addresses = Map.Make (String)

let epoch_root_consistent ~epoch_id (record : epoch_root_response_record) =
  match record.state_root with
  | None -> true
  | Some _ -> record.responder_head_epoch >= epoch_id

let epoch_root_records ~epoch_id records =
  List.fold_left (fun entries (record : epoch_root_response_record) ->
    Root_addresses.update record.responder_addr (function
      | None -> Some (Some record)
      | Some (Some prior) when prior = record -> Some (Some prior)
      | Some _ -> Some None) entries) Root_addresses.empty records
  |> Root_addresses.bindings
  |> List.filter_map snd
  |> List.filter (epoch_root_consistent ~epoch_id)

type bundle_response_record = {
  responder_addr : string;
  tx_hashes : string list;
  txs_json : string list;
  receipts_json : string list;
}

type bundle_query_slot = {
  epoch : int64;
  readers : int;
  replies : bundle_response_record list;
}

type catchup_range_response_record = {
  responder_addr : string;
  request_id : string;
  status : string;
  records : C_codec.catchup_epoch_record list;
  next_epoch : int64 option;
}

type catchup_query_window = {
  from_epoch : int64;
  max_epochs : int;
  replies : C_reply_window.t;
}

exception Catchup_reply_error of exn

let read_catchup_reply decode payload =
  try decode payload with
  | (Failure _ | Invalid_argument _) as error -> raise (Catchup_reply_error error)

type peer_state_record = {
  responder_addr : string;
  mutable head_epoch : int64;
  mutable checked_epoch : int64;
  mutable state_root : string option;
  mutable last_seen : float;
  mutable source : string;
}

type round_state = {
  epoch_id : int64;
  round : int;
  step : C_types.round_step;
}

type round_tally = {
  proposal_id : string;
  voters : int;
  weight : Z.t;
}

type round_votes = {
  prevotes : round_tally list;
  precommits : round_tally list;
  quorum : int;
  quorum_weight : Z.t;
}

type round_witness = {
  wire : string;
  seen_at : float;
}

type round_peer_record = {
  validator_addr : string;
  mutable epoch_id : int64;
  mutable round : int;
  mutable step : C_types.round_step;
  mutable last_seen : float;
}

type proposal_build = {
  gen : int;
  height : int64;
  round : int;
  step : C_types.round_step;
  started_at : int64;
}

type proposal_height_status =
  | Proposal_current
  | Proposal_past
  | Proposal_future

type proposal_frame_error =
  | Proposal_unknown_validator
  | Proposal_bad_signature
  | Proposal_envelope
  | Proposal_tx_list_hash
  | Proposal_parent_commit_hash

type proposal_fault_source =
  | Proposal_fault_unresolved
  | Proposal_fault_sender
  | Proposal_fault_signer

type vote_evidence_validation =
  | Evidence_valid
  | Evidence_unknown_validator
  | Evidence_invalid

type verified_proposal_route =
  | Publish_verified_proposal
  | Relay_verified_proposal of {
      source_peer : string;
      payload : string;
    }

type proposal_wait = {
  pid : string;
  proposal : C_types.propose;
  route : verified_proposal_route;
  attempt : int;
  retry_at : int64;
}

type proposal_job =
  | Check_proposal of proposal_build * C_types.propose * verified_proposal_route
  | Build_proposal of proposal_build

type proposal_reply =
  | Checked_proposal of proposal_verdict option
  | Built_proposal of proposal_plan option
  | Proposal_failed of string

type proposal_fetch = {
  height : int64;
  round : int;
  proposal_id : string;
  generation : int;
}

type proposal_fetch_decision =
  | Stop_proposal_fetch
  | Send_proposal_fetch

type round_sync_reply = {
  epoch_id : int64;
  round : int;
  step : C_types.round_step;
  sent_at : int64;
}

type round_fetch_reply = {
  sent_at : int64;
}

type past_round = {
  epoch_id : int64;
  target : int;
  sent_at : int64;
  tries : int;
}

type vote_fault = {
  epoch_id : int64;
  round : int;
  reason : string;
}

type pace_wait = {
  plan : C_pace.t;
  wait : unit Lwt.t;
}

type health_job = {
  task : unit Lwt.t;
  mutable closing : bool;
}

type opening_reply = Opening_signature of string | Opening_recorded of C_types.vote | Opening_failed of string | Opening_not_sent

type t = {
  mutable n_validators : int;
  policy : C_quorum_policy.t;
  time_for : epoch_id:int64 -> Epoch_time.rule;
  config : config;
  engine : C_engine.t;
  opening_signer : C_opening_pipe.t option;
  mutable opening_slot : (C_engine.vote_request, opening_reply) C_work_slot.t;
  mutable stake_vs : C_types.validator_set;
  mutable finalized_set : (int64 * C_types.validator_set) option;
  mutable set_epoch : int64 option;
  swarm : Octra_net.P2p_swarm.t;
  seen : C_seen.t;
  historical_replays : C_seen.t;
  mutable running : bool;
  mutable query_work : C_query_work.t;
  mutable query_cache : (int64 * int64 * int * bool * C_codec.catchup_epoch_record list * int64 option) list;
  mutable epoch_start_mono : int64;
  mutable progress_step_at : int64;
  mutable pace : pace_wait option;
  mutable epoch_root_queries : epoch_root_response_record C_root_query.t;
  bundle_responses : (string, bundle_query_slot) Hashtbl.t;
  catchup_responses : (string, catchup_range_response_record list) Hashtbl.t;
  peer_states : (string, peer_state_record) Hashtbl.t;
  round_peers : (string, round_peer_record) Hashtbl.t;
  resource_check : Resource_attestation_check.pool;
  vote_evidence : (string, C_evidence.vote_conflict) Hashtbl.t;
  activated_validator_set_fingerprints : (string, bool) Hashtbl.t;
  mutable plan_seen : bool;
  mutable plan_mark : (int64 * string) option;
  pending_votes : (string, C_types.vote) Hashtbl.t;
  future_votes : (string, C_types.vote) Hashtbl.t;
  vote_log : C_vote_log.t;
  mutable saved_value : (C_types.validator_set * C_value_log.record) option;
  mutable value_restore : C_types.propose option;
  mutable proof_search : C_proof_search.t option;
  mutable proof_wake : unit Lwt.t option;
  mutable health_task : health_job option;
  proof_clock : unit -> int64;
  mutable round_requests : C_round_request.t;
  mutable round_send : (int * unit Lwt.t) option;
  sync_log : C_sync_log.t;
  relief_log : C_relief_log.t;
  mutable relief_plan : scheduled_validator_set_config option;
  mutable relief_notice : string option;
  mutable vote_log_issue : string option;
  mutable vote_fault : vote_fault option;
  durable_votes : (string, C_types.vote) Hashtbl.t;
  pending_polc : (int64 * int, int) Hashtbl.t;
  mutable proof_lock : (int64 * int) option;
  mutable saved_polc : C_vote_log.polc_receipt option;
  mutable held_certificates : (int64 * (C_types.finalize * string)) list;
  parent_pending : unit -> bool;
  parent_pull_ready : unit -> bool;
  pending_proposals : (string, C_types.propose) Hashtbl.t;
  deferred_proposals : (string, C_types.propose) Hashtbl.t;
  round_sync_replies : (string, round_sync_reply) Hashtbl.t;
  round_fetch_replies : (string, round_fetch_reply) Hashtbl.t;
  mutable past_round : past_round option;
  round_pool : C_round_pool.t;
  finality_query_requests : (string, int64) Hashtbl.t;
  finality_proof_requests : (string, int64) Hashtbl.t;
  finality_proof_needed : bool ref;
  mutable check_finality_proof :
    C_types.validator_set -> C_types.finalize -> (unit, string) result;
  mutable finality_set : (int64 -> (C_types.validator_set, string) result) option;
  mutable on_finality_proof :
    C_types.validator_set -> C_types.finalize -> bool Lwt.t;
  mutable finality_query : C_finality_query.t;
  proposal_fetches : (string, unit) Hashtbl.t;
  catchup_query_windows : (string, catchup_query_window) Hashtbl.t;
  mutable proposal_build : proposal_build option;
  mutable proposal_retry : proposal_build option;
  mutable proposal_verify : proposal_build option;
  mutable proposal_wait : proposal_wait option;
  mutable past_wait : proposal_wait option;
  mutable round_spread_warned_at : float;
  proposal_work_gate : C_proposal_work_gate.t;
  mutable proposal_slot : (proposal_job, proposal_reply) C_work_slot.t;
  proposal_relay : (string option * Frame.frame) C_relay.t;
  mutable on_validator_set_activated :
    C_types.validator_set -> string -> unit Lwt.t;
  mutable on_validator_set_relief :
    C_types.validator_set -> string -> unit Lwt.t;
  mutable on_fold :
    next_epoch:int64 ->
    (C_types.vote * C_types.parent_commit) option ->
    unit;
  mutable collect_parent : int64 -> bool;
  mutable parent_votes : C_parent_votes.t option;
  saved_relay : Frame.frame C_relay.t;
  mutable output_actor : C_output_actor.t;
}

let raw_to_hex s =
  String.concat "" (List.init (String.length s)
    (fun i -> Printf.sprintf "%02x" (Char.code s.[i])))

let log_node addr fmt =
  Printf.ksprintf
    (fun msg ->
      Octra_log.info "consensus" "node = %s module = driver %s" addr msg)
    fmt

let trace_node addr fmt =
  Printf.ksprintf
    (fun msg ->
      Octra_log.trace "consensus" "node = %s module = driver %s" addr msg)
    fmt

let warn_node addr fmt =
  Printf.ksprintf
    (fun msg ->
      Octra_log.warn "consensus" "node = %s module = driver %s" addr msg)
    fmt

let error_node addr fmt =
  Printf.ksprintf
    (fun msg ->
      Octra_log.error "consensus" "node = %s module = driver %s" addr msg)
    fmt

let log fmt =
  Printf.ksprintf
    (fun msg -> Octra_log.info "consensus" "module = driver %s" msg)
    fmt

let catchup_record_complete (record : C_codec.catchup_epoch_record) =
  Option.is_some record.reward_source
  && Option.is_some record.finality

let catchup_records_complete = function
  | [] -> false
  | records -> List.for_all catchup_record_complete records

let normalize_legacy_range_response
    (response : C_codec.catchup_range_response) =
  match List.rev response.records with
  | [] -> None
  | last :: _ when catchup_records_complete response.records ->
    Some {
      response with
      status = "ok";
      error_code = None;
      next_epoch = Some (Int64.succ last.epoch_id);
    }
  | _ -> None

let response_source_matches
    validator_set
    ~peer_id
    ~responder_addr =
  match C_types.pubkey_of_addr validator_set responder_addr with
  | None -> false
  | Some public_key ->
    String.equal
      peer_id
      (Octra_net.P2p_handshake.node_id_of_pubkey public_key)

let catchup_response_key (rec_ : catchup_range_response_record) =
  if List.for_all catchup_record_complete rec_.records then
    let records_root = C_hash.catchup_records_root rec_.records in
    let next_epoch_s =
      match rec_.next_epoch with
      | Some e -> Int64.to_string e
      | None -> "-" in
    Some (rec_.status ^ "|" ^ next_epoch_s ^ "|" ^ records_root)
  else
    None

let voting_set ?policy ~chain_id ~epoch_id source =
  match C_types.checked_validator_set_for_epoch ?policy ~chain_id ~epoch_id source with
  | Ok set -> set
  | Error reason -> invalid_arg reason

let structural_set ?policy ~chain_id ~epoch_id source =
  C_types.structural_validator_set_for_epoch ?policy ~chain_id ~epoch_id source
  |> Result.map_error C_types.set_error_message

let trusted_voting_set ?policy ~chain_id ~epoch_id source =
  match structural_set ?policy ~chain_id ~epoch_id source with
  | Ok set -> set
  | Error reason -> invalid_arg reason

let same_set left right =
  String.equal (C_config.validator_set_hash left) (C_config.validator_set_hash right)

let check_eviction_set ?policy ~chain_id ~activate_epoch ~validator_set
    (eviction : C_types.eviction) =
  let policy = Option.value policy ~default:(C_quorum_policy.for_chain chain_id) in
  let ( let* ) = Result.bind in
  if eviction.epoch < 0L || eviction.epoch = Int64.max_int
     || activate_epoch <> Int64.succ eviction.epoch then
    Error "validator eviction must activate in the next epoch"
  else if not (C_quorum_policy.seatless policy eviction.epoch)
          || not (C_quorum_policy.seatless policy activate_epoch) then
    Error "validator eviction requires seatless consensus"
  else
    let* source = structural_set ~policy ~chain_id ~epoch_id:eviction.epoch eviction.source in
    let* expected, _ = C_types.evict_validator_set ~offenders:eviction.offenders source in
    let* actual = structural_set ~policy ~chain_id ~epoch_id:activate_epoch validator_set in
    if same_set expected actual then Ok actual
    else Error "validator eviction differs from exact removal"

let check_validator_plan ?policy ~chain_id ~head ~current_epoch ~current
    ~finalized (cfg : scheduled_validator_set_config) =
  match cfg.eviction with
  | None ->
    let policy = Option.value policy ~default:(C_quorum_policy.for_chain chain_id) in
    (match C_types.validate_validator_set_for_epoch ~policy ~chain_id
      ~epoch_id:cfg.activate_epoch cfg.validator_set with
     | Ok _ -> Ok ()
     | Error C_types.Seat_cap when not (C_quorum_policy.seatless policy current_epoch) -> Ok ()
     | Error C_types.Seat_cap when C_types.same_voting_set current cfg.validator_set ->
       structural_set ~policy ~chain_id ~epoch_id:current_epoch current
       |> Result.map (fun _ -> ())
     | Error error -> Error (C_types.set_error_message error))
  | Some eviction ->
    let ( let* ) = Result.bind in
    let* _ = check_eviction_set ?policy ~chain_id ~activate_epoch:cfg.activate_epoch
      ~validator_set:cfg.validator_set eviction in
    if eviction.epoch > head then Error "validator eviction source is not durable"
    else
      let matches (epoch, set) =
        epoch = eviction.epoch && C_types.same_voting_set set eviction.source in
      if matches (current_epoch, current)
         || Option.fold ~none:false ~some:matches finalized then Ok ()
      else Error "validator eviction source differs from trusted voting set"

let scheduled_choice ?policy ?current ~chain_id ~epoch_id cfg =
  match cfg.eviction with
  | None ->
    C_types.pending_set_for_epoch ?policy ~chain_id ~epoch_id ~active:current cfg.validator_set
  | Some _ ->
    C_types.structural_validator_set_for_epoch ?policy ~chain_id ~epoch_id cfg.validator_set
    |> Result.map (fun set -> C_types.Pending_set set)

let scheduled_voting_set ?policy ?current ~chain_id ~epoch_id cfg =
  match scheduled_choice ?policy ?current ~chain_id ~epoch_id cfg with
  | Ok (C_types.Active_set set | C_types.Pending_set set) -> set
  | Error error -> invalid_arg (C_types.set_error_message error)

let catchup_agreement_validator_set t ~epoch_id =
  trusted_voting_set
    ~policy:t.policy
    ~chain_id:t.config.chain_id
    ~epoch_id
    t.stake_vs

let catchup_agreement_weight t ~epoch_id =
  catchup_agreement_validator_set t ~epoch_id
  |> C_types.round_skip_weight

let catchup_agreement_reached t ~epoch_id ~count ~weight =
  C_measure.meets
    (C_types.space ~policy:t.policy ~chain_id:t.config.chain_id ~epoch_id
      (catchup_agreement_validator_set t ~epoch_id))
    C_measure.Source ~seats:count ~weight

let catchup_responder_weight t ~epoch_id responder_addr =
  catchup_agreement_validator_set t ~epoch_id
  |> fun validator_set ->
     match C_types.weight_of_addr validator_set responder_addr with
     | Some weight -> weight
     | None -> Z.zero

let catchup_agreement_epoch ~from_epoch records =
  match List.rev records with
  | last :: _ -> last.C_codec.epoch_id
  | [] -> from_epoch

let catchup_epoch_in_window window epoch =
  window.max_epochs > 0
  && Int64.compare epoch window.from_epoch >= 0
  && Int64.compare
       (Int64.sub epoch window.from_epoch)
       (Int64.of_int window.max_epochs)
     < 0

let catchup_response_in_window window records =
  window.max_epochs >= 0
  && List.length records <= window.max_epochs
  && List.for_all
       (fun (record : C_codec.catchup_epoch_record) ->
         catchup_epoch_in_window window record.epoch_id)
       records

let create_for_policy ?opening_height ?opening_signer ?time_for ?resolve ?set_epoch
    ?(parent_pending = fun () -> false) ?(parent_pull_ready = fun () -> false)
    policy ~config ~validator_set ~swarm ~start_height ~sync_log ~relief_log
    ~vote_log =
  if Option.is_some opening_signer && opening_height <> Some start_height then
    invalid_arg "opening signer does not match startup height";
  (match set_epoch with
   | Some epoch when epoch < 0L || epoch > start_height || Option.is_none resolve ->
     invalid_arg "validator set activation is not trusted at startup"
   | _ -> ());
  let finality_proof_needed = ref false in
  let can_vote () =
    config.can_vote () && not !finality_proof_needed
  in
  let stake_vs = validator_set in
  let validator_set =
    match resolve with
    | None -> voting_set ~policy ~chain_id:config.chain_id ~epoch_id:start_height stake_vs
    | Some resolve ->
      let expected = match resolve start_height with
        | Ok set -> set
        | Error reason -> invalid_arg reason in
      let expected = trusted_voting_set ~policy ~chain_id:config.chain_id
        ~epoch_id:start_height expected in
      let actual = trusted_voting_set ~policy ~chain_id:config.chain_id
        ~epoch_id:start_height stake_vs in
      let source_matches = Option.fold ~none:false ~some:(fun source -> same_set source actual)
        (C_types.source_set ~chain_id:config.chain_id ~epoch_id:start_height expected) in
      if same_set expected actual || source_matches then actual
      else invalid_arg "startup validator set differs from trusted state"
  in
  let engine = C_engine.create_for_policy ?opening_height policy
    ~chain_id:config.chain_id
    ~my_addr:config.my_addr
    ~validator_set
    ~start_height
    ~can_vote in
  if engine.opening_height = Some start_height then log_node config.my_addr
    "event = opening_vote_source epoch = %Ld source = signer" start_height;
  if Option.is_some opening_signer then log_node config.my_addr
    "event = opening_channel status = attached epoch = %Ld" start_height;
  let time_for = Option.value time_for ~default:(C_epoch_time_policy.rule_for_epoch ~chain_id:config.chain_id) in
  { n_validators = validator_set.C_types.n; policy; time_for; config; engine; stake_vs; swarm;
    opening_signer; opening_slot = C_work_slot.empty;
    finalized_set = None;
    set_epoch;
    seen = C_seen.create ~capacity:10_000; running = false;
    query_work = C_query_work.create (Mtime_clock.elapsed_ns ());
    query_cache = [];
    historical_replays = C_seen.create ~capacity:4_096;
    epoch_start_mono = Mtime_clock.elapsed_ns ();
    progress_step_at = Mtime_clock.elapsed_ns ();
    pace = None;
    epoch_root_queries = C_root_query.empty;
    bundle_responses = Hashtbl.create 16;
    catchup_responses = Hashtbl.create 8;
    peer_states = Hashtbl.create 16;
    round_peers = Hashtbl.create 32;
    resource_check = Resource_attestation_check.create_pool ();
    vote_evidence = Hashtbl.create 16;
    activated_validator_set_fingerprints = Hashtbl.create 8;
    plan_seen = false;
    plan_mark = None;
    pending_votes = Hashtbl.create 16;
    future_votes = Hashtbl.create 32;
    vote_log;
    sync_log;
    relief_log;
    relief_plan = None;
    relief_notice = None;
    vote_log_issue = None;
    vote_fault = None;
    durable_votes = Hashtbl.create 16;
    pending_polc = Hashtbl.create 8;
    proof_lock = None;
    saved_polc = None;
    saved_value = None;
    value_restore = None;
    proof_search = None;
    proof_wake = None;
    health_task = None;
    proof_clock = Mtime_clock.elapsed_ns;
    round_requests = C_round_request.create { height = start_height; generation = engine.generation };
    round_send = None;
    held_certificates = [];
    parent_pending;
    parent_pull_ready;
    pending_proposals = Hashtbl.create 8;
    deferred_proposals = Hashtbl.create 16;
    round_sync_replies = Hashtbl.create 16;
    round_fetch_replies = Hashtbl.create 16;
    past_round = None;
    round_pool = C_round_pool.create ();
    finality_query_requests = Hashtbl.create 4;
    finality_proof_requests = Hashtbl.create 4;
    finality_proof_needed;
    finality_set = None;
    check_finality_proof =
      (fun _ _ -> Error "finality proof check unavailable");
    on_finality_proof = (fun _ _ -> Lwt.return_false);
    finality_query = C_finality_query.idle;
    proposal_fetches = Hashtbl.create 4;
    catchup_query_windows = Hashtbl.create 8;
    proposal_build = None;
    proposal_retry = None;
    proposal_verify = None;
    proposal_wait = None;
    past_wait = None;
    round_spread_warned_at = 0.0;
    proposal_work_gate = C_proposal_work_gate.create ();
    proposal_slot = C_work_slot.empty;
    proposal_relay = C_relay.create
      ~now:(fun () -> Int64.to_float (Mtime_clock.elapsed_ns ()) /. 1e9)
      ~wait:Lwt_unix.sleep
      ~warn:(fun reason ->
        log_node config.my_addr "event = proposal_relay reason = %s" reason)
      ~send:(fun (except, frame) ->
        match except with
        | None -> Octra_net.P2p_swarm.broadcast swarm frame
        | Some except -> Octra_net.P2p_swarm.broadcast_except swarm ~except frame);
    on_validator_set_activated =
      (fun _ _ -> Lwt.return_unit);
    on_validator_set_relief =
      (fun _ _ -> Lwt.return_unit);
    on_fold = (fun ~next_epoch:_ _ -> ());
    collect_parent = (fun _ -> false);
    parent_votes = None;
    saved_relay = C_relay.create
      ~now:(fun () -> Int64.to_float (Mtime_clock.elapsed_ns ()) /. 1e9) ~wait:Lwt_unix.sleep
      ~warn:(fun why -> warn_node config.my_addr "event = saved_vote_relay reason = %s" why)
      ~send:(Octra_net.P2p_swarm.broadcast ~required:true swarm);
    output_actor = C_output_actor.idle }

let create ~config ~validator_set ~swarm ~start_height ~sync_log ~relief_log ~vote_log =
  create_for_policy (C_quorum_policy.for_chain config.chain_id)
    ~config ~validator_set ~swarm ~start_height ~sync_log ~relief_log ~vote_log

let create_trusted ~set_epoch ~resolve ~config ~validator_set ~swarm ~start_height ~sync_log
    ~relief_log ~vote_log =
  create_for_policy ~resolve ?set_epoch (C_quorum_policy.for_chain config.chain_id)
    ~config ~validator_set ~swarm ~start_height ~sync_log ~relief_log ~vote_log

let set_validator_set_activation_handler t handler =
  t.on_validator_set_activated <- handler

let set_validator_set_relief_handler t handler =
  t.on_validator_set_relief <- handler

let set_fold_handler ?(collect = fun _ -> false) t handler =
  t.collect_parent <- collect;
  t.on_fold <- handler

let proposal_parent t ~epoch_id parent =
  match t.parent_votes with
  | None -> Ok parent
  | Some votes -> C_parent_votes.choose votes parent ~check:(fun value ->
      t.config.verify_parent_commit ~epoch_id (Some value))

let set_finality_proof_handler ?resolve t ~needed ~check handler =
  t.finality_proof_needed := needed;
  t.finality_set <- resolve;
  t.check_finality_proof <- check;
  t.on_finality_proof <- handler

let grace_ms name ~default ~limit =
  match Sys.getenv_opt name with
  | None -> default
  | Some raw ->
    try
      let value = int_of_string raw in
      if value < 0 || value > limit then default else value
    with _ -> default

let proposal_build_grace_ms () =
  grace_ms "OCTRA_BFT_PROPOSAL_BUILD_GRACE_MS"
    ~default:180_000
    ~limit:300_000

let proposal_retry_ms = 500

let proposal_verify_grace_ms () =
  grace_ms "OCTRA_BFT_PROPOSAL_VERIFY_GRACE_MS"
    ~default:180_000
    ~limit:300_000

let within_grace started_at grace_ms =
  let elapsed = Int64.sub (Mtime_clock.elapsed_ns ()) started_at in
  let limit = Int64.mul (Int64.of_int grace_ms) 1_000_000L in
  Int64.compare elapsed 0L >= 0 && Int64.compare elapsed limit < 0

let capped_timeout value =
  match classify_float value with
  | FP_nan | FP_infinite -> 0.
  | FP_normal | FP_subnormal | FP_zero -> min 300. (max 0. value)

let deadline_after ?(now = Mtime_clock.elapsed_ns) seconds =
  let ns = Int64.of_float (capped_timeout seconds *. 1e9) in
  Int64.add (now ()) ns

let deadline_reached ?(now = Mtime_clock.elapsed_ns) deadline =
  Int64.compare (now ()) deadline >= 0

let same_proposal_build (b : proposal_build) ~gen ~height ~round ~step =
  b.gen = gen
  && b.height = height
  && b.round = round
  && b.step = step

let window_key (b : proposal_build) =
  C_proposal_work_gate.{gen = b.gen; height = b.height; round = b.round}

let local_validator t =
  C_types.is_validator t.engine.vs t.config.my_addr

let query_validator t conn =
  List.exists (fun (member : C_types.validator_info) ->
    String.equal conn.Octra_net.P2p_conn.peer_id
      (Octra_net.P2p_handshake.node_id_of_pubkey member.pubkey)) t.engine.vs.validators

let serve_query t conn ~validator ~request action =
  let open Lwt.Syntax in
  let* available = Octra_net.P2p_conn.await_service ~during_credit:true conn in
  if not available then Lwt.return_unit else
  let now = Mtime_clock.elapsed_ns () in
  let peer = conn.Octra_net.P2p_conn.peer_id in
  let network = C_query_work.network (Lwt_unix.getpeername conn.fd) in
  let cost = match request with
    | `Bundle -> 4
    | `Range count -> C_query_work.page_cost t.query_work ~now ~peer ~network ~validator
      (min count C_catchup.range_epochs) in
  let next, permit = C_query_work.step t.query_work
    (C_query_work.Start {now; peer; network; validator; cost}) in
  t.query_work <- next;
  match permit with
  | None -> Lwt.return_unit
  | Some id ->
    Lwt.finalize (fun () -> action id cost) (fun () ->
      t.query_work <- fst (C_query_work.step t.query_work (C_query_work.Finish id));
      Lwt.return_unit)

let send_query ?wait conn frame =
  Octra_net.P2p_conn.send_service ?wait conn frame

let write_query t conn id cost frame =
  let next, ready = C_query_work.step t.query_work (C_query_work.Prepared {
    id; bytes = String.length frame.Frame.payload; cost}) in
  t.query_work <- next;
  match ready with None -> Lwt.return_unit | Some _ -> send_query conn frame

let vote_floor_bootstrap = "vote log bootstrap required"

let vote_allowed t =
  t.vote_log_issue = None
  && t.config.can_vote ()
  && not !(t.finality_proof_needed)

let vote_log_bootstrap_pending t =
  t.vote_log_issue = Some vote_floor_bootstrap

let clear_finality_proof_requests t =
  Hashtbl.iter
    (fun request_id _ ->
      Hashtbl.remove t.catchup_query_windows request_id)
    t.finality_proof_requests;
  Hashtbl.clear t.finality_proof_requests

let finality_request_epoch t request_id =
  match Hashtbl.find_opt t.finality_query_requests request_id with
  | Some epoch -> Some epoch
  | None -> Hashtbl.find_opt t.finality_proof_requests request_id

let repeatable_query_frame (frame : Frame.frame) =
  (frame.msg_type = Frame.msg_cons_round_sync
   &&
   try (C_codec.decode_round_sync frame.payload).request
   with _ -> false)
  || frame.msg_type = Frame.msg_cons_round_fetch
  || frame.msg_type = Frame.msg_query_epoch_root
  || frame.msg_type = Frame.msg_epoch_root_response
  || frame.msg_type = Frame.msg_query_bundle
  || frame.msg_type = Frame.msg_bundle_response
  || frame.msg_type = Frame.msg_query_catchup_range
  || frame.msg_type = Frame.msg_catchup_range_response
  || frame.msg_type = Frame.msg_query_catchup_range_full
  || frame.msg_type = Frame.msg_catchup_range_response_full

let engine_output_frame msg_type =
  msg_type = Frame.msg_cons_propose
  || msg_type = Frame.msg_cons_vote
  || msg_type = Frame.msg_cons_finalize
  || msg_type = Frame.msg_cons_round_sync

let frame_allowed ~running msg_type =
  running || not (engine_output_frame msg_type)

let clear_proposal_build t ~gen ~height ~round ~step =
  match t.proposal_build with
  | Some b when same_proposal_build b ~gen ~height ~round ~step ->
      t.proposal_build <- None
  | _ -> ()

let proposal_build_active t ~generation ~round ~step =
  match t.proposal_build with
  | Some b ->
      b.gen = generation
      && b.height = t.engine.state.height
      && b.round = round
      && b.step = step
  | None -> false

let proposal_build_grace_left t ~generation ~round ~step =
  match t.proposal_build with
  | Some b when
      b.gen = generation
      && b.height = t.engine.state.height
      && b.round = round
      && b.step = step ->
      within_grace b.started_at (proposal_build_grace_ms ())
  | _ -> false

let proposal_retry_pending t ~gen ~height ~round ~step =
  match t.proposal_retry with
  | Some retry
    when same_proposal_build retry ~gen ~height ~round ~step ->
      within_grace retry.started_at proposal_retry_ms
  | _ -> false

let mark_proposal_verify t ~gen ~height ~round ~step =
  t.proposal_verify <- Some {
    gen;
    height;
    round;
    step;
    started_at = Mtime_clock.elapsed_ns ();
  }

let clear_proposal_verify t ~gen ~height ~round ~step =
  match t.proposal_verify with
  | Some b when same_proposal_build b ~gen ~height ~round ~step ->
      t.proposal_verify <- None
  | _ -> ()

let proposal_verify_grace_left t ~generation ~round ~step =
  match t.proposal_verify with
  | Some b when
      b.gen = generation
      && b.height = t.engine.state.height
      && b.round = round
      && b.step = step ->
      within_grace b.started_at (proposal_verify_grace_ms ())
  | _ -> false

let proposal_work_current t work =
  same_proposal_build work
    ~gen:t.engine.generation
    ~height:t.engine.state.height
    ~round:t.engine.state.round
    ~step:t.engine.state.step

let proposal_work_active t =
  let active grace = function
    | Some work ->
      proposal_work_current t work
      && within_grace work.started_at grace
    | None -> false
  in
  active (proposal_build_grace_ms ()) t.proposal_build
  || active (proposal_verify_grace_ms ()) t.proposal_verify

let vote_step_label = function
  | C_types.Prevote -> "PREVOTE"
  | C_types.Precommit -> "PRECOMMIT"

let round_step_label = function
  | C_types.ProposeStep -> "propose"
  | C_types.PrevoteStep -> "prevote"
  | C_types.PrecommitStep -> "precommit"

let proposal_height_status ~current ~proposal =
  match Int64.compare proposal current with
  | 0 -> Proposal_current
  | n when n < 0 -> Proposal_past
  | _ -> Proposal_future

let proposal_local_status ~engine_head ~local_head ~proposal =
  if Int64.compare proposal local_head <= 0 then Proposal_past
  else proposal_height_status ~current:engine_head ~proposal

let vote_relay_relevant ~current_height ~current_round (vote : C_types.vote) =
  vote.epoch_id = current_height
  && vote.round >= current_round
  && vote.round <= current_round + C_engine.max_round_ahead

let next_height_relay_relevant ~current_height ~epoch_id ~round =
  current_height <> Int64.max_int
  && epoch_id = Int64.succ current_height
  && round >= 0
  && round <= C_engine.max_round_ahead

let future_vote_relay_relevant ~current_height (vote : C_types.vote) =
  next_height_relay_relevant
    ~current_height
    ~epoch_id:vote.epoch_id
    ~round:vote.round

let round_sync_relay_relevant
    ~current_height
    ~current_round
    (sync : C_codec.round_sync) =
  not sync.request
  && sync.epoch_id = current_height
  && sync.round >= current_round
  && sync.round <= current_round + C_engine.max_round_ahead

let round_sync_allowed ~current_round (sync : C_codec.round_sync) =
  sync.round >= 0
  && sync.round <= current_round + C_engine.max_sync_ahead

let proposal_frame_error_label = function
  | Proposal_unknown_validator -> "unknown_validator"
  | Proposal_bad_signature -> "bad_signature"
  | Proposal_envelope -> "envelope"
  | Proposal_tx_list_hash -> "tx_list_hash"
  | Proposal_parent_commit_hash -> "parent_commit_hash"

let proposal_frame_peer_reason = function
  | Proposal_unknown_validator -> "unknown_validator_propose"
  | Proposal_bad_signature -> "bad_signature_propose"
  | Proposal_envelope -> "invalid_frame_propose_envelope"
  | Proposal_tx_list_hash -> "invalid_frame_propose_tx_list_hash"
  | Proposal_parent_commit_hash -> "invalid_frame_propose_parent_commit"

let proposal_fault_source = function
  | Proposal_unknown_validator -> Proposal_fault_unresolved
  | Proposal_bad_signature
  | Proposal_tx_list_hash
  | Proposal_parent_commit_hash -> Proposal_fault_sender
  | Proposal_envelope -> Proposal_fault_signer

let proposal_tx_list_matches_header (proposal : C_types.propose) =
  C_engine.tx_list_hash_for_header proposal.tx_hashes
  = proposal.header.tx_list_hash

let validate_proposal_frame ~chain_id ~validator_set (p : C_types.propose) =
  match C_types.pubkey_of_addr validator_set p.proposer with
  | None -> Error Proposal_unknown_validator
  | Some pubkey when not (C_hash.verify_propose ~pubkey_raw:pubkey p) ->
    Error Proposal_bad_signature
  | Some _
    when not
      (C_types.proposal_is_well_formed
         ~chain_id
         ~validator_set
         p) ->
    Error Proposal_envelope
  | Some _ when not (proposal_tx_list_matches_header p) ->
    Error Proposal_tx_list_hash
  | Some _
    when C_hash.parent_commit_hash_opt p.parent_commit
         <> p.header.parent_commit_hash ->
    Error Proposal_parent_commit_hash
  | Some _ -> Ok ()

let proposal_verify_relevant ~current_round ~current_step ~proposal_round =
  proposal_round >= current_round
  && proposal_round - current_round <= C_engine.max_round_ahead
  && (proposal_round > current_round
      || current_step = C_types.ProposeStep)

let proposal_verify_current t (p : C_types.propose) =
  p.epoch_id = t.engine.state.height
  && (proposal_verify_relevant
        ~current_round:t.engine.state.round
        ~current_step:t.engine.state.step
        ~proposal_round:p.round
      || C_engine.past_proposal_needed t.engine p
      || (C_quorum_policy.round_wait t.policy t.engine.state.height
          && p.round = t.engine.state.round
          && let pid = C_hash.proposal_id p.header in
             Option.is_none (C_engine.find_proposal_message t.engine ~proposal_id:pid ~round:p.round)
             && (C_engine.polc_matches t.engine ~round:p.round ~proposal_id:pid
                 || List.exists (fun votes ->
                      match C_engine.quorum_result ~policy:t.policy votes
                        ~chain_id:t.config.chain_id ~epoch_id:t.engine.state.height
                        ~validator_set:t.engine.vs with
                      | `QuorumOf known -> known = pid
                      | _ -> false) [t.engine.prevotes; t.engine.precommits]
                 || List.exists (fun votes ->
                      match Hashtbl.find_opt votes.C_engine.votes t.config.my_addr with
                      | Some vote -> vote.C_types.proposal_id = pid
                      | None -> false) [t.engine.prevotes; t.engine.precommits])))

let vote_key (v : C_types.vote) =
  Printf.sprintf "%s|%Ld|%d|%s|%s"
    (vote_step_label v.vote_type)
    v.epoch_id
    v.round
    v.validator
    (raw_to_hex v.proposal_id)

let future_vote_key (v : C_types.vote) =
  Printf.sprintf "%s|%Ld|%d|%s"
    (vote_step_label v.vote_type)
    v.epoch_id
    v.round
    v.validator

type future_vote_result =
  | Future_vote_not_applicable
  | Future_vote_deferred
  | Future_vote_same
  | Future_vote_conflict of C_types.vote

let pending_vote_count t = Hashtbl.length t.pending_votes

let queue_vote t (v : C_types.vote) =
  Hashtbl.replace t.pending_votes (vote_key v) v

let defer_future_vote t (v : C_types.vote) =
  let height = t.engine.state.height in
  if height = Int64.max_int
     || v.epoch_id <> Int64.succ height
     || v.round < 0
     || v.round > C_engine.max_round_ahead
  then
    Future_vote_not_applicable
  else
    let key = future_vote_key v in
    match Hashtbl.find_opt t.future_votes key with
    | Some prior when prior.proposal_id = v.proposal_id ->
      Future_vote_same
    | Some prior ->
      Future_vote_conflict prior
    | None ->
      Hashtbl.add t.future_votes key v;
      Future_vote_deferred

let certificate_votes t validator_set final =
  let verify_vote (vote : C_types.vote) =
    Option.fold ~none:false ~some:(fun pubkey_raw -> C_hash.verify_vote ~pubkey_raw vote)
      (C_types.pubkey_of_addr validator_set vote.validator) in
  C_qc.validate_finalize ~policy:t.policy ~chain_id:t.config.chain_id ~validator_set ~verify_vote final

let current_certificate t (final : C_types.finalize) =
  match t.config.verify_parent_commit ~epoch_id:final.epoch_id final.parent_commit with
  | Error reason -> Error (`Parent reason)
  | Ok () ->
    match certificate_votes t t.engine.vs final with
    | C_qc.Invalid reason -> Error (`Votes reason)
    | C_qc.Valid -> Ok ()

let vote_still_relevant t (v : C_types.vote) =
  Int64.compare v.epoch_id t.engine.state.height = 0
  && Int64.compare v.epoch_id t.engine.finalized_height > 0

let finalized_vote ~height ~address pending (vote : C_types.vote) =
  match pending with
  | None -> false
  | Some (value : C_types.finalize) ->
    vote.validator = address
    && vote.vote_type = C_types.Precommit
    && not (Octra_net.Hash_domain.is_nil vote.proposal_id)
    && vote.epoch_id = height
    && vote.epoch_id = value.epoch_id
    && vote.chain_id = value.chain_id
    && vote.round = value.commit_round
    && vote.proposal_id = value.proposal_id

let hold_vote_fault t (v : C_types.vote) reason =
  if v.epoch_id = t.engine.state.height && v.round >= t.engine.state.round
     && not (Option.fold ~none:false ~some:(fun fault ->
       fault.epoch_id = v.epoch_id && fault.round > v.round) t.vote_fault) then
    t.vote_fault <- Some { epoch_id = v.epoch_id; round = v.round; reason };
  error_node t.config.my_addr
    "event = refuse_precommit_broadcast reason = %s epoch = %Ld round = %d"
    reason
    v.epoch_id
    v.round

let clear_vote_fault t (v : C_types.vote) =
  match t.vote_fault with
  | Some fault when fault.epoch_id = v.epoch_id && fault.round = v.round ->
    t.vote_fault <- None
  | _ -> ()

let proposal_binds_vote (v : C_types.vote) (p : C_types.propose) =
  String.equal p.chain_id v.chain_id
  && Int64.equal p.epoch_id v.epoch_id
  && p.round = v.round
  && String.equal p.header.chain_id p.chain_id
  && Int64.equal p.header.epoch_id p.epoch_id
  && String.equal (C_hash.proposal_id p.header) v.proposal_id

let stores_polc t =
  C_quorum_policy.select t.policy t.engine.state.height = C_quorum_policy.Stake

let load_polc_votes t members =
  if not (stores_polc t) then Ok [] else
  C_vote_log.polc_load ~policy:t.policy t.vote_log ~chain_id:t.config.chain_id
    ~epoch_id:t.engine.state.height ~validator_set:members

let keep_polc_votes t round ~required =
  if not (stores_polc t) then Ok () else
  if not required && (not (t.config.role_can_vote ()) || not (local_validator t))
    then Ok () else
  if not required && round <> t.engine.state.locked_round && round <> t.engine.state.valid_round
    then Ok () else
  let saved = match t.saved_polc, Hashtbl.find_opt t.engine.polc_by_round round with
    | Some receipt, Some proposal_id -> C_vote_log.polc_saved receipt ~policy:t.policy
      ~chain_id:t.config.chain_id ~epoch_id:t.engine.state.height
      ~validator_set:t.engine.vs ~round ~proposal_id
    | _ -> false in
  if saved then Ok () else
  let votes = C_engine.polc_votes_for_round t.engine round in
  if not required && not (C_vote_log.polc_ready ~policy:t.policy
    ~chain_id:t.config.chain_id ~epoch_id:t.engine.state.height
    ~validator_set:t.engine.vs votes) then Ok () else
  let locked_round = match t.proof_lock with
    | Some (height, round) when height = t.engine.state.height -> round
    | _ -> -1 in
  let keep_rounds = Hashtbl.fold (fun (epoch, round) _ rounds ->
    if epoch = t.engine.state.height then round :: rounds else rounds) t.pending_polc [] in
  t.saved_polc <- None;
  match C_vote_log.polc_save ~policy:t.policy t.vote_log ~chain_id:t.config.chain_id
    ~epoch_id:t.engine.state.height ~validator_set:t.engine.vs
    ~locked_round ~keep_rounds votes with
  | Error _ as error -> error
  | Ok receipt -> t.saved_polc <- Some receipt; Ok ()

let keep_polc t round ~required =
  Result.bind (keep_polc_votes t round ~required) (fun () ->
    if not (stores_polc t) || not (t.config.role_can_vote ()) || not (local_validator t) then Ok ()
    else match Hashtbl.find_opt t.engine.polc_by_round round with
    | None -> Ok ()
    | Some pid -> match C_engine.find_proposal_message t.engine ~proposal_id:pid ~round with
      | None -> Ok ()
      | Some proposal when Option.fold ~none:false ~some:(fun (members, record) ->
          members = t.engine.vs && record.C_value_log.proposal = proposal) t.saved_value -> Ok ()
      | Some _ when round <> t.engine.state.valid_round -> Ok ()
      | Some proposal ->
        let votes = C_engine.polc_votes_for_round t.engine round in
        if not (C_vote_log.polc_ready ~policy:t.policy ~chain_id:t.config.chain_id
          ~epoch_id:t.engine.state.height ~validator_set:t.engine.vs votes) then Ok () else
        let record = C_value_log.{proposal; votes} in
        (match C_value_log.save t.vote_log ~policy:t.policy ~chain_id:t.config.chain_id
            ~epoch_id:t.engine.state.height ~validator_set:t.engine.vs record with
         | Ok () -> t.saved_value <- Some (t.engine.vs, record); Ok ()
         | Error reason ->
           warn_node t.config.my_addr "event = proposal_record_failed reason = write_failed detail = %s" reason;
           Ok ()))

let persist_precommit ?proposal t (v : C_types.vote) =
  let generation = t.engine.generation in
  let current () = generation = t.engine.generation
    && v.epoch_id = t.engine.state.height in
  let nil_hash = String.make 32 '\x00' in
  if not (current ()) then Lwt.return_false
  else if v.vote_type = C_types.Precommit && v.proposal_id <> nil_hash then
    let key = vote_key v in
    if Hashtbl.mem t.durable_votes key then begin
      clear_vote_fault t v;
      Lwt.return_true
    end
    else
      let proposal =
        match proposal with
        | Some _ as value -> value
        | None ->
          C_engine.find_proposal_message
            t.engine
            ~proposal_id:v.proposal_id
            ~round:v.round
      in
      match proposal with
      | Some proposal when proposal_binds_vote v proposal ->
        let position = v.epoch_id, v.round in
        let count () = Option.value ~default:0 (Hashtbl.find_opt t.pending_polc position) in
        Hashtbl.replace t.pending_polc position (count () + 1);
        Lwt.finalize (fun () -> match keep_polc t v.round ~required:true with
        | Error reason -> hold_vote_fault t v reason; Lwt.return_false
        | Ok () ->
        let open Lwt.Syntax in
        let* durable =
          t.config.before_precommit_broadcast
            ~epoch_id:v.epoch_id ~round:v.round
            ~proposal_id:v.proposal_id
            ~proposed_state_root:proposal.header.proposed_state_root
            ~txid_hi:proposal.header.txid_hi
            ~proposal_wire:(C_codec.encode_propose proposal)
            ~vote_wire:(C_codec.encode_vote v)
        in
        if not (current ()) then Lwt.return_false else begin
          let durable = durable || Hashtbl.mem t.durable_votes key in
          if durable then begin
            Hashtbl.replace t.durable_votes key v;
            let round = match t.proof_lock with
              | Some (epoch, round) when epoch = v.epoch_id -> max round v.round
              | _ -> v.round in
            t.proof_lock <- Some (v.epoch_id, round);
            clear_vote_fault t v
          end else
            hold_vote_fault t v "precommit_not_durable";
          Lwt.return durable
        end)
          (fun () ->
            let remaining = count () - 1 in
            if remaining = 0 then Hashtbl.remove t.pending_polc position
            else Hashtbl.replace t.pending_polc position remaining;
            Lwt.return_unit)
      | Some _ ->
        hold_vote_fault t v "precommit_proposal_mismatch";
        Lwt.return_false
      | None ->
        hold_vote_fault t v "precommit_proposal_missing";
        Lwt.return_false
  else
    Lwt.return_true

let hold_vote_log t reason =
  t.vote_log_issue <- Some reason;
  error_node t.config.my_addr
    "event = refuse_local_vote reason = vote_log_error detail = %s"
    reason

let vote_floor_wait = "vote log floor is not behind current height"

let vote_log_reason reason =
  if String.equal reason "local vote conflicts with stored vote" then
    "vote_log_conflict"
  else if String.equal reason "vote log reached round limit" then
    "vote_log_limit"
  else if String.equal reason vote_floor_bootstrap then
    "vote_log_bootstrap"
  else if String.equal reason vote_floor_wait then
    "vote_floor_wait"
  else if String.starts_with ~prefix:"vote log record" reason
       || String.starts_with ~prefix:"vote log wire" reason
       || String.starts_with ~prefix:"vote log epoch" reason
       || String.starts_with ~prefix:"vote log path" reason
       || String.starts_with ~prefix:"vote log floor" reason then
    "vote_log_corrupt"
  else
    "vote_log_storage"

let vote_state t =
  match t.vote_log_issue with
  | Some reason -> false, Some (vote_log_reason reason)
  | None ->
    (match t.vote_fault with
     | Some fault
       when Int64.equal fault.epoch_id t.engine.state.height
            && fault.round >= t.engine.state.round ->
       false, Some fault.reason
     | _ when not (t.config.role_can_vote ()) -> false, Some "role"
     | _ when !(t.finality_proof_needed) -> false, Some "finality_proof"
     | _ when not (vote_allowed t) -> false, Some "not_ready"
     | _ when not (local_validator t) -> false, Some "not_member"
     | _ -> true, None)

let resume_local_vote t =
  let collect = stores_polc t && C_quorum_policy.round_wait t.policy t.engine.state.height
    && local_validator t && t.config.role_can_vote () && t.vote_log_issue = None
    && not !(t.finality_proof_needed) in
  match
    C_vote_log.read_resume ~collect t.vote_log
      ~chain_id:t.config.chain_id
      ~validator:t.config.my_addr
      ~epoch_id:t.engine.state.height
  with
  | Ok (None, _) -> ()
  | Ok (Some round, _) when round < C_codec.max_round
      && not (C_quorum_policy.round_wait t.policy t.engine.state.height) ->
    let target = round + 1 in
    if target > t.engine.state.round then begin
      C_engine.realign_round t.engine target;
      log_node t.config.my_addr
        "event = resume_local_vote epoch = %Ld prior_round = %d next_round = %d"
        t.engine.state.height round target
    end
  | Ok (Some round, saved) when round < C_codec.max_round ->
    (match C_vote_log.round_votes t.vote_log ~chain_id:t.config.chain_id
      ~validator:t.config.my_addr ~epoch_id:t.engine.state.height ~round with
     | Error reason -> hold_vote_log t reason
     | Ok votes ->
       let target = if votes = [] then round + 1 else round in
       if target > t.engine.state.round then C_engine.realign_round t.engine target;
       let restored = if target = round && target = t.engine.state.round then
           C_engine.restore_local_votes t.engine votes
         else Ok () in
       match restored with
       | Error reason -> hold_vote_log t reason
       | Ok () ->
         let state = t.engine.state in
         let eligible (v : C_types.vote) = v.round >= max 0 state.locked_round && v.round < state.round
           && not (Hashtbl.mem t.engine.polc_by_round v.round)
           && Option.fold ~none:false ~some:(fun pubkey -> C_hash.verify_vote ~pubkey_raw:pubkey v)
             (C_types.pubkey_of_addr t.engine.vs t.config.my_addr) in
         List.find_opt eligible saved |> Option.iter (fun (v : C_types.vote) ->
           C_engine.request_polc t.engine v.round;
           if Hashtbl.mem t.engine.polc_requests v.round then
             C_engine.record_historical_prevote t.engine v);
         log_node t.config.my_addr
           "event = resume_local_vote epoch = %Ld prior_round = %d next_round = %d"
           t.engine.state.height round t.engine.state.round)
  | Ok (Some _, _) ->
    hold_vote_log t "vote log reached round limit"
  | Error reason ->
    hold_vote_log t reason

let restored_vote t wire =
  try
    let vote = C_codec.decode_vote wire in
    if not (String.equal (C_codec.encode_vote vote) wire) then
      Error "vote log wire is not exact"
    else if not (String.equal vote.chain_id t.config.chain_id) then
      Error "vote log record chain does not match"
    else if not (String.equal vote.validator t.config.my_addr) then
      Error "vote log record validator does not match"
    else if not (Int64.equal vote.epoch_id t.engine.state.height) then
      Error "vote log record epoch does not match"
    else
      match C_types.pubkey_of_addr t.engine.vs vote.validator with
      | Some pubkey when C_hash.verify_vote ~pubkey_raw:pubkey vote ->
        (match C_vote_log.keep t.vote_log vote with
         | Ok _ -> Ok ()
         | Error reason -> Error reason)
      | Some _ ->
        Error "vote log record signature is invalid"
      | None ->
        Error "vote log record validator is unavailable"
  with exn ->
    Error ("vote log wire decode failed: " ^ Printexc.to_string exn)

let restore_votes t wires =
  match t.vote_log_issue, wires with
  | Some _, _ -> ()
  | None, Error reason ->
    hold_vote_log t reason
  | None, Ok wires ->
    let restored =
      List.fold_left
        (fun result wire ->
          match result with
          | Error _ -> result
          | Ok count ->
            (match restored_vote t wire with
             | Ok () -> Ok (count + 1)
             | Error reason -> Error reason))
        (Ok 0)
        wires
    in
    (match restored with
     | Error reason ->
       hold_vote_log t reason
     | Ok count ->
       resume_local_vote t;
       if count > 0 then
         log_node t.config.my_addr
           "event = vote_log_restore count = %d epoch = %Ld"
           count
           t.engine.state.height)

let restored_position t (position : C_opening_pipe.position) =
  let vote = position.latest in
  let state = t.engine.state in
  let live = match vote.vote_type with C_types.Prevote -> t.engine.prevotes | C_types.Precommit -> t.engine.precommits in
  vote.chain_id = t.config.chain_id && vote.validator = t.config.my_addr && vote.epoch_id = state.height
  && (state.round > vote.round || (state.round = vote.round && Hashtbl.find_opt live.votes vote.validator = Some vote))
  && C_vote_log.find_statement t.vote_log ~chain_id:vote.chain_id ~validator:vote.validator ~epoch_id:vote.epoch_id
       ~round:vote.round ~vote_type:vote.vote_type ~proposal_id:vote.proposal_id = Ok (Some vote)
  && match position.locked, state.locked_value with
  | None, None -> state.locked_round < 0
  | Some stored, Some header -> state.locked_round = stored.round && C_hash.proposal_id header = stored.proposal_id
  | _ -> false

let require_vote_floor t =
  match t.vote_log_issue with
  | Some _ ->
    ()
  | None ->
    (match C_vote_log.floor t.vote_log with
     | Error reason ->
       hold_vote_log t reason
     | Ok (Some floor)
       when Int64.compare t.engine.state.height floor > 0 ->
       ()
     | Ok (Some floor)
       when not (local_validator t)
            && Int64.equal t.engine.state.height floor ->
       log_node t.config.my_addr
         "event = vote_log_floor_deferred role = observer height = %Ld floor = %Ld"
         t.engine.state.height
         floor
     | Ok (Some _) ->
       hold_vote_log t vote_floor_wait
     | Ok None when t.engine.opening_height = Some t.engine.state.height
       && (match t.opening_signer, C_types.pubkey_of_addr t.engine.vs t.config.my_addr with
         | Some pipe, Some pubkey_raw -> C_opening_pipe.permits pipe ~height:t.engine.state.height ~pubkey_raw ~restored:(restored_position t)
         | _ -> false) -> ()
     | Ok None when Int64.compare t.engine.state.height 1L <= 0 ->
       (match
          C_vote_log.set_floor
            t.vote_log
            ~through_epoch:(Int64.pred t.engine.state.height)
        with
        | Ok () -> ()
        | Error reason -> hold_vote_log t reason)
     | Ok None ->
       hold_vote_log t vote_floor_bootstrap)

let prepare_vote_log t wires =
  if t.running then
    Error "consensus driver is already running"
  else begin
    t.vote_log_issue <- None;
    restore_votes t wires;
    require_vote_floor t;
    match t.vote_log_issue with
    | None -> Ok ()
    | Some reason -> Error reason
  end

let saved_vote ?proposal t (v : C_types.vote) =
  if not (String.equal v.validator t.config.my_addr) then
    Lwt.return_some v
  else if !(t.finality_proof_needed) then
    Lwt.return_none
  else
    match t.vote_log_issue with
    | Some reason ->
      error_node t.config.my_addr
        "event = refuse_local_vote reason = vote_log_blocked detail = %s"
        reason;
      Lwt.return_none
    | None ->
      match C_vote_log.check t.vote_log v with
      | Error reason ->
        hold_vote_log t reason;
        Lwt.return_none
      | Ok () ->
        let open Lwt.Syntax in
        let* durable = persist_precommit ?proposal t v in
        if not durable then Lwt.return_none
        else
          match C_vote_log.keep t.vote_log v with
          | Ok stored -> Lwt.return_some stored
          | Error reason ->
            hold_vote_log t reason;
            Lwt.return_none

let vote_durable t v =
  let open Lwt.Syntax in
  let* vote = saved_vote t v in
  Lwt.return (Option.is_some vote)

let opening_step t message =
  let slot, effects = C_work_slot.step t.opening_slot message in
  t.opening_slot <- slot;
  effects

let opening_allowed t =
  t.running && fst (vote_state t)

let opening_work t wake =
  let open Lwt.Syntax in
  match t.opening_signer with
  | None -> Lwt.return_unit
  | Some signer when Option.fold ~none:true ~some:(fun height ->
      height < t.engine.state.height || height <= t.engine.finalized_height) t.engine.opening_height ->
    ignore (opening_step t C_work_slot.Close);
    C_opening_pipe.close signer
  | Some signer ->
    let submit req run =
      match opening_step t (C_work_slot.Submit req) with
      | [C_work_slot.Run (id, _)] ->
        let finish reply =
          match opening_step t (C_work_slot.Finish (id, reply)) with
          | [C_work_slot.Complete _] when t.running -> Lwt.async wake
          | _ -> () in
        Lwt.on_any (Lwt.apply run ()) finish (fun _ -> finish (Opening_failed "opening vote operation failed"))
      | _ -> () in
    let refuse (req : C_engine.vote_request) why =
      ignore (opening_step t C_work_slot.Close);
      if t.running && t.engine.state.height = req.unsigned.epoch_id
        && t.engine.finalized_height < req.unsigned.epoch_id then hold_vote_log t why;
      C_opening_pipe.close signer in
    let* () = match opening_step t C_work_slot.Take with
      | [C_work_slot.Deliver (req, Opening_signature signature)] when opening_allowed t ->
        (match C_engine.journal_reply t.engine ~request:req ~signature with
         | None -> refuse req "opening signature is not for the current request"
         | Some (vote, proposal) ->
           submit req (fun () ->
             let* stored = saved_vote ?proposal t vote in
             Lwt.return (if stored = Some vote then Opening_recorded vote else Opening_failed "opening vote write refused"));
           Lwt.return_unit)
      | [C_work_slot.Deliver (req, Opening_recorded vote)] when opening_allowed t
          && (C_engine.receive_local_signature t.engine ~request:req ~signature:vote.signature ~sign_fn:t.config.sign_fn
            || C_engine.past_nonlocking_vote t.engine req) ->
        Lwt.return_unit
      | [C_work_slot.Deliver (_, Opening_not_sent)] -> Lwt.return_unit
      | [C_work_slot.Deliver (req, Opening_failed why)] -> refuse req why
      | [C_work_slot.Deliver (req, _)] -> refuse req "opening vote is no longer current"
      | [] -> Lwt.return_unit
      | _ -> Lwt.fail_with "opening signer take produced work" in
    if opening_allowed t && C_work_slot.idle t.opening_slot then
      Option.iter (fun (req : C_engine.vote_request) -> submit req (fun () ->
        let current () = opening_allowed t && Option.fold ~none:false
          ~some:(fun (now : C_engine.vote_request) -> now.ticket == req.ticket) (C_engine.current_vote_request t.engine) in
        let locked = req.unsigned.vote_type = C_types.Precommit && not (Octra_net.Hash_domain.is_nil req.unsigned.proposal_id) in
        let* answer = match (if locked then keep_polc t req.unsigned.round ~required:true else Ok ()) with
          | Error why -> Lwt.return_error why
          | Ok () -> C_opening_pipe.sign signer ~members:t.engine.vs ~proposal:req.proposed
              ~bundle:t.config.lookup_bundle ~current req.unsigned in
        Lwt.return (match answer with
          | Ok (Some signature) -> Opening_signature signature
          | Ok None -> Opening_not_sent
          | Error why -> Opening_failed why)))
        (C_engine.current_vote_request t.engine);
    Lwt.return_unit

let broadcast_vote t ?proposal (v : C_types.vote) =
  let open Lwt.Syntax in
  let* stored = saved_vote ?proposal t v in
  match stored with
  | None ->
    error_node t.config.my_addr
      "event = refuse_vote_broadcast type = %s epoch = %Ld round = %d"
      (vote_step_label v.vote_type)
      v.epoch_id
      v.round;
    Lwt.return_false
  | Some vote ->
    trace_node t.config.my_addr
      "event = send_vote type = %s epoch = %Ld round = %d pid = %s"
      (vote_step_label vote.vote_type)
      vote.epoch_id
      vote.round
      (let h =
         Digestif.SHA256.to_hex
           (Digestif.SHA256.of_raw_string vote.proposal_id)
       in
       if String.length h >= 8 then String.sub h 0 8 else h);
    let payload = C_codec.encode_vote vote in
    let* () =
      Octra_net.P2p_swarm.broadcast ~caller:"driver_vote" ~height:vote.epoch_id t.swarm
        { msg_type = Frame.msg_cons_vote; payload }
    in
    Lwt.return_true

let tx_hash_batches hashes =
  let rec take count acc rest =
    if count = 0 then List.rev acc, rest
    else
      match rest with
      | [] -> List.rev acc, []
      | hash :: suffix -> take (count - 1) (hash :: acc) suffix
  in
  let rec loop acc rest =
    match rest with
    | [] -> List.rev acc
    | _ ->
      let batch, suffix = take Octra_net.P2p_tx_gossip.max_hashes [] rest in
      loop (batch :: acc) suffix
  in
  loop [] hashes

let relay_txs t hashes =
  Lwt_list.iter_s
    (fun batch ->
       let payload =
         Octra_net.P2p_tx_gossip.encode
           (Octra_net.P2p_tx_gossip.Inv batch)
       in
       Octra_net.P2p_swarm.broadcast t.swarm
         { msg_type = Frame.msg_tx_gossip; payload })
    (tx_hash_batches hashes)

let make_round_sync_at t ~round ~step ~request =
  let unsigned =
    C_codec.{
      chain_id = t.config.chain_id;
      epoch_id = t.engine.state.height;
      round;
      step;
      request;
      validator = t.config.my_addr;
      signature = String.make 64 '\x00';
    }
  in
  {
    unsigned with
    signature = t.config.sign_fn (C_hash.round_sync_sign_bytes unsigned);
  }

let make_round_sync t ~request =
  make_round_sync_at
    t
    ~round:t.engine.state.round
    ~step:t.engine.state.step
    ~request

let round_sync_frame sync =
  {
    Frame.msg_type = Frame.msg_cons_round_sync;
    payload = C_codec.encode_round_sync sync;
  }

let round_fetch_frame fetch =
  {
    Frame.msg_type = Frame.msg_cons_round_fetch;
    payload = C_codec.encode_round_fetch fetch;
  }

let local_round_sync_valid t sync =
  match C_types.pubkey_of_addr t.engine.vs t.config.my_addr with
  | Some pubkey -> C_hash.verify_round_sync ~pubkey_raw:pubkey sync
  | None -> false

let save_round_sync t sync =
  if sync.C_codec.request then begin
    C_round_pool.add_local t.round_pool sync;
    Some sync
  end else
    match
      C_sync_log.keep
        t.sync_log
        ~verify:(local_round_sync_valid t)
        sync
    with
    | Ok saved ->
      C_round_pool.add_local t.round_pool saved;
      Some saved
    | Error reason ->
      warn_node t.config.my_addr
        "event = round_sync_store_failed epoch = %Ld round = %d reason = %s"
        sync.epoch_id
        sync.round
        reason;
      None

let load_round_sync t =
  if not (local_validator t) then ()
  else
    match
      C_sync_log.load
        t.sync_log
        ~chain_id:t.config.chain_id
        ~validator:t.config.my_addr
        ~epoch_id:t.engine.state.height
        ~verify:(local_round_sync_valid t)
    with
    | Ok syncs ->
      List.iter (C_round_pool.add_local t.round_pool) syncs;
      if syncs <> [] then
        log_node t.config.my_addr
          "event = round_sync_load epoch = %Ld count = %d"
          t.engine.state.height
          (List.length syncs)
    | Error reason ->
      warn_node t.config.my_addr
        "event = round_sync_load_failed epoch = %Ld reason = %s"
        t.engine.state.height
        reason

let round_request_scope t =
  C_round_request.{ height = t.engine.state.height; generation = t.engine.generation }

let report_round_query t (query : C_round_request.query) ~sent =
  if query.token.life = t.round_requests.life then
    C_engine.report_polc_request t.engine
      ~height:query.token.scope.height ~generation:query.token.scope.generation
      ~round:query.round ~stamp:query.stamp ~sent

let move_round_requests t message =
  let prior = t.round_requests in
  let state, effect = C_round_request.step t.round_requests message in
  t.round_requests <- state;
  if prior.scope <> state.scope || (not prior.closed && state.closed) then
    List.iter (fun (query : C_round_request.query) ->
      C_engine.report_polc_request t.engine
        ~height:query.token.scope.height ~generation:query.token.scope.generation
        ~round:query.round ~stamp:query.stamp ~sent:false)
      (prior.queue @ Option.fold ~none:[] ~some:(fun (_, query) -> [query]) prior.active);
  match effect with
  | Some (C_round_request.Cancel serial) ->
    (match t.round_send with
     | Some (current, task) when current = serial ->
       t.round_send <- None;
       Lwt.cancel task
     | Some _ | None -> ());
    None
  | Some (C_round_request.Refused reason) ->
    let label = match reason with
      | C_round_request.Closed -> "stopped"
      | C_round_request.Other_scope -> "scope_changed"
      | C_round_request.Full -> "full" in
    trace_node t.config.my_addr "event = round_request_refused reason = %s" label;
    Some (C_round_request.Refused reason)
  | Some (C_round_request.Send _ as effect) -> Some effect
  | Some (C_round_request.Displaced query) -> report_round_query t query ~sent:false; None
  | None -> None

let sync_round_requests t =
  ignore (move_round_requests t
    (C_round_request.Advance (round_request_scope t, t.proof_clock ())))

let drain_round_requests t =
  let open Lwt.Syntax in
  sync_round_requests t;
  if not t.running || not (local_validator t) || not (vote_allowed t)
    || Octra_net.P2p_swarm.connected_count t.swarm = 0 then Lwt.return_unit
  else match move_round_requests t (C_round_request.Take (t.proof_clock ())) with
    | Some (C_round_request.Send (serial, query)) ->
      let task = Lwt.catch (fun () -> Octra_net.P2p_swarm.broadcast ~required:true t.swarm
        (round_sync_frame (make_round_sync_at t ~round:query.round
          ~step:C_types.PrevoteStep ~request:true))) Lwt.fail in
      t.round_send <- Some (serial, task);
      Lwt.finalize
        (fun () -> Lwt.catch (fun () ->
          let* () = task in
          report_round_query t query ~sent:true;
          Lwt.return_unit)
          (fun exn ->
            report_round_query t query ~sent:false;
            (match exn with Lwt.Canceled -> () | _ ->
              trace_node t.config.my_addr "event = round_request_send_failed round = %d error = %s"
                query.round (Printexc.to_string exn));
            Lwt.return_unit))
        (fun () ->
          (match t.round_send with
           | Some (current, _) when current = serial -> t.round_send <- None
           | Some _ | None -> ());
          ignore (move_round_requests t (C_round_request.Complete (serial, t.proof_clock ())));
          Lwt.return_unit)
    | Some (C_round_request.Cancel _ | C_round_request.Refused _ | C_round_request.Displaced _)
    | None -> Lwt.return_unit

let broadcast_round_sync t ~request =
  if not (local_validator t)
     || (not request && not (vote_allowed t)) then
    Lwt.return_unit
  else begin
    match save_round_sync t (make_round_sync t ~request) with
    | Some sync ->
      let connected = Octra_net.P2p_swarm.connected_count t.swarm > 0 in
      if connected then ignore (move_round_requests t
        (C_round_request.Begin_notice (t.proof_clock ())));
      Lwt.finalize
        (fun () -> Octra_net.P2p_swarm.broadcast t.swarm (round_sync_frame sync))
        (fun () ->
          if connected then ignore (move_round_requests t
            (C_round_request.End_notice (t.proof_clock ())));
          Lwt.return_unit)
    | None -> Lwt.return_unit
  end

let round_sync_request_for_step = function
  | C_types.ProposeStep -> false
  | C_types.PrevoteStep
  | C_types.PrecommitStep -> true

let broadcast_round_sync_at ?stamp t ~round =
  let stamp = Option.value stamp ~default:(C_engine.polc_request_stamp t.engine round) in
  let query = C_round_request.{
    token = {scope = round_request_scope t; life = t.round_requests.life}; round; stamp;
  } in
  if not t.running || not (local_validator t) || not (vote_allowed t) then
    begin report_round_query t query ~sent:false; Lwt.return_unit end
  else begin
    sync_round_requests t;
    let offer = if t.engine.polc_priority = Some round then C_round_request.Prioritize query
      else C_round_request.Offer query in
    (match move_round_requests t offer with
     | Some (C_round_request.Refused _) -> report_round_query t query ~sent:false
     | Some (C_round_request.Send _ | C_round_request.Cancel _ | C_round_request.Displaced _)
     | None -> ());
    drain_round_requests t
  end

let broadcast_round_fetch t fetch =
  if not (local_validator t) then Lwt.return_unit
  else Octra_net.P2p_swarm.broadcast t.swarm (round_fetch_frame fetch)

let round_peer_gap = 2
let round_peer_age = 30.0
let round_spread_limit = 100
let round_spread_warn_interval = 60.0

let next_past_round ~height ~round ~limit ~(prior : past_round option) ~now =
  match prior with
  | Some prior
    when Int64.equal prior.epoch_id height
      && Int64.compare (Int64.sub now prior.sent_at) 5_000_000_000L < 0 ->
    None
  | Some prior
    when Int64.equal prior.epoch_id height
      && prior.tries = 0
      && round < prior.target ->
    Some (prior.target, 1)
  | Some prior when Int64.equal prior.epoch_id height ->
    let base = max round prior.target in
    Some (min limit (base + C_engine.round_history_limit), 0)
  | Some _
  | None ->
    Some (min limit (round + C_engine.round_history_limit), 0)

let past_round_target t ~limit now =
  next_past_round
    ~height:t.engine.state.height
    ~round:t.engine.state.round
    ~limit
    ~prior:t.past_round
    ~now

let ask_past t =
  let state = t.engine.state in
  let gap = C_engine.round_history_limit / 2 in
  let now = Unix.gettimeofday () in
  let ahead =
    Hashtbl.fold
      (fun _ (peer : round_peer_record) found ->
        if Int64.equal peer.epoch_id state.height
           && peer.round >= state.round + gap
           && now -. peer.last_seen >= 0.0
           && now -. peer.last_seen <= round_peer_age
        then Some (max peer.round (Option.value ~default:0 found))
        else found)
      t.round_peers
      None
  in
  match ahead with
  | None -> Lwt.return_unit
  | Some peer ->
    let sent_at = Mtime_clock.elapsed_ns () in
    let limit = min peer (state.round + C_engine.max_sync_ahead) in
    (match past_round_target t ~limit sent_at with
     | None -> Lwt.return_unit
     | Some (target, tries) ->
       let after = max state.round (target - C_engine.round_history_limit) in
       if after >= target then Lwt.return_unit
       else begin
         t.past_round <- Some { epoch_id = state.height; target; sent_at; tries };
         log_node t.config.my_addr
           "event = round_fetch epoch = %Ld after = %d through = %d"
           state.height
           after
           target;
         broadcast_round_fetch t C_codec.{
           chain_id = t.config.chain_id;
           epoch_id = state.height;
           after_round = after;
           through_round = target;
         }
       end)

let proposal_fetch_attempts = 4
let proposal_fetch_interval = 1.05

let proof_search_step t ~now =
  let state = t.engine.state in
  let complete = match state.valid_value with
    | None -> false
    | Some header -> Option.is_some (C_engine.find_tx_hashes t.engine (C_hash.proposal_id header)) in
  let enabled = t.running && local_validator t && vote_allowed t
    && C_quorum_policy.select t.policy state.height = C_quorum_policy.Stake
    && not complete && C_engine.am_i_leader t.engine in
  let known = Hashtbl.fold (fun round _ known ->
    if round >= state.round then known else Some (max round (Option.value ~default:(-1) known)))
    t.engine.polc_by_round None in
  let prior = if complete then None else t.proof_search in
  let search, request = C_proof_search.step ~validators:t.engine.vs.n
    ~paced:(C_quorum_policy.round_wait t.policy state.height) prior ~height:state.height
    ~round:state.round ~known ~enabled ~now in
  t.proof_search <- search;
  t.engine.proof_search <- if enabled then
    Option.map (fun search -> search.C_proof_search.target) search else None;
  request

let proposal_fetch_key fetch =
  Printf.sprintf
    "%d:%Ld:%d:%s"
    fetch.generation
    fetch.height
    fetch.round
    (raw_to_hex fetch.proposal_id)

let decide_proposal_fetch
    ?(proven = false)
    fetch
    ~running
    ~height
    ~round
    ~generation
    ~proposal_known
    ~attempts_left =
  if not running
     || attempts_left <= 0
     || height <> fetch.height
     || (round <> fetch.round && not (proven && fetch.round < round))
     || generation <> fetch.generation
     || proposal_known
  then
    Stop_proposal_fetch
  else
    Send_proposal_fetch

let start_proposal_fetch ?(sleep = Lwt_unix.sleep) t ~round ~proposal_id =
  if not (local_validator t) || not (vote_allowed t) then
    Lwt.return_unit
  else
    let life = t.round_requests.life in
    let fetch = {
      height = t.engine.state.height;
      round;
      proposal_id;
      generation = t.engine.generation;
    } in
    let key = Printf.sprintf "%d:%s" life (proposal_fetch_key fetch) in
    if Hashtbl.mem t.proposal_fetches key then
      Lwt.return_unit
    else begin
      Hashtbl.add t.proposal_fetches key ();
      let open Lwt.Syntax in
      let rec run attempts_left =
        if life <> t.round_requests.life then Lwt.return_unit else
        let proposal_known =
          Option.is_some
            (C_engine.find_proposal_message
               t.engine
               ~proposal_id:fetch.proposal_id
               ~round:fetch.round)
        in
        match
          decide_proposal_fetch
            ~proven:(C_engine.polc_matches t.engine ~round:fetch.round ~proposal_id:fetch.proposal_id)
            fetch
            ~running:t.running
            ~height:t.engine.state.height
            ~round:t.engine.state.round
            ~generation:t.engine.generation
            ~proposal_known
            ~attempts_left
        with
        | Stop_proposal_fetch ->
          Lwt.return_unit
        | Send_proposal_fetch ->
          log_node t.config.my_addr
            "event = request_proposal epoch = %Ld round = %d attempt = %d"
            fetch.height
            fetch.round
            (proposal_fetch_attempts - attempts_left + 1);
          let* () = broadcast_round_sync_at t ~round:fetch.round in
          if attempts_left = 1 then
            Lwt.return_unit
          else
            let* () = sleep proposal_fetch_interval in
            run (attempts_left - 1)
      in
      Lwt.async (fun () ->
        Lwt.catch
          (fun () ->
            Lwt.finalize
              (fun () -> run proposal_fetch_attempts)
              (fun () ->
                Hashtbl.remove t.proposal_fetches key;
                Lwt.return_unit))
          (fun exn ->
            warn_node t.config.my_addr
              "event = request_proposal_failed epoch = %Ld round = %d error = %s"
              fetch.height
              fetch.round
              (Printexc.to_string exn);
            Lwt.return_unit));
      Lwt.return_unit
    end

let round_vote_rank (vote : C_types.vote) =
  match vote.vote_type with
  | C_types.Prevote -> 0
  | C_types.Precommit -> 1

let compare_round_vote (left : C_types.vote) (right : C_types.vote) =
  let by_type = compare (round_vote_rank left) (round_vote_rank right) in
  if by_type <> 0 then by_type
  else String.compare left.validator right.validator

let current_round_votes t =
  let values set =
    Hashtbl.fold
      (fun _ (vote : C_types.vote) acc ->
        if vote.epoch_id = t.engine.state.height
           && vote.round = t.engine.state.round
        then vote :: acc
        else acc)
      set.C_engine.votes
      []
  in
  values t.engine.prevotes @ values t.engine.precommits
  |> List.sort compare_round_vote

let local_round_proposal t =
  match t.engine.current_proposal with
  | Some proposal
    when proposal.epoch_id = t.engine.state.height
      && proposal.round = t.engine.state.round ->
    Some proposal
  | _ -> None

let send_vote_to t conn (vote : C_types.vote) =
  let open Lwt.Syntax in
  if vote.epoch_id <> t.engine.state.height then Lwt.return_unit else
  let generation = t.engine.generation in
  let* stored = saved_vote t vote in
  if generation <> t.engine.generation || vote.C_types.epoch_id <> t.engine.state.height
    then Lwt.return_unit else match stored with
  | None ->
    error_node t.config.my_addr
      "event = refuse_round_sync_vote type = %s epoch = %Ld round = %d"
      (vote_step_label vote.C_types.vote_type)
      vote.epoch_id
      vote.round;
    Lwt.return_unit
  | Some vote ->
    Octra_net.P2p_conn.send
      conn
      {
        Frame.msg_type = Frame.msg_cons_vote;
        payload = C_codec.encode_vote vote;
      }

let send_verified_vote_to conn vote =
  Octra_net.P2p_conn.send
    conn
    {
      Frame.msg_type = Frame.msg_cons_vote;
      payload = C_codec.encode_vote vote;
    }

let send_round_vote_to t conn (vote : C_types.vote) =
  if String.equal vote.validator t.config.my_addr then
    send_vote_to t conn vote
  else
    send_verified_vote_to conn vote

let send_round_sync_response t conn ~requested_round ~with_witness =
  let open Lwt.Syntax in
  let generation = t.engine.generation in
  let height = t.engine.state.height in
  let members = t.engine.vs in
  let votes, proven =
    if requested_round >= t.engine.state.round then [], false else
    let votes = C_engine.polc_votes_for_round t.engine requested_round in
    if C_vote_log.polc_ready ~policy:t.policy ~chain_id:t.config.chain_id
      ~epoch_id:height ~validator_set:members votes then votes, true
    else match t.saved_value with
      | Some (saved, record) when record.proposal.epoch_id = height
        && record.proposal.round = requested_round && saved = members
        && C_engine.polc_matches t.engine ~round:requested_round
          ~proposal_id:(C_hash.proposal_id record.proposal.header) -> record.votes, true
      | _ -> votes, false in
  let current () = generation = t.engine.generation && height = t.engine.state.height
    && members == t.engine.vs in
  let send frame = if current () then Octra_net.P2p_conn.send conn frame
    else Lwt.return_unit in
  let send_vote vote = if current () then send_round_vote_to t conn vote
    else Lwt.return_unit in
  let current_sync =
    if local_validator t && vote_allowed t then
      save_round_sync t (make_round_sync t ~request:false)
    else
      None
  in
  let compat_sync =
    C_round_pool.sent_reply
      t.round_pool
      ~epoch_id:t.engine.state.height
      ~after_round:requested_round
      ~through_round:(requested_round + C_engine.max_round_ahead)
  in
  let* () =
    match current_sync with
    | Some sync ->
      send (round_sync_frame sync)
    | None -> Lwt.return_unit
  in
  let* () =
    match current_sync, compat_sync with
    | Some current, Some compat when current = compat -> Lwt.return_unit
    | _, Some sync ->
      send (round_sync_frame sync)
    | _, None -> Lwt.return_unit
  in
  let witness =
    if with_witness && not proven then
      C_round_pool.witness
        t.round_pool
        ~chain_id:t.config.chain_id
        ~epoch_id:t.engine.state.height
        ~after_round:requested_round
        ~through_round:(requested_round + C_engine.max_sync_ahead)
        ~validator_set:t.engine.vs
      |> List.filter (fun sync -> sync.C_codec.validator <> t.config.my_addr)
    else
      []
  in
  let* () =
    Lwt_list.iter_s
      (fun sync ->
        send (round_sync_frame sync))
      witness
  in
  let* () =
    match if proven then None else local_round_proposal t with
    | None -> Lwt.return_unit
    | Some proposal ->
      send
        {
          Frame.msg_type = Frame.msg_cons_propose;
          payload = C_codec.encode_propose proposal;
        }
  in
  let* () =
    Lwt_list.iter_s send_vote (if proven then [] else current_round_votes t)
  in
  let* () = if not (current ()) then Lwt.return_unit
  else if requested_round < t.engine.state.round
     && C_quorum_policy.round_wait t.policy t.engine.state.height then
    let recorded = if t.vote_log_issue <> None || !(t.finality_proof_needed) then []
      else match C_vote_log.round_votes t.vote_log ~chain_id:t.config.chain_id
      ~validator:t.config.my_addr ~epoch_id:t.engine.state.height ~round:requested_round with
      | Ok votes when List.for_all (fun (vote : C_types.vote) ->
          t.config.verify_fn vote.validator (C_hash.vote_sign_bytes vote) vote.signature) votes -> votes
      | Ok _ -> hold_vote_log t "vote log historical signature is invalid"; []
      | Error reason -> hold_vote_log t reason; [] in
    let relayed = (votes @ C_engine.precommits_for_round t.engine requested_round)
      |> List.filter (fun (vote : C_types.vote) -> vote.validator <> t.config.my_addr) in
    let _, votes = List.fold_left (fun (seen, votes) (vote : C_types.vote) ->
        let key = vote.validator, vote.vote_type in
        if VoteKeys.mem key seen then seen, votes
        else VoteKeys.add key seen, vote :: votes) (VoteKeys.empty, []) (relayed @ recorded) in
    Lwt_list.iter_s (fun (vote : C_types.vote) ->
      if not (current ()) || vote.validator = t.config.my_addr
         && (t.vote_log_issue <> None || !(t.finality_proof_needed)) then
        Lwt.return_unit
      else send_verified_vote_to conn vote) (List.rev votes)
  else if requested_round < t.engine.state.round then
    Lwt_list.iter_s send_vote votes
  else Lwt.return_unit in
  if not (current ()) || requested_round >= t.engine.state.round then Lwt.return_unit
  else match Hashtbl.find_opt t.engine.polc_by_round requested_round with
  | None -> Lwt.return_unit
  | Some proposal_id ->
    match C_engine.find_proposal_message t.engine ~proposal_id ~round:requested_round with
    | None -> Lwt.return_unit
    | Some proposal -> send {Frame.msg_type = Frame.msg_cons_propose;
        payload = C_codec.encode_propose proposal}

let round_step_rank = function
  | C_types.ProposeStep -> 1
  | C_types.PrevoteStep -> 2
  | C_types.PrecommitStep -> 3

let round_spread = function
  | []
  | [ _ ] -> 0
  | rounds ->
    let low = List.fold_left min max_int rounds in
    let high = List.fold_left max min_int rounds in
    high - low

let round_spread_warning
    ~now
    ~last_warned_at
    ~epoch_id
    ~local_round
    observations =
  if now -. last_warned_at < round_spread_warn_interval then
    None
  else
    let rounds =
      List.fold_left
        (fun acc (peer_epoch, peer_round, last_seen) ->
          if peer_epoch = epoch_id && now -. last_seen <= round_peer_age then
            peer_round :: acc
          else
            acc)
        [ local_round ]
        observations
    in
    let spread = round_spread rounds in
    if spread > round_spread_limit then
      Some (spread, List.length rounds - 1)
    else
      None

let warn_round_spread t ~now =
  let state = t.engine.state in
  let observations =
    Hashtbl.fold
      (fun _ (peer : round_peer_record) acc ->
        (peer.epoch_id, peer.round, peer.last_seen) :: acc)
      t.round_peers
      []
  in
  match round_spread_warning
          ~now
          ~last_warned_at:t.round_spread_warned_at
          ~epoch_id:state.height
          ~local_round:state.round
          observations with
  | Some (spread, peers) ->
    t.round_spread_warned_at <- now;
    warn_node t.config.my_addr
      "event = consensus_round_spread spread = %d peers = %d local_round = %d"
      spread
      peers
      state.round
  | None -> ()

let round_peer_later (peer : round_peer_record) (sync : C_codec.round_sync) =
  Int64.compare sync.C_codec.epoch_id peer.epoch_id > 0
  || (sync.epoch_id = peer.epoch_id
      && (sync.round > peer.round
          || (sync.round = peer.round
              && round_step_rank sync.step > round_step_rank peer.step)))

let remember_round_peer t (sync : C_codec.round_sync) =
  let now = Unix.gettimeofday () in
  begin
    match Hashtbl.find_opt t.round_peers sync.C_codec.validator with
    | Some peer when round_peer_later peer sync ->
      peer.epoch_id <- sync.epoch_id;
      peer.round <- sync.round;
      peer.step <- sync.step;
      peer.last_seen <- now
    | Some _ ->
      ()
    | None ->
      Hashtbl.replace t.round_peers sync.validator {
        validator_addr = sync.validator;
        epoch_id = sync.epoch_id;
        round = sync.round;
        step = sync.step;
        last_seen = now;
      }
  end;
  warn_round_spread t ~now

let round_state t = {
  epoch_id = t.engine.state.height;
  round = t.engine.state.round;
  step = t.engine.state.step;
}

let vote_tallies validator_set votes =
  let table = Hashtbl.create validator_set.C_types.n in
  Hashtbl.iter
    (fun _ (vote : C_types.vote) ->
      let voters, weight =
        match Hashtbl.find_opt table vote.proposal_id with
        | Some value -> value
        | None -> 0, Z.zero
      in
      let weight =
        match C_types.weight_of_addr validator_set vote.validator with
        | Some value -> Z.add weight value
        | None -> weight
      in
      Hashtbl.replace table vote.proposal_id (voters + 1, weight))
    votes.C_engine.votes;
  Hashtbl.to_seq table
  |> List.of_seq
  |> List.map (fun (proposal_id, (voters, weight)) -> {
       proposal_id;
       voters;
       weight;
     })
  |> List.sort (fun left right ->
       let by_weight = Z.compare right.weight left.weight in
       if by_weight <> 0 then by_weight
       else
         let by_voters = Int.compare right.voters left.voters in
         if by_voters <> 0 then by_voters
         else String.compare left.proposal_id right.proposal_id)

let round_vote_snapshot t = {
  prevotes = vote_tallies t.engine.vs t.engine.prevotes;
  precommits = vote_tallies t.engine.vs t.engine.precommits;
  quorum = t.engine.vs.quorum;
  quorum_weight = t.engine.vs.quorum_weight;
}

let round_peer_snapshot t =
  Hashtbl.fold (fun _ peer acc -> peer :: acc) t.round_peers []

let round_witness t ~validator =
  if not (C_types.is_validator t.engine.vs validator) then None
  else
    match
      C_round_pool.reply
        t.round_pool
        ~epoch_id:t.engine.state.height
        ~validator
    with
    | None -> None
    | Some (sync, _) when sync.C_codec.request -> None
    | Some (sync, seen_at) ->
      Some {
        wire = C_codec.encode_round_sync sync;
        seen_at;
      }

let round_agreed t ~now =
  let state = round_state t in
  let signers =
    Hashtbl.fold
      (fun _ peer acc ->
        let age = now -. peer.last_seen in
        if peer.epoch_id = state.epoch_id
           && abs (peer.round - state.round) <= round_peer_gap
           && age >= 0.0
           && age <= round_peer_age
        then peer.validator_addr :: acc
        else acc)
      t.round_peers
      (if local_validator t && vote_allowed t then [t.config.my_addr]
       else [])
  in
  C_types.has_quorum_at
    ~policy:t.policy
    ~chain_id:t.config.chain_id
    ~epoch_id:state.epoch_id
    t.engine.vs
    signers

let round_sync_reply_needed t (sync : C_codec.round_sync) =
  sync.request
  || sync.round < t.engine.state.round
  || (sync.round = t.engine.state.round
      && round_step_rank sync.step < round_step_rank t.engine.state.step)

let round_sync_source_matches t conn (sync : C_codec.round_sync) =
  match C_types.pubkey_of_addr t.engine.vs sync.validator with
  | None -> false
  | Some pubkey ->
    String.equal
      conn.Octra_net.P2p_conn.peer_id
      (Octra_net.P2p_handshake.node_id_of_pubkey pubkey)

let round_fetch_source_matches t conn =
  List.exists
    (fun (validator : C_types.validator_info) ->
      String.equal
        conn.Octra_net.P2p_conn.peer_id
        (Octra_net.P2p_handshake.node_id_of_pubkey validator.pubkey))
    t.engine.vs.validators

let round_sync_response_due ~last ~now =
  match last with
  | None -> true
  | Some prior ->
    Int64.compare now prior >= 0
    && Int64.compare (Int64.sub now prior) 1_000_000_000L >= 0

let round_sync_reply_progresses (prior : round_sync_reply) (sync : C_codec.round_sync) =
  Int64.compare sync.epoch_id prior.epoch_id > 0
  || (Int64.equal sync.epoch_id prior.epoch_id
      && sync.round = prior.round
      && round_step_rank sync.step > round_step_rank prior.step)

let round_sync_response_allowed_at t (sync : C_codec.round_sync) now =
  let prior = Hashtbl.find_opt t.round_sync_replies sync.validator in
  let due =
    round_sync_response_due
      ~last:(Option.map (fun (reply : round_sync_reply) -> reply.sent_at) prior)
      ~now
  in
  let progresses =
    Option.fold ~none:false ~some:(fun reply ->
      round_sync_reply_progresses reply sync) prior
  in
  if due || progresses then begin
    let reply =
      match prior with
      | Some reply when not progresses ->
        { reply with sent_at = now }
      | None
      | Some _ ->
        {
          epoch_id = sync.epoch_id;
          round = sync.round;
          step = sync.step;
          sent_at = now;
        }
    in
    Hashtbl.replace
      t.round_sync_replies
      sync.validator
      reply;
    true
  end else
    false

let round_sync_response_allowed t conn sync =
  round_sync_source_matches t conn sync
  && round_sync_response_allowed_at t sync (t.proof_clock ())

let round_fetch_valid t (fetch : C_codec.round_fetch) =
  let state = t.engine.state in
  String.equal fetch.chain_id t.config.chain_id
  && Int64.equal fetch.epoch_id state.height
  && fetch.after_round >= max 0 (state.round - C_engine.sync_history_limit)
  && fetch.after_round < fetch.through_round
  && fetch.through_round <= state.round
  && fetch.through_round - fetch.after_round <= C_engine.round_history_limit

let round_fetch_response_allowed t conn =
  let now = Mtime_clock.elapsed_ns () in
  match Hashtbl.find_opt t.round_fetch_replies conn.Octra_net.P2p_conn.peer_id with
  | Some prior
    when Int64.compare (Int64.sub now prior.sent_at) 5_000_000_000L < 0 -> false
  | None
  | Some _ ->
    Hashtbl.replace
      t.round_fetch_replies
      conn.Octra_net.P2p_conn.peer_id
      { sent_at = now };
    true

let send_round_fetch_response t conn (fetch : C_codec.round_fetch) =
  C_round_pool.sent_range
    t.round_pool
    ~epoch_id:fetch.C_codec.epoch_id
    ~after_round:fetch.after_round
    ~through_round:fetch.through_round
  |> Lwt_list.iter_s (fun sync ->
    Octra_net.P2p_conn.send conn (round_sync_frame sync))

let flush_pending_votes t =
  if not (vote_allowed t) then Lwt.return_unit
  else begin
    let queued =
      Hashtbl.fold (fun key vote acc -> (key, vote) :: acc) t.pending_votes [] in
    List.iter (fun (key, _) -> Hashtbl.remove t.pending_votes key) queued;
    let votes =
      queued
      |> List.filter_map (fun (_, vote) ->
        if vote_still_relevant t vote then Some vote else None)
      |> List.sort (fun (a : C_types.vote) b ->
        let c = Int64.compare a.epoch_id b.epoch_id in
        if c <> 0 then c else
        let c = compare a.round b.round in
        if c <> 0 then c else
        compare (vote_step_label a.vote_type) (vote_step_label b.vote_type))
    in
    match votes with
    | [] -> Lwt.return_unit
    | _ ->
      trace_node t.config.my_addr "event = flush_pending_votes count = %d"
        (List.length votes);
      Lwt_list.iter_s
        (fun vote ->
          let open Lwt.Syntax in
          let* _ = broadcast_vote t vote in
          Lwt.return_unit)
        votes
  end

let verify_set_signature validator_set addr msg signature =
  match C_types.pubkey_of_addr validator_set addr with
  | Some pk -> C_hash.verify_ed25519 ~pubkey_raw:pk ~msg ~signature
  | None -> false

let verify_engine_signature t addr msg signature =
  verify_set_signature t.engine.vs addr msg signature

let proposal_round_key epoch round =
  Printf.sprintf "%Ld|%d" epoch round

let defer_verified_proposal t (p : C_types.propose) =
  let leader =
    C_engine.leader_of t.engine.vs ~epoch_id:p.epoch_id ~round:p.round
  in
  if leader.address <> p.proposer then ()
  else
    let key = proposal_round_key p.epoch_id p.round in
    if not (Hashtbl.mem t.deferred_proposals key) then
      Hashtbl.add t.deferred_proposals key p

let defer_pending_proposal t (p : C_types.propose) =
  let height = t.engine.state.height in
  let current = p.epoch_id = height && proposal_verify_current t p
                && p.round > t.engine.state.round in
  let next = height <> Int64.max_int && p.epoch_id = Int64.succ height
             && p.round >= 0 && p.round <= C_engine.max_round_ahead in
  Hashtbl.filter_map_inplace
    (fun _ (entry : C_types.propose) ->
      if entry.epoch_id < height
         || (entry.epoch_id = height && entry.round < t.engine.state.round)
      then None else Some entry)
    t.pending_proposals;
  if not (current || next)
  then
    false
  else
    let key = proposal_round_key p.epoch_id p.round in
    if Hashtbl.mem t.pending_proposals key then
      false
    else begin
      Hashtbl.add t.pending_proposals key p;
      true
    end

let queue_verified_proposal t route (p : C_types.propose) =
  let except, payload =
    match route with
    | Publish_verified_proposal -> None, C_codec.encode_propose p
    | Relay_verified_proposal { source_peer; payload } -> Some source_peer, payload
  in
  C_relay.offer t.proposal_relay
    ~generation:t.engine.generation
    ~key:(Printf.sprintf "%Ld:%d:%s" p.epoch_id p.round (C_hash.proposal_id p.header))
    (except, { Frame.msg_type = Frame.msg_cons_propose; payload })

let replay_deferred_proposal t =
  let height = t.engine.state.height in
  let round = t.engine.state.round in
  let key = proposal_round_key height round in
  match Hashtbl.find_opt t.deferred_proposals key with
  | None -> ()
  | Some p ->
    Hashtbl.remove t.deferred_proposals key;
    log_node t.config.my_addr
      "event = replay_deferred_proposal epoch = %Ld round = %d"
      height round;
    C_engine.on_propose
      t.engine
      p
      ~verify_fn:(verify_engine_signature t)
      ~execute_fn:(fun _ -> true)
      ~sign_fn:t.config.sign_fn;
    (match t.engine.current_proposal with
     | Some accepted when accepted = p ->
       queue_verified_proposal t Publish_verified_proposal p
     | Some _ | None -> ())

let clear_pace t =
  let prior = t.pace in
  t.pace <- None;
  Option.iter (fun pending -> Lwt.cancel pending.wait) prior

let pace_left t =
  C_pace.remaining (Option.map (fun pending -> pending.plan) t.pace)
    ~height:t.engine.state.height ~generation:t.engine.generation
    ~now:(Mtime_clock.elapsed_ns ())

let clear_round_sync_jump t ~height ~round =
  sync_round_requests t;
  clear_pace t;
  t.proposal_build <- None;
  t.proposal_retry <- None;
  t.proposal_verify <- None;
  t.past_round <- None;
  Hashtbl.clear t.pending_votes;
  Hashtbl.clear t.round_fetch_replies;
  (match t.proposal_wait with
   | Some wait when wait.proposal.epoch_id = height
                    && wait.proposal.round >= round -> ()
   | Some wait when C_engine.past_proposal_needed t.engine wait.proposal ->
     t.past_wait <- Some wait;
     t.proposal_wait <- None
   | Some _
   | None -> t.proposal_wait <- None);
  Hashtbl.filter_map_inplace
    (fun _ (proposal : C_types.propose) ->
      if proposal.epoch_id > height
         || (proposal.epoch_id = height && proposal.round >= round)
      then Some proposal else None)
    t.pending_proposals;
  Hashtbl.filter_map_inplace
    (fun _ (proposal : C_types.propose) ->
      if proposal.epoch_id = height && proposal.round >= round then
        Some proposal
      else
        None)
    t.deferred_proposals;
  t.epoch_start_mono <- Mtime_clock.elapsed_ns ()

let remember_peer_state t ~source ~responder_addr ~head_epoch ~checked_epoch ~state_root =
  match Hashtbl.find_opt t.peer_states responder_addr with
  | Some rec_ ->
      rec_.head_epoch <- head_epoch;
      rec_.checked_epoch <- checked_epoch;
      rec_.state_root <- state_root;
      rec_.last_seen <- Unix.gettimeofday ();
      rec_.source <- source
  | None ->
      Hashtbl.replace t.peer_states responder_addr {
        responder_addr;
        head_epoch;
        checked_epoch;
        state_root;
        last_seen = Unix.gettimeofday ();
        source;
      }

let peer_state_snapshot t =
  Hashtbl.fold (fun _ rec_ acc -> rec_ :: acc) t.peer_states []

let replay_scoped_frame msg_type =
  msg_type = Frame.msg_cons_propose || msg_type = Frame.msg_cons_vote

let frame_digest ~generation msg_type payload =
  let scope =
    if replay_scoped_frame msg_type then
      Printf.sprintf "%d:" generation
    else
      ""
  in
  Octra_net.Hash_domain.hash
    "octra:seen:consensus"
    (scope ^ String.make 1 (Char.chr msg_type) ^ payload)

let msg_id t = frame_digest ~generation:t.engine.generation

let is_seen t msg_type payload =
  let id = msg_id t msg_type payload in
  not (C_seen.remember t.seen id)

let writing_parent t epoch =
  (epoch > 1L && t.config.local_head_epoch () = Int64.sub epoch 2L)
  || (t.parent_pending () && (epoch > 1L || Option.is_some t.engine.pending_finalized))

let held_frame_id t id =
  Printf.sprintf "held:%Ld:%d:%s" t.engine.state.height t.engine.generation id

let frame_known t msg_type payload =
  let id = msg_id t msg_type payload in
  C_seen.known t.seen id || (msg_type = Frame.msg_cons_finalize && C_seen.known t.seen (held_frame_id t id)
    && t.engine.state.height > t.engine.finalized_height && writing_parent t t.engine.state.height)

let remember_frame ?(held = false) t msg_type payload =
  let id = msg_id t msg_type payload in
  ignore (C_seen.remember t.seen (if held then held_frame_id t id else id))

let historical_vote_replay_needed t payload =
  try
    let vote = C_codec.decode_vote payload in
    vote.chain_id = t.config.chain_id
    && vote.epoch_id = t.engine.state.height
    && vote.vote_type = C_types.Prevote
    && vote.round < t.engine.state.round
    && C_engine.polc_request_pending t.engine vote.round
    && C_engine.historical_prevote_needed t.engine vote
    && C_seen.remember
         t.historical_replays
         (let request = match C_engine.polc_request_stamp t.engine vote.round with
          | Some stamp -> "query:" ^ string_of_int stamp
          | None -> match t.proof_search with
            | Some search when search.height = vote.epoch_id && search.target = vote.round ->
              "search:" ^ Int64.to_string search.sent_at
            | _ -> "once" in
          msg_id t Frame.msg_cons_vote payload ^ ":" ^ request)
  with _ -> false

let finalize_replay_needed t payload =
  try
    let finalize = C_codec.decode_finalize payload in
    finalize.chain_id = t.config.chain_id
    && finalize.epoch_id = t.engine.state.height
    && Int64.compare finalize.epoch_id t.engine.finalized_height > 0
    && C_seen.known t.seen (msg_id t Frame.msg_cons_finalize payload)
    && C_seen.remember
         t.historical_replays
         (msg_id t Frame.msg_cons_finalize payload)
  with _ -> false

let historical_replay_needed t msg_type payload =
  if msg_type = Frame.msg_cons_vote then
    historical_vote_replay_needed t payload
  else if msg_type = Frame.msg_cons_finalize then
    finalize_replay_needed t payload
  else if msg_type = Frame.msg_cons_propose then
    (try
       let proposal = C_codec.decode_propose payload in
       C_engine.past_proposal_needed t.engine proposal
       && let request = match t.proof_search with
          | Some search when search.height = proposal.epoch_id && search.target = proposal.round ->
            Int64.to_string search.sent_at
          | _ -> "once" in
          C_seen.remember t.historical_replays (msg_id t msg_type payload ^ ":" ^ request)
     with _ -> false)
  else
    false

let resource_attestation_pool t =
  match t.config.resource_committee_config with
  | None -> []
  | Some cfg ->
    let window = Resource_attestation_check.{
      current_epoch = t.config.local_head_epoch ();
      fraud_window = cfg.fraud_window;
      future_window = cfg.future_window;
    } in
    if not (Resource_attestation_check.valid_window window) then []
    else begin
      Resource_attestation_check.prune t.resource_check window;
      Resource_attestation_check.accepted t.resource_check
    end

let vote_evidence_window = 128L
let max_vote_evidence = 4_096

let prune_vote_evidence t epoch =
  let oldest = Int64.sub epoch vote_evidence_window in
  Hashtbl.filter_map_inplace
    (fun _ evidence ->
      if evidence.C_evidence.second.epoch_id < oldest then None
      else Some evidence)
    t.vote_evidence

let remember_vote_evidence t evidence =
  prune_vote_evidence t evidence.C_evidence.second.epoch_id;
  let slot = C_evidence.vote_slot_id evidence.C_evidence.second in
  if Hashtbl.mem t.vote_evidence slot then false
  else if Hashtbl.length t.vote_evidence >= max_vote_evidence then false
  else begin
    Hashtbl.replace t.vote_evidence slot evidence;
    true
  end

let vote_evidence t =
  Hashtbl.fold (fun _ evidence acc -> evidence :: acc) t.vote_evidence []
  |> List.sort (fun left right ->
    String.compare
      (C_evidence.vote_conflict_id left)
      (C_evidence.vote_conflict_id right))

let vote_evidence_root t =
  C_evidence.vote_conflict_root (vote_evidence t)

let vote_evidence_in_window ~current evidence =
  let epoch = evidence.C_evidence.second.epoch_id in
  let newest =
    if current = Int64.max_int then current else Int64.succ current
  in
  epoch <= newest && epoch >= Int64.sub current vote_evidence_window

let validate_vote_evidence ~chain_id ~validator_set ~current evidence =
  let vote = evidence.C_evidence.second in
  if
    vote.chain_id <> chain_id
    || not (vote_evidence_in_window ~current evidence)
  then Evidence_invalid
  else
    match C_types.pubkey_of_addr validator_set vote.validator with
    | None -> Evidence_unknown_validator
    | Some pubkey when
        C_evidence.verify_vote_conflict ~pubkey_raw:pubkey evidence ->
      Evidence_valid
    | Some _ -> Evidence_invalid

let vote_evidence_frame evidence =
  {
    Frame.msg_type = Frame.msg_vote_evidence;
    payload = C_evidence.encode_vote_conflict evidence;
  }

let report_validator_identity t validator_set validator ~reason =
  match C_types.pubkey_of_addr validator_set validator with
  | None -> ()
  | Some pubkey ->
    Octra_net.P2p_swarm.report_bad_identity
      t.swarm
      ~peer_id:(Octra_net.P2p_handshake.node_id_of_pubkey pubkey)
      ~reason

let report_proposal_error t conn validator_set proposer error =
  match proposal_fault_source error with
  | Proposal_fault_unresolved -> ()
  | Proposal_fault_sender ->
    Octra_net.P2p_swarm.report_bad_peer
      t.swarm
      conn
      ~reason:(proposal_frame_peer_reason error)
  | Proposal_fault_signer ->
    report_validator_identity
      t
      validator_set
      proposer
      ~reason:(proposal_frame_peer_reason error)

let record_vote_conflict ~validator_set t prior vote =
  match C_evidence.vote_conflict prior vote with
  | None -> None
  | Some evidence ->
    let evidence_id = C_evidence.vote_conflict_id evidence in
    let remembered = remember_vote_evidence t evidence in
    error_node t.config.my_addr
      "event = vote_equivocation epoch = %Ld round = %d validator = %s evidence = %s stored = %b"
      vote.epoch_id
      vote.round
      (String.sub vote.validator 0 (min 12 (String.length vote.validator)))
      (Digestif.SHA256.to_hex
        (Digestif.SHA256.of_raw_string evidence_id)
       |> fun hex -> String.sub hex 0 16)
      remembered;
    report_validator_identity
      t
      validator_set
      vote.validator
      ~reason:"vote_equivocation";
    if remembered then Some evidence else None

let check_plan_order ~prior cfg =
  match prior with
  | None -> Ok ()
  | Some (epoch, fingerprint) ->
    if cfg.activate_epoch > epoch
       || (cfg.activate_epoch = epoch && String.equal cfg.fingerprint fingerprint) then Ok ()
    else match cfg.eviction with
      | Some eviction when epoch > eviction.epoch -> Ok ()
      | _ -> Error "validator plan does not follow prior schedule"

let accept_dynamic_plan t cfg =
  let checked =
    let ( let* ) = Result.bind in
    let* () = check_validator_plan ~policy:t.policy ~chain_id:t.config.chain_id
      ~head:(t.config.local_head_epoch ()) ~current_epoch:t.engine.state.height
      ~current:t.engine.vs ~finalized:t.finalized_set cfg in
    check_plan_order ~prior:t.plan_mark cfg
  in
  match checked with
  | Ok () ->
    t.plan_mark <- Some (cfg.activate_epoch, cfg.fingerprint);
    true
  | Error reason ->
    error_node t.config.my_addr
      "event = validator_set_plan_refused reason = %s activate_epoch = %Ld"
      reason cfg.activate_epoch;
    false

let static_plan t =
  match t.config.scheduled_validator_set_config with
  | Some cfg when Int64.compare cfg.activate_epoch t.engine.state.height < 0 ->
    t.plan_seen <- true;
    error_node t.config.my_addr
      "event = validator_set_plan_refused reason = old_static activate_epoch = %Ld head = %Ld"
      cfg.activate_epoch
      t.engine.state.height;
    None
  | Some cfg ->
    (match check_validator_plan ~policy:t.policy ~chain_id:t.config.chain_id
      ~head:(t.config.local_head_epoch ()) ~current_epoch:t.engine.state.height
      ~current:t.engine.vs ~finalized:t.finalized_set cfg with
     | Ok () -> Some cfg
     | Error reason ->
       error_node t.config.my_addr
         "event = validator_set_plan_refused reason = %s activate_epoch = %Ld"
         reason cfg.activate_epoch;
       None)
  | _ -> None

let load_dynamic_plan t =
  let open Lwt.Syntax in
  let* dynamic_cfg = t.config.load_scheduled_validator_set_config () in
  match dynamic_cfg with
  | Some cfg when accept_dynamic_plan t cfg ->
    t.plan_seen <- true;
    Lwt.return_some cfg
  | Some _ ->
    t.plan_seen <- true;
    Lwt.return_none
  | None -> Lwt.return_none

let load_validator_set_plan t =
  let open Lwt.Syntax in
  let* dynamic_cfg = load_dynamic_plan t in
  match dynamic_cfg, t.relief_plan with
  | Some cfg, _ when Option.is_some cfg.eviction ->
    t.relief_plan <- None;
    t.relief_notice <- None;
    Lwt.return_some cfg
  | _, Some cfg -> Lwt.return_some cfg
  | Some cfg, None -> Lwt.return_some cfg
  | None, None when t.plan_seen -> Lwt.return_none
  | None, None -> Lwt.return (static_plan t)

let validator_set_at ?policy ~chain_id ~current ~epoch plan =
  match plan with
  | Some cfg when epoch >= cfg.activate_epoch ->
    scheduled_voting_set ?policy ~current ~chain_id ~epoch_id:epoch cfg
  | _ -> trusted_voting_set ?policy ~chain_id ~epoch_id:epoch current

let planned_set t ~epoch plan =
  validator_set_at ~policy:t.policy ~chain_id:t.config.chain_id
    ~current:t.stake_vs ~epoch plan

let planned_agreement_reached t plan ~epoch_id ~count ~weight =
  C_measure.meets
    (C_types.space ~policy:t.policy ~chain_id:t.config.chain_id ~epoch_id
      (planned_set t ~epoch:epoch_id plan))
    C_measure.Source ~seats:count ~weight

let validator_set_for_frame t epoch =
  let open Lwt.Syntax in
  if epoch <= t.engine.state.height then
    Lwt.return t.engine.vs
  else
    let* plan = load_validator_set_plan t in
    Lwt.return
      (planned_set t ~epoch plan)

let relief_target t cfg =
  C_types.validator_set_for_epoch
    ~policy:t.policy
    ~chain_id:t.config.chain_id
    ~epoch_id:cfg.activate_epoch
    cfg.validator_set

let clear_relief_work t =
  t.proposal_build <- None;
  t.proposal_retry <- None;
  t.proposal_verify <- None;
  t.proposal_wait <- None;
  t.past_wait <- None;
  t.past_round <- None;
  Hashtbl.clear t.pending_votes;
  Hashtbl.clear t.future_votes;
  Hashtbl.clear t.durable_votes;
  t.held_certificates <- [];
  Hashtbl.clear t.pending_proposals;
  Hashtbl.clear t.deferred_proposals;
  Hashtbl.clear t.round_sync_replies;
  Hashtbl.clear t.round_fetch_replies;
  Hashtbl.clear t.proposal_fetches;
  Hashtbl.clear t.round_peers;
  C_round_pool.clear t.round_pool

let install_relief t cfg mark target =
  let open Lwt.Syntax in
  let checked =
    let open Result in
    bind (keep_polc t t.engine.state.locked_round ~required:false) (fun () ->
    bind (keep_polc t t.engine.state.valid_round ~required:false) (fun () ->
      load_polc_votes t target)) in
  let* votes = match checked with
    | Ok votes -> Lwt.return votes
    | Error reason -> hold_vote_log t reason; Lwt.fail_with reason in
  let next_round = t.engine.state.round + 1 in
  let round =
    if Int64.equal t.engine.state.height mark.C_relief.height then
      max next_round (mark.round + 1)
    else
      next_round
  in
  let round = match votes with [] -> round
    | vote :: _ -> max round (vote.C_types.round + 1) in
  clear_relief_work t;
  t.stake_vs <- {cfg.validator_set with authors = target.C_types.authors};
  C_engine.reconfigure_validator_set t.engine ~round target;
  sync_round_requests t;
  List.iter (fun (vote : C_types.vote) ->
    C_engine.record_polc t.engine vote.round vote.proposal_id;
    C_engine.record_historical_prevote t.engine vote) votes;
  t.n_validators <- target.C_types.n;
  t.relief_plan <- Some cfg;
  Hashtbl.replace t.activated_validator_set_fingerprints cfg.fingerprint true;
  let* () = t.on_validator_set_relief target cfg.fingerprint in
  warn_node t.config.my_addr
    "event = validator_set_relief height = %Ld round = %d activate_epoch = %Ld n = %d quorum = %d fingerprint = %s"
    mark.height
    round
    cfg.activate_epoch
    target.n
    target.quorum
    cfg.fingerprint;
  Lwt.return_unit

let apply_relief t cfg mark target =
  match C_relief_log.keep t.relief_log mark with
  | Error reason -> Lwt.return (Error reason)
  | Ok saved ->
    begin
      match
        C_relief.restore
          ~chain_id:t.config.chain_id
          ~height:t.engine.state.height
          ~current:t.engine.vs
          ~activate_epoch:cfg.activate_epoch
          ~target
          ~fingerprint:cfg.fingerprint
          saved
      with
      | Error reason -> Lwt.return (Error reason)
      | Ok None -> Lwt.return (Ok ())
      | Ok (Some target) ->
        let open Lwt.Syntax in
        let* () = install_relief t cfg saved target in
        Lwt.return (Ok ())
    end

let note_relief_refusal t cfg reason =
  let key =
    String.concat ":"
      [Int64.to_string t.engine.state.height; cfg.fingerprint; reason]
  in
  if not (Option.equal String.equal t.relief_notice (Some key)) then begin
    t.relief_notice <- Some key;
    warn_node t.config.my_addr
      "event = validator_set_relief action = refuse height = %Ld reason = %s fingerprint = %s"
      t.engine.state.height
      reason
      cfg.fingerprint
  end

let maybe_activate_relief t =
  let open Lwt.Syntax in
  match t.relief_plan with
  | Some _ ->
    C_engine.set_relief_limit t.engine None;
    Lwt.return_unit
  | None ->
    let height = t.engine.state.height in
    if Int64.compare height C_relief.activation_epoch < 0 then
      Lwt.return_unit
    else if t.engine.state.round < C_relief.min_round
      && not (C_quorum_policy.round_wait t.policy height) then
      Lwt.return_unit
    else
      let set_hash = C_config.validator_set_hash t.engine.vs in
      let* cfg_opt = load_dynamic_plan t in
      if height <> t.engine.state.height
         || set_hash <> C_config.validator_set_hash t.engine.vs then Lwt.return_unit
      else match cfg_opt with
      | None ->
        C_engine.set_relief_limit t.engine None;
        Lwt.return_unit
      | Some cfg ->
        let target = relief_target t cfg in
        C_engine.set_relief_limit t.engine
          (C_relief.clock_limit ~chain_id:t.config.chain_id ~height ~current:t.engine.vs
            ~activate_epoch:cfg.activate_epoch ~target ~fingerprint:cfg.fingerprint);
        if t.engine.state.round < C_relief.min_round then Lwt.return_unit
        else
        let proof =
          C_round_pool.witness
            t.round_pool
            ~chain_id:t.config.chain_id
            ~epoch_id:height
            ~after_round:(C_relief.min_round - 1)
            ~through_round:t.engine.state.round
            ~validator_set:t.engine.vs
        in
        match
          C_relief.decide
            ~chain_id:t.config.chain_id
            ~height
            ~current:t.engine.vs
            ~activate_epoch:cfg.activate_epoch
            ~target
            ~fingerprint:cfg.fingerprint
            ~proof
        with
        | C_relief.Wait -> Lwt.return_unit
        | C_relief.Refuse reason ->
          note_relief_refusal t cfg reason;
          Lwt.return_unit
        | C_relief.Apply mark ->
          let* result = apply_relief t cfg mark target in
          begin
            match result with
            | Ok () ->
              C_engine.set_relief_limit t.engine None;
              Lwt.return_unit
            | Error reason ->
              note_relief_refusal t cfg reason;
              Lwt.return_unit
          end

let restore_polc t =
  let height = t.engine.state.height in
  if not (stores_polc t) then Ok () else
  match load_polc_votes t t.engine.vs with
  | Error _ as error -> error
  | Ok votes ->
    let next = if C_quorum_policy.round_wait t.policy height then 0 else 1 in
    let round = List.fold_left (fun round (vote : C_types.vote) -> max round (vote.round + next))
      t.engine.state.round votes in
    if round > t.engine.state.round then C_engine.realign_round t.engine round;
    List.iter (fun (vote : C_types.vote) ->
      C_engine.record_polc t.engine vote.round vote.proposal_id;
      C_engine.record_historical_prevote t.engine vote) votes;
    (match C_value_log.load t.vote_log ~policy:t.policy ~chain_id:t.config.chain_id
      ~epoch_id:height ~validator_set:t.engine.vs with
      | Error reason ->
        warn_node t.config.my_addr "event = ignore_proposal_record reason = invalid_record detail = %s" reason;
        Ok ()
      | Ok None -> Ok ()
      | Ok (Some record) ->
        let proposal = record.C_value_log.proposal in
        if proposal.round + next > t.engine.state.round then
          C_engine.realign_round t.engine (proposal.round + next);
        List.iter (fun (vote : C_types.vote) ->
          C_engine.record_polc t.engine vote.round vote.proposal_id;
          C_engine.record_historical_prevote t.engine vote) record.votes;
        t.value_restore <- Some proposal;
        t.saved_value <- Some (t.engine.vs, record);
        Ok ())

let restore_relief t =
  let open Lwt.Syntax in
  if Option.is_some t.relief_plan then Lwt.return (Ok ())
  else
  let height = t.engine.state.height in
  match C_relief_log.latest t.relief_log ~through_height:height with
  | Error reason -> Lwt.return (Error reason)
  | Ok None -> Lwt.return (restore_polc t)
  | Ok (Some mark) when Option.fold ~none:false
      ~some:(fun epoch -> mark.C_relief.height < epoch) t.set_epoch ->
    Lwt.return (restore_polc t)
  | Ok (Some mark) when Int64.compare height mark.C_relief.activate_epoch >= 0 ->
    Lwt.return (restore_polc t)
  | Ok (Some mark) ->
    let* cfg_opt = t.config.load_scheduled_validator_set_config () in
    begin
      match cfg_opt with
      | None -> Lwt.return (Error "validator relief plan is missing")
      | Some cfg ->
        let target = relief_target t cfg in
        begin
          match
            C_relief.restore
              ~chain_id:t.config.chain_id
              ~height
              ~current:t.engine.vs
              ~activate_epoch:cfg.activate_epoch
              ~target
              ~fingerprint:cfg.fingerprint
              mark
          with
          | Error reason -> Lwt.return (Error reason)
          | Ok None ->
            (match check_plan_order ~prior:t.plan_mark cfg with
             | Error reason -> Lwt.return (Error reason)
             | Ok () ->
               (match restore_polc t with
                | Error reason -> Lwt.return (Error reason)
                | Ok () ->
                  t.relief_plan <- Some cfg;
                  t.plan_seen <- true;
                  t.plan_mark <- Some (cfg.activate_epoch, cfg.fingerprint);
                  Lwt.return (Ok ())))
          | Ok (Some target) ->
            (match check_plan_order ~prior:t.plan_mark cfg with
             | Error reason -> Lwt.return (Error reason)
             | Ok () ->
               let* () = install_relief t cfg mark target in
               t.plan_seen <- true;
               t.plan_mark <- Some (cfg.activate_epoch, cfg.fingerprint);
               Lwt.return (Ok ()))
        end
    end

let record_set_epoch t epoch =
  t.set_epoch <- Some (Option.fold ~none:epoch ~some:(Int64.max epoch) t.set_epoch)

let maybe_activate_scheduled_validator_set_raw t ~target_epoch =
  let open Lwt.Syntax in
  let* cfg_opt = load_validator_set_plan t in
  match cfg_opt with
  | None -> Lwt.return_unit
  | Some cfg ->
    if Int64.compare target_epoch cfg.activate_epoch < 0 then
      Lwt.return_unit
    else
      let choice =
        scheduled_choice
          ~policy:t.policy
          ~current:t.engine.vs
          ~chain_id:t.config.chain_id
          ~epoch_id:target_epoch
          cfg
      in
      match choice with
      | Error error -> invalid_arg (C_types.set_error_message error)
      | Ok (C_types.Active_set set) when not (C_types.same_voting_set set cfg.validator_set) ->
        Lwt.return_unit
      | Ok (C_types.Active_set validator_set | C_types.Pending_set validator_set) ->
      let current_hash = C_config.validator_set_hash t.engine.vs in
      let target_hash = C_config.validator_set_hash validator_set in
      if String.equal current_hash target_hash then begin
        let relief = Option.is_some t.relief_plan in
        let changed = C_quorum_policy.select t.policy target_epoch = C_quorum_policy.Stake
          && not (String.equal (C_config.validator_set_hash t.stake_vs)
          (C_config.validator_set_hash cfg.validator_set)) in
        t.relief_plan <- None;
        let* () =
          if relief || changed then
            t.on_validator_set_activated validator_set cfg.fingerprint
          else
            Lwt.return_unit
        in
        t.stake_vs <- cfg.validator_set;
        record_set_epoch t cfg.activate_epoch;
        Lwt.return_unit
      end
      else if Int64.compare cfg.activate_epoch t.engine.state.height < 0 then begin
        error_node t.config.my_addr
          "event = validator_set_activation_refused reason = old_plan activate_epoch = %Ld head = %Ld"
          cfg.activate_epoch
          t.engine.state.height;
        Lwt.return_unit
      end
      else begin
      let* () =
        t.on_validator_set_activated
          validator_set
          cfg.fingerprint
      in
      t.stake_vs <- cfg.validator_set;
      C_engine.replace_validator_set t.engine validator_set;
      record_set_epoch t cfg.activate_epoch;
      Hashtbl.clear t.round_peers;
      t.n_validators <- validator_set.C_types.n;
      Hashtbl.replace t.activated_validator_set_fingerprints cfg.fingerprint true;
      t.relief_plan <- None;
      log_node t.config.my_addr
        "event = validator_set_activated target_epoch = %Ld n = %d quorum = %d fingerprint = %s"
        target_epoch validator_set.n validator_set.quorum cfg.fingerprint;
      if C_types.is_validator validator_set t.config.my_addr then
        Lwt.return_unit
      else begin
        log_node t.config.my_addr
          "event = validator_set_observer target_epoch = %Ld"
          target_epoch;
        Lwt.return_unit
      end
      end

let maybe_activate_quorum_policy t ~target_epoch =
  let open Lwt.Syntax in
  let current = t.engine.vs in
  let effective =
    trusted_voting_set
      ~policy:t.policy
      ~chain_id:t.config.chain_id
      ~epoch_id:target_epoch
      t.stake_vs
  in
  if String.equal
       (C_config.validator_set_hash current)
       (C_config.validator_set_hash effective)
  then
    Lwt.return_unit
  else
    let fingerprint =
      C_config.validator_set_hash effective
      |> raw_to_hex
    in
    let* () = t.on_validator_set_activated effective fingerprint in
    C_engine.replace_validator_set t.engine effective;
    Hashtbl.clear t.round_peers;
    t.n_validators <- effective.n;
    log_node t.config.my_addr
      "event = validator_quorum_policy_activated target_epoch = %Ld n = %d quorum = %d total_weight = %s quorum_weight = %s fingerprint = %s"
      target_epoch
      effective.n
      effective.quorum
      (Z.to_string effective.total_weight)
      (Z.to_string effective.quorum_weight)
      fingerprint;
    Lwt.return_unit

let maybe_activate_scheduled_validator_set t ~target_epoch =
  let open Lwt.Syntax in
  let* () = maybe_activate_scheduled_validator_set_raw t ~target_epoch in
  maybe_activate_quorum_policy t ~target_epoch

let resource_committee_snapshot t ~activation_delay ~committee_size ~target_epoch ~source_seed =
  Resource_attestation_flow.select_snapshot
    ~activation_delay
    ~committee_size
    ~target_epoch
    ~source_seed
    (resource_attestation_pool t)

let maybe_activate_resource_committee t ~target_epoch =
  match t.config.resource_committee_config with
  | None -> Lwt.return_unit
  | Some cfg ->
      match Resource_attestation_flow.activated_source_epoch
        ~activation_delay:cfg.activation_delay ~target_epoch with
      | None -> Lwt.return_unit
      | Some source_epoch ->
          match cfg.source_seed_for_epoch source_epoch with
          | None -> Lwt.return_unit
          | Some source_seed ->
              match resource_committee_snapshot t
                ~activation_delay:cfg.activation_delay
                ~committee_size:cfg.committee_size
                ~target_epoch
                ~source_seed with
              | None -> Lwt.return_unit
              | Some snapshot
                when not (Resource_attestation_flow.ready_for_voting
                  ~minimum_weight:cfg.minimum_weight snapshot) ->
                  log_node t.config.my_addr
                    "event = resource_committee_pending target_epoch = %Ld source_epoch = %Ld weight = %s minimum = %Ld"
                    target_epoch snapshot.source_epoch (Z.to_string snapshot.total_weight) cfg.minimum_weight;
                  Lwt.return_unit
              | Some snapshot ->
                  match Resource_attestation_flow.validator_set_of_committee
                    ~pubkey_of_node:cfg.pubkey_of_node snapshot.committee with
                  | None ->
                      log_node t.config.my_addr
                        "event = resource_committee_rejected target_epoch = %Ld reason = missing_pubkey"
                        target_epoch;
                      Lwt.return_unit
                  | Some validator_set ->
                      let validator_set = voting_set
                        ~policy:t.policy ~chain_id:t.config.chain_id ~epoch_id:target_epoch validator_set in
                      t.stake_vs <- validator_set;
                      C_engine.replace_validator_set t.engine validator_set;
                      Hashtbl.clear t.round_peers;
                      t.n_validators <- validator_set.C_types.n;
                      let root_hex = raw_to_hex snapshot.committee_root in
                      log_node t.config.my_addr
                        "event = resource_committee_activated target_epoch = %Ld source_epoch = %Ld n = %d quorum = %d weight = %s root = %s"
                        target_epoch snapshot.source_epoch
                        validator_set.n validator_set.quorum (Z.to_string snapshot.total_weight)
                        (String.sub root_hex 0 (min 16 (String.length root_hex)));
                      cfg.on_committee_selected snapshot

let leader_work t =
  if t.running
     && vote_allowed t
     && pace_left t = 0L
     && C_engine.am_i_leader t.engine
     && t.engine.state.step = C_types.ProposeStep then begin
    let gen = t.engine.generation in
    let height = t.engine.state.height in
    let round = t.engine.state.round in
    let step = t.engine.state.step in
    if proposal_retry_pending t ~gen ~height ~round ~step then
      None
    else begin
      match t.proposal_build with
      | Some _ -> None
      | None ->
        Some {
          gen;
          height;
          round;
          step;
          started_at = Mtime_clock.elapsed_ns ();
        }
    end
  end else None

let finish_build t work plan =
  if not t.running || not (proposal_work_current t work) then false
  else
    match plan with
    | Some plan when vote_allowed t && C_engine.am_i_leader t.engine ->
      C_engine.do_propose ?parent_commit:plan.parent_commit t.engine
        plan.header plan.tx_hashes ~sign_fn:t.config.sign_fn;
      t.engine.state.step <> work.step
    | Some _ -> false
    | None ->
      t.proposal_retry <- Some { work with started_at = Mtime_clock.elapsed_ns () };
      log_node t.config.my_addr "event = make_proposal_none height = %Ld round = %d"
        work.height work.round;
      false

let try_current_leader_proposal t =
  let open Lwt.Syntax in
  match leader_work t with
  | None -> Lwt.return_false
  | Some work ->
    t.proposal_retry <- None;
    t.proposal_build <- Some work;
    let* plan = Lwt.finalize
      (fun () -> C_proposal_work_gate.run t.proposal_work_gate ~key:(window_key work)
        ~relevant:(fun () -> t.running && vote_allowed t
          && C_engine.am_i_leader t.engine && proposal_work_current t work)
        (fun () -> t.config.make_proposal work.height))
      (fun () ->
        clear_proposal_build t ~gen:work.gen ~height:work.height
          ~round:work.round ~step:work.step;
        Lwt.return_unit)
    in
    Lwt.return (finish_build t work plan)

let admit_resource_attestation t attestation =
  match t.config.resource_committee_config with
  | None ->
      Resource_attestation_check.Reject
        Resource_attestation_check.Disabled
  | Some cfg ->
      match cfg.source_seed_for_epoch attestation.Resource_attestations.epoch_id with
      | None -> Resource_attestation_check.Quarantine Resource_attestation_check.MissingChallenge
      | Some source_seed ->
          let challenge = Resource_attestation_flow.challenge source_seed in
          let window = Resource_attestation_check.{
            current_epoch = t.config.local_head_epoch ();
            fraud_window = cfg.fraud_window;
            future_window = cfg.future_window;
          } in
          Resource_attestation_check.ingest
            ~chain_id:t.config.chain_id
            ~challenge
            ~window
            ~pubkey_of_node:cfg.pubkey_of_node
            t.resource_check
            attestation

let proposal_wait_delay attempt =
  let ms =
    match attempt with
    | 0 | 1 -> 0
    | 2 -> 500
    | 3 -> 1_000
    | 4 -> 2_000
    | _ -> 4_000
  in
  Int64.mul (Int64.of_int ms) 1_000_000L

let proposal_wait_id (p : C_types.propose) =
  C_hash.proposal_id p.header

let clear_proposal_wait t (p : C_types.propose) =
  let pid = proposal_wait_id p in
  let keep = function
    | Some wait when wait.pid = pid && wait.proposal.round = p.round -> None
    | wait -> wait in
  t.proposal_wait <- keep t.proposal_wait;
  t.past_wait <- keep t.past_wait

let separate_proposal_wait t =
  match t.proposal_wait with
  | Some wait when wait.proposal.round < t.engine.state.round ->
    t.proposal_wait <- None;
    if proposal_verify_current t wait.proposal then
      (match t.past_wait with
       | Some prior when prior.proposal.round > wait.proposal.round -> ()
       | _ -> t.past_wait <- Some wait)
  | _ -> ()

let retain_proposal_wait ?(initial = false) t ~route (p : C_types.propose) =
  separate_proposal_wait t;
  let pid = proposal_wait_id p in
  let past = p.round < t.engine.state.round in
  let prior = if past then t.past_wait else t.proposal_wait in
  let keep_prior =
    match prior with
    | Some wait when proposal_verify_current t wait.proposal ->
      (if past then wait.proposal.round > p.round else wait.proposal.round < p.round)
      || (wait.proposal.round = p.round && (wait.pid <> pid || initial))
    | Some _
    | None -> false
  in
  if keep_prior then
    (match prior with
     | Some wait when wait.proposal.round < p.round ->
       ignore (defer_pending_proposal t p)
     | Some _ | None -> ())
  else begin
    Option.iter (fun wait ->
      if wait.pid <> pid || wait.proposal.round <> p.round then
        ignore (defer_pending_proposal t wait.proposal)) prior;
    let attempt =
      if initial then 0
      else match prior with
      | Some wait when wait.pid = pid
                       && wait.proposal.round = p.round ->
        min 16 (wait.attempt + 1)
      | Some _
      | None -> 1
    in
    let retry_at =
      Int64.add
        (t.proof_clock ())
        (proposal_wait_delay attempt)
    in
    let wait = Some {
      pid;
      proposal = p;
      route;
      attempt;
      retry_at;
    } in
    if past then t.past_wait <- wait else t.proposal_wait <- wait;
    if not initial then log_node t.config.my_addr
      "event = proposal_wait epoch = %Ld round = %d attempt = %d"
      p.epoch_id
      p.round
      attempt
  end

let check_proposal_frame t (p : C_types.propose) =
  let signature_valid =
    match C_types.pubkey_of_addr t.engine.vs p.proposer with
    | None -> false
    | Some pubkey -> C_hash.verify_propose ~pubkey_raw:pubkey p
  in
  let envelope_valid =
    C_types.proposal_is_well_formed
      ~chain_id:t.config.chain_id
      ~validator_set:t.engine.vs
      p
    && proposal_tx_list_matches_header p
    && C_hash.parent_commit_hash_opt p.parent_commit
       = p.header.parent_commit_hash
  in
  proposal_verify_current t p
  && ((signature_valid && envelope_valid)
    || (C_engine.past_proposal_needed t.engine p
      && C_engine.proof_proposal_valid ~chain_id:t.config.chain_id ~validator_set:t.engine.vs p))

let finish_check t ~route (p : C_types.propose) preview =
  match preview with
  | None ->
    clear_proposal_wait t p;
    Lwt.return_unit
  | Some _ when not t.running || not (check_proposal_frame t p) ->
    clear_proposal_wait t p;
    Lwt.return_unit
  | Some Proposal_wait ->
    retain_proposal_wait t ~route p;
    Lwt.return_unit
  | Some verdict ->
    clear_proposal_wait t p;
    let accepted = verdict = Proposal_accept in
    if p.round < t.engine.state.round then
      ignore (C_engine.learn_past_proposal t.engine p
        ~execute_fn:(fun _ -> accepted))
    else begin
      if accepted && p.round > t.engine.state.round then defer_verified_proposal t p;
      C_engine.on_propose t.engine p ~verify_fn:(verify_engine_signature t)
        ~execute_fn:(fun _ -> accepted) ~sign_fn:t.config.sign_fn;
      if accepted then queue_verified_proposal t route p
    end;
    (match keep_polc t p.round ~required:false with
     | Ok () -> () | Error reason -> hold_vote_log t reason);
    Lwt.return_unit

let check_work t proposal route =
  let work = {
    gen = t.engine.generation;
    height = t.engine.state.height;
    round = t.engine.state.round;
    step = t.engine.state.step;
    started_at = Mtime_clock.elapsed_ns ();
  } in
  Check_proposal (work, proposal, route)

let waiting_work t =
  separate_proposal_wait t;
  match t.proposal_wait with
  | Some wait when not (proposal_verify_current t wait.proposal) ->
    t.proposal_wait <- None;
    None
  | Some wait when wait.proposal.round > t.engine.state.round
                   && Hashtbl.mem t.pending_proposals
                        (proposal_round_key t.engine.state.height t.engine.state.round) ->
    None
  | Some wait when Int64.compare
                     (t.proof_clock ())
                     wait.retry_at >= 0 ->
    if wait.attempt > 0 then log_node t.config.my_addr
      "event = proposal_retry epoch = %Ld round = %d attempt = %d"
      wait.proposal.epoch_id
      wait.proposal.round
      wait.attempt;
    Some (check_work t wait.proposal wait.route)
  | Some _
  | None -> None

let past_work t =
  match t.past_wait with
  | Some wait when not (C_engine.past_proposal_needed t.engine wait.proposal) ->
    t.past_wait <- None;
    None
  | Some wait when Int64.compare (t.proof_clock ()) wait.retry_at >= 0 ->
    Some (check_work t wait.proposal wait.route)
  | _ -> None

let pending_work t =
  let height = t.engine.state.height in
  let round = t.engine.state.round in
  Hashtbl.filter_map_inplace
    (fun _ (p : C_types.propose) ->
      if p.epoch_id < height || (p.epoch_id = height && p.round < round)
      then None else Some p)
    t.pending_proposals;
  let key = proposal_round_key height round in
  match Hashtbl.find_opt t.pending_proposals key with
  | None -> None
  | Some p ->
    Hashtbl.remove t.pending_proposals key;
    log_node t.config.my_addr
      "event = replay_pending_proposal epoch = %Ld round = %d"
      height
      round;
    Some (check_work t p Publish_verified_proposal)

let next_proposal_work t =
  if not t.running || not (C_work_slot.idle t.proposal_slot) then None
  else
    match waiting_work t with
    | Some _ as work -> work
    | None ->
      match pending_work t with
      | Some _ as work -> work
      | None -> match past_work t with
        | Some _ as work -> work
        | None -> Option.map (fun work -> Build_proposal work) (leader_work t)

let move_proposal_slot t message =
  let slot, effects = C_work_slot.step t.proposal_slot message in
  t.proposal_slot <- slot;
  effects

let run_proposal_work t job =
  let open Lwt.Syntax in
  Lwt.catch
    (fun () ->
      match job with
      | Check_proposal (work, p, _) ->
        let+ verdict = C_proposal_work_gate.run t.proposal_work_gate ~key:(window_key work)
          ~relevant:(fun () -> t.running && work.gen = t.engine.generation
            && check_proposal_frame t p)
          (fun () ->
            t.proposal_verify <- Some work;
            let+ result = t.config.verify_proposal p in Some result)
        in
        Checked_proposal verdict
      | Build_proposal work ->
        let+ plan = C_proposal_work_gate.run t.proposal_work_gate ~key:(window_key work)
          ~relevant:(fun () -> t.running && vote_allowed t
            && C_engine.am_i_leader t.engine && proposal_work_current t work)
          (fun () -> t.config.make_proposal work.height)
        in
        Built_proposal plan)
    (fun exn -> Lwt.return (Proposal_failed (Printexc.to_string exn)))

let finish_proposal_work t job reply =
  match job with
  | Check_proposal (work, p, route) ->
    if not t.running || work.gen <> t.engine.generation then Lwt.return_unit
    else
      (match reply with
       | Checked_proposal verdict -> finish_check t ~route p verdict
       | Proposal_failed reason ->
         warn_node t.config.my_addr
           "event = proposal_verify_wait epoch = %Ld round = %d reason = %s"
           p.epoch_id p.round reason;
         finish_check t ~route p (Some Proposal_wait)
       | Built_proposal _ -> Lwt.fail_with "proposal reply type differs")
  | Build_proposal work ->
    clear_proposal_build t ~gen:work.gen ~height:work.height
      ~round:work.round ~step:work.step;
    (match reply with
     | Built_proposal plan ->
       ignore (finish_build t work plan);
       Lwt.return_unit
     | Proposal_failed reason ->
       warn_node t.config.my_addr
         "event = make_proposal_failed height = %Ld round = %d reason = %s"
         work.height work.round reason;
       ignore (finish_build t work None);
       Lwt.return_unit
     | Checked_proposal _ -> Lwt.fail_with "proposal reply type differs")

let vote_type_rank = function
  | C_types.Prevote -> 0
  | C_types.Precommit -> 1

let compare_future_vote (left : C_types.vote) (right : C_types.vote) =
  match
    Int.compare
      (vote_type_rank left.vote_type)
      (vote_type_rank right.vote_type)
  with
  | 0 ->
    (match Int.compare left.round right.round with
     | 0 -> String.compare left.validator right.validator
     | value -> value)
  | value -> value

let replay_future_votes t =
  let height = t.engine.state.height in
  let round = t.engine.state.round in
  let ready = ref [] in
  Hashtbl.filter_map_inplace
    (fun _ (vote : C_types.vote) ->
      if vote.epoch_id < height then
        None
      else if vote.epoch_id = height && vote.round = round then begin
        ready := vote :: !ready;
        None
      end else
        Some vote)
    t.future_votes;
  let evidence =
    List.sort compare_future_vote !ready
    |> List.filter_map (fun (vote : C_types.vote) ->
    match C_types.pubkey_of_addr t.engine.vs vote.validator with
    | Some pubkey when C_hash.verify_vote ~pubkey_raw:pubkey vote ->
      (match C_engine.conflicting_vote t.engine vote with
       | Some prior ->
         record_vote_conflict ~validator_set:t.engine.vs t prior vote
       | None ->
         C_engine.on_vote t.engine vote ~sign_fn:t.config.sign_fn;
         None)
    | _ -> None)
  in
  (match !ready with
   | [] -> ()
   | _ ->
     log_node t.config.my_addr
       "event = replay_future_votes epoch = %Ld round = %d count = %d"
       height
       round
       (List.length !ready));
  evidence

let fold_event t (finalize : C_types.finalize) =
  match finalize.parent_commit with
  | None -> None
  | Some commit ->
    let certificate = commit.C_types.certificate in
    let signed =
      List.exists
        (fun (vote : C_types.vote) ->
          String.equal vote.validator t.config.my_addr)
        certificate.precommits
    in
    if signed then None
    else
      match
        C_vote_log.find_statement
          t.vote_log
          ~chain_id:t.config.chain_id
          ~validator:t.config.my_addr
          ~epoch_id:certificate.epoch_id
          ~round:certificate.commit_round
          ~vote_type:C_types.Precommit
          ~proposal_id:certificate.proposal_id
      with
      | Ok None -> None
      | Ok (Some vote) -> Some (vote, commit)
      | Error reason ->
        hold_vote_log t ("finalized parent vote lookup failed: " ^ reason);
        None

let notify_fold t ~next_epoch event =
  try t.on_fold ~next_epoch event
  with exn ->
    warn_node t.config.my_addr
      "event = set_fold_notice_failed epoch = %Ld reason = %s"
      next_epoch
      (Printexc.to_string exn)

let collect_final t validator_set (final : C_types.finalize) =
  if not (t.collect_parent final.epoch_id) then None else
  let parent = C_types.{validator_set; certificate = certificate_of_finalize final} in
  let votes = match t.parent_votes with
    | Some votes when C_parent_votes.same votes parent -> C_parent_votes.observe votes final; votes
    | _ -> C_parent_votes.create parent in
  List.iter (fun (v : C_types.vote) ->
    if v.validator <> t.config.my_addr then C_parent_votes.note votes v)
    (C_engine.precommits_for_pid t.engine ~round:final.commit_round final.proposal_id);
  Some votes

let local_commit t (final : C_types.finalize) =
  let address = t.config.my_addr in
  if t.collect_parent final.epoch_id then
    match C_types.pubkey_of_addr t.engine.vs address with
    | None -> ()
    | Some key ->
      let included = List.exists (fun (v : C_types.vote) -> v.validator = address) final.precommits in
      let recorded = match C_vote_log.find_statement t.vote_log ~chain_id:final.chain_id ~validator:address
        ~epoch_id:final.epoch_id ~round:final.commit_round ~vote_type:C_types.Precommit ~proposal_id:final.proposal_id with
        | Ok (Some vote) when C_hash.verify_vote ~pubkey_raw:key vote ->
          Option.iter (fun votes -> C_parent_votes.note votes vote) t.parent_votes;
          if not included && t.running && vote_allowed t then C_relay.offer t.saved_relay
            ~generation:t.engine.generation ~key:(vote_key vote)
            Frame.{msg_type = msg_cons_vote; payload = C_codec.encode_vote vote};
          "yes"
        | Ok None when t.vote_fault = None && t.vote_log_issue = None && not !(t.finality_proof_needed) -> "no"
        | _ -> "unknown" in
      log_node address "event = local_commit chain = %s epoch = %Ld round = %d proposal = %s recorded = %s included = %b"
        final.chain_id final.epoch_id final.commit_round (raw_to_hex final.proposal_id) recorded included

let note_parent_vote t (v : C_types.vote) =
  if v.validator <> t.config.my_addr then begin
    (match t.engine.pending_finalized with
     | Some final when t.collect_parent v.epoch_id && finalized_vote ~height:t.engine.state.height
         ~address:v.validator (Some final) v ->
       let parent = C_types.{validator_set = t.engine.vs; certificate = certificate_of_finalize final} in
       if not (Option.fold ~none:false ~some:(fun votes -> C_parent_votes.same votes parent) t.parent_votes) then
         t.parent_votes <- collect_final t t.engine.vs final
     | _ -> ());
    Option.iter (fun votes -> C_parent_votes.note votes v) t.parent_votes
  end

let trim_certificates t =
  let height = t.engine.state.height in
  t.held_certificates <- List.filter (fun (epoch, _) ->
    epoch > t.engine.finalized_height &&
    (epoch = height || height <> Int64.max_int && epoch = Int64.succ height)) t.held_certificates

let hold_certificate t (f : C_types.finalize) peer =
  trim_certificates t;
  t.held_certificates <- (f.epoch_id, (f, peer)) :: List.remove_assoc f.epoch_id t.held_certificates

let rec process_outputs_once t =
  let open Lwt.Syntax in
  sync_round_requests t;
  (match t.value_restore with
   | Some proposal ->
     t.value_restore <- None;
     if check_proposal_frame t proposal then
       retain_proposal_wait ~initial:true t ~route:Publish_verified_proposal proposal
   | None -> ());
  let search = try proof_search_step t ~now:(t.proof_clock ()) with exn ->
    hold_vote_log t "proof search transition failed";
    warn_node t.config.my_addr "event = proof_search_failed error = %s" (Printexc.to_string exn);
    None in
  let* () = match search with
    | None -> Lwt.return_unit
    | Some round -> broadcast_round_sync_at t ~round in
  C_relay.progress t.proposal_relay ~generation:t.engine.generation;
  let* () = maybe_activate_relief t in
  let* () = Lwt_list.iter_s
    (function
      | C_work_slot.Deliver (job, reply) -> finish_proposal_work t job reply
      | C_work_slot.Run _ | C_work_slot.Complete _ ->
        Lwt.fail_with "proposal completion started work")
    (move_proposal_slot t C_work_slot.Take)
  in
  C_engine.on_ready t.engine ~sign_fn:t.config.sign_fn;
  let* () = opening_work t (fun () -> process_outputs t) in
  let replayed_evidence = replay_future_votes t in
  let* () =
    Lwt_list.iter_s
      (fun evidence ->
        Octra_net.P2p_swarm.broadcast t.swarm
          (vote_evidence_frame evidence))
      replayed_evidence
  in
  replay_deferred_proposal t;
  trim_certificates t;
  let* () = match List.assoc_opt t.engine.state.height t.held_certificates with
    | Some (final, peer) when Int64.pred final.epoch_id = t.config.local_head_epoch ()
                      && not (t.parent_pending ()) ->
      t.held_certificates <- List.remove_assoc final.epoch_id t.held_certificates;
      (match current_certificate t final with
       | Ok () when C_engine.accept_finalize_batch t.engine final ->
         let payload = C_codec.encode_finalize final in
         remember_frame t Frame.msg_cons_finalize payload;
         log_node t.config.my_addr "event = successor_certificate epoch = %Ld status = accepted" final.epoch_id;
         Octra_net.P2p_swarm.broadcast_except ~proof:final.proposal_id t.swarm ~except:peer {msg_type = Frame.msg_cons_finalize; payload}
       | Error (`Parent reason | `Votes reason) ->
         warn_node t.config.my_addr "event = successor_certificate epoch = %Ld status = refused reason = %s" final.epoch_id reason;
         Lwt.return_unit
       | Ok () -> Lwt.return_unit)
    | Some _ | None -> Lwt.return_unit in
  let producer : C_round_request.token = {
    scope = round_request_scope t;
    life = t.round_requests.life;
  } in
  let outputs = C_engine.drain_outputs t.engine in
  let requests = List.filter_map (function
    | C_engine.RequestRoundEvidence round -> Some (round, C_engine.polc_request_stamp t.engine round)
    | _ -> None) outputs in
  let requests_current () =
    producer.scope = round_request_scope t && producer.life = t.round_requests.life in
  List.iter (fun o ->
    let name = match o with
      | C_engine.SendPropose _ -> "SendPropose"
      | C_engine.SendVote _ -> "SendVote"
      | C_engine.SendFinalize _ -> "SendFinalize"
      | C_engine.RequestProposal _ -> "RequestProposal"
      | C_engine.RequestRoundEvidence _ -> "RequestRoundEvidence"
      | C_engine.ScheduleTimeout _ -> "ScheduleTimeout"
      | C_engine.Finalized _ -> "Finalized" in
    trace_node t.config.my_addr "event = engine_output output = %s" name
  ) outputs;
  let* () = flush_pending_votes t in
  let* () =
    Lwt_list.iter_s
      (fun output ->
        match output with
            | C_engine.SendPropose p ->
              trace_node t.config.my_addr
                "event = send_propose epoch = %Ld round = %d"
                p.epoch_id
                p.round;
              let payload = C_codec.encode_propose p in
              Octra_net.P2p_swarm.broadcast ~caller:"driver_propose" ~height:p.epoch_id t.swarm
                { msg_type = Frame.msg_cons_propose; payload }
            | C_engine.SendFinalize f ->
              trace_node t.config.my_addr
                "event = send_finalize epoch = %Ld round = %d pid = %s creator = %s precommits = %d"
                f.epoch_id
                f.commit_round
                (let h =
                   Digestif.SHA256.to_hex
                     (Digestif.SHA256.of_raw_string f.proposal_id)
                 in
                 if String.length h >= 16 then String.sub h 0 16 else h)
                (String.sub
                  f.header.creator_addr
                  0
                  (min 14 (String.length f.header.creator_addr)))
                (List.length f.precommits);
              let payload = C_codec.encode_finalize f in
              Octra_net.P2p_swarm.broadcast ~proof:f.proposal_id t.swarm
                { msg_type = Frame.msg_cons_finalize; payload }
            | C_engine.RequestProposal { round; proposal_id } ->
              if requests_current () then start_proposal_fetch t ~round ~proposal_id
              else Lwt.return_unit
            | C_engine.RequestRoundEvidence round ->
              let stamp = Option.value (List.assoc_opt round requests) ~default:None in
              if requests_current () then broadcast_round_sync_at ~stamp t ~round
              else begin
                report_round_query t {token = producer; round; stamp} ~sent:false;
                Lwt.return_unit
              end
            | C_engine.ScheduleTimeout { step; round; delay_ms; generation } ->
              let pace_s =
                if step = C_types.ProposeStep && generation = t.engine.generation then
                  Int64.to_float (pace_left t) /. 1e9
                else 0.0
              in
              if step = C_types.ProposeStep && generation = t.engine.generation then
                C_proposal_work_gate.start t.proposal_work_gate
                  ~key:C_proposal_work_gate.{gen = generation; height = t.engine.state.height; round} ~delay:pace_s
                  ~duration:(float_of_int delay_ms /. 1000.);
              Lwt.async (fun () ->
                let* () =
                  Lwt_unix.sleep (pace_s +. float_of_int delay_ms /. 1000.0)
                in
                let rec fire () =
                  if not t.running then Lwt.return_unit
                  else if
                    step = C_types.ProposeStep
                    && proposal_build_active t ~generation ~round ~step
                    && proposal_build_grace_left t ~generation ~round ~step
                  then begin
                    log_node t.config.my_addr
                      "event = defer_propose_timeout reason = proposal_build_active height = %Ld round = %d"
                      t.engine.state.height
                      round;
                    let* () = Lwt_unix.sleep 0.5 in
                    fire ()
                  end else if
                    step = C_types.ProposeStep
                    && proposal_verify_grace_left t ~generation ~round ~step
                  then begin
                    log_node t.config.my_addr
                      "event = defer_propose_timeout reason = proposal_verify_active height = %Ld round = %d"
                      t.engine.state.height
                      round;
                    let* () = Lwt_unix.sleep 0.5 in
                    fire ()
                  end else begin
                    C_engine.on_timeout
                      t.engine
                      ~step
                      ~round
                      ~generation
                      ~sign_fn:t.config.sign_fn;
                    process_outputs t
                  end
                in
                fire ());
              let* () =
                broadcast_round_sync
                  t
                  ~request:(round_sync_request_for_step step)
              in
              if step = C_types.ProposeStep then ask_past t else Lwt.return_unit
            | C_engine.SendVote (v, proposal) ->
              if finalized_vote ~height:t.engine.state.height
                ~address:t.config.my_addr t.engine.pending_finalized v then begin
                let* stored = saved_vote ?proposal t v in
                log_node t.config.my_addr
                  "event = finalized_vote epoch = %Ld round = %d stored = %b"
                  v.epoch_id v.round (Option.is_some stored);
                Lwt.return_unit
              end else if not (vote_still_relevant t v) then begin
                log_node t.config.my_addr
                  "event = drop_old_vote type = %s epoch = %Ld round = %d height = %Ld"
                  (vote_step_label v.vote_type)
                  v.epoch_id
                  v.round
                  t.engine.state.height;
                Lwt.return_unit
              end else if not (vote_allowed t) then begin
                let* stored = saved_vote t v in
                match stored with
                | None ->
                  error_node t.config.my_addr
                    "event = refuse_vote_queue type = %s epoch = %Ld round = %d"
                    (vote_step_label v.vote_type)
                    v.epoch_id
                    v.round;
                  Lwt.return_unit
                | Some vote ->
                  queue_vote t vote;
                  log_node t.config.my_addr
                    "event = queue_vote_not_ready type = %s epoch = %Ld round = %d pending = %d"
                    (vote_step_label vote.vote_type)
                    vote.epoch_id
                    vote.round
                    (pending_vote_count t);
                  Lwt.return_unit
              end else
                let* _ = broadcast_vote t ?proposal v in
                Lwt.return_unit
            | C_engine.Finalized { epoch_id; finalize } ->
              let validator_set = t.engine.vs in
              t.parent_votes <- collect_final t validator_set finalize;
              local_commit t finalize;
              t.finalized_set <- Some (epoch_id, validator_set);
              let header = finalize.header in
              let round = finalize.commit_round in
              let fold = fold_event t finalize in
              log_node t.config.my_addr
                "event = finalized epoch = %Ld round = %d creator = %s root = %s"
                epoch_id
                round
                (String.sub
                  header.creator_addr
                  0
                  (min 14 (String.length header.creator_addr)))
                (let h =
                   Digestif.SHA256.to_hex
                     (Digestif.SHA256.of_raw_string
                       header.proposed_state_root)
                 in
                 if String.length h >= 16 then String.sub h 0 16 else h);
              let* () =
                t.config.on_finalized
                  ~validator_set
                  finalize
              in
              if not (C_engine.ack_finalized t.engine finalize) then
                failwith "finalized output is not pending";
              let next = Int64.add epoch_id 1L in
              if Int64.compare t.engine.state.height next >= 0 then begin
                notify_fold t ~next_epoch:next fold;
                log_node t.config.my_addr
                  "event = finalized_ack epoch = %Ld height = %Ld"
                  epoch_id
                  t.engine.state.height;
                Lwt.return_unit
              end else
              let vote_log_ready =
                match C_vote_log.set_floor t.vote_log ~through_epoch:epoch_id with
                | Error reason ->
                  hold_vote_log t reason;
                  false
                | Ok () ->
                  (match
                     C_vote_log.prune t.vote_log
                       ~through_epoch:(Int64.pred epoch_id)
                   with
                   | Ok () -> true
                   | Error reason ->
                     hold_vote_log t reason;
                     false)
              in
              (match C_sync_log.prune t.sync_log ~through_epoch:epoch_id with
               | Ok () -> ()
               | Error reason ->
                 warn_node t.config.my_addr
                   "event = round_sync_prune_failed epoch = %Ld reason = %s"
                   epoch_id
                   reason);
              (match C_relief_log.prune t.relief_log ~through_epoch:epoch_id with
               | Ok () -> ()
               | Error reason ->
                 warn_node t.config.my_addr
                   "event = validator_set_relief_prune_failed epoch = %Ld reason = %s"
                   epoch_id
                   reason);
              let* () =
                maybe_activate_scheduled_validator_set
                  t
                  ~target_epoch:next
              in
              let* () =
                maybe_activate_resource_committee
                  t
                  ~target_epoch:next
              in
              notify_fold t ~next_epoch:next fold;
              Hashtbl.clear t.durable_votes;
              t.proof_lock <- None;
              Hashtbl.clear t.round_peers;
              t.vote_fault <- None;
              if vote_log_ready then t.vote_log_issue <- None;
              C_engine.start_height t.engine next;
              resume_local_vote t;
              let now_ns = Mtime_clock.elapsed_ns () in
              let time_rule = t.time_for ~epoch_id:next in
              let slot_ns =
                Int64.mul (Epoch_time.minimum_ms time_rule) 1_000_000L
              in
              let target_ns = Int64.add t.epoch_start_mono slot_ns in
              let monotonic_remaining_ns = Int64.sub target_ns now_ns in
              let epoch_time_remaining_ns =
                Int64.mul
                  (Epoch_time.delay_ms ~rule:time_rule
                     ~now:(Unix.gettimeofday ())
                     ~previous:header.ts)
                  1_000_000L
              in
              let remaining_ns =
                if epoch_time_remaining_ns > monotonic_remaining_ns then
                  epoch_time_remaining_ns
                else
                  monotonic_remaining_ns
              in
              let carry_ms =
                if now_ns > target_ns then
                  Int64.div
                    (Int64.sub now_ns target_ns)
                    1_000_000L
                else
                  0L
              in
              let wait_ms =
                if remaining_ns > 0L then
                  Int64.div remaining_ns 1_000_000L
                else
                  0L
              in
              log_node t.config.my_addr
                "event = epoch_pacer height = %Ld carry_ms = %Ld wait_ms = %Ld"
                next
                carry_ms
                wait_ms;
              clear_pace t;
              let plan = C_pace.make ~height:next
                ~generation:t.engine.generation ~now:now_ns
                ~started:t.epoch_start_mono ~interval:slot_ns
                ~delay:epoch_time_remaining_ns
              in
              (match plan with
               | Some plan when t.running ->
                 let wait = Lwt_unix.sleep (Int64.to_float remaining_ns /. 1e9) in
                 t.pace <- Some { plan; wait };
                 Lwt.async (fun () ->
                   Lwt.catch
                     (fun () ->
                       let* () = wait in
                       if Option.map (fun pending -> pending.plan) t.pace <> Some plan then
                         Lwt.return_unit
                       else begin
                         t.pace <- None;
                         if not t.running || not (C_pace.current plan
                           ~height:t.engine.state.height
                           ~generation:t.engine.generation) then
                           Lwt.return_unit
                         else begin
                           t.epoch_start_mono <- Mtime_clock.elapsed_ns ();
                           process_outputs t
                         end
                       end)
                     (function Lwt.Canceled -> Lwt.return_unit | exn -> Lwt.fail exn))
               | Some _ | None -> t.epoch_start_mono <- now_ns);
              let* () = process_outputs t in
              Lwt.return_unit)
      outputs
  in
  (match next_proposal_work t with
   | None -> ()
   | Some job ->
     List.iter
       (function
         | C_work_slot.Run (id, job) ->
           (match job with
            | Check_proposal (work, _, _) -> t.proposal_verify <- Some work
            | Build_proposal work ->
              t.proposal_retry <- None;
              t.proposal_build <- Some work);
           let finish reply =
             List.iter (function
               | C_work_slot.Complete (Check_proposal (work, _, _)) ->
                 if t.proposal_verify = Some work then t.proposal_verify <- None
               | C_work_slot.Complete (Build_proposal work) ->
                 if t.proposal_build = Some work then t.proposal_build <- None
               | C_work_slot.Run _ | C_work_slot.Deliver _ ->
                 failwith "proposal finish produced work")
               (move_proposal_slot t (C_work_slot.Finish (id, reply)));
             if t.running && C_work_slot.ready t.proposal_slot then
               Lwt.async (fun () -> Lwt.catch
                 (fun () -> process_outputs t)
                 (fun exn ->
                   error_node t.config.my_addr
                     "event = proposal_delivery_failed reason = %s"
                     (Printexc.to_string exn);
                   Lwt.return_unit))
           in
           Lwt.on_any (run_proposal_work t job) finish
             (fun exn -> finish (Proposal_failed (Printexc.to_string exn)))
         | C_work_slot.Deliver _ | C_work_slot.Complete _ ->
           failwith "proposal submit delivered a reply")
       (move_proposal_slot t (C_work_slot.Submit job)));
  drain_round_requests t
and process_outputs t =
  let open Lwt.Syntax in
  let actor, request = C_output_actor.request t.output_actor in
  t.output_actor <- actor;
  match request with
  | C_output_actor.Join -> Lwt.return_unit
  | C_output_actor.Start ->
    let step () =
      let* () = process_outputs_once t in
      let actor, completion = C_output_actor.complete t.output_actor in
      t.output_actor <- actor;
      Lwt.return completion
    in
    let fail _ =
      t.output_actor <- C_output_actor.fail t.output_actor
    in
    C_output_actor.drain ~step ~fail

let finality_proof_target t (finalize : C_types.finalize) =
  !(t.finality_proof_needed)
  && Int64.equal finalize.epoch_id (t.config.local_head_epoch ())
  && Int64.equal t.engine.state.height (Int64.succ finalize.epoch_id)

let accept_finality_proof t finalize =
  if not (finality_proof_target t finalize) then
    Lwt.return_unit
  else
    Lwt.catch
      (fun () ->
        let selected = match C_quorum_policy.select t.policy t.engine.state.height, t.finality_set with
          | C_quorum_policy.Stake, Some resolve -> resolve finalize.C_types.epoch_id
          | C_quorum_policy.Stake, None -> Error "historical validator resolver is missing"
          | _ -> Ok t.engine.vs in
        match selected with
        | Error reason ->
          warn_node t.config.my_addr "event = finality_proof status = refused reason = %s" reason;
          Lwt.return_unit
        | Ok validator_set ->
        match
          t.check_finality_proof validator_set finalize
        with
        | Error reason ->
          warn_node t.config.my_addr
            "event = finality_proof status = refused reason = local_binding detail = %s"
            reason;
          Lwt.return_unit
        | Ok () ->
          let verify_vote (vote : C_types.vote) =
            match C_types.pubkey_of_addr validator_set vote.validator with
            | Some pubkey -> C_hash.verify_vote ~pubkey_raw:pubkey vote
            | None -> false
          in
          begin
            match
              C_qc.validate_finalize
                ~policy:t.policy
                ~chain_id:t.config.chain_id
                ~validator_set
                ~verify_vote
                finalize
            with
            | C_qc.Invalid reason ->
              warn_node t.config.my_addr
                "event = finality_proof status = refused reason = qc_%s"
                reason;
              Lwt.return_unit
            | C_qc.Valid ->
              let open Lwt.Syntax in
              let* repaired = t.on_finality_proof validator_set finalize in
              if not repaired then
                Lwt.return_unit
              else begin
                t.finality_proof_needed := false;
                clear_finality_proof_requests t;
                log_node t.config.my_addr
                  "event = finality_proof status = repaired epoch = %Ld"
                  finalize.epoch_id;
                let* () = broadcast_round_sync t ~request:true in
                process_outputs t
              end
          end)
      (fun exn ->
        warn_node t.config.my_addr
          "event = finality_proof status = refused reason = local_error detail = %s"
          (Printexc.to_string exn);
        Lwt.return_unit)

let close_finality_query_windows t =
  Hashtbl.iter
    (fun request_id _ ->
      Hashtbl.remove t.catchup_query_windows request_id)
    t.finality_query_requests;
  Hashtbl.clear t.finality_query_requests

let send_missing_finalize ?(signers = false) t ~epoch_id peer_ids =
  match peer_ids with
  | [] -> Lwt.return_unit
  | _ ->
    let now = Mtime_clock.elapsed_ns () in
    match C_finality_query.plan ~now ~epoch:epoch_id t.finality_query with
    | C_finality_query.Wait
    | C_finality_query.Rest -> Lwt.return_unit
    | C_finality_query.Send next ->
      t.finality_query <- next;
      let attempts =
        match next with
        | C_finality_query.Idle -> 0
        | C_finality_query.Sent sent -> sent.attempts
      in
      let peer_ids = if not signers then peer_ids else
        let count = List.length peer_ids in
        let space = C_types.space ~policy:t.policy ~chain_id:t.config.chain_id ~epoch_id t.engine.vs in
        let width = C_measure.fanout space in
        if count <= width then peer_ids else
          let offset = (Hashtbl.hash (t.config.my_addr, epoch_id) mod count + (attempts - 1) * width) mod count in
          List.filteri (fun index _ -> (index + count - offset) mod count < width) peer_ids in
      close_finality_query_windows t;
      let request_id =
        Octra_net.Hash_domain.hash
          "octra:finality_query_request"
          (Printf.sprintf
             "%s:%Ld:%d:%Ld"
             t.config.my_addr
             epoch_id
             attempts
             now)
        |> C_hash.mark_complete_catchup_request
      in
      let query = C_codec.{
        chain_id = t.config.chain_id;
        request_id;
        from_epoch = epoch_id;
        max_epochs = 1;
      } in
      let frame = {
        Frame.msg_type = Frame.msg_query_catchup_range_full;
        payload = C_codec.encode_catchup_query_range query;
      } in
      Hashtbl.replace
        t.catchup_query_windows
        request_id
        { from_epoch = epoch_id; max_epochs = 1;
          replies = C_reply_window.create ~deadline:Int64.max_int peer_ids };
      Hashtbl.replace t.finality_query_requests request_id epoch_id;
      log_node t.config.my_addr
        "event = request_missing_finalize epoch = %Ld peers = %d attempt = %d"
        epoch_id
        (List.length peer_ids)
        attempts;
      Lwt_list.iter_p
        (fun peer_id ->
          Octra_net.P2p_swarm.send_to t.swarm ~peer_id frame)
        peer_ids

let parent_gap t epoch =
  t.running && t.engine.state.height = epoch && epoch > t.engine.finalized_height
  && t.config.local_head_epoch () = Int64.pred epoch

let parent_request_due t epoch =
  parent_gap t epoch
  && not (t.parent_pending ()) && not !(t.finality_proof_needed)
  && t.parent_pull_ready ()
  && match C_finality_query.plan ~now:(Mtime_clock.elapsed_ns ()) ~epoch t.finality_query with
     | C_finality_query.Send _ -> true
     | C_finality_query.Wait | C_finality_query.Rest -> false

let signer_peers t members votes =
  let current = t.engine.vs in
  List.filter_map (fun (vote : C_types.vote) ->
    match C_types.pubkey_of_addr members vote.validator with
    | Some key when C_types.pubkey_of_addr current vote.validator = Some key ->
      let id = Octra_net.P2p_handshake.node_id_of_pubkey key in
      (match Octra_net.P2p_swarm.find_peer t.swarm id with
       | Some peer when Octra_net.P2p_conn.is_connected peer -> Some id
       | _ -> None)
    | _ -> None) votes
    |> List.sort_uniq String.compare

let parent_signer_peers t epoch (header : C_types.epoch_header) evidence =
  match evidence with
  | Some (parent : C_types.parent_commit) when header.epoch_id = Int64.succ epoch ->
    let cert = parent.certificate and members = t.engine.vs in
    let verify_vote (vote : C_types.vote) =
      Option.fold ~none:false ~some:(fun pubkey_raw -> C_hash.verify_vote ~pubkey_raw vote)
        (C_types.pubkey_of_addr members vote.validator) in
    if cert.epoch_id = epoch && cert.header.proto_version = C_protocol.version_for_epoch epoch
       && cert.header.proposed_state_root = header.prev_state_root
       && C_config.validator_set_hash parent.validator_set = C_config.validator_set_hash members
       && C_qc.validate_certificate ~policy:t.policy ~chain_id:t.config.chain_id
            ~validator_set:members ~verify_vote cert = C_qc.Valid then
      signer_peers t members cert.precommits
    else []
  | _ -> []

let request_proposal_parent t epoch (p : C_types.propose) =
  send_missing_finalize ~signers:true t ~epoch_id:epoch (parent_signer_peers t epoch p.header p.parent_commit)

let certificate_parent_peers t epoch members (f : C_types.finalize) =
  match signer_peers t members f.precommits with
  | [] -> parent_signer_peers t epoch f.header f.parent_commit
  | peers -> peers

let request_certificate_parent t epoch members ((child : C_types.finalize), peer) ~otherwise =
  let attached = match child.parent_commit with
    | Some {certificate = c; validator_set} when c.epoch_id = epoch
        && c.header.proposed_state_root = child.header.prev_state_root
        && c.header.parent_commit_hash = C_hash.parent_commit_hash_opt None
        && C_config.validator_set_hash validator_set = C_config.validator_set_hash t.engine.vs ->
      Some C_types.{chain_id = c.chain_id; epoch_id = epoch; proposal_id = c.proposal_id;
        commit_round = c.commit_round; header = c.header; precommits = c.precommits; parent_commit = None}
    | _ -> None in
  match attached with
  | Some f when not (List.mem_assoc epoch t.held_certificates) && current_certificate t f = Ok ()
      && C_engine.accept_finalize_batch t.engine f ->
    let open Lwt.Syntax in
    let payload = C_codec.encode_finalize f in
    remember_frame t Frame.msg_cons_finalize payload;
    let* () = Octra_net.P2p_swarm.broadcast_except ~proof:f.proposal_id t.swarm ~except:peer {msg_type = Frame.msg_cons_finalize; payload} in
    process_outputs t
  | _ ->
    match certificate_parent_peers t epoch members child with
    | [] -> otherwise ()
    | peers -> send_missing_finalize ~signers:true t ~epoch_id:epoch peers

let saved_proposal t height =
  let rec find round =
    if round > C_engine.max_round_ahead then None
    else match Hashtbl.find_opt t.pending_proposals (proposal_round_key height round) with
      | Some (p : C_types.propose) when Option.is_some p.parent_commit -> Some p
      | _ -> find (round + 1) in
  find 0

let request_saved_parent ?round t ~epoch ~generation =
  let open Lwt.Syntax in
  let due () = t.engine.generation = generation && parent_request_due t epoch in
  if epoch = Int64.max_int || not (due ()) then Lwt.return_unit else
  let height = Int64.succ epoch in
  let qc () = List.assoc_opt height t.held_certificates in
  let proposal () = match round with
    | Some r -> Hashtbl.find_opt t.pending_proposals (proposal_round_key height r)
    | None -> saved_proposal t height in
  if Option.is_none (qc ()) && Option.is_none (proposal ()) then Lwt.return_unit else
  let* members = validator_set_for_frame t height in
  if not (due ()) then Lwt.return_unit else
  let otherwise () = match proposal () with
    | Some p when validate_proposal_frame ~chain_id:t.config.chain_id ~validator_set:members p = Ok () ->
      request_proposal_parent t epoch p
    | _ -> Lwt.return_unit in
  match qc () with
  | Some ((f, _) as entry) when certificate_votes t members f = C_qc.Valid ->
    request_certificate_parent t epoch members entry ~otherwise
  | _ -> otherwise ()

let rec on_p2p_message t _conn (frame : Frame.frame) =
  let open Lwt.Syntax in
  let skip_dedup = repeatable_query_frame frame in
  let allowed = frame_allowed ~running:t.running frame.msg_type in
  let verify_before_dedup =
    engine_output_frame frame.msg_type
    || frame.msg_type = Frame.msg_vote_evidence
  in
  let repeated =
    allowed
    && not skip_dedup
    && if verify_before_dedup then
         frame_known t frame.msg_type frame.payload
       else
         is_seen t frame.msg_type frame.payload
  in
  if not allowed then begin
    trace_node t.config.my_addr
      "event = defer_consensus_frame reason = driver_not_started type = %d"
      frame.msg_type;
    Lwt.return_unit
  end
  else if repeated
          && not
               (historical_replay_needed
                  t
                  frame.msg_type
                  frame.payload) then
    Lwt.return_unit
  else begin
    (match frame.msg_type with
    | t' when t' = Frame.msg_cons_round_fetch ->
      Lwt.catch
        (fun () ->
          let fetch = C_codec.decode_round_fetch frame.payload in
          if not t.running
             || not (local_validator t)
             || not (round_fetch_source_matches t _conn)
             || not (round_fetch_valid t fetch)
             || not (round_fetch_response_allowed t _conn)
          then Lwt.return_unit
          else send_round_fetch_response t _conn fetch)
        (fun exn ->
          warn_node t.config.my_addr
            "event = reject_round_fetch reason = invalid_frame detail = %s"
            (Printexc.to_string exn);
          Octra_net.P2p_swarm.report_bad_peer
            t.swarm
            _conn
            ~reason:"invalid_frame_round_fetch";
          Lwt.return_unit)
    | t' when t' = Frame.msg_cons_round_sync ->
      Lwt.catch
        (fun () ->
          let sync = C_codec.decode_round_sync frame.payload in
          if sync.chain_id <> t.config.chain_id then begin
            remember_frame t frame.msg_type frame.payload;
            Lwt.return_unit
          end else
            match
              proposal_height_status
                ~current:t.engine.state.height
                ~proposal:sync.epoch_id
            with
            | Proposal_past ->
              remember_frame t frame.msg_type frame.payload;
              Lwt.return_unit
            | Proposal_future ->
              Lwt.return_unit
            | Proposal_current ->
              match C_types.pubkey_of_addr t.engine.vs sync.validator with
              | None ->
                remember_frame t frame.msg_type frame.payload;
                warn_node t.config.my_addr
                  "event = reject_round_sync reason = unknown_validator from = %s"
                  (String.sub sync.validator 0
                    (min 12 (String.length sync.validator)));
                Lwt.return_unit
              | Some pubkey
                when not (C_hash.verify_round_sync ~pubkey_raw:pubkey sync) ->
                remember_frame t frame.msg_type frame.payload;
                warn_node t.config.my_addr
                  "event = reject_round_sync reason = bad_signature from = %s"
                  (String.sub sync.validator 0
                    (min 12 (String.length sync.validator)));
                Octra_net.P2p_swarm.report_bad_peer
                  t.swarm
                  _conn
                  ~reason:"bad_signature_round_sync";
                Lwt.return_unit
              | Some pubkey ->
                remember_frame t frame.msg_type frame.payload;
                let current_round = t.engine.state.round in
                remember_round_peer t sync;
                let relay_entry =
                  round_sync_relay_relevant
                    ~current_height:t.engine.state.height
                    ~current_round
                    sync
                in
                if not (round_sync_allowed ~current_round sync) then
                  Lwt.return_unit
                else begin
                  C_round_pool.add_at
                    t.round_pool
                    ~current:current_round
                    sync;
                  let* () =
                    if relay_entry then
                      Octra_net.P2p_swarm.broadcast_except
                        t.swarm
                        ~except:_conn.Octra_net.P2p_conn.peer_id
                        ~origin:(Octra_net.P2p_handshake.node_id_of_pubkey pubkey)
                        { msg_type = Frame.msg_cons_round_sync;
                          payload = frame.payload }
                    else
                      Lwt.return_unit
                  in
                  let jumped =
                    C_engine.on_round_sync
                      t.engine
                      ~round:sync.round
                      ~validator:sync.validator
                  in
                  if jumped then begin
                    clear_round_sync_jump
                      t
                      ~height:t.engine.state.height
                      ~round:t.engine.state.round;
                    log_node t.config.my_addr
                      "event = round_sync_jump_replay height = %Ld round = %d"
                      t.engine.state.height
                      t.engine.state.round
                  end;
                  let* () = process_outputs t in
                  let* () =
                    if jumped then broadcast_round_sync t ~request:true
                    else Lwt.return_unit
                  in
                  if jumped then begin
                    let height = t.engine.state.height in
                    let round = t.engine.state.round in
                    Lwt.async (fun () ->
                      Lwt.catch
                        (fun () ->
                          let* () = Lwt_unix.sleep 1.1 in
                          if t.running
                             && t.engine.state.height = height
                             && t.engine.state.round = round then begin
                            trace_node t.config.my_addr
                              "event = round_sync_replay_retry height = %Ld round = %d"
                              height
                              round;
                            broadcast_round_sync t ~request:true
                          end else
                            Lwt.return_unit)
                        (fun exn ->
                          warn_node t.config.my_addr
                            "event = round_sync_replay_retry_failed height = %Ld round = %d error = %s"
                            height
                            round
                            (Printexc.to_string exn);
                          Lwt.return_unit))
                  end;
                  if round_sync_reply_needed t sync
                     && round_sync_response_allowed t _conn sync then
                    send_round_sync_response
                      t
                      _conn
                      ~requested_round:sync.round
                      ~with_witness:(round_sync_source_matches t _conn sync)
                  else
                    Lwt.return_unit
                end)
        (fun exn ->
          remember_frame t frame.msg_type frame.payload;
          warn_node t.config.my_addr
            "event = bad_round_sync error = %s"
            (Printexc.to_string exn);
          Octra_net.P2p_swarm.report_bad_peer
            t.swarm
            _conn
            ~reason:"invalid_frame_round_sync";
          Lwt.return_unit)
    | t' when t' = Frame.msg_cons_propose ->
      Lwt.catch (fun () ->
        let p = C_codec.decode_propose frame.payload in
        if p.chain_id <> t.config.chain_id then begin
          remember_frame t frame.msg_type frame.payload;
          warn_node t.config.my_addr
            "event = reject_propose reason = chain_id_mismatch got = %s ours = %s"
            p.chain_id t.config.chain_id;
          Lwt.return_unit
        end else
        match proposal_local_status
                ~engine_head:t.engine.state.height
                ~local_head:(t.config.local_head_epoch ())
                ~proposal:p.epoch_id with
        | Proposal_past ->
          remember_frame t frame.msg_type frame.payload;
          Lwt.return_unit
        | Proposal_future ->
          let epoch = t.engine.state.height and generation = t.engine.generation in
          let missing = p.epoch_id > epoch && Int64.pred p.epoch_id = epoch && parent_gap t epoch in
          let held = missing && not (t.parent_pull_ready ()) in
          let* validator_set = validator_set_for_frame t p.epoch_id in
          (match
             validate_proposal_frame
               ~chain_id:t.config.chain_id
               ~validator_set
               p
           with
           | Error error ->
             log_node t.config.my_addr
               "event = defer_future_propose reason = unresolved_validator_set predicate = %s epoch = %Ld local_height = %Ld"
               (proposal_frame_error_label error)
               p.epoch_id
               t.engine.state.height;
             Lwt.return_unit
           | Ok () ->
             let deferred = defer_pending_proposal t p in
             if deferred then begin
               remember_frame t frame.msg_type frame.payload;
               log_node t.config.my_addr
                 "event = defer_pending_proposal epoch = %Ld round = %d local_height = %Ld"
                 p.epoch_id
                 p.round
                 t.engine.state.height
             end;
             if deferred then begin
               let* () =
                 Octra_net.P2p_swarm.broadcast_except
                   t.swarm
                   ~except:_conn.Octra_net.P2p_conn.peer_id
                   { msg_type = Frame.msg_cons_propose; payload = frame.payload } in
               if missing && t.engine.generation = generation && parent_request_due t epoch then
                 if held then request_saved_parent ~round:p.round t ~epoch ~generation
                 else request_proposal_parent t epoch p
               else Lwt.return_unit
             end else
               Lwt.return_unit)
        | Proposal_current ->
          let* validator_set = validator_set_for_frame t p.epoch_id in
          (match
             if C_engine.past_proposal_needed t.engine p
               && C_engine.proof_proposal_valid ~chain_id:t.config.chain_id ~validator_set p
             then Ok () else validate_proposal_frame ~chain_id:t.config.chain_id ~validator_set p
           with
           | Error error ->
             warn_node t.config.my_addr
               "event = reject_propose reason = %s epoch = %Ld round = %d from = %s"
               (proposal_frame_error_label error)
               p.epoch_id
               p.round
               (String.sub p.proposer 0
                  (min 12 (String.length p.proposer)));
             (match error with
              | Proposal_unknown_validator ->
                remember_frame t frame.msg_type frame.payload
              | _ ->
                remember_frame t frame.msg_type frame.payload;
                report_proposal_error
                  t
                  _conn
                  validator_set
                  p.proposer
                  error);
             Lwt.return_unit
           | Ok () ->
             remember_frame t frame.msg_type frame.payload;
             let route =
               Relay_verified_proposal {
                 source_peer = _conn.Octra_net.P2p_conn.peer_id;
                 payload = frame.payload;
               }
             in
             if check_proposal_frame t p then
               retain_proposal_wait ~initial:true t ~route p;
             process_outputs t)
        )
      (fun exn ->
        remember_frame t frame.msg_type frame.payload;
        warn_node t.config.my_addr "event = bad_propose error = %s"
          (Printexc.to_string exn);
        Octra_net.P2p_swarm.report_bad_peer t.swarm _conn ~reason:"invalid_frame_propose";
        Lwt.return_unit)
    | t' when t' = Frame.msg_cons_vote ->
      Lwt.catch (fun () ->
        let v = C_codec.decode_vote frame.payload in
        note_parent_vote t v;
        if v.chain_id <> t.config.chain_id then begin
          remember_frame t frame.msg_type frame.payload;
          warn_node t.config.my_addr
            "event = reject_vote reason = chain_id_mismatch got = %s ours = %s"
            v.chain_id t.config.chain_id;
          Lwt.return_unit
        end else
        match proposal_local_status
                ~engine_head:t.engine.state.height
                ~local_head:(t.config.local_head_epoch ())
                ~proposal:v.epoch_id with
        | Proposal_past ->
          remember_frame t frame.msg_type frame.payload;
          Lwt.return_unit
        | status ->
          let* validator_set = validator_set_for_frame t v.epoch_id in
          let validation =
            let pubkey =
              if v.epoch_id = t.engine.state.height && v.round < t.engine.state.round
                && v.vote_type = C_types.Prevote then
                C_types.author_entry ~chain_id:t.config.chain_id ~epoch_id:v.epoch_id
                  validator_set v.validator |> Option.map (fun (member, _) -> member.C_types.pubkey)
              else C_types.pubkey_of_addr validator_set v.validator in
            match pubkey with
            | None -> `Unknown_validator
            | Some pubkey when C_hash.verify_vote ~pubkey_raw:pubkey v ->
              `Valid pubkey
            | Some _ -> `Bad_signature
          in
          match validation with
          | `Unknown_validator ->
            (match status with
             | Proposal_current ->
               remember_frame t frame.msg_type frame.payload
             | Proposal_future
             | Proposal_past -> ());
            log_node t.config.my_addr
              "event = ignore_vote reason = unresolved_validator_set epoch = %Ld local_height = %Ld validator = %s"
              v.epoch_id
              t.engine.state.height
              v.validator;
            Lwt.return_unit
          | `Bad_signature ->
            remember_frame t frame.msg_type frame.payload;
            warn_node t.config.my_addr
              "event = reject_vote reason = bad_signature epoch = %Ld validator = %s"
              v.epoch_id
              v.validator;
            Octra_net.P2p_swarm.report_bad_peer
              t.swarm
              _conn
              ~reason:"bad_signature_vote";
            Lwt.return_unit
          | `Valid pubkey ->
            remember_frame t frame.msg_type frame.payload;
            let future =
              match status with
              | Proposal_future -> defer_future_vote t v
              | Proposal_current
              | Proposal_past -> Future_vote_not_applicable
            in
            let relay_entry =
              match status, future with
              | Proposal_current, _ ->
                vote_relay_relevant
                  ~current_height:t.engine.state.height
                  ~current_round:t.engine.state.round
                  v
              | Proposal_future, Future_vote_deferred ->
                future_vote_relay_relevant
                  ~current_height:t.engine.state.height
                  v
              | Proposal_future, _
              | Proposal_past, _ -> false
            in
            (match future with
             | Future_vote_deferred ->
               log_node t.config.my_addr
                 "event = defer_future_vote type = %s epoch = %Ld round = %d validator = %s local_height = %Ld"
                 (vote_step_label v.vote_type)
                 v.epoch_id
                 v.round
                 v.validator
                 t.engine.state.height
             | _ -> ());
            let evidence =
              match status, future with
              | Proposal_future, Future_vote_conflict prior ->
                record_vote_conflict ~validator_set t prior v
              | Proposal_future, _ ->
                None
              | Proposal_current, _ ->
                (match C_engine.conflicting_vote t.engine v with
                 | Some prior ->
                   record_vote_conflict ~validator_set t prior v
                 | None ->
                   C_engine.on_vote t.engine v ~sign_fn:t.config.sign_fn;
                   (match keep_polc t v.round ~required:false with
                    | Ok () -> () | Error reason -> hold_vote_log t reason);
                   None)
              | Proposal_past, _ ->
                None
            in
            let* () =
              match evidence with
              | None -> Lwt.return_unit
              | Some value ->
                Octra_net.P2p_swarm.broadcast
                  t.swarm
                  (vote_evidence_frame value)
            in
            let* () =
              if relay_entry && Option.is_none evidence then
                Octra_net.P2p_swarm.broadcast_except
                  t.swarm
                  ~except:_conn.Octra_net.P2p_conn.peer_id
                  ~origin:(Octra_net.P2p_handshake.node_id_of_pubkey pubkey)
                  { msg_type = Frame.msg_cons_vote; payload = frame.payload }
              else
                Lwt.return_unit
            in
            Lwt.return_unit)
      (fun exn ->
        remember_frame t frame.msg_type frame.payload;
        warn_node t.config.my_addr "event = bad_vote error = %s"
          (Printexc.to_string exn);
        Octra_net.P2p_swarm.report_bad_peer t.swarm _conn ~reason:"invalid_frame_vote";
        Lwt.return_unit)
    | t' when t' = Frame.msg_cons_finalize ->
      Lwt.catch (fun () ->
        let f = C_codec.decode_finalize frame.payload in
        let reject_votes reason =
          remember_frame t frame.msg_type frame.payload;
          warn_node t.config.my_addr "event = reject_finalize reason = qc_%s" reason;
          let peer_reason = if reason = "signature" then "bad_signature_finalize"
            else "invalid_frame_finalize_qc_" ^ reason in
          Octra_net.P2p_swarm.report_bad_peer t.swarm _conn ~reason:peer_reason;
          Lwt.return_unit in
        Option.iter (fun votes -> C_parent_votes.observe votes f) t.parent_votes;
        if f.chain_id <> t.config.chain_id then begin
          remember_frame t frame.msg_type frame.payload;
          warn_node t.config.my_addr
            "event = reject_finalize reason = chain_id_mismatch got = %s ours = %s"
            f.chain_id t.config.chain_id;
          Lwt.return_unit
        end else
        match proposal_local_status
                ~engine_head:t.engine.state.height
                ~local_head:(t.config.local_head_epoch ())
                ~proposal:f.epoch_id with
        | Proposal_past ->
          remember_frame t frame.msg_type frame.payload;
          accept_finality_proof t f
        | Proposal_future ->
          let adjacent () = t.engine.state.height <> Int64.max_int
            && f.epoch_id = Int64.succ t.engine.state.height in
          let vacant () = not (List.mem_assoc f.epoch_id t.held_certificates) in
          if not (adjacent () && vacant ()) then Lwt.return_unit else
          let epoch = t.engine.state.height and generation = t.engine.generation in
          let missing = parent_gap t epoch in
          let held = missing && not (t.parent_pull_ready ()) in
          let* members = validator_set_for_frame t f.epoch_id in
          let current = f.epoch_id = t.engine.state.height in
          let members = if current then t.engine.vs else members in
          if t.running && f.epoch_id > t.engine.finalized_height && (current || adjacent ()) && vacant ()
             && certificate_votes t members f = C_qc.Valid then begin
            hold_certificate t f _conn.Octra_net.P2p_conn.peer_id;
            if current then process_outputs t
            else if missing && t.engine.generation = generation && parent_request_due t epoch then
              if held then request_saved_parent t ~epoch ~generation
              else request_certificate_parent t epoch members (f, _conn.peer_id) ~otherwise:(fun () -> Lwt.return_unit)
            else Lwt.return_unit
          end else Lwt.return_unit
        | Proposal_current when writing_parent t f.epoch_id ->
          let held = List.assoc_opt f.epoch_id t.held_certificates in
          if Option.is_none t.engine.pending_finalized
             && Option.fold ~none:false ~some:(fun (prior, _) -> prior = f) held then Lwt.return_unit
          else (match certificate_votes t t.engine.vs f with
            | C_qc.Invalid reason -> reject_votes reason
            | C_qc.Valid ->
              match t.engine.pending_finalized with
              | Some pending when C_engine.same_finalize pending f && pending.header = f.header
                  && pending.parent_commit = f.parent_commit ->
                remember_frame t frame.msg_type frame.payload;
                Octra_net.P2p_swarm.broadcast_except ~proof:f.proposal_id t.swarm ~except:_conn.peer_id frame
              | _ ->
                let waiting = f.epoch_id > t.engine.finalized_height in
                remember_frame ~held:waiting t frame.msg_type frame.payload;
                if waiting && Option.is_none held then
                  hold_certificate t f _conn.peer_id;
                Lwt.return_unit)
        | Proposal_current ->
          match current_certificate t f with
          | Error (`Parent reason) ->
            remember_frame t frame.msg_type frame.payload;
            warn_node t.config.my_addr
              "event = reject_finalize reason = parent_commit detail = %s"
              reason;
            Lwt.return_unit
          | Error (`Votes reason) -> reject_votes reason
          | Ok () ->
            remember_frame t frame.msg_type frame.payload;
            let expected_pid = C_hash.proposal_id f.header in
          trace_node t.config.my_addr
            "event = recv_finalize epoch = %Ld commit_round = %d pid = %s creator = %s precommits = %d"
            f.epoch_id f.commit_round
            (let h = Digestif.SHA256.to_hex (Digestif.SHA256.of_raw_string f.proposal_id) in
             if String.length h >= 16 then String.sub h 0 16 else h)
            (String.sub f.header.creator_addr 0 (min 14 (String.length f.header.creator_addr)))
            (List.length f.precommits);
              let accepted = C_engine.accept_finalize_batch t.engine f in
              if accepted then begin
                trace_node t.config.my_addr
                  "event = finalize_batch epoch = %Ld round = %d valid_precommits = %d total_precommits = %d"
                  f.epoch_id f.commit_round
                  (List.length f.precommits)
                  (List.length f.precommits);
                let* () = Octra_net.P2p_swarm.broadcast_except ~proof:f.proposal_id t.swarm
                  ~except:_conn.Octra_net.P2p_conn.peer_id
                  { msg_type = Frame.msg_cons_finalize; payload = frame.payload } in
                process_outputs t
              end else begin
                warn_node t.config.my_addr
                  "event = reject_finalize reason = engine_state epoch = %Ld round = %d pid = %s"
                  f.epoch_id f.commit_round
                  (let h = raw_to_hex expected_pid in
                   String.sub h 0 (min 16 (String.length h)));
                Lwt.return_unit
              end
        )
      (fun exn ->
        remember_frame t frame.msg_type frame.payload;
        warn_node t.config.my_addr "event = bad_finalize error = %s"
          (Printexc.to_string exn);
        Octra_net.P2p_swarm.report_bad_peer t.swarm _conn ~reason:"invalid_frame_finalize";
        Lwt.return_unit)
    | t' when t' = Frame.msg_query_epoch_root ->
      Lwt.catch (fun () ->
        let q = C_codec.decode_epoch_root_query frame.payload in
        if q.chain_id <> t.config.chain_id then Lwt.return_unit
        else if not (local_validator t) then Lwt.return_unit
        else begin
          let state_root = t.config.lookup_epoch_root q.epoch_id in
          let responder_addr = t.config.my_addr in
          let responder_head_epoch = t.config.local_head_epoch () in
          let sign_bytes = C_hash.epoch_root_response_sign_bytes
            ~chain_id:t.config.chain_id ~epoch_id:q.epoch_id
            ~state_root ~responder_addr ~responder_head_epoch in
          let signature = t.config.sign_fn sign_bytes in
          let response = C_codec.{
            chain_id = t.config.chain_id;
            epoch_id = q.epoch_id;
            state_root;
            responder_addr;
            responder_head_epoch;
            signature;
          } in
          let payload = C_codec.encode_epoch_root_response response in
          Octra_net.P2p_conn.send _conn
            { msg_type = Frame.msg_epoch_root_response; payload }
        end)
        (fun exn ->
          log_node t.config.my_addr "event = bad_epoch_root_query error = %s"
            (Printexc.to_string exn);
          Lwt.return_unit)
    | t' when t' = Frame.msg_epoch_root_response ->
      Lwt.catch (fun () ->
        let r = C_codec.decode_epoch_root_response frame.payload in
        let record = {
          responder_addr = r.responder_addr;
          responder_head_epoch = r.responder_head_epoch;
          state_root = r.state_root;
        } in
        if r.chain_id <> t.config.chain_id then Lwt.return_unit
        else if not (C_root_query.listening ~epoch:r.epoch_id t.epoch_root_queries) then
          Lwt.return_unit
        else if not (C_types.is_validator t.engine.vs r.responder_addr) then begin
          log_node t.config.my_addr
            "event = ignore_epoch_root_response reason = non_validator from = %s"
            (String.sub r.responder_addr 0 (min 12 (String.length r.responder_addr)));
          Lwt.return_unit
        end else if not (response_source_matches t.engine.vs
            ~peer_id:_conn.Octra_net.P2p_conn.peer_id
            ~responder_addr:r.responder_addr) then begin
          log_node t.config.my_addr
            "event = ignore_epoch_root_response reason = source_mismatch from = %s"
            (String.sub r.responder_addr 0 (min 12 (String.length r.responder_addr)));
          Lwt.return_unit
        end else begin
          let sign_bytes = C_hash.epoch_root_response_sign_bytes
            ~chain_id:r.chain_id ~epoch_id:r.epoch_id
            ~state_root:r.state_root ~responder_addr:r.responder_addr
            ~responder_head_epoch:r.responder_head_epoch in
          if not (verify_engine_signature t r.responder_addr sign_bytes r.signature) then begin
            log_node t.config.my_addr
              "event = ignore_epoch_root_response reason = bad_signature from = %s"
              (String.sub r.responder_addr 0 (min 12 (String.length r.responder_addr)));
            Octra_net.P2p_swarm.report_bad_peer t.swarm _conn ~reason:"bad_signature_epoch_root";
            Lwt.return_unit
          end else if not (epoch_root_consistent ~epoch_id:r.epoch_id record) then begin
            log_node t.config.my_addr
              "event = ignore_epoch_root_response reason = root_above_head epoch = %Ld head = %Ld"
              r.epoch_id r.responder_head_epoch;
            Lwt.return_unit
          end else begin
            remember_peer_state t
              ~source:"epoch_root"
              ~responder_addr:r.responder_addr
              ~head_epoch:r.responder_head_epoch
              ~checked_epoch:r.epoch_id
              ~state_root:r.state_root;
            t.epoch_root_queries <- C_root_query.add
              ~epoch:r.epoch_id
              ~same:(fun (a : epoch_root_response_record) b ->
                String.equal a.responder_addr b.responder_addr)
              record t.epoch_root_queries;
            Lwt.return_unit
          end
        end)
        (fun exn ->
          log_node t.config.my_addr "event = bad_epoch_root_response error = %s"
            (Printexc.to_string exn);
          Lwt.return_unit)
    | t' when t' = Frame.msg_query_bundle ->
      Lwt.catch (fun () ->
        let q = C_codec.decode_bundle_query frame.payload in
        if q.chain_id <> t.config.chain_id then Lwt.return_unit
        else if not (local_validator t) then Lwt.return_unit
        else serve_query t _conn ~validator:(query_validator t _conn) ~request:`Bundle (fun id _ ->
          match t.config.lookup_bundle q.proposal_id with
          | None -> Lwt.return_unit
          | Some (tx_hashes, txs_json, receipts_json) ->
            let r = C_codec.{
              chain_id = t.config.chain_id;
              epoch_id = q.epoch_id;
              proposal_id = q.proposal_id;
              responder_addr = t.config.my_addr;
              tx_hashes;
              txs_json;
              receipts_json;
              signature = String.make 64 '\x00';
            } in
            let r = {
              r with
              signature = t.config.sign_fn (C_hash.bundle_response_sign_bytes r);
            } in
            let payload = C_codec.encode_bundle_response r in
            let cost = min 4 (1 + (String.length payload + 524287) / 524288) in
            write_query t _conn id cost
              { msg_type = Frame.msg_bundle_response; payload }
        ))
        (fun exn ->
          log_node t.config.my_addr "event = bad_bundle_query error = %s"
            (Printexc.to_string exn);
          Lwt.return_unit)
    | t' when t' = Frame.msg_bundle_response ->
      Lwt.catch (fun () ->
        let r = C_codec.decode_bundle_response frame.payload in
        if r.chain_id <> t.config.chain_id then Lwt.return_unit
        else if not (match Hashtbl.find_opt t.bundle_responses r.proposal_id with
          | Some slot -> slot.epoch = r.epoch_id
          | None -> false) then
          Lwt.return_unit
        else if not (C_types.is_validator t.engine.vs r.responder_addr) then begin
          log_node t.config.my_addr
            "event = ignore_bundle_response reason = non_validator from = %s"
            (String.sub r.responder_addr 0 (min 12 (String.length r.responder_addr)));
          Lwt.return_unit
        end else if not (verify_engine_signature t r.responder_addr
          (C_hash.bundle_response_sign_bytes r) r.signature) then begin
          log_node t.config.my_addr
            "event = ignore_bundle_response reason = bad_signature from = %s"
            (String.sub r.responder_addr 0 (min 12 (String.length r.responder_addr)));
          Octra_net.P2p_swarm.report_bad_peer t.swarm _conn
            ~reason:"bad_signature_bundle";
          Lwt.return_unit
        end else if List.length r.tx_hashes <> List.length r.txs_json then begin
          log_node t.config.my_addr
            "event = ignore_bundle_response reason = mismatched_lengths from = %s"
            (String.sub r.responder_addr 0 (min 12 (String.length r.responder_addr)));
          Lwt.return_unit
        end else begin
          let record = {
            responder_addr = r.responder_addr;
            tx_hashes = r.tx_hashes;
            txs_json = r.txs_json;
            receipts_json = r.receipts_json;
          } in
          let slot = Hashtbl.find t.bundle_responses r.proposal_id in
          let already_seen = List.exists (fun (rec_ : bundle_response_record) ->
            rec_.responder_addr = r.responder_addr) slot.replies in
          if not already_seen then
            Hashtbl.replace t.bundle_responses r.proposal_id
              {slot with replies = record :: slot.replies};
          Lwt.return_unit
        end)
        (fun exn ->
          log_node t.config.my_addr "event = bad_bundle_response error = %s"
            (Printexc.to_string exn);
          Lwt.return_unit)
    | t' when t' = Frame.msg_query_catchup_range
              || t' = Frame.msg_query_catchup_range_full ->
      let is_full = (t' = Frame.msg_query_catchup_range_full) in
      Lwt.catch (fun () ->
        let q = C_codec.decode_catchup_query_range frame.payload in
        if q.chain_id <> t.config.chain_id then Lwt.return_unit
        else if not (local_validator t) then Lwt.return_unit
        else
          let validator = query_validator t _conn in
          serve_query t _conn ~validator ~request:(`Range q.max_epochs) (fun id max_epochs ->
          let head = t.config.local_head_epoch () in
          t.query_cache <- List.filter (fun (saved, _, _, _, _, _) -> saved = head) t.query_cache;
          let cached = List.find_opt (fun (_, from, count, mode, _, _) ->
            from = q.from_epoch && count = max_epochs && mode = is_full) t.query_cache in
          let outcome = match cached with
            | Some (_, _, _, _, records, next) -> `Ok (records, next)
            | None -> t.config.lookup_catchup_range ~from_epoch:q.from_epoch ~max_epochs in
          let make_response status error_code records next_epoch =
            let unsigned = C_codec.{
              chain_id = t.config.chain_id;
              request_id = q.request_id;
              status;
              error_code;
              records;
              next_epoch;
              responder_addr = t.config.my_addr;
              signature = "";
            }
            in
            let sign_bytes =
              if is_full
                 && C_hash.catchup_request_is_complete q.request_id then
                C_hash.catchup_range_response_complete_sign_bytes
                  ~from_epoch:q.from_epoch
                  unsigned
              else
                let records_root =
                  if is_full then C_hash.catchup_records_root records
                  else C_hash.catchup_records_root_basic records
                in
                C_hash.catchup_range_response_sign_bytes
                  ~chain_id:t.config.chain_id
                  ~request_id:q.request_id
                  ~responder_addr:t.config.my_addr
                  ~from_epoch:q.from_epoch
                  ~records_root
            in
            { unsigned with signature = t.config.sign_fn sign_bytes }
          in
          let response = match outcome with
            | `Ok (records, next_epoch) -> make_response "ok" None records next_epoch
            | `NotFound -> make_response "not_found" (Some "no_data") [] None
            | `Internal err -> make_response "internal_error" (Some err) [] None
          in
          let (payload, response_msg_type) =
            if is_full then
              (C_codec.encode_catchup_range_response_full response,
               Frame.msg_catchup_range_response_full)
            else
              (C_codec.encode_catchup_range_response_basic response,
               Frame.msg_catchup_range_response)
          in
          (match cached, outcome with
           | None, `Ok (records, next) when is_full && String.length payload <= Frame.catchup_payload_max ->
             let prior = match t.query_cache with [] -> [] | entry :: _ -> [entry] in
             t.query_cache <- (head, q.from_epoch, max_epochs, is_full, records, next) :: prior
           | _ -> ());
          write_query t _conn id (max 1 (min max_epochs (List.length response.records)))
            { msg_type = response_msg_type; payload }
        ))
        (fun exn ->
          log_node t.config.my_addr
            "event = bad_catchup_query_range full = %b error = %s"
            is_full (Printexc.to_string exn);
          Lwt.return_unit)
    | t' when t' = Frame.msg_catchup_range_response
              || t' = Frame.msg_catchup_range_response_full ->
      let is_full = (t' = Frame.msg_catchup_range_response_full) in
      Lwt.catch (fun () ->
        let chain_id, request_id = read_catchup_reply C_codec.catchup_reply_header frame.payload in
        if chain_id <> t.config.chain_id then begin
          Octra_net.P2p_swarm.report_bad_peer t.swarm _conn
            ~reason:"wrong_chain_catchup_reply";
          Lwt.return_unit
        end else
        match Hashtbl.find_opt t.catchup_query_windows request_id with
        | None -> Lwt.return_unit
        | Some window ->
        match C_reply_window.take ~now:(Mtime_clock.elapsed_ns ())
          ~peer:_conn.Octra_net.P2p_conn.peer_id window.replies with
        | C_reply_window.Expired | C_reply_window.Repeated -> Lwt.return_unit
        | C_reply_window.Unexpected_peer ->
          Octra_net.P2p_swarm.report_bad_peer t.swarm _conn
            ~reason:"unexpected_catchup_peer";
          Lwt.return_unit
        | C_reply_window.Read replies ->
        let window = {window with replies} in
        Hashtbl.replace t.catchup_query_windows request_id window;
        let r = read_catchup_reply
          (if is_full then C_codec.decode_catchup_range_response_full
             ~max_records:window.max_epochs
           else C_codec.decode_catchup_range_response_basic
             ~max_records:window.max_epochs)
          frame.payload
        in
        begin
          if not (catchup_response_in_window window r.records) then begin
            log_node t.config.my_addr
              "event = ignore_catchup_range_response full = %b reason = epoch_outside_request from = %s"
              is_full
              (String.sub
                 r.responder_addr
                 0
                 (min 12 (String.length r.responder_addr)));
            Lwt.return_unit
          end else
            let from_epoch = window.from_epoch in
            let response_epoch =
              match List.rev r.records with
              | last :: _ -> last.C_codec.epoch_id
              | [] -> from_epoch
            in
            let* validator_set = validator_set_for_frame t response_epoch in
            if not (Option.fold ~none:false
              ~some:(fun current -> current.replies.deadline = window.replies.deadline
                && C_reply_window.Peers.mem _conn.peer_id current.replies.consumed)
              (Hashtbl.find_opt t.catchup_query_windows request_id))
              || deadline_reached window.replies.deadline then Lwt.return_unit
            else if not (C_types.is_validator validator_set r.responder_addr) then begin
              log_node t.config.my_addr
                "event = ignore_catchup_range_response full = %b reason = non_validator from = %s"
                is_full
                (String.sub
                   r.responder_addr
                   0
                   (min 12 (String.length r.responder_addr)));
              Lwt.return_unit
            end else
            let records_root =
              if is_full then C_hash.catchup_records_root r.records
              else C_hash.catchup_records_root_basic r.records in
            let legacy_sign_bytes = C_hash.catchup_range_response_sign_bytes
              ~chain_id:r.chain_id
              ~request_id:r.request_id
              ~responder_addr:r.responder_addr
              ~from_epoch
              ~records_root in
            let complete_request =
              C_hash.catchup_request_is_complete r.request_id
            in
            let complete_valid =
              is_full
              && complete_request
              && verify_set_signature
                   validator_set
                   r.responder_addr
                   (C_hash.catchup_range_response_complete_sign_bytes
                      ~from_epoch
                      r)
                   r.signature
            in
            let legacy_valid =
              verify_set_signature
                validator_set
                r.responder_addr
                legacy_sign_bytes
                r.signature
            in
            let finality_request =
              Option.is_some (finality_request_epoch t r.request_id)
            in
            let request_scope =
              C_finality_query.request_scope
                ~complete_request
                ~finality_request
            in
            let response_proof =
              C_finality_query.response_proof
                ~complete_valid
                ~legacy_valid
                ~legacy_complete:
                  (is_full && catchup_records_complete r.records)
            in
            let response_route =
              C_finality_query.response_route
                request_scope
                response_proof
            in
            if response_route = C_finality_query.Ignore_legacy_response then begin
              log_node t.config.my_addr
                "event = ignore_catchup_range_response full = %b reason = legacy_signature from = %s"
                is_full
                (String.sub
                   r.responder_addr
                   0
                   (min 12 (String.length r.responder_addr)));
              Lwt.return_unit
            end else if response_route = C_finality_query.Reject_response then begin
              log_node t.config.my_addr
                "event = ignore_catchup_range_response full = %b reason = bad_signature from = %s"
                is_full (String.sub r.responder_addr 0 (min 12 (String.length r.responder_addr)));
              Octra_net.P2p_swarm.report_bad_peer t.swarm _conn ~reason:"bad_signature_catchup_range";
              Lwt.return_unit
            end else if
              response_route = C_finality_query.Legacy_range_response
              && not
                   (response_source_matches
                      validator_set
                      ~peer_id:_conn.Octra_net.P2p_conn.peer_id
                      ~responder_addr:r.responder_addr)
            then begin
              log_node t.config.my_addr
                "event = ignore_catchup_range_response full = %b reason = relayed_legacy_response from = %s"
                is_full
                (String.sub
                   r.responder_addr
                   0
                   (min 12 (String.length r.responder_addr)));
              Octra_net.P2p_swarm.report_bad_peer
                t.swarm
                _conn
                ~reason:"relayed_legacy_catchup_range";
              Lwt.return_unit
            end else
            let routed_response : C_codec.catchup_range_response option =
              match response_route with
              | C_finality_query.Legacy_range_response ->
                normalize_legacy_range_response r
              | C_finality_query.Complete_response
              | C_finality_query.Finality_response -> Some r
              | C_finality_query.Ignore_legacy_response
              | C_finality_query.Reject_response -> None
            in
            match routed_response with
            | None ->
              log_node t.config.my_addr
                "event = ignore_catchup_range_response full = %b reason = incomplete_legacy from = %s"
                is_full
                (String.sub
                   r.responder_addr
                   0
                   (min 12 (String.length r.responder_addr)));
              Lwt.return_unit
            | Some (r : C_codec.catchup_range_response)
              when response_route = C_finality_query.Finality_response ->
              begin match finality_request_epoch t r.request_id with
              | Some expected_epoch ->
                let finalize =
                  match r.records with
                  | [ record ] when record.C_codec.epoch_id = expected_epoch ->
                    Option.map
                      (fun finality -> finality.C_codec.finalize)
                      record.finality
                  | _ -> None
                in
                (match finalize with
                 | Some value when value.C_types.epoch_id = expected_epoch ->
                   on_p2p_message
                     t
                     _conn
                     {
                       msg_type = Frame.msg_cons_finalize;
                       payload = C_codec.encode_finalize value;
                     }
                 | Some _
                 | None -> Lwt.return_unit)
              | None -> Lwt.return_unit
              end
            | Some (r : C_codec.catchup_range_response) ->
              if response_route = C_finality_query.Legacy_range_response then begin
                log_node t.config.my_addr
                  "event = accept_catchup_range_response proof = legacy_complete from = %s records = %d"
                  (String.sub
                     r.responder_addr
                     0
                     (min 12 (String.length r.responder_addr)))
                  (List.length r.records)
              end;
              let checked_epoch, state_root =
                match List.rev r.records with
                | last :: _ -> last.C_codec.epoch_id, Some last.C_codec.state_root
                | [] -> from_epoch, None in
              let head_epoch =
                match r.next_epoch with
                | Some e -> Int64.sub e 1L
                | None -> checked_epoch in
              remember_peer_state t
                ~source:"catchup_range"
                ~responder_addr:r.responder_addr
                ~head_epoch
                ~checked_epoch
                ~state_root;
              match finality_request_epoch t r.request_id with
              | Some expected_epoch ->
                let finalize =
                  match r.records with
                  | [ record ] when record.C_codec.epoch_id = expected_epoch ->
                    Option.map
                      (fun finality -> finality.C_codec.finalize)
                      record.finality
                  | _ -> None
                in
                (match finalize with
                 | Some value when value.C_types.epoch_id = expected_epoch ->
                   on_p2p_message
                     t
                     _conn
                     {
                       msg_type = Frame.msg_cons_finalize;
                       payload = C_codec.encode_finalize value;
                     }
                 | Some _
                 | None -> Lwt.return_unit)
              | None ->
                let record = {
                  responder_addr = r.responder_addr;
                  request_id = r.request_id;
                  status = r.status;
                  records = r.records;
                  next_epoch = r.next_epoch;
                } in
                let prior =
                  try Hashtbl.find t.catchup_responses r.request_id
                  with Not_found -> []
                in
                let already_seen =
                  List.exists
                    (fun (rec_ : catchup_range_response_record) ->
                      rec_.responder_addr = r.responder_addr)
                    prior
                in
                if not already_seen then
                  Hashtbl.replace
                    t.catchup_responses
                    r.request_id
                    (record :: prior);
                Lwt.return_unit
        end)
        (fun exn ->
          log_node t.config.my_addr
            "event = bad_catchup_range_response full = %b error = %s"
            is_full (Printexc.to_string exn);
          (match exn with
           | Catchup_reply_error _ ->
             Octra_net.P2p_swarm.report_bad_peer t.swarm _conn
               ~reason:"invalid_frame_catchup_reply"
           | _ -> ());
          Lwt.return_unit)
    | t' when t' = Frame.msg_vote_evidence ->
      Lwt.catch (fun () ->
        let evidence = C_evidence.decode_vote_conflict frame.payload in
        let epoch = evidence.C_evidence.second.epoch_id in
        let* validator_set = validator_set_for_frame t epoch in
        match
          validate_vote_evidence
            ~chain_id:t.config.chain_id
            ~validator_set
            ~current:t.engine.state.height
            evidence
        with
        | Evidence_unknown_validator ->
          if epoch <= t.engine.state.height then
            remember_frame t frame.msg_type frame.payload;
          log_node t.config.my_addr
            "event = ignore_vote_evidence reason = unresolved_validator_set epoch = %Ld"
            epoch;
          Lwt.return_unit
        | Evidence_invalid ->
          remember_frame t frame.msg_type frame.payload;
          Octra_net.P2p_swarm.report_bad_peer t.swarm _conn
            ~reason:"invalid_vote_evidence";
          Lwt.return_unit
        | Evidence_valid ->
          remember_frame t frame.msg_type frame.payload;
          report_validator_identity
            t
            validator_set
            evidence.C_evidence.second.validator
            ~reason:"vote_equivocation";
          if not (remember_vote_evidence t evidence) then
            Lwt.return_unit
          else
            Octra_net.P2p_swarm.broadcast_except t.swarm
              ~except:_conn.Octra_net.P2p_conn.peer_id
              (vote_evidence_frame evidence)
        )
      (fun exn ->
        remember_frame t frame.msg_type frame.payload;
        log_node t.config.my_addr "event = bad_vote_evidence error = %s"
          (Printexc.to_string exn);
        Octra_net.P2p_swarm.report_bad_peer t.swarm _conn
          ~reason:"invalid_frame_vote_evidence";
        Lwt.return_unit)
    | t' when t' = Frame.msg_resource_attestation ->
      Lwt.catch (fun () ->
        let gossip = Resource_attestation_flow.decode_gossip frame.payload in
        if gossip.chain_id <> t.config.chain_id then begin
          Octra_net.P2p_swarm.report_bad_peer t.swarm _conn
            ~reason:"resource_attestation_chain_mismatch";
          Lwt.return_unit
        end
        else begin
          let decision = admit_resource_attestation t gossip.attestation in
          log_node t.config.my_addr
            "event = resource_attestation decision = %s seen_epoch = %Ld resource_node = %s"
            (Resource_attestation_check.decision_to_string decision)
            gossip.seen_epoch
            (String.sub gossip.attestation.Resource_attestations.node_id 0
              (min 14 (String.length gossip.attestation.Resource_attestations.node_id)));
          match decision with
          | Resource_attestation_check.Accept ->
              t.config.on_resource_attestation gossip
          | Resource_attestation_check.Reject _ ->
              Octra_net.P2p_swarm.report_bad_peer t.swarm _conn
                ~reason:"invalid_resource_attestation";
              Lwt.return_unit
          | Resource_attestation_check.Quarantine _ ->
              Lwt.return_unit
        end)
        (fun exn ->
          log_node t.config.my_addr "event = bad_resource_attestation error = %s"
            (Printexc.to_string exn);
          Lwt.return_unit)
    | _ -> Lwt.return_unit)
  end |> fun p ->
  if engine_output_frame frame.msg_type then
    Lwt.bind p (fun () -> process_outputs t)
  else
    p

let broadcast_resource_attestation t attestation =
  let gossip = Resource_attestation_flow.{
    chain_id = t.config.chain_id;
    seen_epoch = t.config.local_head_epoch ();
    attestation;
  } in
  match admit_resource_attestation t attestation with
  | Resource_attestation_check.Accept ->
      let payload = Resource_attestation_flow.encode_gossip gossip in
      Octra_net.P2p_swarm.broadcast t.swarm { msg_type = Frame.msg_resource_attestation; payload }
  | Resource_attestation_check.Reject _
  | Resource_attestation_check.Quarantine _ ->
      Lwt.return_unit

let split_prefix n values =
  let rec take selected remaining count =
    if count <= 0 then List.rev selected, remaining
    else
      match remaining with
      | [] -> List.rev selected, []
      | value :: rest -> take (value :: selected) rest (count - 1)
  in
  take [] values n

let rotate_values offset values =
  let before, after = split_prefix offset values in
  after @ before

let bundle_query_offset proposal_id count =
  if count <= 0 then 0
  else
    let width = min 16 (String.length proposal_id) in
    let rec fold index value =
      if index >= width then value
      else
        fold
          (index + 1)
          (((value * 257) + Char.code proposal_id.[index]) mod count)
    in
    fold 0 0

let ordered_query_peer_ids t seed =
  let active_ids = Hashtbl.create t.engine.vs.C_types.n in
  List.iter
    (fun (validator : C_types.validator_info) ->
      Hashtbl.replace
        active_ids
        (Octra_net.P2p_handshake.node_id_of_pubkey validator.pubkey)
        ())
    t.engine.vs.validators;
  let connected =
    Octra_net.P2p_swarm.connected_peers t.swarm
    |> List.map (fun conn -> conn.Octra_net.P2p_conn.peer_id)
    |> List.sort_uniq String.compare
  in
  let validators, others =
    List.partition (fun peer_id -> Hashtbl.mem active_ids peer_id) connected
  in
  let rotate values =
    rotate_values (bundle_query_offset seed (List.length values)) values
  in
  rotate validators @ rotate others

let bundle_query_peer_ids t proposal_id =
  ordered_query_peer_ids t proposal_id

let bundle_query_waves peer_ids =
  let first, rest = split_prefix 2 peer_ids in
  let second, rest = split_prefix 4 rest in
  [first; second; rest] |> List.filter (fun wave -> wave <> [])

let catchup_query_waves space peer_ids =
  let width = C_measure.wave space in
  let first, rest = split_prefix width peer_ids in
  let second, rest = split_prefix width rest in
  [first; second; rest] |> List.filter (fun wave -> wave <> [])

let catchup_wave_delay ~budget ~wave_count =
  if wave_count <= 1 then budget
  else min 0.5 (budget /. float_of_int wave_count)

let catchup_query_limit ~from_epoch ~max_epochs = function
  | Some cfg when from_epoch < cfg.activate_epoch ->
    let until_activation = Int64.sub cfg.activate_epoch from_epoch in
    if max_epochs <= 0
       || Int64.compare until_activation (Int64.of_int max_epochs) >= 0 then
      max_epochs
    else
      Int64.to_int until_activation
  | Some _
  | None -> max_epochs

let query_bundle ?(now = Mtime_clock.elapsed_ns) ?(sleep = Lwt_unix.sleep)
    t ~epoch_id ~proposal_id ~timeout_seconds
    ~(validate : bundle_response_record -> bool) =
  let open Lwt.Syntax in
  let q = C_codec.{
    chain_id = t.config.chain_id;
    epoch_id;
    proposal_id;
  } in
  let payload = C_codec.encode_bundle_query q in
  let query_frame = { Frame.msg_type = Frame.msg_query_bundle; payload } in
  let rejected : (string, unit) Hashtbl.t = Hashtbl.create 4 in
  let pick_valid responses =
    List.find_opt (fun (rec_ : bundle_response_record) ->
      if Hashtbl.mem rejected rec_.responder_addr then false
      else if validate rec_ then true
      else begin
        Hashtbl.replace rejected rec_.responder_addr ();
        log_node t.config.my_addr
          "event = reject_bundle_response reason = validate from = %s"
          (String.sub rec_.responder_addr 0 (min 14 (String.length rec_.responder_addr)));
        false
      end
    ) responses
  in
  let rec wait_valid deadline =
    if deadline_reached ~now deadline then Lwt.return_none
    else
      let responses =
        match Hashtbl.find_opt t.bundle_responses proposal_id with
        | Some slot -> slot.replies
        | None -> []
      in
      match pick_valid responses with
      | Some r -> Lwt.return_some r
      | None ->
        let* () = sleep 0.1 in
        wait_valid deadline
  in
  let deadline = deadline_after ~now timeout_seconds in
  let send_wave peer_ids =
    Lwt_list.iter_p
      (fun peer_id ->
        Octra_net.P2p_swarm.send_to t.swarm ~peer_id query_frame)
      peer_ids
  in
  let rec query_waves = function
    | [] -> wait_valid deadline
    | _ when deadline_reached ~now deadline -> Lwt.return_none
    | wave :: rest ->
      let* () = send_wave wave in
      let wave_deadline =
        if rest = [] then deadline
        else min deadline (deadline_after ~now 0.25)
      in
      let* result = wait_valid wave_deadline in
      (match result with
       | Some _ -> Lwt.return result
       | None -> query_waves rest)
  in
  let peer_ids = bundle_query_peer_ids t proposal_id in
  let joined = match Hashtbl.find_opt t.bundle_responses proposal_id with
    | Some slot when slot.epoch = epoch_id && slot.readers < 64 ->
      Hashtbl.replace t.bundle_responses proposal_id {slot with readers = slot.readers + 1};
      true
    | Some _ -> false
    | None when Hashtbl.length t.bundle_responses < 64 ->
      Hashtbl.add t.bundle_responses proposal_id {epoch = epoch_id; readers = 1; replies = []};
      true
    | None -> false in
  if not joined then Lwt.return_none else
  Lwt.finalize
    (fun () ->
      match bundle_query_waves peer_ids with
      | [] ->
        let* () = Octra_net.P2p_swarm.broadcast t.swarm query_frame in
        wait_valid deadline
      | waves -> query_waves waves)
    (fun () ->
      (match Hashtbl.find_opt t.bundle_responses proposal_id with
       | Some slot when slot.readers > 1 ->
         Hashtbl.replace t.bundle_responses proposal_id {slot with readers = slot.readers - 1}
       | Some _ -> Hashtbl.remove t.bundle_responses proposal_id
       | None -> ());
      Lwt.return_unit)

let query_catchup_range ?(page_probe = false) t ~from_epoch ~max_epochs ~timeout_seconds
    ~(validate : catchup_range_response_record -> bool)
    ~(prove : catchup_range_response_record -> bool) =
  let open Lwt.Syntax in
  let* validator_set_plan = load_validator_set_plan t in
  let max_epochs =
    catchup_query_limit
      ~from_epoch
      ~max_epochs
      validator_set_plan
  in
  let agreement_validator_set epoch_id =
    planned_set t ~epoch:epoch_id validator_set_plan
  in
  let agreement_weight epoch_id =
    agreement_validator_set epoch_id
    |> C_types.round_skip_weight
  in
  let weight_of_responder epoch_id responder_addr =
    match
      C_types.weight_of_addr
        (agreement_validator_set epoch_id)
        responder_addr
    with
    | Some weight -> weight
    | None -> Z.zero
  in
  let take_prefix n xs =
    let rec loop acc i = function
      | _ when i <= 0 -> List.rev acc
      | [] -> List.rev acc
      | x :: tl -> loop (x :: acc) (i - 1) tl
    in
    loop [] n xs
  in
  let prefix_next_epoch (records : C_codec.catchup_epoch_record list) =
    match List.rev records with
    | last :: _ -> Some (Int64.add last.C_codec.epoch_id 1L)
    | [] -> None
  in
  let request_nonce = Unix.gettimeofday () in
  let request_id phase =
    C_hash.range_request_digest ~address:t.config.my_addr ~from_epoch ~max_epochs ~nonce:request_nonce phase
    |> C_hash.mark_complete_catchup_request
  in
  let pick_valid_with rejected proof_checked responses =
    let groups
      : (string, Z.t * int * int64 * catchup_range_response_record) Hashtbl.t =
      Hashtbl.create 8 in
    let proven = ref None in
    let prefix_groups
      : (string, Z.t * int * int * int64 * catchup_range_response_record) Hashtbl.t =
      Hashtbl.create 16
    in
    List.iter (fun (rec_ : catchup_range_response_record) ->
      if not (Hashtbl.mem rejected rec_.responder_addr) then begin
        if validate rec_ then begin
          match catchup_response_key rec_ with
          | None ->
            Hashtbl.replace rejected rec_.responder_addr ();
            log_node t.config.my_addr
              "event = reject_catchup_range_response reason = incomplete_record from = %s"
              (String.sub rec_.responder_addr 0
                (min 14 (String.length rec_.responder_addr)))
          | Some key ->
          if rec_.status = "ok" then begin
            let valid =
              match Hashtbl.find_opt proof_checked rec_.responder_addr with
              | Some valid -> valid
              | None ->
                let valid = prove rec_ in
                Hashtbl.add proof_checked rec_.responder_addr valid;
                valid
            in
            if valid && Option.is_none !proven then proven := Some rec_
          end;
          let agreement_epoch =
            catchup_agreement_epoch ~from_epoch rec_.records
          in
          let responder_weight =
            weight_of_responder agreement_epoch rec_.responder_addr
          in
          let weight, count, agreement_epoch, repr =
            match Hashtbl.find_opt groups key with
            | Some (weight, count, agreement_epoch, repr) ->
              Z.add weight responder_weight, count + 1, agreement_epoch, repr
            | None -> responder_weight, 1, agreement_epoch, rec_
          in
          Hashtbl.replace groups key
            (weight, count, agreement_epoch, repr);
          if rec_.status = "ok" then begin
            let len = List.length rec_.records in
            let first_prefix = if page_probe then 2 else 1 in
            for prefix_len = first_prefix to len do
              let prefix_records = take_prefix prefix_len rec_.records in
              let prefix_root = C_hash.catchup_records_root prefix_records in
              let prefix_key =
                "ok|prefix:" ^ string_of_int prefix_len ^ "|" ^ prefix_root
              in
              let prefix_repr = {
                rec_ with
                records = prefix_records;
                next_epoch = prefix_next_epoch prefix_records;
              } in
              let prefix_epoch =
                catchup_agreement_epoch ~from_epoch prefix_records
              in
              let prefix_responder_weight =
                weight_of_responder prefix_epoch rec_.responder_addr
              in
              let
                prefix_weight,
                prefix_count,
                _prefix_best_len,
                prefix_epoch,
                prefix_best_repr
              =
                match Hashtbl.find_opt prefix_groups prefix_key with
                | Some (weight, count, best_len, prefix_epoch, best_repr) ->
                  Z.add weight prefix_responder_weight,
                  count + 1,
                  best_len,
                  prefix_epoch,
                  best_repr
                | None ->
                  prefix_responder_weight,
                  1,
                  prefix_len,
                  prefix_epoch,
                  prefix_repr
              in
              Hashtbl.replace prefix_groups prefix_key
                (prefix_weight, prefix_count, prefix_len, prefix_epoch,
                 prefix_best_repr)
            done
          end
        end else begin
          Hashtbl.replace rejected rec_.responder_addr ();
          log_node t.config.my_addr
            "event = reject_catchup_range_response reason = validate from = %s"
            (String.sub rec_.responder_addr 0 (min 14 (String.length rec_.responder_addr)));
        end
      end
    ) responses;
    let best_full =
      Hashtbl.fold (fun _ (weight, count, epoch_id, repr) acc ->
        match acc with
        | None -> Some (weight, count, epoch_id, repr)
        | Some (best_weight, _, _, _) when Z.gt weight best_weight ->
          Some (weight, count, epoch_id, repr)
        | _ -> acc
      ) groups None
    in
    let best_prefix =
      Hashtbl.fold (fun _ (weight, count, prefix_len, epoch_id, repr) acc ->
        match acc with
        | None -> Some (weight, count, prefix_len, epoch_id, repr)
        | Some (best_weight, _, best_prefix_len, _, _)
          when prefix_len > best_prefix_len
               || (prefix_len = best_prefix_len
                   && Z.gt weight best_weight) ->
          Some (weight, count, prefix_len, epoch_id, repr)
        | _ -> acc
      ) prefix_groups None
    in
    match !proven, best_full, best_prefix with
    | Some repr, _, _ ->
      log_node t.config.my_addr
        "event = catchup_range_proven source = %s records = %d"
        (String.sub repr.responder_addr 0
          (min 14 (String.length repr.responder_addr)))
        (List.length repr.records);
      Some repr
    | None, Some (weight, count, epoch_id, repr), _
      when planned_agreement_reached t validator_set_plan ~epoch_id ~count ~weight ->
      let required_weight = agreement_weight epoch_id in
      let records_root_hex =
        raw_to_hex (C_hash.catchup_records_root repr.records) in
      log_node t.config.my_addr
        "event = catchup_range_agreed responders = %d weight = %s required_weight = %s status = %s root = %s records = %d"
        count
        (Z.to_string weight)
        (Z.to_string required_weight)
        repr.status
        (String.sub records_root_hex 0 (min 16 (String.length records_root_hex)))
        (List.length repr.records);
      Some repr
    | None, _, Some (weight, count, prefix_len, epoch_id, repr)
      when planned_agreement_reached t validator_set_plan ~epoch_id ~count ~weight ->
      let required_weight = agreement_weight epoch_id in
      let records_root_hex =
        raw_to_hex (C_hash.catchup_records_root repr.records) in
      log_node t.config.my_addr
        "event = catchup_range_prefix_agreed responders = %d weight = %s required_weight = %s prefix_records = %d root = %s"
        count
        (Z.to_string weight)
        (Z.to_string required_weight)
        prefix_len
        (String.sub records_root_hex 0 (min 16 (String.length records_root_hex)));
      Some repr
    | _ -> None
  in
  let rec wait_valid_with request_id rejected proof_checked deadline =
    if deadline_reached deadline then Lwt.return_none
    else
      let responses =
        try Hashtbl.find t.catchup_responses request_id with Not_found -> []
      in
      match pick_valid_with rejected proof_checked responses with
      | Some r -> Lwt.return_some r
      | None ->
        let* () = Lwt_unix.sleep 0.1 in
        wait_valid_with request_id rejected proof_checked deadline
  in
  let cleanup request_id =
    Hashtbl.remove t.catchup_responses request_id;
    Hashtbl.remove t.catchup_query_windows request_id
  in
  let run_query ~msg_type ~budget =
    let request_id = request_id "range" in
    let query = C_codec.{
      chain_id = t.config.chain_id;
      request_id;
      from_epoch;
      max_epochs;
    } in
    let payload = C_codec.encode_catchup_query_range query in
    let deadline = deadline_after budget in
    Hashtbl.remove t.catchup_responses request_id;
    Hashtbl.replace
      t.catchup_query_windows
      request_id
      { from_epoch; max_epochs; replies = C_reply_window.create ~deadline [] };
    let rejected : (string, unit) Hashtbl.t = Hashtbl.create 4 in
    let proof_checked : (string, bool) Hashtbl.t = Hashtbl.create 4 in
    let frame = { Frame.msg_type; payload } in
    let peer_ids = ordered_query_peer_ids t request_id in
    let waves =
      catchup_query_waves
        (C_types.space ~policy:t.policy ~chain_id:t.config.chain_id ~epoch_id:from_epoch
          (agreement_validator_set from_epoch))
        peer_ids
    in
    let wave_delay =
      catchup_wave_delay ~budget ~wave_count:(List.length waves)
    in
    let rec send = function
      | [] -> wait_valid_with request_id rejected proof_checked deadline
      | _ when deadline_reached deadline -> Lwt.return_none
      | wave :: rest ->
        Option.iter (fun window ->
          Hashtbl.replace t.catchup_query_windows request_id
            {window with replies = C_reply_window.extend wave window.replies})
          (Hashtbl.find_opt t.catchup_query_windows request_id);
        let* () =
          Lwt_list.iter_p
            (fun peer_id ->
              Octra_net.P2p_swarm.send_to t.swarm ~peer_id frame)
            wave
        in
        let wave_deadline =
          if rest = [] then deadline
          else min deadline (deadline_after wave_delay)
        in
        let* result =
          wait_valid_with request_id rejected proof_checked wave_deadline
        in
        (match result with
         | Some _ -> Lwt.return result
         | None -> send rest)
    in
    Lwt.finalize
      (fun () -> send waves)
      (fun () ->
        cleanup request_id;
        Lwt.return_unit)
  in
  let total_budget = capped_timeout timeout_seconds in
  run_query
    ~msg_type:Frame.msg_query_catchup_range_full
    ~budget:total_budget

let root_identity_matches validator_set auth responder_addr =
  match C_types.pubkey_of_addr validator_set responder_addr,
    C_types.pubkey_of_addr auth responder_addr with
  | Some expected, Some current -> String.equal expected current
  | _ -> false

let epoch_root_weights ?validator_set t ~epoch_id =
  let rule = C_quorum_policy.select t.policy epoch_id in
  let validator_set = match validator_set with
    | Some value -> value
    | None -> catchup_agreement_validator_set t ~epoch_id in
  if not (C_types.weights_valid rule validator_set) then None
  else
    let auth = t.engine.vs in
    let space =
      C_types.space ~policy:t.policy ~chain_id:t.config.chain_id ~epoch_id validator_set in
    let stamp = C_measure.label space ^ ":" ^ raw_to_hex (C_config.validator_set_hash validator_set)
      ^ ":" ^ raw_to_hex (C_config.validator_set_hash auth) in
    Some {
      epoch_id;
      stamp;
      weight = (fun responder_addr ->
        if root_identity_matches validator_set auth responder_addr then
          C_types.weight_of_addr validator_set responder_addr
        else None);
      agrees = (fun ~count ~weight ->
        C_measure.meets space C_measure.Source ~seats:count ~weight);
      ahead = (fun weight -> C_measure.meets space C_measure.Ahead ~seats:0 ~weight);
      required = (fun ~configured -> C_measure.replies space ~configured);
      attested = (fun ~required ~count ~weight ->
        C_measure.attested space ~required ~seats:count ~weight);
    }

let epoch_root_consensus_quorum ?validator_set t ~epoch_id ~root records =
  let validator_set = match validator_set with
    | Some value -> value
    | None -> catchup_agreement_validator_set t ~epoch_id in
  let auth = t.engine.vs in
  let validators =
    epoch_root_records ~epoch_id records
    |> List.filter_map (fun (record : epoch_root_response_record) ->
      match record.state_root with
      | Some entry when String.equal entry root
          && root_identity_matches validator_set auth record.responder_addr ->
        Some record.responder_addr
      | Some _
      | None -> None)
    |> List.sort_uniq String.compare
  in
  match C_types.signed_weight validator_set validators with
  | None -> false
  | Some signed_weight ->
    C_types.quorum_reached_at
      ~policy:t.policy
      ~chain_id:t.config.chain_id
      ~epoch_id
      validator_set
      ~signer_count:(List.length validators)
      ~signed_weight

let epoch_root_wait_reached t ~epoch_id ~wait_for records =
  let records = epoch_root_records ~epoch_id records in
  match wait_for with
  | Collection_window -> false
  | Source_agreement ->
    let counts = Hashtbl.create 8 in
    List.exists (fun (r : epoch_root_response_record) ->
      match r.state_root with
      | None -> false
      | Some root ->
        let responder_weight =
          catchup_responder_weight t ~epoch_id r.responder_addr
        in
        let weight, count =
          match Hashtbl.find_opt counts root with
          | Some (weight, count) -> Z.add weight responder_weight, count + 1
          | None -> responder_weight, 1
        in
        Hashtbl.replace counts root (weight, count);
        catchup_agreement_reached t ~epoch_id ~count ~weight
    ) records
  | Consensus_quorum ->
    records
    |> List.filter_map (fun (record : epoch_root_response_record) ->
      record.state_root)
    |> List.sort_uniq String.compare
    |> List.exists (fun root ->
      epoch_root_consensus_quorum t ~epoch_id ~root records)

let finality_query_peer_ids space validator_set ~epoch_id records =
  let limit = C_measure.fanout space in
  records
  |> List.filter (fun (record : epoch_root_response_record) ->
    Int64.compare record.responder_head_epoch epoch_id >= 0)
  |> List.filter_map (fun (record : epoch_root_response_record) ->
    match C_types.pubkey_of_addr validator_set record.responder_addr with
    | Some pubkey ->
      Some (Octra_net.P2p_handshake.node_id_of_pubkey pubkey)
    | None -> None)
  |> List.sort_uniq String.compare
  |> List.filteri (fun index _ -> index < limit)

let finality_proof_peer_ids validator_set ~epoch_id records =
  records
  |> List.filter (fun (record : epoch_root_response_record) ->
    Int64.compare record.responder_head_epoch epoch_id >= 0)
  |> List.filter_map (fun (record : epoch_root_response_record) ->
    match C_types.pubkey_of_addr validator_set record.responder_addr with
    | Some pubkey ->
      Some (Octra_net.P2p_handshake.node_id_of_pubkey pubkey)
    | None -> None)
  |> List.sort_uniq String.compare

let request_missing_finalize t ~epoch_id records =
  let open Lwt.Syntax in
  let* validator_set = validator_set_for_frame t epoch_id in
  let peer_ids = finality_query_peer_ids
    (C_types.space ~policy:t.policy ~chain_id:t.config.chain_id ~epoch_id validator_set)
    validator_set ~epoch_id records in
  send_missing_finalize t ~epoch_id peer_ids

let request_finality_proof t ~epoch_id records =
  let open Lwt.Syntax in
  let* validator_set = validator_set_for_frame t epoch_id in
  let peer_ids = finality_proof_peer_ids validator_set ~epoch_id records in
  match peer_ids with
  | [] ->
    warn_node t.config.my_addr
      "event = finality_proof status = unavailable epoch = %Ld reason = no_peer"
      epoch_id;
    Lwt.return_unit
  | _ ->
    let now = Mtime_clock.elapsed_ns () in
    let request_id =
      Octra_net.Hash_domain.hash
        "octra:finality_proof_request"
        (Printf.sprintf "%s:%Ld:%Ld" t.config.my_addr epoch_id now)
      |> C_hash.mark_complete_catchup_request
    in
    let query = C_codec.{
      chain_id = t.config.chain_id;
      request_id;
      from_epoch = epoch_id;
      max_epochs = 1;
    } in
    let frame = {
      Frame.msg_type = Frame.msg_query_catchup_range_full;
      payload = C_codec.encode_catchup_query_range query;
    } in
    clear_finality_proof_requests t;
    Hashtbl.replace
      t.catchup_query_windows
      request_id
      { from_epoch = epoch_id; max_epochs = 1;
        replies = C_reply_window.create ~deadline:Int64.max_int peer_ids };
    Hashtbl.replace t.finality_proof_requests request_id epoch_id;
    log_node t.config.my_addr
      "event = finality_proof status = request epoch = %Ld peers = %d"
      epoch_id
      (List.length peer_ids);
    Lwt_list.iter_p
      (fun peer_id ->
        Octra_net.P2p_swarm.send_to t.swarm ~peer_id frame)
      peer_ids

let query_epoch_root
    ?deadline
    ?finish
    ?(wait_for = Source_agreement)
    ?(request_next = true)
    ?(fresh = false)
    t
    ~epoch_id
    ~timeout_seconds =
  let open Lwt.Syntax in
  match C_root_query.join ~fresh ~capacity:t.engine.vs.n
      ~epoch:epoch_id t.epoch_root_queries with
  | Error reason -> Lwt.fail_with reason
  | Ok (queries, lease) ->
    t.epoch_root_queries <- queries;
    Lwt.finalize
      (fun () ->
        let q = C_codec.{ chain_id = t.config.chain_id; epoch_id } in
        let payload = C_codec.encode_epoch_root_query q in
        let* () = Octra_net.P2p_swarm.broadcast t.swarm
          { msg_type = Frame.msg_query_epoch_root; payload } in
        let deadline = match deadline with
          | None -> deadline_after timeout_seconds
          | Some value -> Int64.min value (deadline_after timeout_seconds) in
        let rec wait () =
          let collected = C_root_query.read lease t.epoch_root_queries in
          if deadline_reached deadline
            || epoch_root_wait_reached t ~epoch_id ~wait_for collected
            || Option.fold ~none:false ~some:(fun ready -> ready collected) finish then
            Lwt.return collected
          else
            let* () = Lwt_unix.sleep 0.1 in
            wait ()
        in
        let* collected = wait () in
        let local_head = t.config.local_head_epoch () in
        let* () =
          if request_next
             && epoch_id = local_head
             && Int64.sub t.engine.state.height local_head = 1L then
            request_missing_finalize
              t ~epoch_id:t.engine.state.height collected
          else Lwt.return_unit
        in
        Lwt.return collected)
      (fun () ->
        t.epoch_root_queries <- C_root_query.leave lease t.epoch_root_queries;
        Lwt.return_unit)

let proof_wait tries =
  match tries with
  | 0 -> 5.0
  | 1 -> 10.0
  | _ -> 30.0

let recover_finality_proof t =
  let open Lwt.Syntax in
  let retry tries =
    let* () = Lwt_unix.sleep (proof_wait tries) in
    Lwt.return (C_loop.Next (min 2 (tries + 1)))
  in
  let turn tries =
    if not t.running || not !(t.finality_proof_needed) then
      Lwt.return C_loop.Stop
    else
      Lwt.catch
        (fun () ->
          let local_head = t.config.local_head_epoch () in
          if Int64.compare local_head 0L < 0
             || not (Int64.equal t.engine.state.height (Int64.succ local_head))
          then
            retry tries
          else begin
            let* records =
              query_epoch_root
                ~request_next:false
                t
                ~epoch_id:local_head
                ~timeout_seconds:3.0
            in
            let* () = request_finality_proof t ~epoch_id:local_head records in
            let* () = Lwt_unix.sleep (proof_wait tries) in
            clear_finality_proof_requests t;
            Lwt.return (C_loop.Next (min 2 (tries + 1)))
          end)
        (fun exn ->
          warn_node t.config.my_addr
            "event = finality_proof status = retry reason = local_error detail = %s"
            (Printexc.to_string exn);
          retry tries)
  in
  C_loop.run turn 0

let try_propose ?parent_commit t ~header ~tx_hashes =
  C_engine.do_propose
    ?parent_commit
    t.engine
    header
    tx_hashes
    ~sign_fn:t.config.sign_fn;
  process_outputs t

let wake_ready ?(released = false) t =
  let open Lwt.Syntax in
  let epoch = t.engine.state.height and generation = t.engine.generation in
  let* () = broadcast_round_sync t ~request:true in
  let* () = process_outputs t in
  if released then request_saved_parent t ~epoch ~generation else Lwt.return_unit

let health_wake t =
  let held = not (t.parent_pull_ready ()) in
  fun () -> wake_ready ~released:(held && t.parent_pull_ready ()) t

let clear_local_transients t =
  clear_pace t;
  t.proposal_build <- None;
  t.proposal_verify <- None;
  Hashtbl.clear t.pending_votes;
  t.epoch_start_mono <- Mtime_clock.elapsed_ns ()

let clear_height_local_state t =
  clear_local_transients t;
  t.proposal_wait <- None;
  t.past_wait <- None;
  t.past_round <- None;
  Hashtbl.clear t.round_fetch_replies;
  Hashtbl.clear t.durable_votes;
  Hashtbl.clear t.deferred_proposals

let clear_round_local_state t ~height ~round =
  sync_round_requests t;
  clear_local_transients t;
  separate_proposal_wait t;
  (match t.proposal_wait with
   | Some wait when wait.proposal.epoch_id = height
                    && wait.proposal.round >= round -> ()
   | Some _
   | None -> t.proposal_wait <- None);
  Hashtbl.filter_map_inplace
    (fun _ (proposal : C_types.propose) ->
      if proposal.epoch_id = height && proposal.round >= round then
        Some proposal
      else
        None)
    t.deferred_proposals

let set_height t height =
  let leaving = Option.is_some t.opening_signer && t.engine.opening_height = Some t.engine.state.height
    && height <> t.engine.state.height in
  if height <> t.engine.state.height then t.proof_lock <- None;
  if height < t.engine.state.height then begin
    t.held_certificates <- [];
    Hashtbl.clear t.pending_proposals
  end;
  clear_height_local_state t;
  Hashtbl.clear t.round_peers;
  C_engine.start_height t.engine height;
  if leaving then require_vote_floor t;
  sync_round_requests t;
  resume_local_vote t

let reset_height t height =
  set_height t height

let install_height t height =
  let open Lwt.Syntax in
  let* () = maybe_activate_scheduled_validator_set t ~target_epoch:height in
  let* () = maybe_activate_resource_committee t ~target_epoch:height in
  set_height t height;
  Lwt.return_unit

let catchup_height t height =
  if C_quorum_policy.round_wait t.policy t.engine.state.height
     && Int64.compare height t.engine.state.height <= 0 then Lwt.return_unit
  else install_height t height

let start_height t height =
  (match t.vote_log_issue with
   | Some reason when String.equal reason vote_floor_wait ->
     begin
       match C_vote_log.floor t.vote_log with
       | Ok (Some floor) when Int64.compare height floor > 0 ->
         t.vote_log_issue <- None;
         log_node t.config.my_addr
           "event = vote_floor_ready floor = %Ld height = %Ld"
           floor
           height
       | Ok _
       | Error _ -> ()
     end
   | Some _
   | None -> ());
  let open Lwt.Syntax in
  let* () = install_height t height in
  load_round_sync t;
  process_outputs t

let restore_precommit_lock t proposal =
  if t.running then Error "consensus driver is already running"
  else match C_engine.restore_precommit_lock t.engine proposal with
    | Error _ as error -> error
    | Ok () -> t.proof_lock <- Some (proposal.epoch_id, proposal.round); Ok ()

let realign_progress_at t ~now ~height ~round =
  let open Lwt.Syntax in
  let current_height = t.engine.state.height in
  if height < current_height then
    Lwt.return_unit
  else
    let* () =
      if height > current_height then begin
        log_node t.config.my_addr
          "event = realign_progress old_height = %Ld new_height = %Ld"
          current_height height;
        start_height t height
      end else if C_quorum_policy.round_wait t.policy height then begin
        let jumped = C_engine.try_round_skip t.engine
          || (Int64.compare (Int64.sub now t.progress_step_at) 180_000_000_000L >= 0
              && C_engine.try_round_step t.engine) in
        if jumped then t.progress_step_at <- now;
        if jumped then
          clear_round_sync_jump t ~height ~round:t.engine.state.round;
        log_node t.config.my_addr
          "event = round_progress_request height = %Ld round = %d advanced = %b"
          height t.engine.state.round jumped;
        process_outputs t
      end else begin
        let current_round = t.engine.state.round in
        let target_round = max (current_round + 1) (round + 1) in
        log_node t.config.my_addr
          "event = realign_progress height = %Ld old_round = %d new_round = %d"
          height current_round target_round;
        C_engine.realign_round t.engine target_round;
        clear_round_local_state t ~height ~round:target_round;
        process_outputs t
      end
    in
    wake_ready t

let realign_progress t ~height ~round =
  realign_progress_at t ~now:(Mtime_clock.elapsed_ns ()) ~height ~round

let proof_wake_loop t ~sleep ~drain =
  let open Lwt.Syntax in
  let rec wake () =
    let* () = sleep 1.1 in
    if not t.running then Lwt.return_unit
    else
      let* () = Lwt.catch
        (fun () ->
          sync_round_requests t;
          if C_round_request.pending t.round_requests
            || (C_quorum_policy.select t.policy t.engine.state.height = C_quorum_policy.Stake
              && C_engine.am_i_leader t.engine) then Lwt.protected (drain ())
          else Lwt.return_unit)
        (function
          | Lwt.Canceled -> Lwt.fail Lwt.Canceled
          | exn ->
            warn_node t.config.my_addr "event = proof_wake_failed error = %s" (Printexc.to_string exn);
            Lwt.return_unit) in
      wake () in
  Lwt.catch wake (function Lwt.Canceled -> Lwt.return_unit | exn -> Lwt.fail exn)

let start ?(sleep = Lwt_unix.sleep) t =
  ignore (move_round_requests t
    (C_round_request.Open (round_request_scope t, t.proof_clock ())));
  C_relay.open_ t.proposal_relay ~generation:t.engine.generation;
  C_relay.open_ t.saved_relay ~generation:t.engine.generation;
  ignore (move_proposal_slot t C_work_slot.Open);
  C_engine.set_round_skip_ready
    t.engine
    (fun () -> not (proposal_work_active t));
  t.running <- true;
  let open Lwt.Syntax in
  let* restored = restore_relief t in
  let* () =
    match restored with
    | Ok () -> Lwt.return_unit
    | Error reason ->
      error_node t.config.my_addr
        "event = validator_set_relief action = refuse reason = %s"
        reason;
      Lwt.fail_with reason
  in
  resume_local_vote t;
  log "event = driver_start node = %s height = %Ld n = %d quorum = %d"
    t.config.my_addr t.engine.state.height t.engine.vs.n t.engine.vs.quorum;
  let space =
    C_types.space ~policy:t.policy ~chain_id:t.config.chain_id
      ~epoch_id:t.engine.state.height t.engine.vs in
  let alone = t.n_validators <= 1 in
  let need = if alone then "0" else C_measure.start_text space in
  let rec wait_peers tries =
    let pc = Octra_net.P2p_swarm.connected_count t.swarm in
    if alone || C_measure.meets space C_measure.Start ~seats:pc ~weight:Z.zero || tries <= 0
    then Lwt.return_unit
    else begin
      log_node t.config.my_addr
        "event = wait_peers connected = %d validators = %d min = %s"
        pc t.n_validators need;
      let* () = sleep 1.0 in
      wait_peers (tries - 1)
    end
  in
  let* () = wait_peers 60 in
  log_node t.config.my_addr
    "event = start_consensus connected = %d validators = %d min = %s"
    (Octra_net.P2p_swarm.connected_count t.swarm) t.n_validators need;
  let* () = sleep 3.0 in
  let pristine = C_engine.is_pristine t.engine in
  let* () =
    if pristine then
      start_height t t.engine.state.height
    else
      maybe_activate_scheduled_validator_set
        t
        ~target_epoch:t.engine.state.height
  in
  if not pristine then begin
    load_round_sync t;
    C_engine.start_initial_clock t.engine
  end;
  if !(t.finality_proof_needed) then
    Lwt.async (fun () ->
      recover_finality_proof t);
  let* () = broadcast_round_sync t ~request:true in
  let* () = process_outputs t in
  Option.iter Lwt.cancel t.proof_wake;
  let wake = proof_wake_loop t ~sleep ~drain:(fun () -> process_outputs t) in
  t.proof_wake <- Some wake;
  Lwt.async (fun () -> wake);
  Lwt.return_unit

let run_health t action =
  if Option.is_some t.health_task then invalid_arg "driver health already started";
  let job = {task = Lwt.apply action (); closing = false} in
  t.health_task <- Some job;
  Lwt.async (fun () -> Lwt.catch (fun () -> job.task) (function
    | Lwt.Canceled when job.closing -> Lwt.return_unit
    | error -> Lwt.fail error))

let stop t =
  t.running <- false;
  t.held_certificates <- [];
  ignore (opening_step t C_work_slot.Close);
  let open Lwt.Syntax in
  let* () = match t.opening_signer with None -> Lwt.return_unit | Some signer -> C_opening_pipe.close signer in
  ignore (move_round_requests t (C_round_request.Close (t.proof_clock ())));
  Option.iter Lwt.cancel t.proof_wake;
  t.proof_wake <- None;
  t.proof_search <- None;
  t.engine.proof_search <- None;
  C_relay.close t.proposal_relay;
  C_relay.close t.saved_relay;
  ignore (move_proposal_slot t C_work_slot.Close);
  t.proposal_build <- None;
  t.proposal_verify <- None;
  t.proposal_retry <- None;
  clear_pace t;
  match t.health_task with
  | None -> Lwt.return_unit
  | Some job ->
    if not job.closing then begin
      job.closing <- true;
      Lwt.cancel job.task
    end;
    let open Lwt.Syntax in
    Lwt.no_cancel (let* () = Lwt.catch (fun () -> job.task) (function
      | Lwt.Canceled -> Lwt.return_unit | error -> Lwt.fail error) in
      (match t.health_task with
       | Some current when current == job -> t.health_task <- None
       | _ -> ());
      Lwt.return_unit)

let current_height t = t.engine.state.height
let current_round t = t.engine.state.round
let current_step t = t.engine.state.step
let active_validator_set t = t.engine.vs
let am_i_leader t = C_engine.am_i_leader t.engine