(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open C_types

type validator_info = C_types.validator_info
type validator_set = C_types.validator_set

let make_validator_set = C_types.make_validator_set
let leader_of = C_types.leader_of
let max_round_ahead = 64
let max_sync_ahead = 1024
let round_history_limit = 64
let sync_history_limit = max_sync_ahead
let max_timeout_ms = 120_000
let max_propose_timeout_ms = 300_000

let short_hex_raw s =
  let hex = Digestif.SHA256.to_hex (Digestif.SHA256.of_raw_string s) in
  String.sub hex 0 (min 16 (String.length hex))

let short_addr s =
  String.sub s 0 (min 14 (String.length s))

let hash32_to_hex h =
  if String.length h = 64 then String.lowercase_ascii h
  else String.concat "" (List.init (String.length h) (fun i ->
    Printf.sprintf "%02x" (Char.code h.[i])))

let log_pending_header_quorum () =
  match Sys.getenv_opt "OCTRA_BFT_LOG_PENDING_HEADER_QUORUM" with
  | Some v ->
    let v = String.lowercase_ascii (String.trim v) in
    v = "1" || v = "true" || v = "yes"
  | None -> false

let log_node addr fmt =
  Printf.ksprintf
    (fun msg ->
      Octra_log.info "consensus" "node = %s module = engine %s" addr msg)
    fmt

let err_node addr fmt =
  Printf.ksprintf
    (fun msg ->
      Octra_log.error "consensus" "node = %s module = engine %s" addr msg)
    fmt

let tx_list_hash_for_header tx_hashes =
  Octra_net.Hash_domain.hash
    "octra:tx_list:v1"
    (String.concat "" (List.map hash32_to_hex tx_hashes))

type vote_set = {
  votes : (string, vote) Hashtbl.t;
  by_pid : (string, int) Hashtbl.t;
  by_pid_weight : (string, Z.t) Hashtbl.t;
  mutable count_nil : int;
  mutable count_total : int;
  mutable weight_nil : Z.t;
  mutable weight_total : Z.t;
}

type vote_add_result =
  [ `Duplicate
  | `Rejected
  | `Added
  | `QuorumAny
  | `QuorumOf of string ]

let create_vote_set () = {
  votes = Hashtbl.create 8;
  by_pid = Hashtbl.create 4;
  by_pid_weight = Hashtbl.create 4;
  count_nil = 0;
  count_total = 0;
  weight_nil = Z.zero;
  weight_total = Z.zero;
}

let count_for_pid vs pid =
  match Hashtbl.find_opt vs.by_pid pid with Some c -> c | None -> 0

let weight_for_pid vs pid =
  match Hashtbl.find_opt vs.by_pid_weight pid with
  | Some weight -> weight
  | None -> Z.zero

let nil_quorum ?policy votes ~chain_id ~epoch_id ~validator_set =
  C_types.quorum_reached_at ?policy ~chain_id ~epoch_id validator_set
    ~signer_count:votes.count_nil ~signed_weight:votes.weight_nil

let add_vote ?policy vs (v : vote) ~validator_set =
  if Hashtbl.mem vs.votes v.validator then `Duplicate
  else
    match C_types.weight_of_addr validator_set v.validator with
    | None -> `Rejected
    | Some weight ->
      Hashtbl.replace vs.votes v.validator v;
      vs.count_total <- vs.count_total + 1;
      vs.weight_total <- Z.add vs.weight_total weight;
      let is_nil = Octra_net.Hash_domain.is_nil v.proposal_id in
      if is_nil then begin
        vs.count_nil <- vs.count_nil + 1;
        vs.weight_nil <- Z.add vs.weight_nil weight;
        if nil_quorum ?policy vs ~chain_id:v.chain_id ~epoch_id:v.epoch_id ~validator_set then
          `QuorumOf v.proposal_id
        else if C_types.quorum_reached_at
             ?policy
             ~chain_id:v.chain_id
             ~epoch_id:v.epoch_id
             validator_set
             ~signer_count:vs.count_total
             ~signed_weight:vs.weight_total then
          `QuorumAny
        else
          `Added
      end else begin
        let count = count_for_pid vs v.proposal_id + 1 in
        let proposal_weight = Z.add (weight_for_pid vs v.proposal_id) weight in
        Hashtbl.replace vs.by_pid v.proposal_id count;
        Hashtbl.replace vs.by_pid_weight v.proposal_id proposal_weight;
        if C_types.quorum_reached_at
             ?policy
             ~chain_id:v.chain_id
             ~epoch_id:v.epoch_id
             validator_set
             ~signer_count:count
             ~signed_weight:proposal_weight then
          `QuorumOf v.proposal_id
        else if C_types.quorum_reached_at
                  ?policy
                  ~chain_id:v.chain_id
                  ~epoch_id:v.epoch_id
                  validator_set
                  ~signer_count:vs.count_total
                  ~signed_weight:vs.weight_total then
          `QuorumAny
        else
          `Added
      end

type output =
  | SendPropose of propose
  | SendVote of vote * propose option
  | SendFinalize of finalize
  | RequestProposal of { round : int; proposal_id : string }
  | RequestRoundEvidence of int
  | ScheduleTimeout of { step : round_step; round : int; delay_ms : int; generation : int }
  | Finalized of { epoch_id : int64; finalize : finalize }

let missing_proposal_request ~proposal_known (vote : vote) result =
  match result with
  | `Duplicate
  | `Rejected ->
    None
  | `Added
  | `QuorumAny
  | `QuorumOf _ ->
    if Octra_net.Hash_domain.is_nil vote.proposal_id || proposal_known then
      None
    else
      Some (vote.round, vote.proposal_id)

let parse_int raw ~default ~minimum ~limit =
  try
    let value = int_of_string raw in
    if value < minimum || value > limit then default else value
  with _ -> default

let int_env name ~default ~minimum ~limit =
  match Sys.getenv_opt name with
  | Some raw -> parse_int raw ~default ~minimum ~limit
  | None -> default

let timeout_ms_with ~round ~step ~base ~propose ~per_round =
  let step_base, cap = match step with
    | ProposeStep ->
      max propose (Int64.to_int Epoch_time.proposal_wait_budget_ms),
      max_propose_timeout_ms
    | PrevoteStep
    | PrecommitStep -> base, max_timeout_ms
  in
  let span = max 0 round in
  let raw =
    Int64.add
      (Int64.of_int step_base)
      (Int64.mul (Int64.of_int span) (Int64.of_int per_round))
  in
  Int64.to_int (Int64.min (Int64.of_int cap) raw)

let timeout_ms ~round ~step =
  let base =
    int_env "OCTRA_BFT_TIMEOUT_BASE_MS"
      ~default:3000
      ~minimum:100
      ~limit:120_000
  in
  let propose =
    int_env "OCTRA_BFT_PROPOSE_TIMEOUT_MS"
      ~default:base
      ~minimum:100
      ~limit:max_propose_timeout_ms
  in
  let per_round =
    int_env "OCTRA_BFT_TIMEOUT_ROUND_MS"
      ~default:1000
      ~minimum:100
      ~limit:30_000
  in
  timeout_ms_with ~round ~step ~base ~propose ~per_round

type proposal_cache_entry = {
  header : epoch_header;
  tx_hashes : string list option;
  parent_commit : parent_commit option;
}

type request_state = Waiting | Offered | Delivered

type vote_request = {ticket : unit ref; generation : int; unsigned : vote; proposed : propose option}

type polc_request = { asked : int; stamp : int; delivery : request_state; returned : bool }

type t = {
  chain_id : string;
  policy : C_quorum_policy.t;
  my_addr : string;
  mutable vs : validator_set;
  mutable state : engine_state;
  mutable prevotes : vote_set;
  mutable prevotes_by_round : (int, vote_set) Hashtbl.t;
  mutable source_prevotes : (int, vote_set) Hashtbl.t;
  mutable precommits : vote_set;
  mutable precommits_by_round : (int, vote_set) Hashtbl.t;
  mutable current_proposal : propose option;
  mutable pending_prevote : (int64 * int * string) option;
  opening_height : int64 option;
  mutable vote_request : vote_request option;
  mutable proposal_cache : (string, proposal_cache_entry) Hashtbl.t;
  mutable proposal_messages : ((string * int), propose) Hashtbl.t;
  mutable polc_by_round : (int, string) Hashtbl.t;
  mutable polc_requests : (int, polc_request) Hashtbl.t;
  mutable polc_serial : int;
  mutable polc_sweep : (int * int) option;
  mutable polc_named : int list;
  mutable polc_named_round : int;
  mutable polc_priority : int option;
  mutable proof_search : int option;
  mutable higher_round_evidence : (string, int) Hashtbl.t;
  mutable outputs : output list;
  mutable proposal_clock_issued : bool;
  mutable vote_timers : round_step list;
  mutable relief_limit : int option;
  mutable finalized_height : int64;
  mutable pending_finalized : finalize option;
  mutable generation : int;
  can_vote : unit -> bool;
  mutable round_skip_ready : unit -> bool;
}

let check_voting_set policy ~chain_id ~epoch_id set =
  if C_quorum_policy.seatless policy epoch_id then
    match C_types.structural_validator_set_for_epoch ~policy ~chain_id ~epoch_id set
      |> Result.map_error C_types.set_error_message with
    | Ok _ -> ()
    | Error reason -> invalid_arg reason

let create_for_policy ?opening_height policy ~chain_id ~my_addr ~validator_set ~start_height ~can_vote =
  check_voting_set policy ~chain_id ~epoch_id:start_height validator_set;
  let prevotes = create_vote_set () in
  let prevotes_by_round = Hashtbl.create 8 in
  let precommits = create_vote_set () in
  let precommits_by_round = Hashtbl.create 8 in
  Hashtbl.add prevotes_by_round 0 prevotes;
  Hashtbl.add precommits_by_round 0 precommits;
  {
    chain_id;
    policy;
    my_addr;
    vs = validator_set;
    state = initial_engine_state start_height;
    prevotes;
    prevotes_by_round;
    source_prevotes = Hashtbl.create 8;
    precommits;
    precommits_by_round;
    current_proposal = None;
    pending_prevote = None;
    opening_height;
    vote_request = None;
    proposal_cache = Hashtbl.create 8;
    proposal_messages = Hashtbl.create 8;
    polc_by_round = Hashtbl.create 4;
    polc_requests = Hashtbl.create 4;
    polc_serial = 0;
    polc_sweep = None;
    polc_named = [];
    polc_named_round = -1;
    polc_priority = None;
    proof_search = None;
    higher_round_evidence = Hashtbl.create 4;
    outputs = [];
    proposal_clock_issued = false;
    vote_timers = [];
    relief_limit = None;
    finalized_height = Int64.pred start_height;
    pending_finalized = None;
    generation = 0;
    can_vote;
    round_skip_ready = (fun () -> true);
  }

let create ~chain_id ~my_addr ~validator_set ~start_height ~can_vote =
  create_for_policy (C_quorum_policy.for_chain chain_id)
    ~chain_id ~my_addr ~validator_set ~start_height ~can_vote

let set_round_skip_ready t ready =
  t.round_skip_ready <- ready

let round_skip_ready t =
  try t.round_skip_ready () with _ -> false

let is_pristine t =
  t.generation = 0
  && t.state.round = 0
  && t.state.step = ProposeStep
  && t.current_proposal = None
  && Hashtbl.length t.prevotes.votes = 0
  && Hashtbl.length t.precommits.votes = 0
  && Option.is_none t.pending_finalized
  && t.outputs = []

let cache_proposal_bundle t pid header tx_hashes ~parent_commit =
  Hashtbl.replace t.proposal_cache pid {
    header;
    tx_hashes = Some tx_hashes;
    parent_commit;
  }

let cache_proposal_header_only t pid header =
  if not (Hashtbl.mem t.proposal_cache pid) then
    Hashtbl.replace t.proposal_cache pid {
      header;
      tx_hashes = None;
      parent_commit = None;
    }

let find_header t pid =
  match Hashtbl.find_opt t.proposal_cache pid with
  | Some e -> Some e.header
  | None -> None

let find_tx_hashes t pid =
  match Hashtbl.find_opt t.proposal_cache pid with
  | Some e -> e.tx_hashes
  | None -> None

let find_parent_commit t pid =
  match Hashtbl.find_opt t.proposal_cache pid with
  | Some entry -> entry.parent_commit
  | None -> None

let promote_known_header t round proposal_id =
  if round > max t.state.valid_round t.state.locked_round then
    match find_header t proposal_id with
    | None -> ()
    | Some header ->
      t.state <- {
        t.state with
        valid_round = round;
        valid_value = Some header;
      }

let record_polc t round proposal_id =
  if not (Octra_net.Hash_domain.is_nil proposal_id) then begin
    Hashtbl.replace t.polc_by_round round proposal_id;
    Hashtbl.remove t.polc_requests round;
    promote_known_header t round proposal_id
  end

let promote_cached_polc t proposal_id =
  Hashtbl.iter
    (fun round pid ->
      if pid = proposal_id then promote_known_header t round proposal_id)
    t.polc_by_round

let cache_proposal_message t (proposal : propose) =
  let pid = C_hash.proposal_id proposal.header in
  cache_proposal_bundle
    t
    pid
    proposal.header
    proposal.tx_hashes
    ~parent_commit:proposal.parent_commit;
  Hashtbl.replace t.proposal_messages (pid, proposal.round) proposal;
  promote_cached_polc t pid

let find_proposal_message t ~proposal_id ~round =
  Hashtbl.find_opt t.proposal_messages (proposal_id, round)

let votes_reach_quorum t votes =
  C_types.quorum_reached_at ~policy:t.policy ~chain_id:t.chain_id
    ~epoch_id:t.state.height t.vs ~signer_count:votes.count_total
    ~signed_weight:votes.weight_total

let timer_allowed t = function
  | _ when not (C_quorum_policy.round_wait t.policy t.state.height) -> true
  | PrevoteStep when Hashtbl.mem t.prevotes.votes t.my_addr && not (t.can_vote ()) -> false
  | _ when Option.fold ~none:false ~some:(fun limit -> t.state.round < limit) t.relief_limit -> true
  | ProposeStep -> true
  | PrevoteStep | PrecommitStep as step ->
    let votes = if step = PrevoteStep then t.prevotes else t.precommits in
    votes_reach_quorum t votes

let emit t output =
  match output with
  | ScheduleTimeout {step = ProposeStep; _} ->
    t.proposal_clock_issued <- true;
    t.outputs <- output :: t.outputs
  | ScheduleTimeout timer when timer.step <> ProposeStep
      && C_quorum_policy.round_wait t.policy t.state.height ->
    if timer_allowed t timer.step && not (List.mem timer.step t.vote_timers) then begin
      t.vote_timers <- timer.step :: t.vote_timers;
      t.outputs <- output :: t.outputs
    end
  | _ -> t.outputs <- output :: t.outputs

let same_finalize left right =
  Int64.equal left.epoch_id right.epoch_id
  && String.equal left.proposal_id right.proposal_id

let finalized_output finalize =
  Finalized { epoch_id = finalize.epoch_id; finalize }

let output_has_finalize finalize = function
  | Finalized pending -> same_finalize pending.finalize finalize
  | _ -> false

let drain_outputs t =
  let out = List.rev t.outputs in
  t.outputs <- [];
  match t.pending_finalized with
  | Some finalize when not (List.exists (output_has_finalize finalize) out) ->
    out @ [finalized_output finalize]
  | Some _
  | None -> out

let ack_finalized t finalize =
  match t.pending_finalized with
  | Some pending when same_finalize pending finalize ->
    t.pending_finalized <- None;
    true
  | Some _
  | None -> false

type local_vote_outcome =
  | LocalVoteCast of vote_add_result
  | LocalVoteAlreadySame
  | LocalVoteConflict of vote
  | LocalVoteDeferred

let vote_type_name = function
  | Prevote -> "prevote"
  | Precommit -> "precommit"

let vote_set_for t = function
  | Prevote -> t.prevotes
  | Precommit -> t.precommits

let vote_set_for_round t vote_type round =
  match vote_type with
  | Prevote -> Hashtbl.find_opt t.prevotes_by_round round
  | Precommit -> Hashtbl.find_opt t.precommits_by_round round

let conflicting_vote t (vote : vote) =
  if vote.epoch_id <> t.state.height then None
  else
    match vote_set_for_round t vote.vote_type vote.round with
    | None -> None
    | Some vote_set ->
      match Hashtbl.find_opt vote_set.votes vote.validator with
      | Some prior when prior.proposal_id <> vote.proposal_id -> Some prior
      | _ -> None

let lock_allows t (proposal_id : string) (valid_round : int option) : bool =
  if t.state.locked_round < 0 then true
  else
    let locked_pid = match t.state.locked_value with
      | Some h -> C_hash.proposal_id h
      | None -> ""
    in
    if proposal_id = locked_pid then true
    else
      match valid_round with
      | None -> false
      | Some vr ->
        if vr <= t.state.locked_round then false
        else if vr >= t.state.round then false
        else
          match Hashtbl.find_opt t.polc_by_round vr with
          | Some pid when pid = proposal_id -> true
          | _ -> false

let local_prevote t proposal_id =
  let valid_round =
    Option.bind (find_proposal_message t ~proposal_id ~round:t.state.round)
      (fun proposal -> proposal.valid_round)
  in
  if Octra_net.Hash_domain.is_nil proposal_id
     || lock_allows t proposal_id valid_round then proposal_id
  else begin
    log_node t.my_addr
      "event = refuse_local_prevote reason = lock height = %Ld round = %d"
      t.state.height t.state.round;
    Octra_net.Hash_domain.nil_hash
  end

let note_signed t (vote : vote) =
  if vote.vote_type = Precommit then
    log_node vote.validator "event = precommit_signed chain = %s epoch = %Ld round = %d proposal = %s final_height = %Ld"
      vote.chain_id vote.epoch_id vote.round (hash32_to_hex vote.proposal_id) t.finalized_height

let cast_local_vote t ~sign_fn ~vote_type ~proposal_id =
  let proposal_id = match vote_type with
    | Prevote -> local_prevote t proposal_id
    | Precommit -> proposal_id
  in
  let vs = vote_set_for t vote_type in
  match Hashtbl.find_opt vs.votes t.my_addr with
  | Some prior when prior.proposal_id = proposal_id ->
    LocalVoteAlreadySame
  | Some prior ->
    err_node t.my_addr
      "event = refuse_conflicting_local_vote type = %s height = %Ld round = %d prior = %s next = %s"
      (vote_type_name vote_type)
      t.state.height
      t.state.round
      (short_hex_raw prior.proposal_id)
      (short_hex_raw proposal_id);
    LocalVoteConflict prior
  | None ->
    let proposal =
      match vote_type with
      | Precommit when not (Octra_net.Hash_domain.is_nil proposal_id) ->
        find_proposal_message t ~proposal_id ~round:t.state.round
      | Prevote
      | Precommit -> None
    in
    if vote_type = Precommit
       && not (Octra_net.Hash_domain.is_nil proposal_id)
       && Option.is_none proposal then begin
      err_node t.my_addr
        "event = defer_local_precommit reason = proposal_missing height = %Ld round = %d pid = %s"
        t.state.height
        t.state.round
        (short_hex_raw proposal_id);
      emit t (RequestProposal { round = t.state.round; proposal_id });
      LocalVoteDeferred
    end else
    let vote = {
      chain_id = t.chain_id;
      epoch_id = t.state.height;
      round = t.state.round;
      vote_type;
      proposal_id;
      validator = t.my_addr;
      signature = String.make 64 '\x00';
    } in
    if t.opening_height = Some vote.epoch_id then begin
      (match t.vote_request with
       | Some req when req.generation = t.generation && req.unsigned.round = vote.round
           && req.unsigned.vote_type = vote_type -> ()
       | _ -> t.vote_request <- Some {ticket = ref (); generation = t.generation; unsigned = vote; proposed = proposal});
      LocalVoteDeferred
    end else begin
      let signature = sign_fn (C_hash.vote_sign_bytes vote) in
      let vote = {vote with signature} in
      note_signed t vote;
      let result = add_vote ~policy:t.policy vs vote ~validator_set:t.vs in
      emit t (SendVote (vote, proposal));
      LocalVoteCast result
    end

let precommits_for_pid t ~round pid =
  match Hashtbl.find_opt t.precommits_by_round round with
  | None -> []
  | Some votes ->
    Hashtbl.fold (fun _ v acc ->
      if v.vote_type = Precommit && v.proposal_id = pid then v :: acc
      else acc)
      votes.votes []
    |> List.sort (fun (a : vote) (b : vote) ->
      String.compare a.validator b.validator)

type finalize_block =
  | Parent_commit_missing
  | Parent_commit_mismatch

let parent_commit_for_finalize t ~header ~proposal_id =
  let parent_commit = find_parent_commit t proposal_id in
  let got = C_hash.parent_commit_hash_opt parent_commit in
  if got = header.parent_commit_hash then
    Ok parent_commit
  else if Option.is_none parent_commit then
    Error Parent_commit_missing
  else
    Error Parent_commit_mismatch

let make_finalize t ~header ~proposal_id ~round =
  Result.map
    (fun parent_commit -> {
      chain_id = t.chain_id;
      epoch_id = t.state.height;
      commit_round = round;
      header;
      proposal_id;
      precommits = precommits_for_pid t ~round proposal_id;
      parent_commit;
    })
    (parent_commit_for_finalize t ~header ~proposal_id)

let emit_finalized ?(send = true) t finalize =
  match t.pending_finalized with
  | Some pending -> same_finalize pending finalize
  | None ->
    t.finalized_height <- finalize.epoch_id;
    t.pending_finalized <- Some finalize;
    if send then emit t (SendFinalize finalize);
    true

let finalize_block_name = function
  | Parent_commit_missing -> "parent_commit_missing"
  | Parent_commit_mismatch -> "parent_commit_mismatch"

let emit_local_finalize t ~header ~proposal_id ~round =
  match make_finalize t ~header ~proposal_id ~round with
  | Ok finalize ->
    emit_finalized t finalize
  | Error reason ->
    err_node t.my_addr
      "event = defer_local_finalize reason = %s height = %Ld round = %d pid = %s"
      (finalize_block_name reason)
      t.state.height
      round
      (short_hex_raw proposal_id);
    emit t (RequestProposal { round; proposal_id });
    false

let am_i_leader t =
  let l = leader_of t.vs ~epoch_id:t.state.height ~round:t.state.round in
  l.address = t.my_addr

let am_i_validator t =
  C_types.is_validator t.vs t.my_addr

let local_voting_allowed t =
  t.state.height > t.finalized_height && am_i_validator t && t.can_vote ()

let can_prevote t =
  match t.state.step with
  | ProposeStep | PrevoteStep -> true
  | PrecommitStep -> false

let round_referenced t round =
  round = t.state.locked_round
  || round = t.state.valid_round
  || t.proof_search = Some round
  || (round >= t.state.locked_round && List.mem round t.polc_named)

let name_polc_request t (proposal : propose) =
  if proposal.round <= t.polc_named_round then false
  else begin
    t.polc_named_round <- proposal.round;
    t.polc_priority <- proposal.valid_round;
    Option.iter (fun round ->
      t.polc_named <- round :: List.filter (fun prior -> prior <> round) t.polc_named
        |> List.filteri (fun index _ -> index < round_history_limit / 2)) proposal.valid_round;
    true
  end

let sweep_step ~floor ~through (cursor, limit) =
  let cursor = max floor cursor in
  let limit = if limit < floor then through else limit in
  cursor, if cursor >= limit then (floor, through) else (cursor + 1, limit)

let round_retained t round =
  let recent_floor = max 0 (t.state.round - round_history_limit) in
  round >= recent_floor
  || round = t.state.locked_round
  || round = t.state.valid_round
  || Hashtbl.mem t.polc_requests round
  || t.proof_search = Some round

let oldest_polc_request ?returned ?(priority = false) t =
  let oldest except = Hashtbl.fold
    (fun round query oldest ->
      if except round || Option.fold ~none:false ~some:(fun keep -> keep <> query.returned) returned
      then oldest else
      let rank = query.asked, query.delivery = Waiting, round in
      match oldest with
      | None -> Some (rank, round)
      | Some (prior, _) when rank < prior -> Some (rank, round)
      | Some _ -> oldest)
    t.polc_requests
    None |> Option.map snd in
  match oldest (round_referenced t) with
  | Some round -> Some round
  | None when priority -> oldest (fun round ->
    round = t.state.locked_round || round = t.state.valid_round || t.proof_search = Some round)
  | None -> None

let remember_polc_request ?(priority = false) ?(returned = false) t round =
  if round < 0
     || round >= t.state.round
     || round < t.state.locked_round
     || Hashtbl.mem t.polc_by_round round
  then
    false
  else if Hashtbl.mem t.polc_requests round then true
  else begin
    if t.polc_sweep = None && Hashtbl.length t.polc_requests >= round_history_limit then
      t.polc_sweep <- Some (0, t.state.round - 1);
    let limit = if t.polc_sweep = None then round_history_limit
      else if returned then round_history_limit / 4 else 3 * round_history_limit / 4 in
    let count () = Hashtbl.fold (fun _ query total ->
      total + if query.returned = returned then 1 else 0) t.polc_requests 0 in
    let rec make_room () =
      if count () >= limit then
        match oldest_polc_request ~returned ~priority t with
        | None -> ()
        | Some old -> Hashtbl.remove t.polc_requests old; make_room () in
    make_room ();
    if Hashtbl.length t.polc_requests >= round_history_limit then false
    else if count () >= limit then false
    else begin
      Hashtbl.replace t.polc_requests round { asked = -1; stamp = 0; delivery = Waiting; returned };
      true
    end
  end

let emit_polc_request t round =
  t.polc_serial <- t.polc_serial + 1;
  let query = Hashtbl.find t.polc_requests round in
  Hashtbl.replace t.polc_requests round {
    query with asked = t.state.round; stamp = t.polc_serial; delivery = Offered;
  };
  emit t (RequestRoundEvidence round)

let polc_request_stamp t round =
  Option.map (fun query -> query.stamp) (Hashtbl.find_opt t.polc_requests round)

let report_polc_request t ~height ~generation ~round ~stamp ~sent =
  if height = t.state.height && generation = t.generation then
    match Hashtbl.find_opt t.polc_requests round with
    | Some query when Some query.stamp = stamp ->
      Hashtbl.replace t.polc_requests round {
        query with delivery = if sent then Delivered else Waiting;
      }
    | Some _ | None -> ()

let renew_polc_requests t =
  Hashtbl.filter_map_inplace (fun round query ->
    if round < t.state.locked_round || Hashtbl.mem t.polc_by_round round then None
    else Some {query with delivery = Waiting}) t.polc_requests

let request_polc ?(priority = false) ?(returned = false) t round =
  if remember_polc_request ~priority ~returned t round then
    match Hashtbl.find_opt t.polc_requests round with
    | Some query when query.asked < t.state.round || query.delivery = Waiting ->
      emit_polc_request t round
    | Some _
    | None -> ()

let least_recent_polc_request t ~except =
  Hashtbl.fold
    (fun round query selected ->
      if Some round = except || (query.asked >= t.state.round && query.delivery <> Waiting) then selected
      else
        match selected with
        | None -> Some (round, query)
        | Some (best_round, best)
          when (query.delivery <> Waiting, query.asked, -round)
             < (best.delivery <> Waiting, best.asked, -best_round) ->
          Some (round, query)
        | Some _ -> selected)
    t.polc_requests
    None

let retry_polc_request t ~except =
  match least_recent_polc_request t ~except with
  | None -> ()
  | Some (round, _) -> emit_polc_request t round

let return_polc_requests t =
  let floor = max 0 t.state.locked_round in
  let through = t.state.round - 1 in
  if floor <= through then for _ = 1 to 2 do
    Option.iter (fun sweep ->
      let round, next = sweep_step ~floor ~through sweep in
      t.polc_sweep <- Some next;
      if not (Hashtbl.mem t.polc_requests round) then
        request_polc ~returned:true ~priority:true t round) t.polc_sweep
  done

let renew_named_requests t =
  t.polc_named |> List.filter (fun round ->
    match Hashtbl.find_opt t.polc_requests round with
    | Some query -> query.delivery = Waiting
    | None -> true)
  |> List.filteri (fun index _ -> index < 4)
  |> List.iter (request_polc t)

let prune_round_history t =
  let prune table =
    Hashtbl.filter_map_inplace
      (fun round vote_set ->
        if round_retained t round then Some vote_set else None)
      table
  in
  prune t.prevotes_by_round;
  prune t.source_prevotes;
  prune t.precommits_by_round

let start_round t round =
  t.vote_request <- None;
  let prevotes = create_vote_set () in
  let precommits = create_vote_set () in
  t.vote_timers <- [];
  t.state <- { t.state with round; step = ProposeStep };
  t.polc_priority <- None;
  let previous = if round > 0 then Some (round - 1) else None in
  Option.iter (request_polc t) previous;
  retry_polc_request t ~except:previous;
  return_polc_requests t;
  renew_named_requests t;
  t.prevotes <- prevotes;
  Hashtbl.replace t.prevotes_by_round round prevotes;
  t.precommits <- precommits;
  Hashtbl.replace t.precommits_by_round round precommits;
  prune_round_history t;
  t.current_proposal <- None;
  t.pending_prevote <- None;
  emit t (ScheduleTimeout {
    step = ProposeStep;
    round;
    delay_ms = timeout_ms ~round ~step:ProposeStep;
    generation = t.generation;
  })

let realign_round t round =
  if round <= t.state.round then
    invalid_arg "consensus round must advance";
  t.generation <- t.generation + 1;
  renew_polc_requests t;
  start_round t round

let project_votes ?policy validator_set votes =
  let projected = create_vote_set () in
  Hashtbl.iter
    (fun _ vote -> ignore (add_vote ?policy projected vote ~validator_set))
    votes.votes;
  projected

let project_rounds ?policy validator_set rounds =
  let projected = Hashtbl.create (Hashtbl.length rounds) in
  Hashtbl.iter
    (fun round votes ->
      Hashtbl.add projected round (project_votes ?policy validator_set votes))
    rounds;
  projected

let quorum_pid ?policy ~chain_id ~epoch_id validator_set votes =
  Hashtbl.fold
    (fun proposal_id signed_weight found ->
      let signer_count = count_for_pid votes proposal_id in
      if
        Octra_net.Hash_domain.is_nil proposal_id
        || not
             (C_types.quorum_reached_at
                ?policy
                ~chain_id
                ~epoch_id
                validator_set
                ~signer_count
                ~signed_weight)
      then found
      else
        match found with
        | None -> Some proposal_id
        | Some prior ->
          if String.compare prior proposal_id <= 0 then Some prior
          else Some proposal_id)
    votes.by_pid_weight
    None

let projected_polc t validator_set rounds =
  let polc = Hashtbl.create (Hashtbl.length rounds) in
  Hashtbl.iter
    (fun round votes ->
      Option.iter
        (fun proposal_id -> Hashtbl.add polc round proposal_id)
        (quorum_pid
           ~policy:t.policy
           ~chain_id:t.chain_id
           ~epoch_id:t.state.height
           validator_set
           votes))
    rounds;
  polc

let projected_finalize t validator_set rounds =
  Hashtbl.fold
    (fun round votes found ->
      match
        quorum_pid
          ~policy:t.policy
          ~chain_id:t.chain_id
          ~epoch_id:t.state.height
          validator_set
          votes,
        found
      with
      | None, _ -> found
      | Some proposal_id, None -> Some (round, proposal_id)
      | Some proposal_id, Some (prior_round, prior_id) ->
        if round > prior_round
           || (round = prior_round && String.compare proposal_id prior_id < 0)
        then Some (round, proposal_id)
        else found)
    rounds
    None

let projected_state t validator_set =
  let prevotes = project_rounds ~policy:t.policy validator_set t.prevotes_by_round in
  let precommits = project_rounds ~policy:t.policy validator_set t.precommits_by_round in
  let polc = projected_polc t validator_set prevotes in
  (match C_types.source_set ~chain_id:t.chain_id ~epoch_id:t.state.height validator_set with
   | None -> ()
   | Some source ->
     Hashtbl.iter (fun round votes ->
       let saved = match Hashtbl.find_opt t.source_prevotes round with
         | Some saved -> saved
         | None -> let saved = create_vote_set () in
           Hashtbl.add t.source_prevotes round saved; saved in
       Hashtbl.iter (fun _ vote ->
         ignore (add_vote ~policy:t.policy saved vote ~validator_set:source)) votes.votes)
       t.prevotes_by_round;
     Hashtbl.iter (fun round pid -> Hashtbl.replace polc round pid)
       (projected_polc t source t.source_prevotes));
  let valid =
    match t.state.valid_value with
    | Some header when t.state.valid_round >= 0 ->
      begin
        match Hashtbl.find_opt polc t.state.valid_round with
        | Some pid when String.equal pid (C_hash.proposal_id header) ->
          t.state.valid_round, Some header
        | Some _
        | None -> -1, None
      end
    | Some _
    | None -> -1, None
  in
  let valid =
    if fst valid < t.state.locked_round then
      t.state.locked_round, t.state.locked_value
    else valid
  in
  prevotes, precommits, polc, valid

let replace_validator_set t validator_set =
  check_voting_set t.policy ~chain_id:t.chain_id ~epoch_id:t.state.height validator_set;
  if not (String.equal
      (C_config.validator_set_hash t.vs)
      (C_config.validator_set_hash validator_set)) then begin
    t.vote_request <- None;
    let prevotes, precommits, polc, valid = projected_state t validator_set in
    t.prevotes_by_round <- prevotes;
    t.precommits_by_round <- precommits;
    let current rounds = match Hashtbl.find_opt rounds t.state.round with
      | Some votes -> votes
      | None -> let votes = create_vote_set () in
        Hashtbl.add rounds t.state.round votes; votes in
    t.prevotes <- current prevotes;
    t.precommits <- current precommits;
    t.polc_by_round <- polc;
    renew_polc_requests t;
    t.higher_round_evidence <- Hashtbl.create 4;
    t.state <- {t.state with valid_round = fst valid; valid_value = snd valid}
  end;
  t.vs <- validator_set

let reconfigure_validator_set t ~round validator_set =
  check_voting_set t.policy ~chain_id:t.chain_id ~epoch_id:t.state.height validator_set;
  if round <= t.state.round then
    invalid_arg "consensus reconfiguration round must advance";
  let prevotes_by_round, precommits_by_round, polc_by_round, valid =
    projected_state t validator_set in
  let finalize = projected_finalize t validator_set precommits_by_round in
  t.vs <- validator_set;
  t.generation <- t.generation + 1;
  t.outputs <- [];
  t.state <- {
    t.state with
    valid_round = fst valid;
    valid_value = snd valid;
  };
  t.polc_by_round <- polc_by_round;
  renew_polc_requests t;
  t.prevotes_by_round <- prevotes_by_round;
  t.precommits_by_round <- precommits_by_round;
  t.higher_round_evidence <- Hashtbl.create 4;
  begin
    match finalize with
    | Some (commit_round, proposal_id) ->
      begin
        match find_header t proposal_id with
        | Some header ->
          ignore
            (emit_local_finalize
               t
               ~header
               ~proposal_id
               ~round:commit_round)
        | None -> emit t (RequestProposal { round = commit_round; proposal_id })
      end
    | None -> ()
  end;
  start_round t round

let start_height t height =
  check_voting_set t.policy ~chain_id:t.chain_id ~epoch_id:height t.vs;
  let same_height = Int64.equal height t.state.height in
  let round =
    if not same_height then 0
    else
      let after_votes rounds minimum =
        Hashtbl.fold (fun round votes minimum ->
          if Hashtbl.mem votes.votes t.my_addr then max minimum (round + 1)
          else minimum) rounds minimum
      in
      max t.state.round (t.state.locked_round + 1)
      |> after_votes t.prevotes_by_round
      |> after_votes t.precommits_by_round
  in
  t.generation <- t.generation + 1;
  t.outputs <- [];
  if not same_height then begin
    t.relief_limit <- None;
    t.state <- initial_engine_state height;
    t.proposal_cache <- Hashtbl.create 8;
    t.proposal_messages <- Hashtbl.create 8
  end;
  if same_height then renew_polc_requests t
  else begin
    t.polc_requests <- Hashtbl.create 4;
    t.polc_serial <- 0;
    t.polc_sweep <- None;
    t.polc_named <- [];
    t.polc_named_round <- -1;
    t.polc_priority <- None
  end;
  if not same_height then begin
    t.proof_search <- None;
    t.polc_by_round <- Hashtbl.create 4;
    t.prevotes_by_round <- Hashtbl.create 8;
    t.source_prevotes <- Hashtbl.create 8;
    t.precommits_by_round <- Hashtbl.create 8
  end;
  t.higher_round_evidence <- Hashtbl.create 4;
  start_round t round

let polc_matches t ~round ~proposal_id =
  match Hashtbl.find_opt t.polc_by_round round with
  | Some known -> known = proposal_id
  | None -> false

let polc_request_pending t round =
  Hashtbl.mem t.polc_requests round || t.proof_search = Some round
  || (not (Hashtbl.mem t.polc_by_round round)
    && (round = t.state.locked_round || round = t.state.valid_round))

let past_proposal_needed t (p : propose) =
  p.chain_id = t.chain_id && p.epoch_id = t.state.height
  && p.round >= 0 && p.round < t.state.round
  && p.round > max t.state.valid_round t.state.locked_round
  && polc_matches t ~round:p.round ~proposal_id:(C_hash.proposal_id p.header)
  && Option.is_none (find_proposal_message t ~proposal_id:(C_hash.proposal_id p.header) ~round:p.round)

let proof_proposal_valid ~chain_id ~validator_set (p : propose) =
  let check validator_set =
    proposal_is_well_formed ~chain_id ~validator_set p
    && Option.fold ~none:false ~some:(fun pubkey_raw -> C_hash.verify_propose ~pubkey_raw p)
      (pubkey_of_addr validator_set p.proposer) in
  tx_list_hash_for_header p.tx_hashes = p.header.tx_list_hash
    && C_hash.parent_commit_hash_opt p.parent_commit = p.header.parent_commit_hash
    && (check validator_set || Option.fold ~none:false ~some:check
      (source_set ~chain_id ~epoch_id:p.epoch_id validator_set))

let learn_past_proposal t (p : propose) ~execute_fn =
  if past_proposal_needed t p
    && proof_proposal_valid ~chain_id:t.chain_id ~validator_set:t.vs p
    && execute_fn p
  then begin cache_proposal_message t p; true end else false

let historical_prevote_known t ~round ~validator =
  List.exists (fun rounds -> match Hashtbl.find_opt rounds round with
    | None -> false
    | Some vote_set -> Hashtbl.mem vote_set.votes validator)
    [t.prevotes_by_round; t.source_prevotes]

let polc_votes_for_round t round =
  let rounds = if Hashtbl.mem t.source_prevotes round then
    match C_types.source_set ~chain_id:t.chain_id ~epoch_id:t.state.height t.vs with
    | Some source when Option.is_some (quorum_pid ~policy:t.policy ~chain_id:t.chain_id
        ~epoch_id:t.state.height source (Hashtbl.find t.source_prevotes round)) ->
      t.source_prevotes
    | _ -> t.prevotes_by_round
    else t.prevotes_by_round in
  match Hashtbl.find_opt t.polc_by_round round,
        Hashtbl.find_opt rounds round with
  | Some proposal_id, Some vote_set ->
    Hashtbl.fold
      (fun _ (vote : vote) votes ->
        if vote.proposal_id = proposal_id then vote :: votes else votes)
      vote_set.votes
      []
    |> List.sort (fun (left : vote) (right : vote) ->
      String.compare left.validator right.validator)
  | _ -> []

let precommits_for_round t round =
  match Hashtbl.find_opt t.precommits_by_round round with
  | None -> []
  | Some votes ->
    Hashtbl.fold (fun _ vote result -> vote :: result) votes.votes []
    |> List.sort (fun (left : vote) (right : vote) ->
      String.compare left.validator right.validator)

let prevote_quorum t validator_set votes (vote : vote) =
  vote.chain_id = t.chain_id && vote.epoch_id = t.state.height
  && vote.vote_type = Prevote
  && not (Octra_net.Hash_domain.is_nil vote.proposal_id)
  && Hashtbl.find_opt votes.votes vote.validator = Some vote
  && C_types.quorum_reached_at ~policy:t.policy ~chain_id:t.chain_id
       ~epoch_id:t.state.height validator_set
       ~signer_count:(count_for_pid votes vote.proposal_id)
       ~signed_weight:(weight_for_pid votes vote.proposal_id)

let learn_prevote t validator_set votes vote =
  if prevote_quorum t validator_set votes vote then
    record_polc t vote.round vote.proposal_id

let historical_prevote_needed t (vote : vote) =
  let has set rounds =
    match Hashtbl.find_opt rounds vote.round with
    | None -> false
    | Some votes -> prevote_quorum t set votes vote
  in
  not (historical_prevote_known t ~round:vote.round ~validator:vote.validator)
  || (not (polc_matches t ~round:vote.round ~proposal_id:vote.proposal_id)
      && (has t.vs t.prevotes_by_round
          || Option.fold ~none:false ~some:(fun source -> has source t.source_prevotes)
               (C_types.source_set ~chain_id:t.chain_id ~epoch_id:t.state.height t.vs)))

let record_historical_prevote t (vote : vote) =
  if vote.round >= 0
     && (vote.round < t.state.round
         || (vote.round = t.state.round && C_quorum_policy.round_wait t.policy t.state.height))
     && (round_retained t vote.round
       || (C_quorum_policy.select t.policy t.state.height = C_quorum_policy.Stake
         && polc_matches t ~round:vote.round ~proposal_id:vote.proposal_id)) then begin
    (match C_types.source_set ~chain_id:t.chain_id ~epoch_id:t.state.height t.vs with
     | None -> ()
     | Some source ->
       let saved = match Hashtbl.find_opt t.source_prevotes vote.round with
         | Some saved -> saved
         | None -> let saved = create_vote_set () in
           Hashtbl.add t.source_prevotes vote.round saved; saved in
       ignore (add_vote ~policy:t.policy saved vote ~validator_set:source);
       learn_prevote t source saved vote);
    let vote_set =
      match Hashtbl.find_opt t.prevotes_by_round vote.round with
      | Some value -> value
      | None ->
        let value = create_vote_set () in
        Hashtbl.add t.prevotes_by_round vote.round value;
        value
    in
    ignore (add_vote ~policy:t.policy vote_set vote ~validator_set:t.vs);
    learn_prevote t t.vs vote_set vote
  end

let restored_precommit_lock t (proposal : propose) =
  let proposal_id = C_hash.proposal_id proposal.header in
  let same_value = function
    | Some header -> String.equal (C_hash.proposal_id header) proposal_id
    | None -> false
  in
  Int64.equal proposal.epoch_id t.state.height
  && t.state.locked_round = proposal.round
  && t.state.round >= proposal.round
      + (if C_quorum_policy.round_wait t.policy t.state.height then 0 else 1)
  && same_value t.state.locked_value

let restore_precommit_lock t (proposal : propose) =
  if proposal.chain_id <> t.chain_id then
    Error "pending proposal chain mismatch"
  else if proposal.epoch_id <> t.state.height then
    Error "pending proposal height mismatch"
  else if
    proposal.header.proto_version
    <> C_protocol.version_for_epoch proposal.epoch_id
  then
    Error "pending proposal protocol mismatch"
  else if proposal.header.chain_id <> proposal.chain_id then
    Error "pending proposal header chain mismatch"
  else if proposal.header.epoch_id <> proposal.epoch_id then
    Error "pending proposal header height mismatch"
  else if restored_precommit_lock t proposal then
    Ok ()
  else if not (is_pristine t) then
    Error "consensus engine is not pristine"
  else begin
    let proposal_id = C_hash.proposal_id proposal.header in
    cache_proposal_message t proposal;
    record_polc t proposal.round proposal_id;
    t.state <- {
      t.state with
      locked_round = proposal.round;
      locked_value = Some proposal.header;
      valid_round = proposal.round;
      valid_value = Some proposal.header;
    };
    if C_quorum_policy.round_wait t.policy t.state.height then begin
      t.generation <- t.generation + 1;
      renew_polc_requests t;
      start_round t proposal.round
    end else realign_round t (proposal.round + 1);
    Ok ()
  end

let record_higher_round t ~max_ahead ~round ~validator =
  let within_limit =
    match max_ahead with
    | None -> true
    | Some limit -> round <= t.state.round + limit
  in
  if C_types.is_validator t.vs validator
     && round > t.state.round
     && within_limit then
    match Hashtbl.find_opt t.higher_round_evidence validator with
    | Some prior when prior >= round -> ()
    | _ -> Hashtbl.replace t.higher_round_evidence validator round

let round_skip_target t =
  let reports =
    Hashtbl.fold
      (fun validator round acc ->
        if round <= t.state.round then acc
        else
          match C_types.weight_of_addr t.vs validator with
          | None -> acc
          | Some weight -> (round, weight) :: acc)
      t.higher_round_evidence
      []
    |> List.sort (fun (left, _) (right, _) -> Int.compare right left)
  in
  let rec select signer_count signed_weight = function
    | [] -> None
    | (round, validator_weight) :: rest ->
      let signer_count = signer_count + 1 in
      let signed_weight = Z.add signed_weight validator_weight in
      if
        C_types.round_skip_reached_at
          ~policy:t.policy
          ~chain_id:t.chain_id
          ~epoch_id:t.state.height
          t.vs
          ~signer_count
          ~signed_weight
      then Some round
      else select signer_count signed_weight rest
  in
  select 0 Z.zero reports

let try_round_skip t =
  if not (round_skip_ready t) then false
  else if Int64.compare t.state.height t.finalized_height <= 0 then false
  else
    match round_skip_target t with
    | None -> false
    | Some target ->
      log_node t.my_addr
        "event = round_skip height = %Ld old_round = %d new_round = %d evidence = weighted_floor"
        t.state.height t.state.round target;
      t.higher_round_evidence <- Hashtbl.create 4;
      realign_round t target;
      true

let try_round_step t =
  if not (C_quorum_policy.round_wait t.policy t.state.height)
     || not (round_skip_ready t)
     || Int64.compare t.state.height t.finalized_height <= 0
     || t.state.round = max_int then false
  else if Hashtbl.fold (fun validator round found ->
    found || (round > t.state.round && C_types.is_validator t.vs validator))
    t.higher_round_evidence false then begin
    realign_round t (t.state.round + 1);
    true
  end else false

let on_round_sync t ~round ~validator =
  if C_types.is_validator t.vs validator
     && round > t.state.round then begin
    record_higher_round t ~max_ahead:(Some max_sync_ahead) ~round ~validator;
    try_round_skip t
  end else
    false

let allow_valid_value_reuse t =
  t.vs.quorum >= 1

let quorum_result ?policy votes ~chain_id ~epoch_id ~validator_set =
  let proposal_id =
    Hashtbl.fold
      (fun pid weight found ->
        match found with
        | Some _ -> found
        | None when
            C_types.quorum_reached_at
              ?policy
              ~chain_id
              ~epoch_id
              validator_set
              ~signer_count:(count_for_pid votes pid)
              ~signed_weight:weight -> Some pid
        | None -> None)
      votes.by_pid_weight
      None
  in
  match proposal_id with
  | Some pid -> `QuorumOf pid
  | None when nil_quorum ?policy votes ~chain_id ~epoch_id ~validator_set ->
    `QuorumOf Octra_net.Hash_domain.nil_hash
  | None when
      C_types.quorum_reached_at
        ?policy
        ~chain_id
        ~epoch_id
        validator_set
        ~signer_count:votes.count_total
        ~signed_weight:votes.weight_total ->
    `QuorumAny
  | None -> `Added

let remember_pending_prevote t proposal_id =
  match t.pending_prevote with
  | Some _ -> ()
  | None ->
    if Hashtbl.mem t.prevotes.votes t.my_addr then ()
    else
      t.pending_prevote <-
        Some (t.state.height, t.state.round, proposal_id)

let schedule_step_timeout t step =
  emit t (ScheduleTimeout {
    step;
    round = t.state.round;
    delay_ms = timeout_ms ~round:t.state.round ~step;
    generation = t.generation;
  })

let start_initial_clock t =
  if not t.proposal_clock_issued && t.generation = 0 && t.state.round = 0
     && t.state.step = ProposeStep && t.pending_finalized = None
     && t.state.height > t.finalized_height then schedule_step_timeout t ProposeStep

let set_relief_limit t limit =
  t.relief_limit <- limit;
  if C_quorum_policy.round_wait t.policy t.state.height
     && Option.fold ~none:false ~some:(fun stop -> t.state.round < stop) limit
     && t.state.step <> ProposeStep then
    schedule_step_timeout t t.state.step

let restore_local_votes t (votes : vote list) =
  let valid (vote : vote) =
    vote.validator = t.my_addr && vote.chain_id = t.chain_id
    && vote.epoch_id = t.state.height && vote.round = t.state.round
    && conflicting_vote t vote = None
    && (vote.vote_type <> Precommit || Octra_net.Hash_domain.is_nil vote.proposal_id
        || (t.state.locked_round >= vote.round
            && Option.fold ~none:false
              ~some:(fun header -> C_hash.proposal_id header = vote.proposal_id)
              t.state.locked_value))
    && match C_types.pubkey_of_addr t.vs vote.validator with
       | Some pubkey -> C_hash.verify_vote ~pubkey_raw:pubkey vote
       | None -> false in
  let kinds = List.map (fun (vote : vote) -> vote.vote_type) votes in
  if List.length kinds <> List.length (List.sort_uniq compare kinds)
     || not (List.for_all valid votes) then
    Error "saved local round votes are invalid"
  else begin
    List.iter (fun (vote : vote) ->
      ignore (add_vote ~policy:t.policy (vote_set_for t vote.vote_type) vote
        ~validator_set:t.vs);
      if vote.vote_type = Precommit then t.state <- {t.state with step = PrecommitStep}
      else if t.state.step = ProposeStep then t.state <- {t.state with step = PrevoteStep};
      if not (Octra_net.Hash_domain.is_nil vote.proposal_id) then
        emit t (RequestProposal {round = vote.round; proposal_id = vote.proposal_id})
    ) votes;
    if votes <> [] then emit t (RequestRoundEvidence t.state.round);
    schedule_step_timeout t t.state.step;
    Ok ()
  end

let finalize_quorum t proposal_id =
  match find_header t proposal_id with
  | None -> false
  | Some header ->
    log_node t.my_addr
      "event = local_finalize_ready height = %Ld round = %d pid = %s creator = %s lock_round = %d valid_round = %d"
      t.state.height t.state.round
      (short_hex_raw proposal_id)
      (short_addr header.creator_addr)
      t.state.locked_round t.state.valid_round;
    emit_local_finalize
      t
      ~header
      ~proposal_id
      ~round:t.state.round

let precommit_nil t ~sign_fn =
  if local_voting_allowed t
     && t.state.step = PrevoteStep
     && nil_quorum ~policy:t.policy t.prevotes ~chain_id:t.chain_id ~epoch_id:t.state.height
          ~validator_set:t.vs then begin
    t.state <- { t.state with step = PrecommitStep };
    match cast_local_vote t ~sign_fn ~vote_type:Precommit
            ~proposal_id:Octra_net.Hash_domain.nil_hash with
    | LocalVoteCast _
    | LocalVoteAlreadySame
    | LocalVoteDeferred -> schedule_step_timeout t PrecommitStep
    | LocalVoteConflict _ -> ()
  end

let resume_voting t ~sign_fn =
  if not (local_voting_allowed t) then ()
  else begin
    (match t.pending_prevote with
     | Some (height, round, proposal_id)
       when height = t.state.height
         && round = t.state.round
         && can_prevote t ->
       t.pending_prevote <- None;
       t.state <- { t.state with step = PrevoteStep };
       (match
          cast_local_vote t ~sign_fn ~vote_type:Prevote ~proposal_id
        with
        | LocalVoteCast _
        | LocalVoteAlreadySame ->
          schedule_step_timeout t PrevoteStep
        | LocalVoteConflict _
        | LocalVoteDeferred -> ())
     | Some _ ->
       t.pending_prevote <- None
     | None -> ());
    precommit_nil t ~sign_fn;
    (match
       quorum_result
         ~policy:t.policy
         t.prevotes
         ~chain_id:t.chain_id
         ~epoch_id:t.state.height
         ~validator_set:t.vs
     with
     | `QuorumOf proposal_id
       when t.state.step <> PrecommitStep
         && not (Octra_net.Hash_domain.is_nil proposal_id) ->
       (match
          find_proposal_message
            t
            ~proposal_id
            ~round:t.state.round
        with
        | None -> ()
        | Some proposal ->
          record_polc t t.state.round proposal_id;
          t.state <- {
            t.state with
            locked_round = t.state.round;
            locked_value = Some proposal.header;
            valid_round = t.state.round;
            valid_value = Some proposal.header;
            step = PrecommitStep;
          };
          (match
             cast_local_vote t ~sign_fn ~vote_type:Precommit ~proposal_id
           with
           | LocalVoteCast _
           | LocalVoteAlreadySame
           | LocalVoteDeferred ->
             schedule_step_timeout t PrecommitStep
           | LocalVoteConflict _ -> ()))
     | _ -> ());
    if Int64.compare t.state.height t.finalized_height > 0 then
      match
        quorum_result
          ~policy:t.policy
          t.precommits
          ~chain_id:t.chain_id
          ~epoch_id:t.state.height
          ~validator_set:t.vs
      with
      | `QuorumOf proposal_id
        when not (Octra_net.Hash_domain.is_nil proposal_id) ->
        ignore (finalize_quorum t proposal_id)
      | _ -> ()
  end

let on_ready t ~sign_fn =
  resume_voting t ~sign_fn;
  if t.state.height > t.finalized_height && C_quorum_policy.round_wait t.policy t.state.height
     && t.state.step = PrevoteStep then schedule_step_timeout t PrevoteStep

let do_propose ?parent_commit t (header : epoch_header)
    (tx_hashes : string list) ~sign_fn =
  if not (local_voting_allowed t) then ()
  else if not (am_i_leader t) then ()
  else if header.epoch_id <> t.state.height then begin
    err_node t.my_addr
      "event = drop_do_propose reason = stale_header header_epoch = %Ld state_height = %Ld"
      header.epoch_id t.state.height
  end
  else if header.chain_id <> t.chain_id then begin
    err_node t.my_addr
      "event = drop_do_propose reason = chain_id_mismatch header = %s ours = %s"
      header.chain_id t.chain_id
  end
  else if
    header.proto_version <> C_protocol.version_for_epoch header.epoch_id
  then begin
    err_node t.my_addr
      "event = drop_do_propose reason = protocol_mismatch height = %Ld version = %d"
      header.epoch_id
      header.proto_version
  end
  else if t.state.step <> ProposeStep then begin
    err_node t.my_addr
      "event = drop_do_propose reason = non_propose_step height = %Ld round = %d"
      t.state.height t.state.round
  end
  else begin
    let resolved =
      if allow_valid_value_reuse t then
        match t.state.valid_value with
        | Some v when t.state.valid_round >= 0
                      && C_types.is_author ~chain_id:t.chain_id
                           ~epoch_id:t.state.height t.vs v.creator_addr ->
          let v_pid = C_hash.proposal_id v in
          (match find_tx_hashes t v_pid with
           | None ->
             err_node t.my_addr
               "event = refuse_repropose_valid_value reason = missing_tx_hashes valid_round = %d pid = %s"
               t.state.valid_round
               (Digestif.SHA256.to_hex (Digestif.SHA256.of_raw_string v_pid));
             None
           | Some cached_hashes ->
             let recomputed = tx_list_hash_for_header cached_hashes in
             if recomputed <> v.tx_list_hash then begin
               err_node t.my_addr
                 "event = refuse_repropose_valid_value reason = tx_list_hash_mismatch";
               None
             end else begin
               log_node t.my_addr
                 "event = repropose_valid_value valid_round = %d locked_round = %d"
                 t.state.valid_round t.state.locked_round;
               let cached_parent_commit = find_parent_commit t v_pid in
               Some
                 (v,
                  cached_hashes,
                  Some t.state.valid_round,
                  cached_parent_commit)
             end)
        | _ -> Some (header, tx_hashes, None, parent_commit)
      else
        Some (header, tx_hashes, None, parent_commit)
    in
    match resolved with
    | None -> ()
    | Some (header, _, _, resolved_parent)
      when
        C_hash.parent_commit_hash_opt resolved_parent
        <> header.parent_commit_hash ->
      err_node t.my_addr
        "event = drop_do_propose reason = parent_commit_hash_mismatch height = %Ld round = %d"
        t.state.height
        t.state.round
    | Some (header, tx_hashes, valid_round, parent_commit) ->
    let proposal_id = C_hash.proposal_id header in
    cache_proposal_bundle
      t
      proposal_id
      header
      tx_hashes
      ~parent_commit;
    let propose = {
      chain_id = t.chain_id;
      epoch_id = t.state.height;
      round = t.state.round;
      valid_round;
      header;
      tx_hashes;
      parent_commit;
      proposer = t.my_addr;
      signature = String.make 64 '\x00';
    } in
    let sign_bytes = C_hash.propose_sign_bytes propose in
    let propose = { propose with signature = sign_fn sign_bytes } in
    cache_proposal_message t propose;
    t.current_proposal <- Some propose;
    emit t (SendPropose propose);
    t.state <- { t.state with step = PrevoteStep };
    let prevote_outcome =
      cast_local_vote t ~sign_fn ~vote_type:Prevote ~proposal_id
    in
    (match prevote_outcome with
     | LocalVoteCast (`QuorumOf pid) when pid = proposal_id ->
       if C_quorum_policy.select t.policy t.state.height = C_quorum_policy.Stake then
         record_polc t t.state.round proposal_id;
       t.state <- { t.state with
         locked_round = t.state.round;
         locked_value = Some header;
         valid_round = t.state.round;
         valid_value = Some header;
       };
       t.state <- { t.state with step = PrecommitStep };
       let pc_outcome =
         cast_local_vote t ~sign_fn ~vote_type:Precommit ~proposal_id
       in
       (match pc_outcome with
        | LocalVoteCast (`QuorumOf pid) when pid = proposal_id ->
          log_node t.my_addr
            "event = local_finalize_self height = %Ld round = %d pid = %s creator = %s lock_round = %d valid_round = %d"
            t.state.height t.state.round
            (short_hex_raw proposal_id)
            (short_addr header.creator_addr)
            t.state.locked_round t.state.valid_round;
          ignore
            (emit_local_finalize
               t
               ~header
               ~proposal_id
               ~round:t.state.round)
        | _ ->
          emit t (ScheduleTimeout {
            step = PrecommitStep; round = t.state.round;
            delay_ms = timeout_ms ~round:t.state.round ~step:PrecommitStep;
            generation = t.generation;
          }))
     | LocalVoteCast _
     | LocalVoteAlreadySame ->
       emit t (ScheduleTimeout {
         step = PrevoteStep; round = t.state.round;
         delay_ms = timeout_ms ~round:t.state.round ~step:PrevoteStep;
         generation = t.generation;
       })
     | LocalVoteConflict _
     | LocalVoteDeferred -> ())
  end

let on_propose t (p : propose) ~verify_fn ~execute_fn ~sign_fn =
  if p.epoch_id <= t.finalized_height then ()
  else if p.epoch_id <> t.state.height then ()
  else if p.round > t.state.round + max_round_ahead then ()
  else begin
    if p.round > t.state.round then begin
      record_higher_round
        t
        ~max_ahead:(Some max_round_ahead)
        ~round:p.round
        ~validator:p.proposer;
      ignore (try_round_skip t)
    end;
  if p.round <> t.state.round then ()
  else begin
    let proposal_id = C_hash.proposal_id p.header in
    let sign_bytes = C_hash.propose_sign_bytes p in
    let proposer_valid = verify_fn p.proposer sign_bytes p.signature in
    let envelope_valid =
      proposal_is_well_formed
        ~chain_id:t.chain_id
        ~validator_set:t.vs
        p
      && C_hash.parent_commit_hash_opt p.parent_commit
         = p.header.parent_commit_hash
    in
    let root_valid = envelope_valid && execute_fn p in
    let proposal_valid = proposer_valid && envelope_valid && root_valid in
    let author_ok = C_types.is_validator t.vs p.header.creator_addr
      || Option.fold ~none:false
           ~some:(fun header -> C_hash.proposal_id header = proposal_id)
           t.state.locked_value
      || Option.fold ~none:false ~some:(fun round -> polc_matches t ~round ~proposal_id)
           p.valid_round in
    let lock_ok = proposal_valid && author_ok && lock_allows t proposal_id p.valid_round in
    let accept = proposal_valid && lock_ok in
    if proposal_valid then begin
      cache_proposal_message t p;
      if accept then t.current_proposal <- Some p;
      if name_polc_request t p then
        Option.iter (request_polc ~priority:true t) p.valid_round
    end;
    let finalized_from_cache =
      proposal_valid
      && local_voting_allowed t
      &&
      match
        quorum_result
          ~policy:t.policy
          t.precommits
          ~chain_id:t.chain_id
          ~epoch_id:t.state.height
          ~validator_set:t.vs
      with
      | `QuorumOf pid when pid = proposal_id ->
        finalize_quorum t proposal_id
      | `QuorumOf _
      | `QuorumAny
      | `Added ->
        false
    in
    let vote_proposal_id = if accept then proposal_id
      else Octra_net.Hash_domain.nil_hash in
    if finalized_from_cache then ()
    else if not (can_prevote t) then ()
    else if not (local_voting_allowed t) then
      remember_pending_prevote t vote_proposal_id
    else begin
      t.state <- { t.state with step = PrevoteStep };
      let prevote_outcome =
        cast_local_vote t ~sign_fn ~vote_type:Prevote
          ~proposal_id:vote_proposal_id
      in
      let proposal_quorum =
        match
          quorum_result
            ~policy:t.policy
            t.prevotes
            ~chain_id:t.chain_id
            ~epoch_id:t.state.height
            ~validator_set:t.vs
        with
        | `QuorumOf pid -> pid = vote_proposal_id
        | `QuorumAny
        | `Added -> false
      in
      if accept && proposal_quorum then begin
       let hdr = p.header in
       record_polc t t.state.round proposal_id;
       t.state <- { t.state with
         locked_round = t.state.round;
         locked_value = Some hdr;
         valid_round = t.state.round;
         valid_value = Some hdr;
       };
       t.state <- { t.state with step = PrecommitStep };
       let pc_outcome =
         cast_local_vote t ~sign_fn ~vote_type:Precommit
           ~proposal_id:vote_proposal_id
       in
       (match pc_outcome with
        | LocalVoteCast (`QuorumOf _) ->
          log_node t.my_addr
            "event = local_finalize_propose height = %Ld round = %d pid = %s creator = %s lock_round = %d valid_round = %d"
            t.state.height t.state.round
            (short_hex_raw vote_proposal_id)
            (short_addr hdr.creator_addr)
            t.state.locked_round t.state.valid_round;
          ignore
            (emit_local_finalize
               t
               ~header:hdr
               ~proposal_id:vote_proposal_id
               ~round:t.state.round)
        | _ ->
          emit t (ScheduleTimeout {
            step = PrecommitStep; round = t.state.round;
            delay_ms = timeout_ms ~round:t.state.round ~step:PrecommitStep;
            generation = t.generation;
          }))
      end else begin
        (match prevote_outcome with
        | LocalVoteCast _
        | LocalVoteAlreadySame ->
          emit t (ScheduleTimeout {
            step = PrevoteStep; round = t.state.round;
            delay_ms = timeout_ms ~round:t.state.round ~step:PrevoteStep;
            generation = t.generation;
          })
        | LocalVoteConflict _
        | LocalVoteDeferred -> ());
        precommit_nil t ~sign_fn
      end
    end
  end
  end

let find_known_header t proposal_id =
  match find_header t proposal_id with
  | Some h -> Some h
  | None ->
    match t.current_proposal with
    | Some p when C_hash.proposal_id p.header = proposal_id -> Some p.header
    | _ ->
      match t.state.locked_value with
      | Some h when C_hash.proposal_id h = proposal_id -> Some h
      | _ ->
        match t.state.valid_value with
        | Some h when C_hash.proposal_id h = proposal_id -> Some h
        | _ -> None

let record_historical_precommit t (vote : vote) =
  if vote.round >= 0
     && vote.round < t.state.round
     && round_retained t vote.round then begin
    let votes =
      match Hashtbl.find_opt t.precommits_by_round vote.round with
      | Some value -> value
      | None ->
        let value = create_vote_set () in
        Hashtbl.add t.precommits_by_round vote.round value;
        value
    in
    let result = add_vote ~policy:t.policy votes vote ~validator_set:t.vs in
    Option.iter
      (fun (round, proposal_id) ->
        emit t (RequestProposal { round; proposal_id }))
      (missing_proposal_request
         ~proposal_known:
           (Option.is_some
              (find_proposal_message
                 t
                 ~proposal_id:vote.proposal_id
                 ~round:vote.round))
         vote
         result);
    match result with
    | `QuorumOf proposal_id when local_voting_allowed t ->
      (match find_known_header t proposal_id with
       | None -> ()
       | Some header ->
         log_node t.my_addr
           "event = late_precommit_quorum height = %Ld round = %d current_round = %d pid = %s"
           t.state.height
           vote.round
           t.state.round
           (short_hex_raw proposal_id);
         ignore
           (emit_local_finalize
              t
              ~header
              ~proposal_id
              ~round:vote.round))
    | `Duplicate
    | `Rejected
    | `Added
    | `QuorumAny
    | `QuorumOf _ -> ()
  end

let on_vote t (v : vote) ~sign_fn =
  if v.epoch_id <= t.finalized_height then ()
  else if v.epoch_id <> t.state.height then ()
  else if v.round < 0 then ()
  else if v.round > t.state.round + max_round_ahead then ()
  else if v.round < t.state.round then
    match v.vote_type with
    | Prevote -> record_historical_prevote t v
    | Precommit -> record_historical_precommit t v
  else begin
    if v.round > t.state.round then begin
      record_higher_round
        t
        ~max_ahead:(Some max_round_ahead)
        ~round:v.round
        ~validator:v.validator;
      ignore (try_round_skip t)
    end;
  if v.round <> t.state.round then ()
  else begin
    (match v.vote_type with
    | Prevote ->
      let result = add_vote ~policy:t.policy t.prevotes v ~validator_set:t.vs in
      learn_prevote t t.vs t.prevotes v;
      Option.iter
        (fun (round, proposal_id) ->
          emit t (RequestProposal { round; proposal_id }))
        (missing_proposal_request
           ~proposal_known:
             (Option.is_some
                (find_proposal_message
                   t
                   ~proposal_id:v.proposal_id
                   ~round:v.round))
           v
           result);
      (match result with
       | `QuorumOf proposal_id when t.state.step = PrevoteStep ->
         let nil = Octra_net.Hash_domain.is_nil proposal_id in
         let proposal =
           if nil then None
           else
             find_proposal_message
               t
               ~proposal_id
               ~round:t.state.round
         in
         (match nil, proposal with
          | false, None ->
            log_node t.my_addr
              "event = defer_precommit reason = proposal_pending height = %Ld round = %d"
              t.state.height
              t.state.round
          | _ ->
            (match proposal with
             | Some accepted ->
               t.state <- {
                 t.state with
                 locked_round = t.state.round;
                 locked_value = Some accepted.header;
                 valid_round = t.state.round;
                 valid_value = Some accepted.header;
               }
             | None -> ());
            if local_voting_allowed t then begin
              t.state <- { t.state with step = PrecommitStep };
              match cast_local_vote t ~sign_fn ~vote_type:Precommit
                      ~proposal_id with
              | LocalVoteCast _
              | LocalVoteAlreadySame
              | LocalVoteDeferred ->
                emit t (ScheduleTimeout {
                  step = PrecommitStep;
                  round = t.state.round;
                  delay_ms = timeout_ms ~round:t.state.round ~step:PrecommitStep;
                  generation = t.generation;
                })
              | LocalVoteConflict _ -> ()
            end)
       | `QuorumAny when t.state.step = PrevoteStep ->
         emit t (ScheduleTimeout {
           step = PrevoteStep;
           round = t.state.round;
           delay_ms = timeout_ms ~round:t.state.round ~step:PrevoteStep;
           generation = t.generation;
         })
       | _ -> ())

    | Precommit ->
      let result = add_vote ~policy:t.policy t.precommits v ~validator_set:t.vs in
      Option.iter
        (fun (round, proposal_id) ->
          emit t (RequestProposal { round; proposal_id }))
        (missing_proposal_request
           ~proposal_known:
             (Option.is_some
                (find_proposal_message
                   t
                   ~proposal_id:v.proposal_id
                   ~round:v.round))
           v
           result);
      (match result with
       | `QuorumOf proposal_id when local_voting_allowed t ->
         (match find_known_header t proposal_id with
          | None ->
            if log_pending_header_quorum () then
              log_node t.my_addr
                "event = pending_precommit_quorum reason = missing_local_header pid = %s"
                (String.sub proposal_id 0 (min 16 (String.length proposal_id)))
          | Some header ->
            log_node t.my_addr
              "event = local_finalize_vote height = %Ld round = %d pid = %s creator = %s lock_round = %d valid_round = %d"
              t.state.height t.state.round
              (short_hex_raw proposal_id)
              (short_addr header.creator_addr)
              t.state.locked_round t.state.valid_round;
            ignore
              (emit_local_finalize
                 t
                 ~header
                 ~proposal_id
                 ~round:t.state.round))
       | _ -> ())
    );
    if C_quorum_policy.round_wait t.policy t.state.height
       && t.state.step = PrevoteStep then schedule_step_timeout t PrevoteStep;
    let waiting_header = match quorum_result ~policy:t.policy t.precommits
      ~chain_id:t.chain_id ~epoch_id:t.state.height ~validator_set:t.vs with
      | `QuorumOf pid -> not (Octra_net.Hash_domain.is_nil pid)
          && Option.is_none (find_known_header t pid)
      | _ -> false in
    if C_quorum_policy.round_wait t.policy t.state.height
       && votes_reach_quorum t t.precommits && not waiting_header
       && t.state.height > t.finalized_height then begin
      t.state <- {t.state with step = PrecommitStep};
      schedule_step_timeout t PrecommitStep
    end
  end
  end

let current_vote_request t =
  Option.bind t.vote_request (fun req ->
    let v = req.unsigned in
    if req.generation = t.generation && t.opening_height = Some v.epoch_id
    && v.epoch_id = t.state.height && v.epoch_id > t.finalized_height
    && v.round = t.state.round && local_voting_allowed t
    && t.state.step = (match v.vote_type with Prevote -> PrevoteStep | Precommit -> PrecommitStep)
    && not (Hashtbl.mem (vote_set_for t v.vote_type).votes v.validator) then Some req else None)

let signed_reply t request signature =
  let vote = {request.unsigned with signature} in
  match C_types.pubkey_of_addr t.vs t.my_addr with
  | Some pubkey_raw when String.length signature = 64 && C_hash.verify_vote ~pubkey_raw vote ->
    Some (vote, request.proposed)
  | _ -> None

let checked_reply t ~request ~signature =
  match current_vote_request t with
  | Some req when req.ticket == request.ticket -> signed_reply t req signature
  | _ -> None

let past_nonlocking_vote t request =
  let v = request.unsigned in
  let past = v.round < t.state.round in
  let journal_only = match v.vote_type with
    | Prevote -> past || (v.round = t.state.round && t.state.step = PrecommitStep)
    | Precommit -> past && Octra_net.Hash_domain.is_nil v.proposal_id in
  journal_only && v.validator = t.my_addr && v.chain_id = t.chain_id
  && t.opening_height = Some v.epoch_id && v.epoch_id = t.state.height
  && v.epoch_id > t.finalized_height

let journal_reply t ~request ~signature =
  if past_nonlocking_vote t request then signed_reply t request signature else checked_reply t ~request ~signature

let receive_local_signature t ~request ~signature ~sign_fn =
  match checked_reply t ~request ~signature with
  | Some (vote, proposal) ->
    note_signed t vote;
    t.vote_request <- None;
    emit t (SendVote (vote, proposal));
    on_vote t vote ~sign_fn;
    if t.state.height > t.finalized_height then schedule_step_timeout t t.state.step;
    true
  | None -> false

let accept_finalize_batch t (f : finalize) =
  if f.epoch_id < t.finalized_height then false
  else if f.epoch_id = t.finalized_height then
    begin
      match t.pending_finalized with
      | Some pending -> same_finalize pending f
      | None -> false
    end
  else if f.epoch_id <> t.state.height then false
  else begin
    let proposal_id = f.proposal_id in
    let header_pid = C_hash.proposal_id f.header in
    if proposal_id <> header_pid then false
    else begin
      let lock_conflict =
        match t.state.locked_value with
        | Some h ->
          let locked_pid = C_hash.proposal_id h in
          proposal_id <> locked_pid && f.commit_round <= t.state.locked_round
        | None -> false
      in
      if lock_conflict then false
      else begin
        log_node t.my_addr
          "event = accept_finalize_batch height = %Ld current_round = %d commit_round = %d pid = %s creator = %s lock_round = %d valid_round = %d"
          f.epoch_id t.state.round f.commit_round
          (short_hex_raw proposal_id)
          (short_addr f.header.creator_addr)
          t.state.locked_round t.state.valid_round;
        cache_proposal_header_only t proposal_id f.header;
        record_polc t f.commit_round proposal_id;
        t.state <- {
          t.state with
          locked_round = max t.state.locked_round f.commit_round;
          locked_value = Some f.header;
          valid_round = max t.state.locked_round f.commit_round;
          valid_value = Some f.header;
        };
        emit_finalized ~send:false t f
      end
    end
  end

let on_timeout t ~step ~round ~generation ~sign_fn =
  if generation <> t.generation then ()
  else if round <> t.state.round then ()
  else if step <> t.state.step then ()
  else if not (timer_allowed t step) then
    t.vote_timers <- List.filter (fun prior -> prior <> step) t.vote_timers
  else
    match step with
    | ProposeStep when local_voting_allowed t ->
      t.state <- { t.state with step = PrevoteStep };
      (match cast_local_vote t ~sign_fn ~vote_type:Prevote
               ~proposal_id:Octra_net.Hash_domain.nil_hash with
       | LocalVoteCast _
       | LocalVoteAlreadySame ->
         emit t (ScheduleTimeout {
           step = PrevoteStep;
           round = t.state.round;
           delay_ms = timeout_ms ~round:t.state.round ~step:PrevoteStep;
           generation = t.generation;
         })
       | LocalVoteConflict _
       | LocalVoteDeferred -> ());
      precommit_nil t ~sign_fn
    | PrevoteStep when local_voting_allowed t ->
      t.state <- { t.state with step = PrecommitStep };
      (match cast_local_vote t ~sign_fn ~vote_type:Precommit
               ~proposal_id:Octra_net.Hash_domain.nil_hash with
       | LocalVoteCast _
       | LocalVoteAlreadySame ->
         emit t (ScheduleTimeout {
           step = PrecommitStep;
           round = t.state.round;
           delay_ms = timeout_ms ~round:t.state.round ~step:PrecommitStep;
           generation = t.generation;
         })
       | LocalVoteConflict _
       | LocalVoteDeferred -> ())
    | ProposeStep | PrevoteStep | PrecommitStep
      when not (C_quorum_policy.round_wait t.policy t.state.height) ->
      start_round t (t.state.round + 1)
    | ProposeStep ->
      emit t (ScheduleTimeout {
        step; round; generation;
        delay_ms = timeout_ms ~round ~step;
      })
    | PrevoteStep ->
      t.state <- {t.state with step = PrecommitStep};
      schedule_step_timeout t PrecommitStep
    | PrecommitStep ->
      start_round t (t.state.round + 1)