(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_core
module T = C.Reward_time
module W = C.Reward_ready
type t = {
  context : W.context;
  time : T.t;
  authority : T.authority option;
  epoch : int64;
  work : int -> (Octra_consensus.C_types.validator_set, string) result;
  root : (W.mark -> (unit -> bool, string) result) option;
}

type parent = Open of t | Unopened of W.context * int64 *
  (automatic:bool -> address:string -> pubkey:string -> (int64 option, string) result)

let missing_parent _ _ = Lwt.return_error "reward parent certificate is missing"

let confirmed read clock policy epoch state_root (parent : Octra_consensus.C_types.parent_commit) =
  read ~clock ~policy ~epoch ~state_root
    ~proposal:parent.certificate.proposal_id ~set_hash:(Octra_consensus.C_config.validator_set_hash parent.validator_set) parent
  |> Lwt_result.map (fun active -> active, parent, policy)

let closing_reader ~rules ~store ~policy ~chain_id ~data_dir ~read_floor =
  let saved = ref None in
  fun (head : C.Head_manifest.t) clock ->
    match policy () with
    | None -> Lwt.return_error "reward quorum policy is unavailable"
    | Some policy ->
      let point = head, T.identity clock, policy in
      let verify () =
        let open Lwt_result.Syntax in
        let epoch = head.epoch_id in
        let* () = Lwt.return (C.Store_irmin.snapshot_matches ?index_root:head.epoch_index_root
          ~state_root:head.state_root (C.Head_manifest.ledger_state_root head)) in
        let* parent = Lwt.return (Consensus_parent_commit.parent_at_head ?rules ~policy ~chain_id ~data_dir ~read_floor
          ~epoch_id:(Int64.of_int epoch) head) in
        let* snapshot = C.Store_irmin.capture_read_snapshot_at ?index_root:head.epoch_index_root store
          ~epoch_id:(Int64.of_int epoch) ~state_root:head.state_root in
        let read = C.Reward_assignment.voting_snapshot ?rules ?index_root:head.epoch_index_root snapshot in
        confirmed read clock policy epoch head.state_root parent in
      let retry task = match Lwt.state task with Lwt.Return (Error _) | Lwt.Fail _ -> true | _ -> false in
      match !saved with
      | Some (prior, task) when prior = point && not (retry task) -> Lwt.protected task
      | _ ->
        let task = verify () in
        saved := Some (point, task);
        Lwt.protected task

let wallet_parent read head clock = Lwt_result.map (fun ((active, _), _, _) -> active) (read head clock)

let child_parent identity quorum_at read ~head ~epoch ~root commit clock =
  let module P = Octra_consensus.C_parent_commit in
  let module Cfg = Octra_consensus.C_config in
  let matches point =
    let height, state = identity point in
    epoch > 0 && height = epoch - 1 && (state = root || String.length root = 32
      && C.Epoch_exec.normalize_ready_state_root state = C.Epoch_exec.normalize_ready_state_root root) in
  match head (), commit with
  | Some point, Some parent when matches point ->
    let open Lwt_result.Syntax in
    let* active, pinned, policy = read point clock in
    if Some policy <> quorum_at then Lwt.return_error "reward parent policy differs"
    else if head () <> Some point then Lwt.return_error "reward parent head changed"
    else if pinned = parent then Lwt.return_ok active else
    let certificate = pinned.Octra_consensus.C_types.certificate in
    let expected = P.{chain_id = T.chain_id clock; epoch_id = Int64.pred (Int64.of_int epoch);
      proposal_id = certificate.proposal_id; state_root = certificate.header.proposed_state_root;
      validator_set_hash = Cfg.validator_set_hash pinned.validator_set} in
    begin match P.validate ~policy expected parent with
    | P.Valid -> Lwt.return_ok active
    | P.Invalid reason -> Lwt.return_error ("reward closing parent differs: " ^ reason)
    end
  | _ -> Lwt.return_error "reward child has no matching parent"

let source identity ~policy read ~head ~epoch ~root commit =
  let quorum_at = policy () in
  C.Epoch_exec.{quorum_at; parent = child_parent identity quorum_at read ~head ~epoch ~root commit}

let block_parent ~policy read =
  source (fun head -> head.C.Head_manifest.epoch_id, head.state_root) ~policy read

let replay_parent ?rules snapshot policy ~height ~state_root ~index_root pinned =
  let read (epoch, root) clock = match policy with
    | None -> Lwt.return_error "reward quorum policy is unavailable"
    | Some policy ->
      let verify = C.Reward_assignment.voting_snapshot ?rules ~index_root snapshot in
      confirmed verify clock policy epoch root pinned in
  source Fun.id ~policy:(fun () -> policy) read ~head:(fun () -> Some (height, state_root))

let index start spans =
  let rows = Array.of_list spans in
  fun slot ->
    let rec find lo hi =
      if lo = hi then
        if lo = Array.length rows then Error "reward opening is not sealed"
        else Ok (snd rows.(lo))
      else
        let mid = lo + (hi - lo) / 2 in
        if Z.lt slot (fst rows.(mid)) then find lo mid else find (mid + 1) hi in
    if Z.lt slot start then Error "reward slot precedes range" else find 0 (Array.length rows)

let load ~authority ~finalized ~epoch context raw =
  let open Lwt.Syntax in
  let clock = context.W.clock in
  let range ~start ~stop =
    Lwt.catch (fun () ->
      let+ spans = finalized ~clock ~epoch ~start ~stop in
      Ok (index start spans)) (function
      | Failure reason | Invalid_argument reason | Yojson.Json_error reason
      | Yojson.Safe.Util.Type_error (reason, _) -> Lwt.return_error reason
      | error -> Lwt.fail error) in
  let open Lwt_result.Syntax in
  let+ time, find = W.load_saved (T.decode_range ~range) context raw in
  let work window = Result.bind (T.work_slot time window) find in
  {context; time; authority; epoch = Int64.succ (Int64.of_int epoch); work; root = None}

let execution_reader rules () = Consensus_profile.execution_reader rules Sys.getenv_opt

let execution_once rules =
  let saved = ref None in
  fun () ->
    match !saved with
    | Some reader -> Ok reader
    | None ->
      let built = execution_reader rules () in
      Result.iter (fun reader -> saved := Some reader) built;
      built

let profile_with ~execution ~rules ~chain_id ~epoch ~at ~read =
  let open Lwt_result.Syntax in
  let* raw = Lwt_result.ok (read C.Reward_profile.key) in
  let* raw = Lwt.return (Option.to_result ~none:"reward profile is missing" raw) in
  let* source = Lwt.return (C.Reward_profile.decode_at rules ~chain_id ~epoch:(epoch + 1) raw) in
  let* () = match Option.bind rules C.Rule_graph.balance_profile with
    | None -> Lwt.return_ok ()
    | Some _ ->
      let* profile = Lwt.return (execution ()) in
      C.Epoch_exec.check_execution_read ~profile ~chain_id ~epoch read in
  let* raw = Lwt_result.ok (read C.Reward_payout.money_key) in
  let* raw = Lwt.return (Option.to_result ~none:"reward money state is missing" raw) in
  let origin = C.Opening_funds.assigned rules in
  let* saved = Lwt_result.ok (read C.Opening_funds.origin) in
  if saved <> origin then Lwt.return_error "reward pool issuance origin differs" else
  let* money = Lwt.return (C.Reward_cycle.decode ?origin source.policy raw) in
  match money.period with
  | None ->
    let* time = Lwt_result.ok (read W.meta_key) in
    if time = Some W.unopened || time = Some W.awaiting_bonds &&
      Option.is_some (C.Reward_wait.pinned rules ~chain_id ~epoch)
    then Lwt.return_ok source.context else Lwt.return_error "reward period differs"
  | Some period ->
    let clock = source.context.clock in
    let* funding = match rules, C.Reward_wait.pinned rules ~chain_id ~epoch with
      | Some rules, Some _ ->
        Lwt.catch (fun () -> Lwt_result.ok (C.Reward_assignment.funded_period read ~rules ~clock ~epoch period))
          (function Failure reason | Invalid_argument reason -> Lwt.return_error reason | error -> Lwt.fail error)
      | _ -> Lwt.return_ok None in
    let* members = match funding with
      | Some row -> Lwt.return_ok row.initial
      | None ->
        let slot = Z.mul (Z.of_int64 period.id) (Z.of_int (T.windows clock)) in
        W.lookup (fun () -> at ~clock ~epoch ~slot) in
    if period.stake = members.Octra_consensus.C_types.total_weight
      && Octra_consensus.C_types.same_voting_set members source.context.validators
    then Lwt.return_ok source.context else Lwt.return_error "reward opening members differ"

let profile ~rules = profile_with ~execution:(execution_reader rules) ~rules

let view_profile ?rules ~chain_id ~epoch view =
  profile ~rules ~chain_id ~epoch ~at:(C.Reward_assignment.at view) ~read:(C.Store_irmin.get_meta view)

let unopened ?rules ?waiting ~read ~balance ~epoch context =
  let open Lwt.Syntax in
  Lwt.catch (fun () ->
    let* raw = read C.Reward_profile.key in
    let chain_id = T.chain_id context.W.clock in
    let source = C.Reward_profile.decode ~chain_id (C.Reward_payout.present raw) |> C.Reward_payout.unwrap in
    let* () = match waiting with
      | Some rules -> C.Reward_origin.check_waiting `Parent rules read ~balance ~epoch source
      | None -> Lwt.map ignore (C.Reward_origin.unopened_parent ?rules read ~epoch source) in
    let* registry = read C.Validator_registry.meta_key in
    let* active = read C.Validator_set_update.active_meta_key in
    let+ pending = read C.Validator_set_update.pending_meta_key in
    let registry = lazy (match registry with None -> Error "validator registry is missing"
      | Some raw -> C.Validator_registry.of_string raw) in
    let bond ~automatic ~address ~pubkey =
      Result.bind (Lazy.force registry) (fun registry ->
        let entry = C.Validator_registry.find address registry in
        match automatic, active, pending, C.Reward_wait.pinned waiting ~chain_id ~epoch with
        | true, None, None, Some stop ->
          Set_control.first_bond stop.voters ~address ~pubkey ~head:epoch entry
        | _ ->
          let sets = if automatic then Some (active, pending) else None in
          Set_control.generation ?sets ~address ~pubkey ~head:epoch entry) in
    Ok (Unopened (source.context, Int64.succ (Int64.of_int epoch), bond)))
    (function Failure reason | Invalid_argument reason -> Lwt.return_error reason | e -> Lwt.fail e)

let load_parent ?rules ~parent ~read ~balance ~finalized ~epoch context raw =
  if raw = Some W.unopened then unopened ?rules ~read ~balance ~epoch context else
  let open Lwt_result.Syntax in
  let* authority = if T.uses_finalized_clock context.W.clock then
    Lwt_result.map Option.some (parent context.clock) else Lwt.return_ok None in
  if raw = Some W.awaiting_bonds then
    match rules, C.Reward_wait.pinned rules ~chain_id:(T.chain_id context.clock) ~epoch with
    | Some graph, Some stop ->
      let* current = C.Reward_wait.term graph stop read ~epoch in
      let valid = if epoch = stop.head.epoch_id then Option.is_none authority && current.previous = None
        else C.Reward_wait.matches current authority in
      if valid then unopened ~waiting:graph ~read ~balance ~epoch context
      else Lwt.return_error "unbonded parent authority differs"
    | _ -> Lwt.return_error "unbonded parent authority differs"
  else Lwt_result.map (fun state -> Open state) (load ~authority ~finalized ~epoch context raw)

let opening rules ~chain_id ~epoch view =
  let open Lwt_result.Syntax in
  let* active = Lwt.return (C.Reward_profile.active (Some rules) ~chain_id ~epoch:(epoch + 1)) in
  if not active then Lwt.return_ok None else
  let* context = view_profile ~rules ~chain_id ~epoch view in
  let read = C.Store_irmin.get_meta view in
  let balance = C.Store_irmin.get_balance view in
  let* raw = Lwt_result.ok (read W.meta_key) in
  if raw = Some W.awaiting_bonds then
    if Option.is_none (C.Rule_graph.first_parent (Some rules) ~epoch:(Int64.succ (Int64.of_int epoch))) then
      Lwt.return_error "unbonded successor requires a parent certificate"
    else Lwt_result.map Option.some (unopened ~waiting:rules ~read ~balance ~epoch context)
  else if raw <> Some W.unopened then Lwt.return_error "reward period already open"
  else Lwt_result.map Option.some (unopened ~rules ~read ~balance ~epoch context)

let mark_root ?rules ~history ~head current (mark : W.mark) =
  let ( let* ) = Result.bind in
  let stable () = head () = Some current in
  let epoch = Int64.succ (Int64.of_int current.C.Head_manifest.epoch_id) in
  let* raw = match C.Reward_roots.resolve ?rules ~epoch ~parent:current.state_root mark.head.height with
    | `Outside -> Error "reward ready finalized root differs"
    | `Root value -> Ok (Some value)
    | `Read at -> history at in
  if not (stable ()) then Error "reward pool head changed" else match raw with
  | Some value when C.Reward_roots.known raw ->
    if C.Epoch_exec.normalize_ready_state_root value = mark.head.root then Ok stable
    else Error "reward ready finalized root differs"
  | _ -> Error C.Reward_roots.missing

let read_state ?rules ?(parent = missing_parent) ?(history = fun _ -> Ok None) ?(execution = execution_reader rules)
    ~store ~head ~chain_id current =
  let open Lwt.Syntax in
  if current.C.Head_manifest.epoch_id < 0 || current.epoch_id = max_int then
    Lwt.return_error "reward pool epoch is invalid" else
    let* snapshot = C.Store_irmin.capture_read_snapshot_at store
      ~epoch_id:(Int64.of_int current.epoch_id) ~state_root:(C.Head_manifest.ledger_state_root current) in
    begin match snapshot with
    | Error _ as error -> Lwt.return error
    | Ok snapshot ->
      let read key = C.Store_irmin.read_snapshot snapshot ["meta"; key] in
      let* source = profile_with ~execution ~rules ~chain_id ~epoch:current.epoch_id
        ~at:(C.Reward_assignment.at_snapshot snapshot) ~read in
      let* result = match source with
        | Error _ as error -> Lwt.return error
        | Ok context ->
          let* raw = read W.meta_key in
          let+ state = load_parent ?rules ~parent:(parent current) ~read
            ~balance:(C.Store_irmin.get_balance ~snapshot store)
            ~finalized:(C.Reward_assignment.finalized_snapshot snapshot)
            ~epoch:current.epoch_id context raw in
          Result.map (function
            | Open pool when C.Reward_roots.assigned rules chain_id ->
              Some (Open {pool with root = Some (mark_root ?rules ~history ~head current)})
            | state -> Some state) state in
      if head () <> Some current then Lwt.return_error "reward pool head changed" else Lwt.return result
    end

let read_with ?rules ?history ?execution parent ~store ~head ~chain_id =
  match head () with
  | Some current when current.C.Head_manifest.epoch_id < max_int ->
    begin match C.Reward_profile.active rules ~chain_id ~epoch:(current.epoch_id + 1) with
    | Error reason -> Lwt.return_error reason
    | Ok false -> Lwt.return_ok None
    | Ok true -> read_state ?rules ?history ?execution ~parent ~store ~head ~chain_id current
    end
  | _ -> Lwt.return_ok None

let read = read_with missing_parent

let keyed key fetch =
  let saved = ref None in
  fun () ->
    let point = key () in
    match !saved with
    | Some (prior, task) when prior = point -> task
    | _ ->
      saved := None;
      let task = fetch () in
      Lwt.on_success task (function
        | Ok _ when key () = point -> saved := Some (point, task)
        | Ok _ | Error _ -> ());
      task

let head_reader ?rules ?history ~policy parent ~store ~head ~chain_id =
  let execution = execution_once rules in
  keyed (fun () -> head (), policy ())
    (fun () -> read_with ?rules ?history ~execution parent ~store ~head ~chain_id)

let pending ?at ?signing state tx =
  let marks epoch = match at with
    | Some (_, at_epoch) when at_epoch = epoch -> C.Rule_graph.paid_marks at
    | _ -> false in
  let cfg epoch = C.Set_terms.duty (Option.map fst at) ~epoch:(Int64.to_int epoch) in
  if tx.C.Transaction.op_type <> C.Transaction.ValidatorReady then Ok () else
  match state, C.Fee_opening.least_at at tx with
  | Error why, _ | _, Error why -> Error why
  | Ok state, Ok least ->
  match state with
  | None -> if C.Tx_payload.timed_message tx then Error "timed rewards not active" else Ok ()
  | Some (Unopened (context, epoch, bond)) ->
    let ( let* ) = Result.bind in
    let chain_id = T.chain_id context.clock in
    if not (C.Tx_payload.bonded_message ~chain_id ~cfg:(cfg epoch) ~marks:(marks epoch) tx.message) then Error "reward opening is not sealed" else
    let* () = W.check_envelope ~context ~chain_id ~least ~signing:(Option.value signing ~default:(C.Tx_signature.Network chain_id)) tx in
    let* ready = C.Validator_registry.ready_payload_of_message tx.message in
    let pubkey = ready.consensus_pubkey_b64 in
    if tx.public_key <> Some pubkey then Error "validator ready consensus key mismatch" else
    let* generation = bond ~automatic:false ~address:tx.from ~pubkey in
    if Option.fold ~none:false ~some:(fun start -> start <= ready.head_epoch) generation
      && ready.head_epoch < epoch then Ok () else Error "validator is not qualifying"
  | Some (Open state) when C.Tx_payload.bonded_message ~cfg:(cfg state.epoch) ~marks:(marks state.epoch)
      ~chain_id:(T.chain_id state.context.clock) tx.message ->
    let chain_id = T.chain_id state.context.clock in
    W.check_envelope ~context:state.context ~chain_id ~least
      ~signing:(Option.value signing ~default:(C.Tx_signature.Network chain_id)) tx
  | Some (Open state) -> C.Reward_profile.pending_with ?signing ?authority:state.authority ~least ~work:state.work
      ~context:state.context ~time:state.time ~epoch:state.epoch tx

let pin ?epoch state tx =
  if tx.C.Transaction.op_type <> C.Transaction.ValidatorReady || not (C.Tx_payload.timed_message tx)
    || C.Reward_close.is_close tx.message then Ok None else match state with
  | Ok (Some (Open {root = Some read; epoch = at; _})) when Option.fold ~none:true ~some:((=) at) epoch ->
    Result.bind (W.decode tx.message) (fun mark -> Result.map Option.some (read mark))
  | _ when Option.is_some epoch -> Error "reward pool parent differs"
  | _ -> Ok None

let check state tx = Result.bind (pending state tx) (fun () -> Result.map ignore (pin state tx))

let timed = function Ok (Some _) -> true | Ok None | Error _ -> false

let voters state =
  let addresses (set : Octra_consensus.C_types.validator_set) =
    List.map (fun (voter : Octra_consensus.C_types.validator_info) -> voter.address) set.validators in
  match state with
  | Ok (Some (Open pool)) -> Ok (addresses pool.context.W.validators @ addresses (T.clock_set pool.time pool.authority))
  | Ok (Some (Unopened (context, _, _))) -> Ok (addresses context.W.validators)
  | Ok None -> Ok []
  | Error reason -> Error reason