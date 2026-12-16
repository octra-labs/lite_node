(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Ledger = Octra_core.Ledger
module Store_irmin = Octra_core.Store_irmin
module Store_chaindata = Octra_core.Store_chaindata
module Transaction = Octra_core.Transaction
module Staging = Octra_core.Tx_staging
module Tree = Octra_core.Tree
module WSServer = Octra_core.Ws_server
module Wallet = Octra_core.Crypto.Wallet

type runtime = {
  signing : unit -> Octra_core.Tx_signature.t;
  swarm_ref : Octra_net.P2p_swarm.t option ref;
  duty : unit -> (Duty_rules.t, string) result;
  pin_duty : epoch:int64 -> Octra_core.Validator_registry.ready_payload -> (unit -> bool, string) result;
  reward_state : unit -> (Reward_pool.parent option, string) result;
  proof_mode : int64 option -> (Octra_core.Rule_graph.mode, string) result;
  check_ingress : Octra_core.Tx_envelope.ingress;
  queue_head : unit -> int64 option;
  preverify_admit : Transaction.t -> (unit, string) result;
  save_drops : Staging.drop_record list -> unit;
  find_drop : string -> Octra_core.Tx_drop.row option;
  drops_by_addr :
    string ->
    limit:int ->
    offset:int ->
    Octra_core.Tx_drop.row list;
}

let cli_has_flag name =
  Array.exists (fun a -> a = name) Sys.argv


let notify_staging_update ?(total_txs = Staging.staging_size ())
    ?(total_ou = !Staging.total_ou) ?(max_ou = Staging.max_ou) () =
  WSServer.notify_staging_update ~total_txs ~total_ou ~max_ou

let sweep_low_fee_stealth ?at () =
  let min_ou = Rest_read_rpc.stealth_floor () in
  let victims = Tx_view.low_fee_heavy_hashes ?at ~min_ou (Staging.all ()) in
  List.iter (fun h ->
    ignore (Staging.remove_by_hash h);
    Preverify_cache.remove h
  ) victims;
  let n = List.length victims in
  if n > 0 then
    Log.info "staging" "sweep_low_fee_stealth removed = %d min_ou = %s"
      n
      (Z.to_string min_ou);
  n

let check_duty ?at ~signing state ~cfg ~marks ~mode ~head tx =
  Result.bind (Reward_pool.pending ?at ~signing state tx) (fun () ->
    if Reward_pool.timed state && Octra_core.Tx_payload.timed_message tx then Ok ()
    else if Staging.duty_expired ~cfg ~marks ~mode ~head tx then Error "validator ready head has expired"
    else Ok ())

let tx_duty runtime tx =
  if tx.Transaction.op_type = Transaction.ValidatorReady then runtime.duty () else Ok Duty_rules.empty

let expire_duty ?sender runtime () =
  match runtime.duty () with
  | Error _ -> ()
  | Ok {cfg; point; marks} ->
  let head = Option.map fst point in
  let mode = Option.fold ~none:Octra_core.Rule_graph.Prior ~some:snd point in
  let state = runtime.reward_state () in
  let timed = match state with
    | Ok (Some (Reward_pool.Unopened _)) -> Some (fun tx ->
      Octra_core.Tx_payload.timed_message tx || not (Staging.duty_expired ~cfg ~marks ~mode ~head tx))
    | Ok (Some (Open _)) ->
      let signing = runtime.signing () in
      (match runtime.check_ingress [] with
       | Error _ -> None
       | Ok at -> Some (fun tx -> Result.is_ok (check_duty ?at ~signing state ~cfg ~marks ~mode ~head tx)))
    | _ -> None in
  let drops = match state with
    | Error _ -> []
    | Ok _ -> Staging.expire_duty ?sender ?timed ~cfg ~marks ~mode ~head () in
  if drops <> [] then begin
    runtime.save_drops drops;
    List.iter (fun drop -> Preverify_cache.remove drop.Staging.d_hash) drops;
    Log.info "staging" "event = duty_expired count = %d" (List.length drops);
    notify_staging_update ()
  end

let prepare_tx ledger tx =
  Octra_core.Tx_envelope.normalize
    ~sender_pk:(Tx_sender_key.resolve ~find_account:(Ledger.find_opt ledger) tx) tx

let check_program_input rules ~epoch book txs =
  let scalar_work = Octra_core.Rule_graph.scalar_work rules ~epoch = Ok Octra_core.Rule_graph.Active in
  let max_calls = Consensus_epoch_vm_shell.max_multi_exec_calls ~env:Sys.getenv_opt in
  List.fold_left (fun checked (tx : Transaction.t) -> Result.bind checked (fun () ->
    if Octra_core.Fee_opening.pays_refusal book tx.op_type then Program_input.check ~scalar_work ~max_calls tx
    else Ok ())) (Ok ()) txs

let check_ingress rules ~head =
  let prices = Octra_core.Fee_opening.hold rules in
  fun txs ->
  let module G = Octra_core.Rule_graph in
  let module Envelope = Octra_core.Tx_envelope in
  let chain_id = G.chain_id rules in
  let epoch = match head () with
    | Some height when height >= 0 && height < max_int -> Some (height + 1)
    | _ -> None in
  match epoch with
  | Some at when G.has_table rules || chain_id = "octra-mainnet" ->
    let ( let* ) = Result.bind in
    let* () = Envelope.check_ops rules ~epoch:at txs in
    let point = if G.has_table rules then Some (rules, Int64.of_int at) else None in
    let* held = prices in
    let* book = Octra_core.Fee_opening.at ?book:held rules ~epoch:at in
    let* () = Option.fold ~none:(Ok ()) ~some:(fun book -> Octra_core.Fee_opening.floors book ~epoch:at txs) book in
    let* () = Option.fold ~none:(Ok ()) ~some:(fun book -> check_program_input rules ~epoch:at book txs) book in
    Ok point
  | None when G.has_table rules -> Error "transaction rule head unavailable"
  | _ ->
    let mode select = Option.fold ~none:G.Prior ~some:(fun at -> select ~chain_id ~epoch:at) epoch in
    let ( let* ) = Result.bind in
    let* () = Envelope.check_private ~chain_id ~keyed:(fun () -> Error "private transfer head unavailable") txs in
    Result.map (fun () -> None) (Envelope.check_compute ~settle:(mode G.settle_at) (mode G.vm_bytes_at) txs)

let payment_state at state ~head tx =
  match at with
  | Some (graph, epoch) when Octra_core.Rule_graph.chain_id graph = "octra-mainnet"
    && Octra_core.Tx_envelope.wallet_payment (Some graph) ~epoch:(Int64.to_int epoch) tx ->
    let check context height =
      if height = epoch && head () = Some (Int64.pred epoch)
        && Octra_core.Reward_time.chain_id context.Octra_core.Reward_ready.clock = "octra-mainnet"
      then Ok () else Error "private payment parent differs" in
    Result.bind state (function
      | Some (Reward_pool.Unopened (context, height, _)) -> check context height
      | Some (Open pool) -> check pool.context pool.epoch
      | None -> Error "private payment profile unavailable")
  | _ -> Ok ()

let entry_epoch at tx =
  match at with
  | Some (rules, epoch) when Transaction.enters_wallet tx && Octra_core.Rule_graph.chain_id rules = "octra-mainnet"
    && Octra_core.Rule_graph.wallet_entry rules ~epoch:(Int64.to_int epoch) = Ok Active -> Some epoch
  | _ -> None

let founder_bond at state ~head tx =
  let module C = Octra_core in
  match at with
  | Some (rules, epoch) when tx.Transaction.op_type = Transaction.ValidatorBond && C.Rule_graph.founder_entry rules
    && C.Rule_graph.table_started rules ~epoch ->
    if head () <> Some (Int64.pred epoch) then Error "founder bond parent differs" else
    let member stop = Result.bind (C.Validator_registry.bond_payload_of_message tx.message)
      (C.Reward_wait.bond_member stop.C.Rule_graph.voters tx) in
    Result.bind state (function
      | Some (Reward_pool.Unopened (context, height, _)) when height = epoch ->
        (match C.Rule_graph.stopped_parent rules with
        | Some stop when Octra_consensus.C_types.same_voting_set stop.voters context.validators ->
          member stop
        | _ -> Error "founder bond parent differs")
      | Some (Open pool) when pool.epoch = epoch ->
        if not (C.Rule_graph.roster_bonds rules ~epoch) then Ok () else
        (match C.Rule_graph.stopped_parent rules with
        | Some stop -> member stop
        | None -> Error "founder bond parent differs")
      | _ -> Error "founder bond parent differs")
  | _ -> Ok ()

let accounts (ledger : Ledger.t) addr =
  Ledger.find_opt ledger addr |> Option.map (fun a -> (a.Ledger.balance, a.Ledger.nonce))

let relay_size tx =
  let raw = Yojson.Safe.to_string (Transaction.to_yojson tx) in
  if String.length raw > Octra_net.P2p_tx_gossip.max_tx_json then Error "transaction JSON exceeds relay limit" else Ok ()

let submit_check ~pinned tx =
  if pinned then Tx_view.semantic_check tx
  else Tx_view.staging_submit_check ~min_ou:(Rest_read_rpc.stealth_floor ()) ~min_relay_fee:(Staging.min_relay_fee tx) tx

let quick_check ?(bft_mode = false) ~pinned ~at runtime ledger tx =
  let ( let* ) = Result.bind in
  let* tx = prepare_tx ledger tx |> Result.map_error snd in
  let* () = relay_size tx in
  let* () = Tx_view.bft_op_check ?at ~bft_mode tx |> Result.map_error snd in
  let* () = submit_check ~pinned tx in
  let* () = Staging.Preview.send (Check (runtime.queue_head (), Transaction.hash tx)) in
  Staging.preflight ~lookup:(accounts ledger) tx

let stage_checked ?(require_duty = false) ?(relay = true) ?(bft_mode = false) ?fees ?price ?payment ?seated ?market
    wallet runtime ledger tx =
  let ( let* ) = Result.bind in
  let* at = runtime.check_ingress [tx] in
  let* tx = prepare_tx ledger tx |> Result.map_error snd in
  let signing = runtime.signing () in
  let* () = Octra_core.Tx_signature.check_active signing [tx] in
  let* () = relay_size tx in
  let state = runtime.reward_state () in
  let* () = payment_state at state ~head:runtime.queue_head tx in
  let* {Duty_rules.cfg; point; marks} = tx_duty runtime tx in
  let head = Option.map fst point in
  let mode = Option.fold ~none:Octra_core.Rule_graph.Prior ~some:snd point in
  let* () = Octra_core.Tx_payload.admit ~timed:(Reward_pool.timed state) ~cfg ~marks:(Octra_core.Rule_graph.paid_marks at) tx in
  let* () = check_duty ?at ~signing state ~cfg ~marks ~mode ~head tx in
  let* reference = match at with
    | Some (rules, epoch) when tx.op_type = Transaction.ValidatorReady && not (Octra_core.Tx_payload.timed_message tx) ->
      let* ready = Octra_core.Rule_graph.ready_exec rules ~epoch:(Int64.to_int epoch)
        |> Result.map_error Octra_core.Rule_graph.fault_message in
      begin match ready, head with
      | Prior, _ -> Ok None
      | Active, Some height when height = Int64.pred epoch && mode = Active ->
        let* claim = Octra_core.Validator_registry.ready_payload_of_message tx.message in
        Result.map Option.some (runtime.pin_duty ~epoch claim)
      | Active, _ -> Error "validator duty head differs"
      end
    | _ when require_duty -> Error "validator duty reference unavailable"
    | Some (rules, epoch) when Octra_core.Reward_roots.assigned (Some rules) (Octra_core.Rule_graph.chain_id rules) ->
      Reward_pool.pin ~epoch state tx
    | _ -> Reward_pool.pin state tx in
  let* () = if require_duty && Option.is_none reference then Error "validator duty reference unavailable" else Ok () in
  let check_parent () =
    let* () = founder_bond at state ~head:runtime.queue_head tx in
    let* () = match Octra_core.Fee_opening.assigned ?book:fees at tx.op_type, price with
      | false, None -> Ok ()
      | true, Some stable when stable at -> Ok ()
      | _ -> Error "verification fee parent differs" in
    if not (Option.fold ~none:true ~some:(fun stable -> stable ()) reference) then Error "validator duty head changed"
    else match entry_epoch at tx, wallet with
      | None, None -> Ok ()
      | Some epoch, Some stable when stable epoch -> Ok ()
      | _ -> Error "wallet entry parent unavailable" in
  let* () = check_parent () in
  match Tx_view.bft_op_check ?at ~bft_mode tx with
  | Error (_, reason) -> Error reason
  | Ok () ->
    let queue_head = runtime.queue_head () in
    let* () = if not bft_mode then Ok () else
      let* mode = runtime.proof_mode queue_head in
      let* rate = match at with
        | Some (rules, epoch) -> Octra_core.Fee_opening.call_rate ~rules ~chain_id:(Octra_core.Rule_graph.chain_id rules) epoch
        | None -> Ok Octra_core.Resource_lanes.Declared in
      let* enhanced_update = match at with
        | Some (rules, epoch) -> Octra_core.Rule_graph.circle_update rules ~epoch:(Int64.to_int epoch)
          |> Result.map_error Octra_core.Rule_graph.fault_message
        | None -> Ok false in
      Octra_core.Resource_lanes.queue_check ~enhanced_update ~mode ~rate tx in
    match submit_check ~pinned:(Option.is_some price) tx with
    | Error e -> Error e
    | Ok () ->
      let tx_hash = Transaction.hash tx in
      let* () = Staging.Preview.send (Check (queue_head, tx_hash)) in
      expire_duty ~sender:tx.from runtime ();
      if tx.Transaction.op_type = Transaction.ValidatorReady
         && Option.is_some (Staging.find_by_hash tx_hash) then Result.map (fun () -> tx_hash) (check_parent ())
      else
      let lookup = accounts ledger in
      let confirmed_nonce = Option.fold ~none:0 ~some:snd (lookup tx.from) in
      match Tx_view.duty_nonce_check
        ~head ~confirmed_nonce tx with
      | Error _ as error -> error
      | Ok () ->
      let accept () =
        let check_payment () = match Wallet_pool.assigned at tx, payment with
          | None, None -> Ok ()
          | Some point, Some current when current point -> Ok ()
          | _ -> Error Wallet_pool.unavailable in
        let* () = check_payment () in
        let* () = check_parent () in
        let check =
          try runtime.preverify_admit tx
          with exn -> Error ("pre_verify_unavailable reason = " ^ Printexc.to_string exn) in
        begin match check with
        | Error reason ->
          Log.warn "staging"
            "event = preverify_admit status = deferred tx = %s reason = %s"
            (Text.hash_short tx_hash) reason
        | Ok () -> ()
        end;
        let* () = check in
        let* () = if Option.is_none price then Ok () else check_parent () in
        check_payment () in
      let priced = Option.fold ~none:false ~some:Octra_core.Fee_opening.full fees && Option.is_some price in
      match Staging.add_smart ?head:queue_head ~priced ?seated ?market ~accept ~lookup tx with
      | Error e -> Error e
      | Ok drops ->
        runtime.save_drops drops;
        begin
            begin
              match lookup tx.from with
              | Some (_, confirmed) ->
                begin
                  match Staging.queue_state ~confirmed tx_hash with
                  | Some (Staging.Wait_nonce { expected; expires_at }) ->
                    Log.info "staging"
                      "event = wait_nonce tx = %s expected = %d received = %d expires_at = %.3f"
                      (Text.hash_short tx_hash)
                      expected
                      tx.nonce
                      expires_at
                  | Some (Staging.Ready _)
                  | Some (Staging.Wait_price _)
                  | Some (Staging.Wait_preview _)
                  | Some (Staging.Nonce_used _)
                  | None -> ()
                end
              | None -> ()
            end;
            let swarm_opt = !(runtime.swarm_ref) in
            let peer_count =
              match swarm_opt with
              | Some swarm -> Octra_net.P2p_swarm.peer_count swarm
              | None -> 0
            in
            let effects =
              Tx_view.staging_submit_effects
                ~relay
                ~peer_count
                ~total_txs:(Staging.staging_size ())
                ~total_ou:!Staging.total_ou
                ~max_ou:Staging.max_ou
                ~tx_hash
            in
            WSServer.notify_new_tx tx;
            notify_staging_update
              ~total_txs:effects.Tx_view.total_txs
              ~total_ou:effects.total_ou
              ~max_ou:effects.max_ou
              ();
            begin
              match swarm_opt, effects.relay_payload with
              | Some swarm, Some payload ->
                Lwt.async (fun () ->
                  Octra_net.P2p_swarm.broadcast swarm
                    {
                      Octra_net.P2p_frame.msg_type =
                        Octra_net.P2p_frame.msg_tx_gossip;
                      payload;
                    })
              | _ -> ()
            end;
            Ok tx_hash
        end

let add_tx_to_staging ?relay ?bft_mode runtime ledger tx =
  stage_checked ?relay ?bft_mode None runtime ledger tx

type guard = (unit -> (string, string) result) -> (string, string) result

let seat runtime (ledger : Ledger.t) address =
  let open Lwt.Syntax in
  let+ raw = Store_irmin.get_meta ledger.Ledger.store Octra_core.Validator_registry.meta_key in
  let registry = Option.fold ~none:(Ok Octra_core.Validator_registry.empty) ~some:Octra_core.Validator_registry.of_string raw in
  Octra_core.Validator_registry.seated ~voters:(Reward_pool.voters (runtime.reward_state ())) ~registry address

let membership tx = function
  | Ok member -> member
  | Error reason ->
    Log.warn "staging" "event = seat status = unread tx = %s reason = %s" (Text.hash_short (Transaction.hash tx)) reason;
    false

let market ?opening book (ledger : Ledger.t) tx =
  match Octra_core.Head_manifest.get_cached () with
  | Some parent when tx.Transaction.op_type = Transaction.ValidatorReady || not (Staging.spare tx) ->
    Lwt.map (Result.fold ~ok:(fun block -> Staging.Read (Staging.covers block)) ~error:(fun _ -> Staging.Unread))
      (Octra_core.Fee_state.block ?opening ledger.Ledger.store book ~parent)
  | _ -> Lwt.return Staging.Unread

let rec stage_pinned_once ~entry_checked ?(require_duty = false) ?frame ?opening ?fees ?relay ?bft_mode
    ?(guard = fun stage -> stage ()) runtime ledger tx =
  Wallet_pool.with_retries (fun expected ->
  let requested_fees = fees in
  let ingress = runtime.check_ingress [] in
  let selected = match ingress with
    | Ok (Some (rules, epoch)) -> Octra_core.Fee_opening.at ?book:fees rules ~epoch:(Int64.to_int epoch)
    | Ok None -> Ok None
    | Error reason -> Error reason in
  let fees = match ingress, selected with
    | Ok (Some _), Ok book -> book
    | _ -> fees in
  let unpriced = match selected with
    | Ok book when not (Option.fold ~none:false ~some:Octra_core.Fee_opening.full book) -> Some Tx_view.Unpriced
    | Ok _ | Error _ -> None in
  match selected with
  | Error reason when require_duty -> Lwt.return_error reason
  | _ when not (Transaction.enters_wallet tx || Octra_core.Wallet_material.payment tx.op_type)
    && Option.fold ~none:true ~some:(fun book -> not (Octra_core.Fee_opening.full book)
      && Option.is_none (Octra_core.Fee_opening.find book tx.op_type)) fees ->
    Lwt.return (Result.map (fun hash -> `Done (hash, unpriced))
      (guard (fun () -> stage_checked ~require_duty ?relay ?bft_mode ?fees None runtime ledger tx)))
  | _ ->
  let open Lwt_result.Syntax in
  let* at = Lwt.return (runtime.check_ingress [tx]) in
  let head = Octra_core.Head_manifest.get_cached in
  let* pin = Octra_core.Fee_state.pin ?opening ledger.Ledger.store fees ~head ~at tx in
  let price = Option.map (fun (pin : Octra_core.Fee_state.pin) -> pin.stable) pin in
  let quote = Option.fold ~none:unpriced ~some:(fun pin -> Some (Tx_view.pinned pin)) pin in
  let keyed = Option.is_some (Wallet_pool.assigned at tx) || Option.is_some (entry_epoch at tx) in
  let* () = Lwt.return (if keyed && not entry_checked
    then quick_check ?bft_mode ~pinned:(Option.is_some price) ~at runtime ledger tx else Ok ()) in
  let full = Option.bind fees (fun book -> if Octra_core.Fee_opening.full book then Some book else None) in
  let* seated = match full with
    | Some _ when tx.op_type = Transaction.ValidatorReady ->
      Lwt_result.ok (Lwt.map (fun seat -> Some (membership tx seat)) (seat runtime ledger tx.from))
    | _ -> Lwt.return_ok None in
  let* market = match full with
    | Some book -> Lwt_result.ok (Lwt.map Option.some (market ?opening book ledger tx))
    | None -> Lwt.return_ok None in
  let* payment = match Wallet_pool.assigned at tx with
    | None when Option.is_some expected -> Lwt.return_error Wallet_pool.unavailable
    | None -> Lwt.return_ok (`Pinned None)
    | Some (rules, epoch) ->
      let* () = Lwt.return (payment_state at (runtime.reward_state ()) ~head:runtime.queue_head tx) in
      let* status = Wallet_pool.pin ?frame ?expected ledger.store ~head ~rules ~epoch tx.from in
      Lwt.return_ok (match status with `Pinned current -> `Pinned (Some current) | `Advanced _ as move -> move) in
  match payment with
  | `Advanced _ as move -> Lwt.return_ok move
  | `Pinned payment ->
  let* wallet = match entry_epoch at tx with
    | None when entry_checked -> Lwt.return_error "wallet entry parent unavailable"
    | None -> Lwt.return_ok None
    | Some epoch ->
      let* stable = Octra_core.Wallet_entry.pin ledger.store ~head ~epoch tx.from in
      Lwt.return_ok (Some stable) in
  if Option.is_some wallet && not entry_checked then
    let* () = Octra_core.Wallet_entry.admit ~signing:(runtime.signing ()) tx in
    Lwt_result.map (fun value -> `Done value)
      (stage_pinned_once ~entry_checked:true ~require_duty ?frame ?opening ?fees:requested_fees ?relay ?bft_mode ~guard runtime ledger tx)
  else Lwt.return (Result.map (fun hash -> `Done (hash, quote))
    (guard (fun () -> stage_checked ~require_duty ?relay ?bft_mode ?fees ?price ?payment ?seated ?market wallet runtime ledger tx))))

let stage_with_retry ?(again = fun () -> Ok ()) ?frame ?opening ?fees ?relay ?bft_mode ?guard runtime ledger tx =
  let first () = stage_pinned_once ~entry_checked:false ?frame ?opening ?fees ?relay ?bft_mode ?guard runtime ledger tx in
  if tx.Transaction.op_type <> Transaction.ValidatorReady then first () else
  Ready_publication.stage ~hash:(fun () -> Transaction.hash tx) (function
    | None -> first ()
    | Some parent ->
      let guarded insert =
        let insert () = Result.bind (parent.verify ()) (fun () -> Result.bind (again ()) insert) in
        match guard with None -> insert () | Some current -> current insert in
      let pin_duty ~epoch claim = Result.map (fun valid () -> parent.current () && valid ())
        (runtime.pin_duty ~epoch claim) in
      let retry = stage_pinned_once ~entry_checked:false ~require_duty:true ?relay ?bft_mode ~guard:guarded in
      if parent.same then retry ?frame ?opening ?fees {runtime with pin_duty} ledger tx
      else retry {runtime with pin_duty} ledger tx)

let stage_pinned ?frame ?opening ?fees ?relay ?bft_mode ?guard runtime ledger tx =
  stage_with_retry ?frame ?opening ?fees ?relay ?bft_mode ?guard runtime ledger tx

let stage_tx ?frame ?opening ?fees ?relay ?bft_mode ?guard runtime ledger tx =
  Lwt_result.map fst (stage_pinned ?frame ?opening ?fees ?relay ?bft_mode ?guard runtime ledger tx)

let owed ?opening ?fees runtime (ledger : Ledger.t) tx =
  match runtime.check_ingress [] with
  | Ok None -> Lwt.return Tx_view.Unpriced
  | Error _ -> Lwt.return Tx_view.Unread
  | Ok (Some (rules, epoch)) ->
    begin match Octra_core.Fee_opening.at ?book:fees rules ~epoch:(Int64.to_int epoch), Octra_core.Head_manifest.get_cached () with
    | Ok (Some book), Some parent when Octra_core.Fee_opening.full book && Int64.pred epoch = Int64.of_int parent.epoch_id ->
      let open Lwt.Syntax in
      let+ block = Octra_core.Fee_state.block ?opening ledger.Ledger.store book ~parent in
      Result.fold ~ok:(fun required -> Tx_view.Required {required; parent = parent.epoch_id}) ~error:(fun _ -> Tx_view.Unread)
        (Result.bind block (fun block -> Octra_core.Fee_state.required block tx))
    | Ok (Some book), _ when Octra_core.Fee_opening.full book -> Lwt.return Tx_view.Unread
    | Ok _, _ -> Lwt.return Tx_view.Unpriced
    | Error _, _ -> Lwt.return Tx_view.Unread
    end

let max_timestamp_drift = 300.0

let consensus_mode_flags () =
  Consensus_mode.of_inputs
    ~cli_observer:(cli_has_flag "--observer")
    ~env_mode:(Sys.getenv_opt "OCTRA_CONSENSUS_MODE")

let relay_route runtime ledger = Submit_relay.{
  mode = consensus_mode_flags;
  available = (fun () -> Option.fold ~none:false ~some:Octra_net.P2p_swarm.has_voter !(runtime.swarm_ref));
  offer = Staging.Notices.submit ~confirmed:(fun addr ->
    Option.fold ~none:0 ~some:(fun a -> a.Ledger.nonce) (Ledger.find_opt ledger addr));
}

let bft_pending_nonce_window () =
  max 1 (Env.int_value "OCTRA_BFT_PENDING_NONCE_WINDOW" 32)

let program_intake ?accounts ?(now = Unix.gettimeofday) ?(rpc = false) ?(available = fun () -> false)
    ~mode ~window ~opening ~head ~rules ~fees ~saved store =
  let module K = Octra_core in
  match fees with
  | Some (book : K.Fee_opening.t) when Option.is_some book.work -> Some (fun (order : Transaction.fee_order) ->
    let open Lwt_result.Syntax in
    let access () =
      let role = mode () in
      let ( let* ) = Result.bind in
      let* () = Submit_relay.access ~rpc ~available role in
      let* () = Tx_view.submit_clock ~now:(now ()) ~max_timestamp_drift
        ~observer_rpc_mode:false ~retry:(fun () -> false) order.timestamp in
      if role.consensus_enabled then Ok () else Error ("unsupported_operation", "Program work requires consensus") in
    let* () = Lwt.return (access ()) in
    let* () = Lwt.return (Tx_view.address_route_check order) in
    let wire = Transaction.request_wire (Budgeted order) in
    let* () = Lwt.return (if String.length (Yojson.Safe.to_string wire) <= Octra_net.P2p_tx_gossip.max_tx_json
      then Ok () else Error ("malformed_transaction", "transaction JSON exceeds relay limit")) in
    let* parent = Lwt.return (Option.to_result ~none:(Tx_view.staging_error "Program check parent differs") (head ())) in
    let stage f = Lwt_result.map_error Tx_view.staging_error f in
    let* book = stage (Lwt.return (K.Fee_opening.child ~book rules parent)) in
    let* block = stage (K.Fee_state.block ?opening:(opening ()) store book ~parent) in
    let inspect ~held tx = Lwt_result.map_error snd (Tx_view.order_contents ~held tx) in
    let accept () = Result.map_error snd (access ()) in
    let* hash, dropped = stage (Staging.stage_program ?accounts ~window:(window ()) ~inspect ~accept ~store ~rules ~block ~head
      wire) in
    saved dropped;
    Lwt.return_ok hash)
  | _ -> None

let program_pool ~rpc ~(route : Submit_relay.route) runtime ~opening ~rules ~fees ~ledger store =
  let find hash = match Staging.find_member hash with Some (Budgeted order) -> Some order | _ -> None in
  Option.map (fun stage -> P2p_tx_handler.{find; stage})
    (program_intake ~rpc ~available:route.available ~accounts:(accounts ledger) ~mode:route.mode ~window:bft_pending_nonce_window ~opening
      ~head:Octra_core.Head_manifest.get_cached ~rules ~fees ~saved:(fun drops ->
        runtime.save_drops drops; notify_staging_update ()) store)

let submit_pinned ?frame ?opening ?fees ?(now = Unix.gettimeofday) ?route runtime ledger (tx : Transaction.t) =
  let route = Option.value ~default:(relay_route runtime ledger) route in
  let role = route.mode () in
  let access () = Submit_relay.access ~rpc:true ~available:route.available role in
  let prepare () =
    let ( let* ) = Result.bind in
    let* () = access () in
    let* at = runtime.check_ingress [tx] |> Result.map_error (function
      | "verification fee is insufficient" as reason -> Tx_view.staging_error reason
      | reason -> "malformed_transaction", reason) in
    let state = runtime.reward_state () in
    let* () = payment_state at state ~head:runtime.queue_head tx |> Result.map_error (fun reason -> "malformed_transaction", reason) in
    let* duty = tx_duty runtime tx |> Result.map_error (fun reason -> "malformed_transaction", reason) in
    let* () = Tx_view.submit_pre_signature_check ?at
          ~timed:(Reward_pool.timed state)
          ~duty:duty.point
          ~now:(now ())
          ~max_timestamp_drift
          ~observer_rpc_mode:false
          ~bft_mode:role.consensus_enabled
          ~limits:Tx_view.payload_limits
          ~sender_exists:(Ledger.mem ledger tx.from)
          tx in
    let* prepared = prepare_tx ledger tx in
    let* () = Tx_view.payload_account_check ?at ~bft_mode:role.consensus_enabled
      ~bft_window:(bft_pending_nonce_window ()) ~min_ou:(Rest_read_rpc.stealth_floor ())
      ~min_relay_fee:(Staging.min_relay_fee prepared)
      ~account:(Ledger.find_opt ledger tx.from) prepared in
    Ok (at, prepared) in
  match prepare () with
  | Error e -> Lwt.return_error e
  | Ok (at, prepared) ->
    let open Lwt.Syntax in
    let linked = Transaction.compiles_program prepared.Transaction.op_type &&
      Option.fold ~none:false ~some:Program_link_input.json_payload prepared.encrypted_data in
    let selected point = Option.bind point (fun (graph, height) ->
      Octra_core.Rule_graph.table_hash_at graph ~epoch:(Int64.to_int height)) in
    let* checked = Tx_view.submit_signature_check ?at:(if linked then at else None)
      ~signing:(runtime.signing ())
      ~account_public_key:(Ledger.find ledger tx.from).Ledger.public_key
      prepared in
    let validate () =
      let ( let* ) = Result.bind in
      let* () = checked in
      let* current, tx = prepare () in
      let* () = if linked && selected current <> selected at
        then Error ("pre_verify_busy", "Program submission rules changed") else Ok () in
      let acc = Ledger.find ledger tx.from in
      let* () = Tx_view.signature_check ~signing:(runtime.signing ())
        ~account_public_key:acc.Ledger.public_key tx in
      let* () = Tx_view.post_signature_check
            ~preverify_has_capacity:(Preverify_cache.has_capacity ())
            ~preverify_pending:(Preverify_cache.pending_count ())
            ~preverify_pending_max:(Preverify_cache.pending_max ())
            ~bft_mode:role.consensus_enabled
            ~confirmed_nonce:acc.Ledger.nonce
            ~bft_window:(bft_pending_nonce_window ())
            tx in
      Ok tx in
    match validate () with
    | Error err -> Lwt.return_error err
    | Ok tx ->
      let again () = validate () |> Result.map ignore |> Result.map_error snd in
      let guard insert = Result.bind (Result.map_error snd (access ())) insert in
      let+ result = stage_with_retry ~again ~guard ?frame ?opening ?fees ~relay:(not role.observer_enabled)
        ~bft_mode:role.consensus_enabled runtime ledger tx in
      if role.observer_enabled then Result.iter (fun (hash, _) -> route.offer hash) result;
      Result.map_error Tx_view.staging_error result

let validate_and_submit_tx ?frame ?opening ?fees ?now ?route runtime ledger tx =
  Lwt_result.map fst (submit_pinned ?frame ?opening ?fees ?now ?route runtime ledger tx)

let run_s = Node_rpc_server.run_s

let program_submit ~(route : Submit_relay.route) ~announce pool order =
  if not (route.mode ()).observer_enabled then P2p_tx_handler.submit_order announce pool order
  else Lwt_result.map (fun hash -> route.offer hash; hash) (pool.stage order)

let list_saved_epochs chaindata =
  Octra_core.Store_chaindata.list_epoch_ids chaindata
  |> List.sort_uniq compare
  |> List.rev

let start (runtime : runtime) ~(route : Submit_relay.route) ~orders ~snapshot ~opening_frame ~port ~grpc ~data_dir ~store ~ledger ~tree_ref ~wallet ~chain_id
    ~consensus_config_hash_ref ~consensus_validator_set_ref
    ~scheduled_validator_set_ref
    ~current_epoch ~total_tx_count ~validator_view_sk ~validator_view_pub
    ~program_trust ~migration_checks ~rules ~chaindata
    ~consensus_driver_ref
    ~epoch_visibility ~resource_compute ~wallet_duty ~validator_enrollment =
  let fees = Octra_core.Fee_opening.read rules |> Result.fold ~ok:Fun.id ~error:failwith in
  let announce payload = Option.iter (fun swarm ->
    Lwt.async (fun () -> Octra_net.P2p_swarm.broadcast swarm Octra_net.P2p_frame.{msg_type = msg_tx_gossip; payload}))
    !(runtime.swarm_ref) in
  let deps = Node_rpc_server.{
    signing = runtime.signing;
    program = Option.map (program_submit ~route ~announce) orders;
    accept = (fun tx -> let frame = opening_frame () in
      submit_pinned ~route ?frame ?opening:(Option.bind frame Opening_frame.prices) ?fees runtime ledger tx);
    required = (fun tx -> let frame = opening_frame () in
      owed ?opening:(Option.bind frame Opening_frame.prices) ?fees runtime ledger tx);
    notify_staging_update = (fun () -> notify_staging_update ());
    bft_mode = (fun () -> (route.mode ()).consensus_enabled);
    account_path_profile_enabled = Env.flag "OCTRA_PROFILE_ACCOUNT_PATHS";
    swarm = (fun () -> !(runtime.swarm_ref));
    find_drop = runtime.find_drop;
    drops_by_addr = runtime.drops_by_addr;
    wallet_duty;
    validator_enrollment;
  } in
  Node_rpc_server.start Node_rpc_server.{
    snapshot;
    opening_fees = (fun () -> Option.bind (opening_frame ()) Opening_frame.prices);
    port;
    grpc;
    data_dir;
    store;
    ledger;
    tree_ref;
    wallet;
    chain_id;
    consensus_config_hash_ref;
    consensus_validator_set_ref;
    scheduled_validator_set_ref;
    current_epoch;
    total_tx_count;
    validator_view_sk;
    validator_view_pub;
    program_trust;
    migration_checks;
    rules;
    chaindata;
    consensus_driver_ref;
    epoch_visibility;
    resource_compute;
    deps;
  }

let start_task runtime ~route ~orders ~snapshot ~opening_frame ~port ~grpc ~data_dir ~store ~ledger ~tree_ref ~wallet
    ~chain_id ~consensus_config_hash_ref ~consensus_validator_set_ref
    ~scheduled_validator_set_ref ~current_epoch ~total_tx_count
    ~validator_view_sk ~validator_view_pub ~program_trust
    ~migration_checks ~rules ~chaindata
    ~consensus_driver_ref ~epoch_visibility ~resource_compute
    ~wallet_duty ~validator_enrollment () =
  start
    runtime
    ~route
    ~orders
    ~snapshot
    ~opening_frame
    ~port
    ~grpc
    ~data_dir
    ~store
    ~ledger
    ~tree_ref
    ~wallet
    ~chain_id
    ~consensus_config_hash_ref
    ~consensus_validator_set_ref
    ~scheduled_validator_set_ref
    ~current_epoch
    ~total_tx_count
    ~validator_view_sk
    ~validator_view_pub
    ~program_trust
    ~migration_checks
    ~rules
    ~chaindata
    ~consensus_driver_ref
    ~epoch_visibility
    ~resource_compute
    ~wallet_duty
    ~validator_enrollment