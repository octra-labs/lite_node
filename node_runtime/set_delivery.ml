(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Tx = Octra_core.Transaction
module Rest = Node_rest_facade
module Fold = Octra_core.Set_fold
module Store_irmin = Octra_core.Store_irmin

let proof_fields (proof : Fold.proof) = [
  "duty_vote", `String (Base64.encode_exn (Octra_consensus.C_codec.encode_vote proof.vote));
  "duty_commit", `String (Base64.encode_exn
    (Octra_consensus.C_parent_commit.encode proof.commit));
]

let mark_fields ?(base = []) ?(cfg = Fold.participating) ~epoch ~chain_id ~address ~state proofs =
  let credited = (Fold.receipt ~address state).marked in
  let window = Octra_core.Validator_ready_policy.window in
  let last = if epoch > Int64.sub Int64.max_int window then Int64.max_int
    else Int64.add epoch window in
  let available at = at >= 0L && at <= last
    && Int64.sub last at <= cfg.Fold.challenge in
  let proofs = List.sort (fun (left : Fold.proof) right ->
    let order = Int64.compare left.vote.epoch_id right.vote.epoch_id in
    if order <> 0 then order else String.compare left.vote.signature right.vote.signature) proofs in
  let rec collect previous claims = function
    | [] -> List.rev claims
    | (proof : Fold.proof) :: rest ->
      let claim = Fold.{epoch = proof.vote.epoch_id; signature = proof.vote.signature} in
      let sets = [claim.epoch, chain_id, proof.commit.validator_set] in
      if not (available claim.epoch) || Some claim.epoch = previous || List.mem claim.epoch credited
          || Fold.verify_mark_claim cfg ~chain_id ~epoch ~address ~sets claim state <> Ok () then
        collect previous claims rest
      else collect (Some claim.epoch) (claim :: claims) rest in
  match collect None [] proofs with
  | _ :: _ as claims -> Ok ["duty_marks", `String (Fold.encode_marks claims)]
  | [] ->
    match List.find_opt (fun (proof : Fold.proof) ->
      match Fold.find_final proof.vote.epoch_id state with
      | Some {round = None; _} when available proof.vote.epoch_id && not (List.mem proof.vote.epoch_id credited) ->
        String.length (Yojson.Safe.to_string (`Assoc (base @ proof_fields proof)))
        <= Octra_core.Tx_payload.standard.message_validator_len
      | _ -> false) proofs with
    | Some proof -> Ok (proof_fields proof)
    | None -> Error "validator duty saved marks are unavailable"

let mark_fields_at ?(base = []) ?cfg ~store ~head ~epoch ~state_root ~chain_id ~address proofs =
  let open Lwt.Syntax in
  match head () with
  | Some current when epoch > 0L
      && Int64.of_int current.Octra_core.Head_manifest.epoch_id = Int64.pred epoch
      && current.state_root = state_root ->
    let* state = Status_read_rpc.duty_state ~store ~head:current in
    if head () <> Some current then Lwt.return_error "committed validator duty head changed"
    else Lwt.return (Result.bind state (fun state ->
      mark_fields ~base ?cfg ~epoch ~chain_id ~address ~state proofs))
  | _ -> Lwt.return_error "committed validator duty head changed"

let receipt_at ~store ~head ~address ~epoch =
  let open Lwt.Syntax in
  match head () with
  | Some current when epoch > 0L && Int64.of_int current.Octra_core.Head_manifest.epoch_id = Int64.pred epoch ->
    begin match current.ledger_state_root with
    | None -> Lwt.return_error "validator duty ledger root is unavailable"
    | Some state_root ->
      let* snapshot = Store_irmin.capture_read_snapshot_at store ~epoch_id:(Int64.pred epoch) ~state_root in
      match snapshot with
      | Error _ as error -> Lwt.return error
      | Ok snapshot ->
        let+ raw = Store_irmin.read_snapshot snapshot ["meta"; Fold.meta_key] in
        if head () <> Some current then Error "committed validator duty head changed"
        else match raw with
        | None -> Error "committed validator duty is unavailable"
        | Some raw -> Result.map (Fold.receipt ~address) (Fold.of_string raw)
    end
  | _ -> Lwt.return_error "validator duty head is not committed"

type staged = { hash : string; tx : Tx.t }

type transport = Octra_net.P2p_frame.frame -> Tx.t -> (unit, Set_post.failure) result Lwt.t

let sign ?(timed = false) ?(marks = false) ?book ~at ~signing ~key tx =
  let ( let* ) = Result.bind in
  let* () = Octra_core.Tx_payload.admit ~timed ~cfg:(Octra_core.Set_terms.duty_at at) ~marks tx in
  let* fee = Octra_core.Fee_opening.limit_at ?book at tx in
  Ok (Octra_core.Tx_signature.sign signing {tx with Tx.ou = fee} key)

let stage ?frame ?opening ?fees ?guard ~bft_mode runtime ledger tx =
  let open Lwt_result.Syntax in
  if tx.Tx.op_type <> Tx.ValidatorReady then Lwt.return_error "validator duty operation required"
  else
    let* tx = Lwt.return (Rest.prepare_tx ledger tx |> Result.map_error snd) in
    let* hash = Rest.stage_tx ?frame ?opening ?fees ?guard ~relay:false ~bft_mode runtime ledger tx in
    if hash <> Tx.hash tx then Lwt.return_error "validator duty staging hash mismatch"
    else Lwt.return_ok { hash; tx }

let put ~retry post staged =
  Set_post.put ~retry post ~hash:staged.hash staged.tx

let submit_reply ~id ~status tx raw =
  let fields name = List.filter_map (fun (key, value) -> if key = name then Some value else None) in
  let unresolved = Error (Set_post.Retry "validator duty RPC acknowledgement mismatch") in
  if status < 200 || status >= 300 then Error (Set_post.http_failure status) else
  match Yojson.Safe.from_string raw with
  | `Assoc reply when fields "jsonrpc" reply = [`String "2.0"] && fields "id" reply = [`Int id] ->
    begin match fields "error" reply, fields "result" reply with
    | [(`Assoc detail as error)], [] ->
      begin match fields "code" detail, fields "message" detail, fields "data" detail with
      | [`Int _], [`String _], ([] | [_]) -> Error (Set_post.rpc_failure error)
      | _ -> unresolved
      end
    | [], [`Assoc result] when fields "status" result = [`String "accepted"]
        && fields "nonce" result = [`Int tx.Tx.nonce]
        && fields "tx_hash" result = [`String (Tx.hash tx)] -> Ok ()
    | _ -> unresolved
    end
  | _ | exception Yojson.Json_error _ -> unresolved

let retry ?frame ?opening ?fees ?guard ~bft_mode runtime ledger ~deliver tx =
  let open Lwt.Syntax in
  let* staged = Rest.stage_tx ?frame ?opening ?fees ?guard ~relay:false ~bft_mode runtime ledger tx in
  match staged with
  | Error reason -> Lwt.return_error (Set_post.Wait reason)
  | Ok hash when hash <> Tx.hash tx ->
    Lwt.return_error (Set_post.Refused "validator duty staging hash mismatch")
  | Ok hash ->
    let payload = Octra_net.P2p_tx_gossip.encode
      (Octra_net.P2p_tx_gossip.Tx {
        hash;
        tx_json = Yojson.Safe.to_string (Tx.to_yojson tx);
      }) in
    let wire = Octra_net.P2p_frame.{ msg_type = msg_tx_gossip; payload } in
    Lwt.map (function
      | Error (Set_post.Refused reason) -> Error (Set_post.Retry reason)
      | result -> result) (deliver wire tx)

module Relay = struct
  open Lwt.Syntax

  type outcome = (unit, Set_post.failure) result
  type flight = {drained : unit Lwt.t; reply : outcome Lwt.t; finish : outcome Lwt.u}

  type t = {
    broadcast : Octra_net.P2p_frame.frame -> unit Lwt.t;
    post : Octra_core.Transaction.t -> (unit, Set_post.failure) result Lwt.t;
    warn : string -> unit;
    wait : float -> unit Lwt.t;
    mutable flight : flight option;
    mutable closing : unit Lwt.t option;
  }

  let create ?(wait = Lwt_unix.sleep) ~broadcast ~post ~warn () =
    {broadcast; post; warn; wait; flight = None; closing = None}

  let blocked t =
    if Option.is_some t.closing then Some "validator enrollment relay stopped"
    else if Option.fold ~none:false ~some:(fun job -> Lwt.is_sleeping job.drained) t.flight then
      Some "validator enrollment relay busy"
    else None

  let settle job result =
    if Lwt.is_sleeping job.reply then Lwt.wakeup_later job.finish result

  let send t frame tx =
    match blocked t with
    | Some reason -> Lwt.return_error (Set_post.Wait reason)
    | None ->
      let drained, drain = Lwt.wait () and reply, finish = Lwt.task () in
      let job = {reply; finish; drained} in
      let reject exn = if Lwt.is_sleeping reply then Lwt.wakeup_later_exn finish exn in
      t.flight <- Some job;
      let peer = Lwt.catch (fun () -> t.broadcast frame) (function
        | Lwt.Canceled -> Lwt.fail Lwt.Canceled
        | exn -> t.warn (Printexc.to_string exn); Lwt.return_unit) in
      let http = if Option.is_none t.closing then Lwt.apply t.post tx
        else Lwt.return_error (Set_post.Wait "validator enrollment relay stopped") in
      let joined = Lwt.map snd (Lwt.both peer http) in
      let alarm = Lwt.apply t.wait 6. in
      Lwt.on_termination reply (fun () -> Lwt.cancel alarm; Lwt.cancel http);
      Lwt.on_any joined
        (fun result -> Lwt.wakeup_later drain (); settle job result)
        (fun exn -> Lwt.wakeup_later drain (); reject exn);
      Lwt.on_any alarm
        (fun () -> settle job (Error (Set_post.Retry "validator enrollment relay timed out")))
        (function Lwt.Canceled -> () | exn -> reject exn);
      reply

  let retry ?(current = fun () -> true) ?frame ?opening ?fees ?guard ~bft_mode runtime ledger t tx =
    let changed () = Lwt.return_error (Set_post.Wait "validator duty head changed") in
    match blocked t with
    | Some reason -> Lwt.return_error (Set_post.Wait reason)
    | None when not (current ()) -> changed ()
    | None ->
      let deliver wire value = if current () then send t wire value else changed () in
      retry ?frame ?opening ?fees ?guard ~bft_mode runtime ledger ~deliver tx

  let shutdown t =
    match t.closing with
    | Some done_ -> Lwt.protected done_
    | None ->
      let done_, finish = Lwt.wait () in
      t.closing <- Some done_;
      let drain = match t.flight with
        | None -> Lwt.return_unit
        | Some flight ->
          settle flight (Error (Set_post.Wait "validator enrollment relay stopped"));
          if not (Lwt.is_sleeping flight.drained) then Lwt.return_unit else
          let+ expired = Lwt.pick [Lwt.map (fun () -> false) (Lwt.protected flight.drained);
            Lwt.map (fun () -> true) (Lwt.apply t.wait 2.)] in
          if expired then t.warn "validator enrollment relay did not drain" in
      Lwt.on_any drain (Lwt.wakeup finish) (Lwt.wakeup_exn finish);
      Lwt.protected done_
end