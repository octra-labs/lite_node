(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Transaction = Octra_core.Transaction

type batch = {
  sender : string;
  txs : Transaction.t list;
}

type deps = {
  process : Transaction.t list -> unit Lwt.t;
  fatal : sender:string -> exn -> unit;
}

type tx_context = {
  tx : Transaction.t;
  confirm : unit -> unit Lwt.t;
  reject :
    ?consume_nonce:bool ->
    ?notify_reason:string ->
    ?persist_state:bool ->
    string ->
    string ->
    unit Lwt.t;
  continue_after_reject : consume_nonce:bool -> unit Lwt.t;
}

type rejected_record = {
  hash : string;
  price : (Transaction.limits * Z.t) option;
  charged : Z.t option;
  op_type : Transaction.op_type;
  from_addr : string;
  to_addr : string;
  amount : string;
  nonce : int;
  error_type : string;
  reason : string;
  epoch_id : int;
  ts : float;
}

type confirmed_record = {
  hash : string;
  tx_json : string;
  from_addr : string;
  to_addr : string;
  op_type : string;
  encrypted_data : string;
  message : string;
  fee : Z.t;
}

type tx_sink_refs = {
  pending_tx_saves : Transaction.request list ref;
  total_tx_count : int ref;
  confirmed_fees : Z.t ref;
  paid_fees : Z.t list ref;
  processed_hashes : string list ref;
}

type tx_sink_effects = {
  now : unit -> float;
  epoch : unit -> int;
  save_rejected : rejected_record -> unit;
  save_tx : confirmed_record -> epoch_id:int -> unit;
  record_tx : Transaction.request -> unit;
  warn_rejected : string -> unit;
}

type tx_sink = {
  reject : Transaction.t -> string -> string -> unit;
  reject_member : Transaction.request -> fee:Z.t option -> string -> string -> unit;
  reject_charged : Transaction.t -> fee:Z.t -> string -> string -> unit;
  confirm : Transaction.t -> unit;
  confirm_paid : Transaction.t -> fee:Z.t -> unit;
  confirm_member : Transaction.request -> fee:Z.t -> unit;
}

type live_tx_sink_deps = {
  chaindata : Octra_core.Store_chaindata.t;
  current_epoch : unit -> int;
  pending_tx_saves : Transaction.request list ref;
  total_tx_count : int ref;
  confirmed_fees : Z.t ref;
  paid_fees : Z.t list ref;
  processed_hashes : string list ref;
}

type rejection_sink_effects = {
  save_rejected : rejected_record -> unit;
  warn_rejected : string -> unit;
  notify_rejected : Transaction.t -> string -> unit;
}

type ('backend, 'env) epoch_exec_deps = {
  backend : unit -> 'backend;
  standard_env : unit -> 'env;
  reject : string -> string -> unit Lwt.t;
  confirm : unit -> unit Lwt.t;
}

type public_deps = {
  apply : Transaction.t -> Octra_core.Ledger_apply.outcome;
  notify_created : string -> unit;
  reject : notify_reason:string -> string -> string -> unit Lwt.t;
  confirm : unit -> unit Lwt.t;
  log_burn : Transaction.t -> unit;
}

let live_epoch_exec_deps ~backend ~standard_env ~reject ~confirm =
  {
    backend;
    standard_env;
    reject;
    confirm;
  }

let nonce_order txs =
  List.sort
    (fun (a : Transaction.t) (b : Transaction.t) ->
       compare a.Transaction.nonce b.Transaction.nonce)
    txs

let group txs =
  let by_sender = Hashtbl.create 50 in
  List.iter
    (fun tx ->
       let sender = tx.Transaction.from in
       let txs =
         match Hashtbl.find_opt by_sender sender with
         | Some txs -> txs
         | None -> []
       in
       Hashtbl.replace by_sender sender (tx :: txs))
    txs;
  Hashtbl.fold
    (fun sender txs acc -> { sender; txs = nonce_order txs } :: acc)
    by_sender
    []
  |> List.sort (fun a b -> String.compare a.sender b.sender)

let short_hash hash =
  String.sub hash 0 (min 16 (String.length hash))

let rejected_line ~hash ~error_type ~reason =
  Printf.sprintf
    "event = tx_rejected hash = %s type = %s reason = %s"
    (short_hash hash)
    error_type
    reason

let rejected_member ?(listed = false) ~epoch_id ~ts ~error_type ~reason request ~fee =
  Option.iter (fun n -> if Z.sign n < 0 then invalid_arg "negative paid fee") fee;
  let row price (tx : _ Transaction.body) = {
    hash = Transaction.request_id request;
    price;
    charged = if listed then fee else None;
    op_type = tx.op_type;
    from_addr = tx.from;
    to_addr = tx.to_;
    amount = Z.to_string tx.amount;
    nonce = tx.nonce;
    error_type;
    reason;
    epoch_id;
    ts;
  } in
  match request with
  | Transaction.Exact tx -> row None tx
  | Budgeted tx ->
    let price = Option.map (fun n ->
      if Z.gt n tx.ou.max_fee then invalid_arg "paid fee exceeds signed ceiling";
      tx.ou, n) fee in
    row price tx

let rejected_record ~epoch_id ~ts ~error_type ~reason tx =
  rejected_member ~epoch_id ~ts ~error_type ~reason (Exact tx) ~fee:None

let paid_record request ~fee =
  if Z.sign fee < 0 then invalid_arg "negative paid fee";
  let make (tx : _ Transaction.body) = {
    hash = Transaction.request_id request;
    tx_json = Yojson.Safe.to_string (Transaction.request_wire request);
    from_addr = tx.from;
    to_addr = tx.to_;
    op_type = Transaction.op_type_to_string tx.op_type;
    encrypted_data = Option.value ~default:"" tx.encrypted_data;
    message = Option.value ~default:"" tx.message;
    fee;
  } in
  match request with
  | Transaction.Exact tx -> make tx
  | Budgeted tx when Z.gt fee tx.ou.max_fee -> invalid_arg "paid fee exceeds signed ceiling"
  | Budgeted tx -> make tx

let confirmed_record (tx : Transaction.t) = paid_record (Exact tx) ~fee:tx.ou

let fee_receipt ~epoch_id (tx : Transaction.t) ~fee =
  if Z.sign fee < 0 || Z.gt fee tx.ou then invalid_arg "charged fee exceeds signed limit";
  let amount = if tx.op_type = Transaction.Burn then ["burned_raw", `String (Z.to_string tx.amount)] else [] in
  Yojson.Safe.to_string (`Assoc (amount @ ["fee_charged_raw", `String (Z.to_string fee);
    "fee_limit_raw", `String (Z.to_string tx.ou); "epoch", `Int epoch_id]))

let fee_record prices ~epoch_id (tx : Transaction.t) ~fee =
  if Octra_core.Fee_state.listed prices tx.op_type then Some (fee_receipt ~epoch_id tx ~fee) else None

let charge ~total ~paid fee =
  if Z.sign fee < 0 then invalid_arg "negative paid fee";
  total := Z.add !total fee;
  paid := fee :: !paid

let make_tx_sink (refs : tx_sink_refs) (effects : tx_sink_effects) =
  let reject_member ?listed request ~fee error_type reason =
    let rejected =
      rejected_member ?listed
        ~epoch_id:(effects.epoch ())
        ~ts:(effects.now ())
        ~error_type
        ~reason
        request ~fee
    in
    effects.save_rejected rejected;
    Option.iter (charge ~total:refs.confirmed_fees ~paid:refs.paid_fees) fee;
    refs.processed_hashes := rejected.hash :: !(refs.processed_hashes);
    effects.warn_rejected
      (rejected_line
         ~hash:rejected.hash
         ~error_type:rejected.error_type
         ~reason:rejected.reason)
  in
  let confirm_member request ~fee =
    let confirmed = paid_record request ~fee in
    let epoch_id = effects.epoch () in
    effects.save_tx confirmed ~epoch_id;
    refs.pending_tx_saves := request :: !(refs.pending_tx_saves);
    effects.record_tx request;
    incr refs.total_tx_count;
    charge ~total:refs.confirmed_fees ~paid:refs.paid_fees confirmed.fee;
    refs.processed_hashes := confirmed.hash :: !(refs.processed_hashes)
  in
  {
    reject = (fun tx -> reject_member (Exact tx) ~fee:None);
    reject_member = (fun request ~fee -> reject_member request ~fee);
    reject_charged = (fun tx ~fee -> reject_member ~listed:true (Exact tx) ~fee:(Some fee));
    confirm = (fun tx -> confirm_member (Exact tx) ~fee:tx.Transaction.ou);
    confirm_paid = (fun tx ~fee -> confirm_member (Exact tx) ~fee);
    confirm_member;
  }

let live_tx_sink deps =
  make_tx_sink
    ({
      pending_tx_saves = deps.pending_tx_saves;
      total_tx_count = deps.total_tx_count;
      confirmed_fees = deps.confirmed_fees;
      paid_fees = deps.paid_fees;
      processed_hashes = deps.processed_hashes;
    } : tx_sink_refs)
    ({
      now = Unix.gettimeofday;
      epoch = deps.current_epoch;
      save_rejected = (fun rejected ->
        Octra_core.Store_chaindata.save_rejected ?price:rejected.price ?charged:rejected.charged deps.chaindata
          ~op_type:rejected.op_type
          ~hash:rejected.hash
          ~from_addr:rejected.from_addr
          ~to_addr:rejected.to_addr
          ~amount:rejected.amount
          ~nonce:rejected.nonce
          ~error_type:rejected.error_type
          ~reason:rejected.reason
          ~epoch_id:rejected.epoch_id
          ~ts:rejected.ts);
      save_tx = (fun confirmed ~epoch_id ->
        Octra_core.Store_chaindata.save_tx deps.chaindata
          ~hash:confirmed.hash
          ~epoch_id
          ~from_addr:confirmed.from_addr
          ~to_addr:confirmed.to_addr
          ~tx_json:confirmed.tx_json
          ~op_type:confirmed.op_type
          ~encrypted_data:confirmed.encrypted_data
          ~message:confirmed.message);
      record_tx = Octra_core.Metrics.record_tx;
      warn_rejected = Log.warn "tx" "%s";
    } : tx_sink_effects)

let save_rejections ~epoch_id ~ts ~processed_hashes effects rejections =
  let rejections = List.filter (fun (item : Octra_core.Tx_outcome.rejection) ->
    not item.charged) rejections in
  let prior = !processed_hashes in
  let hashes =
    List.map
      (fun (item : Octra_core.Tx_outcome.rejection) ->
         Transaction.hash item.tx)
      rejections
  in
  match List.find_opt (fun hash -> List.mem hash prior) hashes with
  | Some hash -> Error ("rejection_hash_already_processed:" ^ hash)
  | None ->
    List.iter
      (fun (item : Octra_core.Tx_outcome.rejection) ->
         let rejected =
           rejected_record
             ~epoch_id
             ~ts
             ~error_type:item.error_type
             ~reason:item.reason
             item.tx
         in
         effects.save_rejected rejected;
         effects.warn_rejected
           (rejected_line
              ~hash:rejected.hash
              ~error_type:rejected.error_type
              ~reason:rejected.reason);
         effects.notify_rejected item.tx item.reason)
      rejections;
    processed_hashes := List.rev_append hashes prior;
    Ok ()

let save_live_rejections ~chaindata ~epoch_id ~ts ~processed_hashes
    ~notify_rejected rejections =
  save_rejections
    ~epoch_id
    ~ts
    ~processed_hashes
    {
      save_rejected = (fun rejected ->
        Octra_core.Store_chaindata.save_rejected chaindata
          ~op_type:rejected.op_type
          ~hash:rejected.hash
          ~from_addr:rejected.from_addr
          ~to_addr:rejected.to_addr
          ~amount:rejected.amount
          ~nonce:rejected.nonce
          ~error_type:rejected.error_type
          ~reason:rejected.reason
          ~epoch_id:rejected.epoch_id
          ~ts:rejected.ts);
      warn_rejected = Log.warn "tx" "%s";
      notify_rejected;
    }
    rejections

let nonce_mismatch_reason ~expected ~got =
  Printf.sprintf "expected_nonce = %d got_nonce = %d" expected got

let next_nonce ~expected ~consume =
  if consume then expected + 1 else expected

let savepoint_result ~accepted ~persist_state =
  if accepted || persist_state then Ok () else Error ()

let initial_nonce ~account_nonce = function
  | [] -> None
  | tx :: _ ->
    Some (
      match account_nonce tx.Transaction.from with
      | Some nonce -> nonce + 1
      | None -> 1)

let run_nonce_loop ~account_nonce ~nonce_mismatch ~confirm ~reject ~handle txs =
  let rec loop expected_nonce = function
    | [] ->
      Lwt.return_unit
    | tx :: rest ->
      if tx.Transaction.nonce <> expected_nonce then
        let open Lwt.Syntax in
        let* () =
          nonce_mismatch tx ~expected:expected_nonce ~got:tx.Transaction.nonce
        in
        loop expected_nonce rest
      else
        let outcome = ref None in
        let set_outcome value =
          match !outcome with
          | None -> outcome := Some value
          | Some _ -> failwith "sender transaction completed more than once"
        in
        let confirm () =
          let open Lwt.Syntax in
          let* () = confirm tx in
          set_outcome true;
          Lwt.return_unit
        in
        let continue_after_reject ~consume_nonce =
          set_outcome consume_nonce;
          Lwt.return_unit
        in
        let reject ?(consume_nonce = false) ?notify_reason ?persist_state
            error_type reason =
          ignore persist_state;
          let open Lwt.Syntax in
          let* () = reject tx ~notify_reason ~error_type ~reason in
          continue_after_reject ~consume_nonce
        in
        let open Lwt.Syntax in
        let* () =
          handle {
            tx;
            confirm;
            reject;
            continue_after_reject;
          }
        in
        match !outcome with
        | Some consume_nonce ->
          loop (next_nonce ~expected:expected_nonce ~consume:consume_nonce) rest
        | None ->
          Lwt.fail_with "sender transaction did not complete"
  in
  match initial_nonce ~account_nonce txs with
  | None -> Lwt.return_unit
  | Some expected -> loop expected txs

let handle_public_result ~notify_created ~reject ~confirm ~log_burn = function
  | Octra_core.Ledger_apply.Rejected r ->
    Option.iter notify_created r.created_account;
    reject ~notify_reason:r.notify_reason r.tag r.reason
  | Octra_core.Ledger_apply.Accepted a ->
    Option.iter notify_created a.created_account;
    begin
      match a.kind with
      | Octra_core.Ledger_apply.Applied_standard -> ()
      | Octra_core.Ledger_apply.Applied_op01_burn -> log_burn ()
    end;
    confirm ()

let log_op01_burn ~short (tx : Transaction.t) =
  Log.info "op01_burn" "event = op01_burn amount = %s signer = %s"
    (Z.to_string tx.amount)
    (short tx.from)

let live_public_deps ~apply ~notify_created ~reject ~confirm ~short =
  {
    apply;
    notify_created;
    reject;
    confirm;
    log_burn = log_op01_burn ~short;
  }

let run_public_tx deps tx =
  handle_public_result
    ~notify_created:deps.notify_created
    ~reject:deps.reject
    ~confirm:deps.confirm
    ~log_burn:(fun () -> deps.log_burn tx)
    (deps.apply tx)

let handle_epoch_exec_result ~reject ~confirm = function
  | Ok _ ->
    confirm ()
  | Error (tag, reason) ->
    reject tag reason

let run_epoch_exec ~process ~reject ~confirm =
  let open Lwt.Syntax in
  let* result = process () in
  handle_epoch_exec_result ~reject ~confirm result

let run_circle_epoch_exec (deps : ('backend, 'env) epoch_exec_deps) ~process
    ~current_epoch tx =
  run_epoch_exec
    ~process:(fun () ->
      let backend = deps.backend () in
      process ~backend ~current_epoch tx)
    ~reject:deps.reject
    ~confirm:deps.confirm

let run_standard_epoch_exec (deps : ('backend, 'env) epoch_exec_deps) ~process tx =
  run_epoch_exec
    ~process:(fun () ->
      let backend = deps.backend () in
      let env = deps.standard_env () in
      process ~backend ~env tx)
    ~reject:deps.reject
    ~confirm:deps.confirm

let reject_legacy_upgrade ~reject =
  reject
    ~notify_reason:"Contract upgrade not implemented"
    "contract_upgrade_unsupported"
    "not implemented"

let fatal_lines ~short ~epoch_id ~sender exn =
  [
    Printf.sprintf
      "event = sender_uncaught sender = %s epoch = %d err = %s"
      (short sender)
      epoch_id
      (Printexc.to_string exn);
    "event = partial_commit_refused";
    "event = restart_required source = irmin";
  ]

let run deps txs =
  Lwt_list.iter_s
    (fun batch ->
       Lwt.catch
         (fun () -> deps.process batch.txs)
         (function
          | Octra_core.Private_ledger.Worker_stopped _ as exn -> Lwt.fail exn
          | exn ->
            deps.fatal ~sender:batch.sender exn;
            Lwt.return_unit))
    (group txs)