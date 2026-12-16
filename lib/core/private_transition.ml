(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module P = Private_ledger
module T = Transaction
module Senders = Set.Make (String)

let consensus_id = "private_receipt:verify_apply:retry_tx:amount_link"

type limits = {
  max_fhe : int;
  max_stealth : int;
}

type verification =
  | Verify_proof of string option
  | Apply_receipt of string

type usage = {
  fhe : int;
  stealth : int;
  keys : int;
  debits : Senders.t;
}

type t = {
  ledger : Ledger.t;
  wallet : Wallet_material.t option;
  registered : bool;
  epoch_id : int;
  owner_migration_mode : Rule_graph.mode;
  cipher_mode : Rule_graph.mode;
  proof_mode : Rule_graph.mode;
  math : bool;
  keyed : bool;
  field_policy : P.field_policy;
  result_policy : Private_result_policy.t;
  output_origin : Rule_graph.output_origin option;
  limits : limits;
  keys : int option;
  preverify : Preverify_commit.t option;
  legacy_replay :
    epoch:int ->
    address:string ->
    cipher:string ->
    Pvac_legacy_public_replay.decision;
  mutable used : usage;
}

let create
    ~rules
    ~registered
    ~preverify
    ~legacy_replay
    ~ledger
    ~epoch_id
    ~owner_migration_mode
    ~cipher_mode
    ~proof_mode
    ~keyed
    ~math
    ~field_policy
    ~result_policy
    ~limits =
  let limits, keys = match Option.fold ~none:(Ok None) ~some:(fun graph -> Private_slots.assigned graph ~epoch:epoch_id) rules with
    | Ok (Some (slots, keys)) -> {max_fhe = slots.fhe; max_stealth = slots.stealth}, keys
    | Ok None -> limits, None
    | Error reason -> invalid_arg reason in
  {
    ledger;
    wallet = Wallet_material.reader rules ~epoch:epoch_id ledger.Ledger.store;
    registered;
    epoch_id;
    owner_migration_mode;
    cipher_mode;
    proof_mode;
    math;
    keyed;
    field_policy;
    result_policy;
    output_origin = Option.bind rules (fun graph -> Rule_graph.wallet_outputs graph ~epoch:epoch_id);
    limits;
    keys;
    preverify;
    legacy_replay;
    used = {fhe = 0; stealth = 0; keys = 0; debits = Senders.empty};
  }

let checkpoint t =
  let used = t.used in
  fun () -> t.used <- used

let failure t e =
  match t.proof_mode with
  | Rule_graph.Prior -> Error (e.P.tag, e.reason)
  | Rule_graph.Active ->
    match P.failure_action e with
    | P.Reject -> Error (e.P.tag, e.reason)
    | P.Retry -> raise (P.Worker_retry e.reason)

let cap t tag count max =
  if count < max then Ok ()
  else if Option.is_some t.keys then raise Private_slots.Full
  else Error (tag, "private operation cap reached")

let key_cap t = match t.keys with
  | None -> cap t "fhe_epoch_cap" t.used.fhe t.limits.max_fhe
  | Some keys -> cap t "fhe_epoch_cap" t.used.keys keys

let self tx =
  if String.equal tx.T.from tx.to_ then
    Ok ()
  else
    Error ("private_target_rejected", "private balance operation must be self-targeted")

let key_ready t addr =
  match t.wallet with
  | Some reader -> Wallet_material.check reader addr
  | None ->
    let open Lwt.Syntax in
    let+ present = Ledger.pvac_key_is_linked t.ledger addr in
    if present then Ok () else Error Wallet_material.absent

let debit_open t addr =
  if Senders.mem addr t.used.debits then
    Error
      ("encrypted_op_limit",
       "only one encrypted debit operation per sender per epoch")
  else
    Ok ()

let mark ?debit ?(stealth = false) t =
  let used = t.used in
  let debits = Option.fold ~none:used.debits
    ~some:(fun address -> Senders.add address used.debits) debit in
  t.used <- {used with fhe = used.fhe + 1;
    stealth = used.stealth + (if stealth then 1 else 0); debits}

let mark_key t = match t.keys with
  | None -> mark t
  | Some _ -> t.used <- {t.used with keys = t.used.keys + 1}

let take t lane = match t.keys, lane with
  | None, _ -> true
  | Some _, Resource_lanes.Pvac when t.used.fhe < t.limits.max_fhe ->
    t.used <- {t.used with fhe = t.used.fhe + 1};
    true
  | Some keys, Resource_lanes.Fhe when t.used.keys < keys ->
    t.used <- {t.used with keys = t.used.keys + 1};
    true
  | Some _, _ -> false

let verification t tx =
  match t.preverify with
  | None -> Ok (Verify_proof None)
  | Some gate ->
    begin
      match Preverify_commit.receipt_for_tx gate tx with
      | Error e -> Error ("preverify_receipt_missing", e)
      | Ok receipt ->
        begin
          match receipt.Preverify_receipt.state with
          | Some { transition_hash; _ } ->
            begin
              match t.proof_mode, transition_hash with
              | Rule_graph.Prior, Some hash -> Ok (Apply_receipt hash)
              | Rule_graph.Prior, None -> Ok (Verify_proof None)
              | Rule_graph.Active, value -> Ok (Verify_proof value)
            end
          | None ->
            Error
              ("preverify_transition_missing",
               "private transition receipt has no state link")
        end
    end

let receipt_matches expected prepared =
  match expected with
  | None -> Ok ()
  | Some expected ->
    let actual = P.hash_prepared prepared in
    if String.equal actual expected then
      Ok ()
    else
      Error
        ("preverify_transition_mismatch",
         "private transition does not match the certified receipt")

let expected_hash = function
  | Verify_proof expected -> expected
  | Apply_receipt expected -> Some expected

let resolve_plan t check ~verify ~prepare ~pack =
  let open Lwt.Syntax in
  let* result =
    match check with
    | Verify_proof _ -> verify ()
    | Apply_receipt _ -> prepare ()
  in
  match result with
  | Error e ->
    begin
      match check with
      | Verify_proof _ -> Lwt.return (failure t e)
      | Apply_receipt _ -> Lwt.return_error (e.P.tag, e.reason)
    end
  | Ok plan ->
    match receipt_matches (expected_hash check) (pack plan) with
    | Error e -> Lwt.return_error e
    | Ok () -> Lwt.return_ok plan

let verify_private t tx project verify =
  let open Lwt.Syntax in
  let artifact =
    match t.proof_mode, t.preverify with
    | Rule_graph.Active, Some gate -> Preverify_commit.artifact_for_tx gate tx
    | _ -> None
  in
  let* plan =
    match artifact with
    | None -> Lwt.return_none
    | Some artifact ->
      let* binding =
        P.bind_private_artifact ~registered:t.registered ~keyed:t.keyed ~math:t.math
          ~field_policy:t.field_policy
          ~strict:true
          ~result_policy:t.result_policy
          t.ledger
          tx
          artifact
      in
      Lwt.return
        (match binding with
         | P.Private_prepared prepared -> project prepared
         | _ -> None)
  in
  match plan with
  | None -> verify ()
  | Some plan ->
    Octra_log.info "consensus"
      "event = private_plan tx = %s op = %s status = reused"
      (String.sub (T.hash tx) 0 12)
      (T.op_type_to_string tx.T.op_type);
    Lwt.return_ok plan

let verify_balance t tx verify =
  verify_private t tx (function
    | P.Prepared_encrypt plan when tx.T.op_type = T.EncryptOp -> Some plan
    | P.Prepared_decrypt plan when tx.T.op_type = T.DecryptOp -> Some plan
    | _ -> None) verify

let verified_private t tx ~project ~pack verify =
  let open Lwt.Syntax in
  match verification t tx with
  | Error e -> Lwt.return_error e
  | Ok (Apply_receipt _) -> verify ()
  | Ok (Verify_proof expected) ->
    let* result = verify_private t tx project verify in
    Lwt.return (Result.bind result (fun plan ->
      Result.map (fun () -> plan) (receipt_matches expected (pack plan))))

let encrypt t ~fee tx =
  let open Lwt.Syntax in
  match self tx, cap t "fhe_epoch_cap" t.used.fhe t.limits.max_fhe with
  | Error e, _
  | _, Error e -> Lwt.return_error e
  | Ok (), Ok () ->
    let* key = key_ready t tx.T.from in
    begin
      match key with
      | Error e -> Lwt.return_error e
      | Ok () ->
        let* plan =
          match verification t tx with
          | Error e -> Lwt.return_error e
          | Ok check ->
            resolve_plan
              t
              check
              ~verify:(fun () -> verify_balance t tx (fun () ->
                P.encrypt_plan ~registered:t.registered ~keyed:t.keyed ~math:t.math
                  ~field_policy:t.field_policy
                  ~strict:(t.proof_mode = Rule_graph.Active)
                  ~result_policy:t.result_policy
                  t.ledger
                  tx))
              ~prepare:(fun () ->
                P.prepare_encrypt_plan ~registered:t.registered
                  ~field_policy:t.field_policy
                  ~cap:(t.proof_mode = Rule_graph.Active)
                  ~result_policy:t.result_policy
                  t.ledger
                  tx)
              ~pack:(fun plan -> P.Prepared_encrypt plan)
        in
        let* applied =
          match plan with
          | Error _ as result -> Lwt.return result
          | Ok plan ->
            let* result = P.apply_encrypt_plan ~fee t.ledger tx plan in
            begin
              match result with
              | Ok value -> Lwt.return_ok value
              | Error e -> Lwt.return (failure t e)
            end
        in
        begin
          match applied with
          | Error e -> Lwt.return_error e
          | Ok _ ->
            mark t;
            Lwt.return_ok fee
        end
    end

let decrypt t ~fee tx =
  let open Lwt.Syntax in
  match self tx,
        cap t "fhe_epoch_cap" t.used.fhe t.limits.max_fhe,
        debit_open t tx.T.from with
  | Error e, _, _
  | _, Error e, _
  | _, _, Error e -> Lwt.return_error e
  | Ok (), Ok (), Ok () ->
    let* key = key_ready t tx.T.from in
    begin
      match key with
      | Error e -> Lwt.return_error e
      | Ok () ->
        let* plan =
          match verification t tx with
          | Error e -> Lwt.return_error e
          | Ok check ->
            resolve_plan
              t
              check
              ~verify:(fun () -> verify_balance t tx (fun () ->
                P.decrypt_plan ~registered:t.registered ~keyed:t.keyed ~math:t.math
                  ~field_policy:t.field_policy
                  ~strict:(t.proof_mode = Rule_graph.Active)
                  ~result_policy:t.result_policy
                  t.ledger
                  tx))
              ~prepare:(fun () ->
                P.prepare_decrypt_plan ~registered:t.registered
                  ~field_policy:t.field_policy
                  ~cap:(t.proof_mode = Rule_graph.Active)
                  ~result_policy:t.result_policy
                  t.ledger
                  tx)
              ~pack:(fun plan -> P.Prepared_decrypt plan)
        in
        let* applied =
          match plan with
          | Error _ as result -> Lwt.return result
          | Ok plan ->
            let* result = P.apply_decrypt_plan ~fee t.ledger tx plan in
            begin
              match result with
              | Ok value -> Lwt.return_ok value
              | Error e -> Lwt.return (failure t e)
            end
        in
        begin
          match applied with
          | Error e -> Lwt.return_error e
          | Ok _ ->
            mark ~debit:tx.T.from t;
            Lwt.return_ok fee
        end
    end

let verify_key t tx replay =
  let open Lwt.Syntax in
  let artifact =
    match t.proof_mode, t.preverify, replay with
    | Rule_graph.Active, Some gate, None -> Preverify_commit.key_for_tx gate tx
    | _ -> None
  in
  let* plan =
    match artifact with
    | None -> Lwt.return_none
    | Some artifact ->
      let* binding =
        P.bind_key_switch_artifact ~registered:t.registered ~keyed:t.keyed ~math:t.math ~cipher_mode:t.cipher_mode
          ~field_policy:t.field_policy
          ~strict:true
          t.ledger
          tx
          artifact
      in
      Lwt.return
        (match binding with
         | P.Key_switch_prepared (P.Prepared_key_switch plan) -> Some plan
         | _ -> None)
  in
  match plan with
  | Some plan -> Lwt.return_ok plan
  | None ->
    P.key_switch_plan ~registered:t.registered ~keyed:t.keyed ~math:t.math ~cipher_mode:t.cipher_mode
      ~field_policy:t.field_policy
      ~strict:(t.proof_mode = Rule_graph.Active)
      ?history:replay
      t.ledger
      tx

let switch_writer t ~fee tx replay check =
  let open Lwt.Syntax in
  let ordinary plan = plan, (fun () -> P.apply_key_switch_plan ~registered:t.registered ~fee t.ledger tx plan) in
  let verify () = match replay with
    | Some history when t.owner_migration_mode = Rule_graph.Active && t.cipher_mode = Rule_graph.Active
        && t.proof_mode = Rule_graph.Active ->
      P.record_switch ~registered:t.registered ~keyed:t.keyed ~math:t.math
        ~field_policy:t.field_policy ~history ~fee t.ledger tx
    | _ -> let+ result = verify_key t tx replay in Result.map ordinary result in
  let prepare () =
    let+ result = P.prepare_key_switch_plan ~registered:t.registered ~keyed:t.keyed ~math:t.math
      ~cipher_mode:t.cipher_mode ~field_policy:t.field_policy ~cap:(t.proof_mode = Rule_graph.Active) t.ledger tx in
    Result.map ordinary result in
  resolve_plan t check ~verify ~prepare ~pack:(fun (plan, _) -> P.Prepared_key_switch plan)

let key_switch t ~fee tx =
  let open Lwt.Syntax in
  match
    t.owner_migration_mode,
    P.key_switch_requests_historical_owner_proof
      ~field_policy:t.field_policy
      tx,
    self tx,
    key_cap t
  with
  | Rule_graph.Prior, true, _, _ ->
    Lwt.return_error
      ("pvac_migration_inactive",
       "historical owner migration is not active at this epoch")
  | _, _, Error e, _
  | _, _, _, Error e -> Lwt.return_error e
  | _, _, Ok (), Ok ()
    when P.key_switch_requests_cipher_proof ~field_policy:t.field_policy tx
      && (t.cipher_mode <> Rule_graph.Active || t.proof_mode <> Rule_graph.Active) ->
    Lwt.return_error
      ("key_switch_rejected", "unknown key_switch migration_mode = cipher_proof")
  | _, _, Ok (), Ok () ->
    let replay =
      if P.key_switch_requests_legacy_audit ~cipher_mode:t.cipher_mode
          ~field_policy:t.field_policy tx then
        Some (t.legacy_replay ~epoch:t.epoch_id)
      else
        None
    in
    let* plan =
      match verification t tx with
      | Error e -> Lwt.return_error e
      | Ok check -> switch_writer t ~fee tx replay check
    in
    let* applied =
      match plan with
      | Error (tag, reason) ->
        Lwt.return
          (P.Key_switch_rejected {
             failure = { P.tag; reason; user_reason = reason };
             consume_nonce = false;
           })
      | Ok (_, apply) -> apply ()
    in
    begin
      match applied with
      | P.Key_switch_rejected rejected ->
        Lwt.return (failure t rejected.failure)
      | P.Key_switch_applied _ ->
        mark_key t;
        Lwt.return_ok fee
    end

let compute_stealth_plan t tx =
  let open Lwt.Syntax in
  match verification t tx with
  | Error e -> Lwt.return_error e
  | Ok (Apply_receipt expected) ->
    let* result =
      P.prepare_stealth_plan ~registered:t.registered
        ~field_policy:t.field_policy
        ~cap:(t.proof_mode = Rule_graph.Active)
        ~result_policy:t.result_policy
        t.ledger
        tx
    in
    begin
      match result with
      | Error e -> Lwt.return_error (e.P.tag, e.reason)
      | Ok plan ->
        match receipt_matches (Some expected) (P.Prepared_stealth plan) with
        | Error e -> Lwt.return_error e
        | Ok () -> Lwt.return_ok plan
    end
  | Ok (Verify_proof expected) ->
    let* result =
      P.stealth_plan ~registered:t.registered
        ~field_policy:t.field_policy
        ~cap:(t.proof_mode = Rule_graph.Active)
        ~result_policy:t.result_policy
        t.ledger
        tx
    in
    begin
      match result with
      | Error e -> Lwt.return (failure t e)
      | Ok plan ->
        let* range =
          P.stealth_inline_range ~registered:t.registered ~keyed:t.keyed ~math:t.math
            ~strict:(t.proof_mode = Rule_graph.Active)
            t.ledger
            tx
            plan
        in
        begin
          match range with
          | Error e -> Lwt.return (failure t e)
          | Ok range ->
            begin
              match P.stealth_accept_range range with
              | Error e -> Lwt.return (failure t e)
              | Ok () ->
                let* binding =
                  P.stealth_binding ~registered:t.registered ~keyed:t.keyed ~math:t.math
                    ~field_policy:t.field_policy
                    ~strict:(t.proof_mode = Rule_graph.Active)
                    t.ledger
                    tx
                    plan
                in
                begin
                  match binding with
                  | Error e -> Lwt.return (failure t e)
                  | Ok () ->
                    match
                      receipt_matches expected (P.Prepared_stealth plan)
                    with
                    | Error e -> Lwt.return_error e
                    | Ok () -> Lwt.return_ok plan
                end
            end
        end
    end

let verified_stealth_plan t tx =
  verified_private t tx
    ~project:(function P.Prepared_stealth plan -> Some plan | _ -> None)
    ~pack:(fun plan -> P.Prepared_stealth plan)
    (fun () -> compute_stealth_plan t tx)

let stealth t ~fee tx =
  let open Lwt.Syntax in
  match cap t "fhe_epoch_cap" t.used.fhe t.limits.max_fhe,
        cap t "stealth_epoch_cap" t.used.stealth t.limits.max_stealth,
        debit_open t tx.T.from with
  | Error e, _, _
  | _, Error e, _
  | _, _, Error e -> Lwt.return_error e
  | Ok (), Ok (), Ok () when not (String.equal tx.T.to_ "stealth") ->
    Lwt.return_error
      ("invalid_stealth_target", "stealth transfer must target stealth")
  | Ok (), Ok (), Ok () ->
    let* key = match t.output_origin with
      | None -> key_ready t tx.T.from
      | Some origin ->
        let* slot = Store_irmin.check_output_slot t.ledger.store ~first:origin.first in
        (match slot with Error why -> Lwt.return_error ("output_number", why) | Ok () -> key_ready t tx.T.from) in
    begin
      match key with
      | Error e -> Lwt.return_error e
      | Ok () ->
        let* plan = verified_stealth_plan t tx in
        begin
          match plan with
          | Error e -> Lwt.return_error e
          | Ok plan ->
            begin
              match Ledger.debit t.ledger tx.T.from fee tx.nonce with
              | Error e -> Lwt.return_error ("insufficient_balance", e)
              | Ok () ->
                begin
                  match
                    Ledger.update_enc_balance
                      t.ledger
                      tx.from
                      plan.stealth_next_cipher
                  with
                  | Error e ->
                    Lwt.fail_with
                      ("stealth balance commit failed: " ^ e)
                  | Ok () ->
                    let* output =
                      Ledger.create_stealth_output
                        t.ledger
                        ~stealth_tag:plan.stealth_tag
                        ~eph_pub:plan.stealth_eph_pub
                        ~enc_amount:plan.stealth_enc_amount
                        ~amount:Z.zero
                        ~epoch_id:t.epoch_id
                        ~tx_hash:(T.hash tx)
                        ~sender_addr:tx.from
                        ~claim_pub:plan.stealth_claim_pub
                        ~delta_cipher_stored:plan.stealth_delta_cipher
                        ~amount_hash:P.keyed_stealth_output_marker
                        ~amount_commitment:plan.stealth_amount_commitment
                        ()
                    in
                    begin
                      match output with
                      | Error e ->
                        Lwt.fail_with
                          ("stealth output commit failed: " ^ e)
                      | Ok _ ->
                        mark ~debit:tx.from ~stealth:true t;
                        Lwt.return_ok fee
                    end
                end
            end
        end
    end

let compute_claim_plan t tx =
  let open Lwt.Syntax in
  match verification t tx with
  | Error e -> Lwt.return_error e
  | Ok check ->
    let* claim =
      match check with
      | Verify_proof _ ->
        P.claim_plan ~registered:t.registered ~keyed:t.keyed ~math:t.math
          ~field_policy:t.field_policy
          ~strict:(t.proof_mode = Rule_graph.Active)
          t.ledger
          tx
      | Apply_receipt _ ->
        P.prepare_claim_plan
          ~field_policy:t.field_policy
          ~cap:(t.proof_mode = Rule_graph.Active)
          t.ledger
          tx
    in
    begin
      match claim with
      | Error e ->
        begin
          match check with
          | Verify_proof _ -> Lwt.return (failure t e)
          | Apply_receipt _ -> Lwt.return_error (e.P.tag, e.reason)
        end
      | Ok claim ->
        let* balance =
          P.claim_balance_plan ~registered:t.registered
            ~cap:(t.proof_mode = Rule_graph.Active)
            ~result_policy:t.result_policy
            t.ledger
            tx
            claim
        in
        begin
          match balance with
          | Error e ->
            begin
              match check with
              | Verify_proof _ -> Lwt.return (failure t e)
              | Apply_receipt _ -> Lwt.return_error (e.P.tag, e.reason)
            end
          | Ok balance ->
            match
              receipt_matches
                (expected_hash check)
                (P.Prepared_claim (claim, balance))
            with
            | Error e -> Lwt.return_error e
            | Ok () -> Lwt.return_ok (claim, balance)
        end
    end

let verified_claim_plan t tx =
  verified_private t tx
    ~project:(function P.Prepared_claim (claim, balance) -> Some (claim, balance) | _ -> None)
    ~pack:(fun (claim, balance) -> P.Prepared_claim (claim, balance))
    (fun () -> compute_claim_plan t tx)

let claim t ~fee tx =
  let open Lwt.Syntax in
  match self tx, cap t "fhe_epoch_cap" t.used.fhe t.limits.max_fhe with
  | Error e, _
  | _, Error e -> Lwt.return_error e
  | Ok (), Ok () ->
    let* key = key_ready t tx.T.from in
    begin
      match key with
      | Error e -> Lwt.return_error e
      | Ok () ->
        let* plans = verified_claim_plan t tx in
        begin
          match plans with
          | Error e -> Lwt.return_error e
          | Ok (claim, _) when Option.fold ~none:false ~some:(fun (origin : Rule_graph.output_origin) ->
            Int64.of_int claim.P.claim_output_id < origin.first) t.output_origin ->
            Lwt.return_error ("output_number", "claim predates wallet opening")
          | Ok (claim, balance) ->
            begin
              match Ledger.debit t.ledger tx.from fee tx.nonce with
              | Error e -> Lwt.return_error ("insufficient_balance", e)
              | Ok () ->
                begin
                  match
                    Ledger.update_enc_balance
                      t.ledger
                      tx.from
                      balance.next_cipher
                  with
                  | Error e ->
                    Lwt.fail_with ("claim balance commit failed: " ^ e)
                  | Ok () ->
                    let* marked =
                      Ledger.mark_stealth_claimed
                        t.ledger
                        claim.claim_output_id
                        (T.hash tx)
                    in
                    begin
                      match marked with
                      | Error e ->
                        Lwt.fail_with
                          ("claim output commit failed: " ^ e)
                      | Ok () ->
                        mark t;
                        Lwt.return_ok fee
                    end
                end
            end
        end
    end

let process t ~backend ~env tx =
  let scoped = match backend.Epoch_exec.rules with
    | Some graph when env.Epoch_exec.chain_id = "octra-mainnet" && (tx.T.op_type = T.StealthOp || tx.op_type = T.ClaimOp)
      && Rule_graph.table_started graph ~epoch:(Int64.of_int env.epoch_id) ->
      Option.is_some t.output_origin && t.output_origin = Rule_graph.wallet_outputs graph ~epoch:env.epoch_id
      && t.epoch_id = env.epoch_id && t.keyed && t.math && t.registered && t.proof_mode = Rule_graph.Active
      && t.field_policy <> P.First_field && t.result_policy = Private_result_policy.Recoverable
      && (match verification t tx with Ok (Verify_proof (Some _)) -> true | _ -> false)
    | _ -> true in
  if not scoped then Lwt.return_error ("wallet_output_refused", "wallet output requires checked payment terms") else
  match Fee_state.due backend.prices tx, Fee_state.threshold backend.prices tx with
  | Error why, _ | _, Error why -> Lwt.fail_with why
  | Ok due, Ok least ->
  let fee = due.charge in
  match tx.T.op_type with
  | T.EncryptOp -> encrypt t ~fee tx
  | T.DecryptOp -> decrypt t ~fee tx
  | T.StealthOp -> stealth t ~fee tx
  | T.ClaimOp -> claim t ~fee tx
  | T.KeySwitch when env.Epoch_exec.chain_id = "octra-mainnet" && T.enters_wallet tx
      && Option.fold ~none:false ~some:(fun graph -> Rule_graph.table_started graph ~epoch:(Int64.of_int env.epoch_id)) backend.rules ->
    (match backend.rules, verification t tx, key_cap t with
     | Some rules, Ok (Verify_proof (Some expected)), Ok () when t.epoch_id = env.epoch_id && t.registered
         && t.keyed && t.math && t.proof_mode = Rule_graph.Active && t.field_policy <> P.First_field ->
       let open Lwt.Syntax in
       let prepared = Option.bind t.preverify (fun gate -> Preverify_commit.key_for_tx gate tx) in
       let+ paid = Wallet_entry.apply ?prepared ~rules ~epoch:t.epoch_id ~ledger:t.ledger ~expected ~least ~due tx in
       Result.map (fun fee -> mark_key t; fee) paid
     | _, _, Error why -> Lwt.return_error why
     | _ -> Lwt.return_error ("wallet_entry_refused", "wallet entry requires a checked receipt"))
  | T.KeySwitch when env.Epoch_exec.chain_id = "octra-mainnet" && Tx_envelope.wallet_payment backend.Epoch_exec.rules ~epoch:env.epoch_id tx ->
    let result = match backend.Epoch_exec.rules with
      | Some graph when t.epoch_id = env.epoch_id && t.keyed && t.math && t.proof_mode = Rule_graph.Active ->
        Result.bind (key_cap t) (fun () ->
          match verification t tx with
          | Ok (Verify_proof (Some expected)) -> Ok (expected, graph)
          | _ -> Error ("wallet_renewal_refused", "wallet renewal requires a checked receipt"))
      | _ -> Error ("wallet_renewal_refused", "wallet renewal is not assigned") in
    (match result with
    | Error reason -> Lwt.return_error reason
    | Ok (expected, rules) ->
      let open Lwt.Syntax in
      let prepared = Option.bind t.preverify (fun gate -> Preverify_commit.key_for_tx gate tx) in
      let+ paid = Wallet_renewal.apply ?prepared ~ledger:t.ledger ~epoch:t.epoch_id ~expected ~rules ~fee tx in
      Result.map (fun fee -> mark_key t; fee) paid)
  | T.KeySwitch -> key_switch t ~fee tx
  | T.RecryptOp ->
    Lwt.return_error
      ("recrypt_disabled", "recrypt transaction profile is not released")
  | T.PrivateOp ->
    Lwt.return_error
      ("private_disabled", "legacy private operation is disabled")
  | _ -> Epoch_exec.process_standard_tx ~backend ~env tx