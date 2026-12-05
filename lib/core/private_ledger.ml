(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module FB = Crypto.FheBalance
module PR = Pvac_registry
module PM = Pvac_migration
module PT = Crypto.PrivateTransferV4
module SC = Crypto.StealthClaimV5
module SA = Crypto.StealthAddress
module T = Transaction
module VW = Pvac_verify_worker

type kat =
  | Kat_missing
  | Kat_current
  | Kat_mismatch

type failure = {
  tag : string;
  reason : string;
  user_reason : string;
}

exception Worker_retry of string
exception Worker_stopped of string

let worker_retry ?(wait = Lwt_unix.sleep) ?(report = fun _ _ -> ()) apply =
  let delays = [|0.25; 0.5; 1.|] in
  let rec loop step =
    Lwt.catch apply (function
      | (Worker_retry _ | Exec_resource.Unavailable (Host | Memory)) as error ->
        let reason = match error with
          | Worker_retry reason -> reason
          | Exec_resource.Unavailable Memory -> "memory unavailable"
          | _ -> "host unavailable" in
        if step >= Array.length delays then Lwt.fail (Worker_stopped reason)
        else
          let delay = delays.(step) in
          report delay reason;
          let open Lwt.Syntax in
          let* () = wait delay in
          loop (step + 1)
      | Exec_resource.Unavailable resource ->
        Lwt.fail (Worker_stopped (Exec_resource.name resource ^ " unavailable"))
      | error -> Lwt.fail error) in
  loop 0

type failure_action = Reject | Retry

type history_lookup = address:string -> cipher:string -> Pvac_legacy_public_replay.decision

type field_policy =
  | First_field
  | Unique_fields
  | Public_debit_fields

let field_policy_of_mode = function
  | Rule_graph.Prior -> First_field
  | Rule_graph.Active -> Unique_fields

let field_policy_key = function
  | First_field -> "first"
  | Unique_fields -> "unique"
  | Public_debit_fields -> "public_debit"

let fields_at graph ~epoch =
  Result.bind (Rule_graph.public_debit graph ~epoch) (function
    | Rule_graph.Active -> Ok Public_debit_fields
    | Rule_graph.Prior -> Result.map field_policy_of_mode (Rule_graph.private_payload graph ~epoch))

type balance_plan = {
  current_cipher : string;
  next_cipher : string;
}

type key_switch_plan = {
  old_key_hash : string;
  old_pubkey : string option;
  new_key_hash : string;
  new_pubkey : string;
  new_cipher : string option;
  source_cipher : string;
}

type key_switch_source = {
  source_cipher : string;
  source_pubkey : string option;
  source_fields : field_policy;
  source_strict : bool;
  source_math : bool;
  source_keyed : bool;
  source_registered : bool;
  source_mode : Rule_graph.mode;
}

type key_switch_snapshot = {
  snapshot_cipher : string;
  snapshot_pubkey : string option;
}

type key_switch_entry = {
  plan : key_switch_plan;
  source : key_switch_snapshot option;
}

type key_switch_artifact =
  | Verified_key_switch of {
      artifact_tx_hash : string;
      artifact_fields : field_policy;
      artifact_strict : bool;
      artifact_math : bool;
      artifact_keyed : bool;
      artifact_registered : bool;
      artifact_mode : Rule_graph.mode;
      artifact_plan : key_switch_plan;
      artifact_snapshot : key_switch_snapshot;
    }
  | Rejected_key_switch of {
      artifact_tx_hash : string;
      artifact_source : key_switch_source;
      artifact_failure : failure;
    }

type private_op =
  | Private_encrypt
  | Private_decrypt
  | Private_stealth
  | Private_claim

type private_account =
  | Private_account_missing
  | Private_account of string

type private_claim =
  | Private_claim_none
  | Private_claim_invalid
  | Private_claim_missing of int
  | Private_claim_output of int * string

type private_source = {
  source_tx_hash : string;
  source_op : private_op;
  source_account : private_account;
  source_key : [ `Digest of string | `File of string ] option;
  source_claim : private_claim;
  source_policy : Private_result_policy.t;
  source_fields : field_policy;
  source_strict : bool;
  source_math : bool;
  source_keyed : bool;
  source_registered : bool;
  source_verifier : string;
}

let key_switch_cache_cap = 32

let key_switch_cache : (string, key_switch_entry) Hashtbl.t =
  Hashtbl.create key_switch_cache_cap

let key_switch_cache_key ~registered ~keyed ?(math = false) ?(cipher_mode = Rule_graph.Prior)
    field_policy strict ledger tx =
  let open Lwt.Syntax in
  let* root = Ledger.hash ledger in
  Lwt.return
    (T.hash tx
     ^ ":"
     ^ root
     ^ ":"
     ^ field_policy_key field_policy
     ^ ":"
     ^ string_of_bool strict
     ^ (if math then ":math" else "")
     ^ (if registered then ":registered" else "")
     ^ (if keyed then ":proof_key" else "")
     ^ (match cipher_mode with Rule_graph.Prior -> "" | Rule_graph.Active -> ":cipher"))

let remember_key_switch_plan ?source key plan =
  if
    not (Hashtbl.mem key_switch_cache key)
    && Hashtbl.length key_switch_cache >= key_switch_cache_cap
  then
    Hashtbl.reset key_switch_cache;
  Hashtbl.replace key_switch_cache key { plan; source }

type key_switch_apply = {
  old_key_hash : string;
  new_key_hash : string;
  migrated_cipher : bool;
}

type key_switch_rejection = {
  failure : failure;
  consume_nonce : bool;
}

type key_switch_outcome =
  | Key_switch_applied of key_switch_apply
  | Key_switch_rejected of key_switch_rejection

type stealth_plan = {
  stealth_current_cipher : string;
  stealth_next_cipher : string;
  stealth_delta_cipher : string;
  stealth_range_proof_delta : string;
  stealth_range_proof_balance : string;
  stealth_tag : string;
  stealth_eph_pub : string;
  stealth_enc_amount : string;
  stealth_claim_pub : string;
  stealth_amount_commitment : string;
}

type stealth_range = {
  delta_ok : bool;
  balance_ok : bool;
}

type claim_plan = {
  claim_output_id : int;
  claim_cipher : string;
}

type prepared =
  | Prepared_encrypt of balance_plan
  | Prepared_decrypt of balance_plan
  | Prepared_key_switch of key_switch_plan
  | Prepared_stealth of stealth_plan
  | Prepared_claim of claim_plan * balance_plan

type private_rejection = {
  private_error : failure;
  private_preverify_reason : string;
}

type private_artifact =
  | Verified_private of {
      private_source : private_source;
      private_prepared : prepared;
    }
  | Rejected_private of {
      private_source : private_source;
      private_rejection : private_rejection;
    }

let plan_bytes = function
  | Verified_private {private_source = {source_registered = true; _}; _} as plan ->
    let words = Obj.reachable_words (Obj.repr plan) and width = Sys.word_size / 8 in
    if words <= max_int / width then Some (words * width) else None
  | Verified_private _ | Rejected_private _ -> None

type private_binding =
  | Private_prepared of prepared
  | Private_source_changed
  | Private_artifact_invalid of private_rejection

type key_switch_binding =
  | Key_switch_prepared of prepared
  | Key_switch_source_changed
  | Key_switch_artifact_invalid of failure

let keyed_stealth_output_marker = "pvac_key_bound_output_v1"

let stealth_output_is_keyed (so : Ledger_types.stealth_output) =
  String.equal so.Ledger_types.amount_hash keyed_stealth_output_marker

type encrypt_payload = {
  cipher : string;
  amount_commitment : string;
  zero_proof : string;
  blinding : string;
}

type debit_proof = Cipher_range of string option | Public_range of string

type decrypt_payload = {
  cipher : string;
  amount_commitment : string;
  zero_proof : string;
  blinding : string;
  range : debit_proof;
}

type key_switch_migration =
  | Standard
  | Rejected_rebinding
  | Public_history
  | Commitment_history
  | Verified_zero_reset
  | Historical_owner_proof
  | Cipher_proof

type key_switch_payload = {
  new_pubkey_b64 : string;
  aes_kat : string;
  owner_cipher : string option;
  owner_proof : string option;
  old_bound_pubkey_b64 : string option;
  old_bound_cipher : string option;
  source_cipher_hash : string option;
  new_cipher : string option;
  old_zero_proof : string option;
  new_zero_proof : string option;
  amount_commitment : string option;
  amount_blinding : string option;
  new_range_proof : string option;
  migration : key_switch_migration;
}

let key_switch_migration_of_name = function
  | "standard" -> Ok Standard
  | "rejected_rebinding" -> Ok Rejected_rebinding
  | "public_history" -> Ok Public_history
  | "commitment_history" -> Ok Commitment_history
  | "verified_zero_reset" -> Ok Verified_zero_reset
  | "historical_owner_proof" -> Ok Historical_owner_proof
  | "cipher_proof" -> Ok Cipher_proof
  | value -> Error ("unknown key_switch migration_mode = " ^ value)

let json_member field_policy json name =
  match json with
  | `Assoc fields ->
    begin
      match field_policy with
      | First_field -> Ok (List.assoc_opt name fields)
      | Unique_fields | Public_debit_fields ->
        begin
          match
            List.filter_map
              (fun (field_name, value) ->
                if String.equal field_name name then Some value else None)
              fields
          with
          | [] -> Ok None
          | [value] -> Ok (Some value)
          | _ -> Error ("duplicate " ^ name)
        end
    end
  | _ -> Error "encrypted_data must be a JSON object"

let required_string_field field_policy json name =
  match json_member field_policy json name with
  | Ok (Some (`String value)) -> Ok value
  | Ok None
  | Ok (Some `Null) -> Error ("missing " ^ name)
  | Ok (Some _) -> Error (name ^ " must be a string")
  | Error reason -> Error reason

let optional_string_field field_policy json name =
  match json_member field_policy json name with
  | Ok None
  | Ok (Some `Null) -> Ok None
  | Ok (Some (`String value)) -> Ok (Some value)
  | Ok (Some _) -> Error (name ^ " must be a string")
  | Error reason -> Error reason

let optional_bool_field field_policy json name =
  match json_member field_policy json name with
  | Ok None
  | Ok (Some `Null) -> Ok None
  | Ok (Some (`Bool value)) -> Ok (Some value)
  | Ok (Some _) -> Error (name ^ " must be a boolean")
  | Error reason -> Error reason

let compatibility_migration field_policy json =
  let legacy_fields = [
    "legacy_ct_migration", Rejected_rebinding;
    "legacy_public_migration", Public_history;
    "legacy_commitment_migration", Commitment_history;
    "legacy_zero_reset", Verified_zero_reset;
  ] in
  let rec collect requested = function
    | [] -> Ok (List.rev requested)
    | (name, migration) :: rest ->
      begin
        match optional_bool_field field_policy json name with
        | Error reason -> Error reason
        | Ok (Some true) -> collect (migration :: requested) rest
        | Ok (Some false)
        | Ok None -> collect requested rest
      end
  in
  match collect [] legacy_fields with
  | Error reason -> Error reason
  | Ok [] -> Ok Standard
  | Ok [migration] -> Ok migration
  | Ok _ -> Error "key_switch migration modes are mutually exclusive"

let parse_key_switch_migration field_policy json =
  match optional_string_field field_policy json "migration_mode" with
  | Error reason -> Error reason
  | Ok requested ->
    begin
      match requested, compatibility_migration field_policy json with
      | _, Error reason -> Error reason
      | None, Ok migration -> Ok migration
      | Some name, Ok Standard -> key_switch_migration_of_name name
      | Some _, Ok _ ->
        Error "migration_mode cannot be mixed with legacy migration fields"
    end

let error ?user_reason tag reason =
  let user_reason = match user_reason with
    | Some s -> s
    | None -> reason
  in
  Error { tag; reason; user_reason }

let key_switch_worker_retry_tag = "key_switch_worker_retry"

let private_worker_retry_tag = "private_worker_retry"

let key_switch_worker_error prefix worker_failure =
  let tag =
    match worker_failure with
    | VW.Proof_rejected _ -> "key_switch_rejected"
    | VW.Worker_busy
    | VW.Worker_unavailable _
    | VW.Worker_timed_out
    | VW.Worker_memory_exceeded
    | VW.Worker_failed _ -> key_switch_worker_retry_tag
  in
  error tag (prefix ^ VW.verification_failure_message worker_failure)

let key_switch_failure_retryable failure =
  String.equal failure.tag key_switch_worker_retry_tag

let private_failure_retryable failure =
  String.equal failure.tag private_worker_retry_tag

let failure_action failure =
  if
    key_switch_failure_retryable failure
    || private_failure_retryable failure
  then
    Retry
  else
    Reject

let private_reject ?preverify_reason private_error =
  {
    private_error;
    private_preverify_reason =
      Option.value preverify_reason ~default:private_error.reason;
  }

let private_worker_error tag prefix user_prefix worker_failure =
  match worker_failure with
  | VW.Proof_rejected reason ->
    error tag (prefix ^ reason) ~user_reason:(user_prefix ^ reason)
  | VW.Worker_busy
  | VW.Worker_unavailable _
  | VW.Worker_timed_out
  | VW.Worker_memory_exceeded
  | VW.Worker_failed _ ->
    error private_worker_retry_tag
      (prefix ^ VW.verification_failure_message worker_failure)

let digest value =
  Digestif.SHA256.digest_string value
  |> Digestif.SHA256.to_hex

let prepared_hash tag fields =
  String.concat "\000" (tag :: List.map digest fields)
  |> digest

let hash_prepared = function
  | Prepared_encrypt plan ->
    prepared_hash
      "octra:private_transition:encrypt"
      [plan.current_cipher; plan.next_cipher]
  | Prepared_decrypt plan ->
    prepared_hash
      "octra:private_transition:decrypt"
      [plan.current_cipher; plan.next_cipher]
  | Prepared_key_switch plan ->
    prepared_hash
      "octra:private_transition:key_switch"
      [
        plan.old_key_hash;
        plan.new_key_hash;
        plan.new_pubkey;
        Option.value ~default:"" plan.new_cipher;
        plan.source_cipher;
      ]
  | Prepared_stealth plan ->
    prepared_hash
      "octra:private_transition:stealth"
      [
        plan.stealth_current_cipher;
        plan.stealth_next_cipher;
        plan.stealth_delta_cipher;
        plan.stealth_tag;
        plan.stealth_eph_pub;
        plan.stealth_enc_amount;
        plan.stealth_claim_pub;
        plan.stealth_amount_commitment;
      ]
  | Prepared_claim (claim, balance) ->
    prepared_hash
      "octra:private_transition:claim"
      [
        string_of_int claim.claim_output_id;
        claim.claim_cipher;
        balance.current_cipher;
        balance.next_cipher;
      ]

let claim_gate claimer (so : Ledger_types.stealth_output) (claim : SC.t) =
  if so.Ledger_types.claimed <> 0 then
    error "already_claimed"
      (Printf.sprintf "stealth output %d already claimed" claim.SC.output_id)
  else if String.length so.Ledger_types.claim_pub = 0 then
    error "invalid_claim_secret" "claim ownership verification failed: you are not the intended recipient"
  else if String.length claim.SC.claim_secret = 0 then
    error "invalid_claim_secret" "claim ownership verification failed: you are not the intended recipient"
  else if not (SA.verify_claim_secret
    ~claim_secret_hex:claim.SC.claim_secret
    ~claimer_addr:claimer
    ~stored_claim_pub_hex:so.Ledger_types.claim_pub) then
    error "invalid_claim_secret" "claim ownership verification failed: you are not the intended recipient"
  else if String.length so.Ledger_types.amount_commitment = 0 then
    error "no_amount_commitment" "stealth output has no stored amount_commitment (not a V5 output)"
  else if not (stealth_output_is_keyed so) then
    error "legacy_stealth_output"
      "stealth output predates key-bound PVAC send verification; legacy output migration is required"
  else Ok ()

let field = required_string_field

let json_payload op raw =
  match raw with
  | None -> error "malformed_transaction" (op ^ ": missing encrypted_data") ~user_reason:(op ^ ": malformed encrypted_data")
  | Some s ->
    try Ok (Json_tree.read s)
    with _ ->
      error "malformed_transaction"
        (op ^ ": malformed encrypted_data")
        ~user_reason:(op ^ ": malformed encrypted_data")

let safe_json raw =
  match raw with
  | None -> Error "missing"
  | Some s ->
    try Ok (Json_tree.read s)
    with _ -> Error "parse"

let parse_encrypt field_policy raw =
  match json_payload "encrypt" raw with
  | Error e -> Error e
  | Ok json ->
    match field field_policy json "cipher",
      field field_policy json "amount_commitment",
      field field_policy json "zero_proof",
      field field_policy json "blinding" with
    | Ok cipher, Ok amount_commitment, Ok zero_proof, Ok blinding ->
      Ok { cipher; amount_commitment; zero_proof; blinding }
    | Error e, _, _, _
    | _, Error e, _, _
    | _, _, Error e, _
    | _, _, _, Error e ->
      error "malformed_transaction"
        ("encrypt: cannot parse encrypted_data: " ^ e)
        ~user_reason:"encrypt: malformed encrypted_data"

let debit_range fields json =
  let previous () = Result.map (fun proof -> Cipher_range proof) (optional_string_field fields json "range_proof_balance") in
  if fields <> Public_debit_fields then previous () else
  let ( let* ) = Result.bind in
  let* proof = json_member fields json "public_range_proof" in
  match proof with
  | None -> previous ()
  | Some (`String raw) ->
    let* old = json_member fields json "range_proof_balance" in
    if old = None then Ok (Public_range raw) else Error "multiple withdrawal proofs"
  | Some _ -> Error "public range proof must be a string"

let parse_decrypt field_policy raw =
  match json_payload "decrypt" raw with
  | Error e -> Error e
  | Ok json ->
    match field field_policy json "cipher",
      field field_policy json "amount_commitment",
      field field_policy json "zero_proof",
      field field_policy json "blinding" with
    | Ok cipher, Ok amount_commitment, Ok zero_proof, Ok blinding ->
      begin
        match debit_range field_policy json with
        | Ok range -> Ok { cipher; amount_commitment; zero_proof; blinding; range }
        | Error e ->
          error "malformed_transaction"
            ("decrypt: cannot parse encrypted_data: " ^ e)
            ~user_reason:"decrypt: malformed encrypted_data"
      end
    | Error e, _, _, _
    | _, Error e, _, _
    | _, _, Error e, _
    | _, _, _, Error e ->
      error "malformed_transaction"
        ("decrypt: cannot parse encrypted_data: " ^ e)
        ~user_reason:"decrypt: malformed encrypted_data"

let parse_key_switch ~keyed field_policy raw =
  match json_payload "key_switch" raw with
  | Error e ->
    error "key_switch_rejected" e.reason ~user_reason:"encrypted_data must be JSON with new_pubkey and aes_kat"
  | Ok json ->
    let ( let* ) value next = Result.bind value next in
    let decoded =
      let* new_pubkey_b64 = required_string_field field_policy json "new_pubkey" in
      let* aes_kat = required_string_field field_policy json "aes_kat" in
      let owner name =
        if keyed then optional_string_field field_policy json name else Ok None in
      let* owner_cipher = owner "owner_cipher" in
      let* owner_proof = owner "owner_proof" in
      let* migration = parse_key_switch_migration field_policy json in
      let* old_bound_pubkey_b64 =
        optional_string_field field_policy json "old_bound_pubkey"
      in
      let* old_bound_cipher = optional_string_field field_policy json "old_bound_cipher" in
      let* source_cipher_hash = optional_string_field field_policy json "source_cipher_hash" in
      let* new_cipher = optional_string_field field_policy json "new_cipher" in
      let* old_zero_proof = optional_string_field field_policy json "old_zero_proof" in
      let* new_zero_proof = optional_string_field field_policy json "new_zero_proof" in
      let* amount_commitment = optional_string_field field_policy json "amount_commitment" in
      let* amount_blinding = optional_string_field field_policy json "amount_blinding" in
      let* new_range_proof =
        if migration = Cipher_proof then
          optional_string_field field_policy json "new_range_proof"
        else Ok None in
      Ok {
        new_pubkey_b64;
        aes_kat;
        owner_cipher;
        owner_proof;
        old_bound_pubkey_b64;
        old_bound_cipher;
        source_cipher_hash;
        new_cipher;
        old_zero_proof;
        new_zero_proof;
        amount_commitment;
        amount_blinding;
        new_range_proof;
        migration;
      }
    in
    begin
      match decoded with
      | Ok payload -> Ok payload
      | Error reason ->
        error "key_switch_rejected" reason
          ~user_reason:"encrypted_data must be JSON with new_pubkey and aes_kat"
    end

let key_switch_requests_legacy_public_migration
    ~field_policy
    tx =
  match parse_key_switch ~keyed:false field_policy tx.T.encrypted_data with
  | Ok payload -> payload.migration = Public_history
  | Error _ -> false

let key_switch_requests_historical_owner_proof
    ~field_policy
    tx =
  match parse_key_switch ~keyed:false field_policy tx.T.encrypted_data with
  | Ok payload -> payload.migration = Historical_owner_proof
  | Error _ -> false

let key_switch_requests_cipher_proof ~field_policy tx =
  if tx.T.op_type <> T.KeySwitch then false
  else match json_payload "key_switch" tx.T.encrypted_data with
  | Error _ -> false
  | Ok json ->
    let ( let* ) = Result.bind in
    let selected =
      let* _ = required_string_field field_policy json "new_pubkey" in
      let* _ = required_string_field field_policy json "aes_kat" in
      parse_key_switch_migration field_policy json in
    selected = Ok Cipher_proof

let cipher_proof_inactive ~field_policy ~cipher_mode ~strict tx =
  key_switch_requests_cipher_proof ~field_policy tx
  && (cipher_mode <> Rule_graph.Active || not strict)

let key_switch_requests_legacy_audit
    ?(cipher_mode = Rule_graph.Prior)
    ~field_policy
    tx =
  match parse_key_switch ~keyed:false field_policy tx.T.encrypted_data with
  | Ok payload ->
    begin
      match payload.migration with
      | Public_history
      | Rejected_rebinding
      | Commitment_history
      | Historical_owner_proof -> true
      | Verified_zero_reset -> cipher_mode = Rule_graph.Active
      | Standard
      | Cipher_proof -> false
    end
  | Error _ -> false

let version field_policy json =
  match json_member field_policy json "version" with
  | Ok (Some (`Int value)) -> Ok value
  | Ok None
  | Ok (Some `Null) -> Ok 0
  | Ok (Some _) -> Error "version must be an integer"
  | Error reason -> Error reason

let parse_stealth field_policy raw =
  match safe_json raw with
  | Error "missing" -> error "missing_encrypted_data" "encrypted_data required for stealth transfer"
  | Error _ -> error "version_rejected" "only version 5 stealth transfers are accepted"
  | Ok json ->
    begin
      match version field_policy json with
      | Error _ ->
        error "version_rejected" "only version 5 stealth transfers are accepted"
      | Ok value when value <> 5 ->
        error "version_rejected" "only version 5 stealth transfers are accepted"
      | Ok _ ->
        match PT.of_json json with
        | Error e -> error "invalid_stealth_data" ("cannot parse V5 payload: " ^ e)
        | Ok ptd ->
          if String.length ptd.PT.claim_pub <> 64 then
            error "invalid_claim_pub" "claim_pub must be 64 hex characters"
          else
            Ok ptd
    end

let parse_claim field_policy raw =
  match safe_json raw with
  | Error "missing" -> error "missing_encrypted_data" "encrypted_data required for claim"
  | Error _ -> error "version_rejected" "only version 5 (private) claim operations are accepted"
  | Ok json ->
    begin
      match version field_policy json with
      | Error _ ->
        error "version_rejected" "only version 5 (private) claim operations are accepted"
      | Ok value when value <> 5 ->
        error "version_rejected" "only version 5 (private) claim operations are accepted"
      | Ok _ ->
        match SC.of_json json with
        | Error e -> error "invalid_claim_data" ("cannot parse V5 claim payload: " ^ e)
        | Ok claim -> Ok claim
    end

let private_verifier = "pvac_private_preverify"

let output_number raw =
  match safe_json raw with
  | Ok json ->
    (match json_member Unique_fields json "output_id", version Unique_fields json with
    | Ok (Some (`Int id)), Ok 5 when id >= 0 -> Ok (Int64.of_int id)
    | _ -> Error "claim output number is invalid")
  | Error _ -> Error "claim output number is invalid"

let private_op tx =
  match tx.T.op_type with
  | T.EncryptOp -> Some Private_encrypt
  | T.DecryptOp -> Some Private_decrypt
  | T.StealthOp -> Some Private_stealth
  | T.ClaimOp -> Some Private_claim
  | _ -> None

let private_account ledger address =
  match Ledger.find_opt ledger address with
  | None -> Private_account_missing
  | Some account ->
    account.Ledger.encrypted_balance
    |> Option.value ~default:"0"
    |> digest
    |> fun encrypted_hash -> Private_account encrypted_hash

let private_claim_source field_policy ledger tx =
  let open Lwt.Syntax in
  match tx.T.op_type with
  | T.ClaimOp ->
    begin
      match parse_claim field_policy tx.T.encrypted_data with
      | Error _ -> Lwt.return Private_claim_invalid
      | Ok claim ->
        let output_id = claim.SC.output_id in
        let* output = Ledger.get_stealth_output_by_id ledger output_id in
        begin
          match output with
          | None -> Lwt.return (Private_claim_missing output_id)
          | Some value ->
            let output_hash =
              Ledger_types.stealth_output_to_yojson value
              |> Yojson.Safe.to_string
              |> digest
            in
            Lwt.return (Private_claim_output (output_id, output_hash))
        end
    end
  | _ -> Lwt.return Private_claim_none

let private_source ~registered ~keyed ?(math = false) ~field_policy ~strict ~result_policy ledger tx =
  let open Lwt.Syntax in
  match private_op tx with
  | None ->
    Lwt.return
      (error
         "private_artifact_rejected"
         "private artifact operation is not supported")
  | Some source_op ->
    let source_account = private_account ledger tx.T.from in
    let* source_key = Ledger.pvac_plan_key ~registered ledger tx.T.from in
    let* source_claim = private_claim_source field_policy ledger tx in
    Lwt.return_ok {
      source_tx_hash = T.hash tx;
      source_op;
      source_account;
      source_key;
      source_claim;
      source_policy = result_policy;
      source_fields = field_policy;
      source_strict = strict;
      source_math = math;
        source_keyed = keyed;
        source_registered = registered;
      source_verifier = private_verifier;
    }

let private_source_equal left right =
  String.equal left.source_tx_hash right.source_tx_hash
  && left.source_op = right.source_op
  && left.source_account = right.source_account
  && left.source_key = right.source_key
  && left.source_claim = right.source_claim
  && left.source_policy = right.source_policy
  && left.source_fields = right.source_fields
  && Bool.equal left.source_strict right.source_strict
  && Bool.equal left.source_math right.source_math
  && Bool.equal left.source_registered right.source_registered
  && Bool.equal left.source_keyed right.source_keyed
  && String.equal left.source_verifier right.source_verifier

let kat_state ledger addr =
  let expected = PR.expected_kat () in
  match Ledger.get_pvac_kat ledger addr with
  | None -> Kat_missing
  | Some stored when stored = expected -> Kat_current
  | Some _ -> Kat_mismatch

let backfill_kat ledger addr =
  Ledger.set_pvac_kat ledger addr (PR.expected_kat ())

let current_cipher ledger addr tag =
  match Ledger.find_opt ledger addr with
  | None -> error tag "account not found"
  | Some acc -> Ok (Option.value ~default:"0" acc.Ledger.encrypted_balance)

let key_hash_of_pubkey = function
  | Some blob -> PR.key_hash blob
  | None -> "none"

let load_key_switch_snapshot ~registered ledger tx =
  let open Lwt.Syntax in
  match current_cipher ledger tx.T.from "key_switch_rejected" with
  | Error failure -> Lwt.return_error failure
  | Ok snapshot_cipher ->
    let* snapshot_pubkey = Ledger.get_pvac_pubkey ~registered ledger tx.T.from in
    Lwt.return_ok { snapshot_cipher; snapshot_pubkey }

let key_source_equal left right =
  String.equal left.snapshot_cipher right.snapshot_cipher
  && Option.equal String.equal left.snapshot_pubkey right.snapshot_pubkey

let load_pk_blob ~registered ledger addr tag op =
  let open Lwt.Syntax in
  let* pk_opt = Ledger.get_pvac_pubkey ~registered ledger addr in
  match pk_opt with
  | None ->
    Lwt.return
      (error tag
        (op ^ ": no pvac pubkey registered")
        ~user_reason:(op ^ ": bound zero proof failed: no pvac pubkey registered"))
  | Some blob -> Lwt.return (Ok blob)

let load_pk_blob_plain ~registered ledger addr missing_tag missing_reason =
  let open Lwt.Syntax in
  let* pk_opt = Ledger.get_pvac_pubkey ~registered ledger addr in
  match pk_opt with
  | None -> Lwt.return (error missing_tag missing_reason)
  | Some blob -> Lwt.return (Ok blob)

let with_loaded_pk blob bad_tag verify =
  match FB.load_pubkey_result blob with
  | Error e -> error bad_tag e
  | Ok pk -> verify pk

let guard_private_input ~cap cipher tag op =
  match FB.check_private_input ~cap cipher with
  | Error e -> error tag e ~user_reason:(op ^ ": " ^ e)
  | Ok () -> Ok ()

let guard_refresh_source ~cap cipher =
  match FB.check_refresh_source ~cap cipher with
  | Error e -> error "key_switch_rejected" e
  | Ok () -> Ok ()

let encrypt_balance_plan
    ~cap
    ?(worker_priority = Compute_pool.Required)
    result_policy
    blob
    current
    (payload : encrypt_payload) =
  let cipher = payload.cipher in
  Proof_pool.run ~priority:worker_priority
    ~bytes:(Compute_memory.strings [blob; current; cipher]) (fun () ->
    match FB.load_pubkey_result blob with
    | Error e ->
      error "bad_zero_proof"
        ("encrypt: " ^ e)
        ~user_reason:("encrypt: bound zero proof failed: " ^ e)
    | Ok pk ->
      match FB.decode_cipher ~cap cipher with
      | Error e -> error "encrypt_balance_failed" e
      | Ok delta ->
        match
          FB.deposit_with_pubkey
            ~cap
            ~result_policy
            pk
            ~current_cipher:(Some current)
            ~delta_cipher:delta
        with
        | Error e -> error "encrypt_balance_failed" e
        | Ok next_cipher -> Ok { current_cipher = current; next_cipher })

let verify_encrypt ~keyed ?(math = false)
    ~strict
    worker_priority
    result_policy
    blob
    current
    amount
    (payload : encrypt_payload) =
  let open Lwt.Syntax in
  match guard_private_input ~cap:strict current "encrypt_balance_failed" "encrypt" with
  | Error e -> Lwt.return (Error e)
  | Ok () ->
    let* verified =
      VW.verify_encrypt_classified_with_priority ~keyed ~math
        worker_priority
        ~strict
        ~pubkey:blob
        ~cipher:payload.cipher
        ~amount
        ~proof:payload.zero_proof
        ~commitment:payload.amount_commitment
        ~blinding:payload.blinding
    in
    begin
      match verified with
      | Error worker_failure ->
        Lwt.return
          (private_worker_error
             "bad_zero_proof"
             "encrypt: "
             "encrypt: bound zero proof failed: "
             worker_failure)
      | Ok () ->
        encrypt_balance_plan
          ~cap:strict
          ~worker_priority
          result_policy
          blob
          current
          payload
    end

let prepare_encrypt_plan ~registered
    ~field_policy
    ?(cap = true)
    ?(result_policy = Private_result_policy.Recoverable)
    ledger
    tx =
  let open Lwt.Syntax in
  match parse_encrypt field_policy tx.T.encrypted_data with
  | Error e -> Lwt.return (Error e)
  | Ok payload ->
    let* blob_result = load_pk_blob ~registered ledger tx.T.from "bad_zero_proof" "encrypt" in
    match blob_result with
    | Error e -> Lwt.return (Error e)
    | Ok blob ->
      match current_cipher ledger tx.T.from "encrypt_balance_failed" with
      | Error e -> Lwt.return (Error e)
      | Ok current ->
        match guard_private_input ~cap current "encrypt_balance_failed" "encrypt" with
        | Error e -> Lwt.return (Error e)
        | Ok () -> encrypt_balance_plan ~cap result_policy blob current payload

let encrypt_plan ~registered ~keyed ?(math = false)
    ~field_policy
    ~strict
    ?(worker_priority = Compute_pool.Required)
    ?(result_policy = Private_result_policy.Recoverable)
    ledger
    tx =
  let open Lwt.Syntax in
  match parse_encrypt field_policy tx.T.encrypted_data with
  | Error e -> Lwt.return (Error e)
  | Ok payload ->
    let* blob_result = load_pk_blob ~registered ledger tx.T.from "bad_zero_proof" "encrypt" in
    match blob_result with
    | Error e -> Lwt.return (Error e)
    | Ok blob ->
      match current_cipher ledger tx.T.from "encrypt_balance_failed" with
      | Error e -> Lwt.return (Error e)
      | Ok current ->
        verify_encrypt ~keyed ~math
          ~strict
          worker_priority
          result_policy
          blob
          current
          tx.T.amount
          payload

let max_decrypt_amount = Z.of_string "1000000000000"

let decrypt_balance_plan
    ~cap
    ?(worker_priority = Compute_pool.Required)
    result_policy
    blob
    current
    amount
    (payload : decrypt_payload) =
  let cipher = payload.cipher in
  Proof_pool.run ~priority:worker_priority
    ~bytes:(Compute_memory.strings [blob; current; cipher]) (fun () ->
    match FB.load_pubkey_result blob with
    | Error e ->
      error "bad_zero_proof"
        ("decrypt: " ^ e)
        ~user_reason:("decrypt: bound zero proof failed: " ^ e)
    | Ok pk ->
      let save = function
        | Error e -> error "decrypt_cipher_failed" ("encrypted balance subtract failed: " ^ e)
        | Ok next_cipher -> Ok { current_cipher = current; next_cipher } in
      match payload.range with
      | Public_range _ ->
        save (Result.bind (FB.decode_cipher ~strict:true ~cap current) (fun opening ->
          FB.encode_private_result result_policy (Pvac_ffi.ct_sub_const ~math:true pk opening (Z.to_int64 amount))))
      | Cipher_range _ ->
        match FB.decode_cipher ~cap cipher with
        | Error e -> error "decrypt_cipher_failed" ("cannot decode delta cipher: " ^ e)
        | Ok delta -> save (FB.withdraw_with_pubkey ~cap ~result_policy pk ~current_cipher:(Some current) ~delta_cipher:delta))

let verify_decrypt ~keyed ?(math = false)
    ~strict
    worker_priority
    result_policy
    blob
    current
    amount
    (payload : decrypt_payload) =
  let open Lwt.Syntax in
  match guard_private_input ~cap:strict current "decrypt_cipher_failed" "decrypt" with
  | Error e -> Lwt.return (Error e)
  | Ok () ->
    begin
      match payload.range with
      | Cipher_range None ->
        Lwt.return
          (error "bad_range_proof_balance"
            "decrypt: range_proof_balance required: proves remaining encrypted balance >= 0"
            ~user_reason:"decrypt: range_proof_balance required: proves remaining encrypted balance >= 0")
      | Cipher_range (Some range_proof) | Public_range range_proof ->
        let* verified =
          VW.verify_encrypt_classified_with_priority ~keyed ~math
            worker_priority
            ~strict
            ~pubkey:blob
            ~cipher:payload.cipher
            ~amount
            ~proof:payload.zero_proof
            ~commitment:payload.amount_commitment
            ~blinding:payload.blinding
        in
        begin
          match verified with
          | Error worker_failure ->
            Lwt.return
              (private_worker_error
                 "bad_zero_proof"
                 "decrypt: "
                 "decrypt: bound zero proof failed: "
                 worker_failure)
          | Ok () ->
            let* plan =
              decrypt_balance_plan
                ~cap:strict
                ~worker_priority
                result_policy
                blob
                current
                amount
                payload
            in
            begin
              match plan with
              | Error _ as e -> Lwt.return e
              | Ok plan ->
                let* range =
                  VW.verify_range_classified_with_priority ~keyed ~math
                    worker_priority
                    ~strict
                    ~pubkey:blob
                    ~cipher:plan.next_cipher
                    ~proof:range_proof
                in
                begin
                  match range with
                  | Ok () -> Lwt.return (Ok plan)
                  | Error (VW.Proof_rejected _) ->
                    Lwt.return
                      (error "bad_range_proof_balance"
                         "decrypt: range_proof_balance verification failed: remaining balance may be negative"
                         ~user_reason:"decrypt: range_proof_balance verification failed: remaining balance may be negative")
                  | Error worker_failure ->
                    Lwt.return
                      (private_worker_error
                         "bad_range_proof_balance"
                         "decrypt range: "
                         "decrypt range: "
                         worker_failure)
                end
            end
        end
    end

let prepare_decrypt_plan ~registered
    ~field_policy
    ?(cap = true)
    ?(result_policy = Private_result_policy.Recoverable)
    ledger
    tx =
  let open Lwt.Syntax in
  if Z.gt tx.T.amount max_decrypt_amount then
    Lwt.return
      (error "amount_too_large" "decrypt amount exceeds 1000000 OCT limit")
  else if Z.leq tx.T.amount Z.zero then
    Lwt.return
      (error "invalid_amount" "decrypt amount must be positive")
  else
    match parse_decrypt field_policy tx.T.encrypted_data with
    | Error e -> Lwt.return (Error e)
    | Ok { range = Public_range _; _ } ->
      Lwt.return (error "bad_range_proof_balance" "public withdrawal requires verified proofs")
    | Ok payload ->
      let* blob_result = load_pk_blob ~registered ledger tx.T.from "bad_zero_proof" "decrypt" in
      match blob_result with
      | Error e -> Lwt.return (Error e)
      | Ok blob ->
        match current_cipher ledger tx.T.from "decrypt_cipher_failed" with
        | Error e -> Lwt.return (Error e)
        | Ok current ->
          match guard_private_input ~cap current "decrypt_cipher_failed" "decrypt" with
          | Error e -> Lwt.return (Error e)
          | Ok () -> decrypt_balance_plan ~cap result_policy blob current tx.T.amount payload

let decrypt_plan ~registered ~keyed ?(math = false)
    ~field_policy
    ~strict
    ?(worker_priority = Compute_pool.Required)
    ?(result_policy = Private_result_policy.Recoverable)
    ledger
    tx =
  let open Lwt.Syntax in
  if Z.gt tx.T.amount max_decrypt_amount then
    Lwt.return
      (error "amount_too_large" "decrypt amount exceeds 1000000 OCT limit")
  else if Z.leq tx.T.amount Z.zero then
    Lwt.return
      (error "invalid_amount" "decrypt amount must be positive")
  else
    match parse_decrypt field_policy tx.T.encrypted_data with
    | Error e -> Lwt.return (Error e)
    | Ok payload ->
      let* blob_result = load_pk_blob ~registered ledger tx.T.from "bad_zero_proof" "decrypt" in
      match blob_result with
      | Error e -> Lwt.return (Error e)
      | Ok blob ->
        match current_cipher ledger tx.T.from "decrypt_cipher_failed" with
        | Error e -> Lwt.return (Error e)
        | Ok current ->
          verify_decrypt ~keyed ~math
            ~strict
            worker_priority
            result_policy
            blob
            current
            tx.T.amount
            payload

let current_plan ledger addr tag plan =
  match current_cipher ledger addr tag with
  | Error e -> Error e
  | Ok current when String.equal current plan.current_cipher -> Ok ()
  | Ok _ -> error tag "encrypted balance changed during proof verification"

let apply_encrypt_plan ~fee ledger tx plan =
  match current_plan ledger tx.T.from "encrypt_balance_failed" plan with
    | Error e -> Lwt.return (Error e)
    | Ok () ->
      match Ledger.debit ledger tx.T.from (Z.add tx.T.amount fee) tx.T.nonce with
      | Error err -> Lwt.return (error "insufficient_balance" err)
      | Ok () ->
        (match Ledger.update_enc_balance ledger tx.T.from plan.next_cipher with
        | Ok () -> Lwt.return (Ok plan)
        | Error e -> failwith (Printf.sprintf "encrypt update_enc_balance: %s" e))

let apply_encrypt ~registered ~keyed ?(math = false)
    ~field_policy
    ~strict
    ?(result_policy = Private_result_policy.Recoverable)
    ledger
    tx =
  let open Lwt.Syntax in
  let* plan = encrypt_plan ~registered ~keyed ~math ~field_policy ~strict ~result_policy ledger tx in
  match plan with
  | Error e -> Lwt.return (Error e)
  | Ok plan -> apply_encrypt_plan ~fee:tx.T.ou ledger tx plan

let apply_decrypt_plan ~fee ledger tx plan =
  match current_plan ledger tx.T.from "decrypt_cipher_failed" plan with
    | Error e -> Lwt.return (Error e)
    | Ok () ->
      match Ledger.debit ledger tx.T.from fee tx.T.nonce with
      | Error err -> Lwt.return (error "insufficient_balance" err)
      | Ok () ->
        match Ledger.credit ledger tx.T.from tx.T.amount with
        | Error err -> Lwt.return (error "supply_violation" err)
        | Ok () ->
          (match Ledger.update_enc_balance ledger tx.T.from plan.next_cipher with
          | Ok () -> Lwt.return (Ok plan)
          | Error e -> failwith (Printf.sprintf "decrypt update_enc_balance: %s" e))

let apply_decrypt ~registered ~keyed ?(math = false)
    ~field_policy
    ~strict
    ?(result_policy = Private_result_policy.Recoverable)
    ledger
    tx =
  let open Lwt.Syntax in
  let* plan = decrypt_plan ~registered ~keyed ~math ~field_policy ~strict ~result_policy ledger tx in
  match plan with
  | Error e -> Lwt.return (Error e)
  | Ok plan -> apply_decrypt_plan ~fee:tx.T.ou ledger tx plan

let legacy_public_replay_amount = function
  | Some replay when replay.Pvac_legacy_public_replay.can_public_migrate ->
    (match replay.public_net with
    | Some amount when Z.sign amount > 0 -> Ok amount
    | Some _ -> Error "legacy public replay produced an empty balance"
    | None -> Error "legacy public replay did not produce a public balance")
  | Some replay -> Error replay.reason
  | None -> Error "legacy public migration requires node public-history replay"

let legacy_audit_commitment = function
  | Some replay ->
    (match replay.Pvac_legacy_public_replay.audit_class, replay.commitment_net with
    | Pvac_legacy_public_replay.Poisoned, _ -> Error replay.reason
    | _, Some commitment -> Ok commitment
    | _, None -> Error "legacy commitment migration requires reconstructable commitment history")
  | None -> Error "legacy commitment migration requires node history audit"

let verify_legacy_public_migration ~keyed ?(math = false) ~worker_priority ~strict new_pubkey amount payload =
  match payload.new_cipher, payload.new_zero_proof, payload.amount_commitment, payload.amount_blinding with
  | Some new_cipher, Some new_zero_proof, Some amount_commitment, Some amount_blinding ->
    begin
      match PM.classify_cipher ~cap:strict new_cipher with
    | PM.Proven_cipher ->
      VW.verify_encrypt_classified_with_priority ~keyed ~math worker_priority
        ~strict
        ~pubkey:new_pubkey
        ~cipher:new_cipher
        ~amount
        ~proof:new_zero_proof
        ~commitment:amount_commitment
        ~blinding:amount_blinding
    | _ ->
      Lwt.return_error (VW.Proof_rejected "new encrypted balance must be v3 key-bound")
    end
  | _ ->
    Lwt.return_error (VW.Proof_rejected
      "legacy public migration requires new_cipher, new_zero_proof, amount_commitment and amount_blinding")

let verify_legacy_commitment_migration ~keyed ?(math = false) ~worker_priority ~strict new_pubkey commitment payload =
  match payload.new_cipher, payload.new_zero_proof with
  | Some new_cipher, Some new_zero_proof ->
    if not (FB.cipher_is_wrapped_scalar ~cap:strict new_cipher) then
      Lwt.return_error (VW.Proof_rejected
        "legacy commitment migration requires a wrapped scalar new cipher")
    else
      begin
        match PM.classify_cipher ~cap:strict new_cipher with
      | PM.Proven_cipher ->
        VW.verify_claim_classified_with_priority ~keyed ~math worker_priority
          ~strict
          ~pubkey:new_pubkey
          ~cipher:new_cipher
          ~proof:new_zero_proof
          ~commitment
      | _ ->
        Lwt.return_error (VW.Proof_rejected
          "legacy commitment migration requires a v3 key-bound new cipher")
      end
  | _ ->
    Lwt.return_error (VW.Proof_rejected
      "legacy commitment migration requires new_cipher and new_zero_proof")

let verify_legacy_zero_reset ~keyed ?(math = false) ~worker_priority ~strict new_pubkey payload =
  match payload.old_bound_pubkey_b64, payload.old_bound_cipher, payload.old_zero_proof with
  | Some _, _, _
  | _, Some _, _
  | _, _, Some _ ->
    Lwt.return_error (VW.Proof_rejected
      "legacy zero reset must not include old ciphertext binding fields")
  | None, None, None ->
    match payload.new_cipher, payload.new_zero_proof, payload.amount_commitment, payload.amount_blinding with
    | Some new_cipher, Some new_zero_proof, Some amount_commitment, Some amount_blinding ->
      begin
        match PM.classify_cipher ~cap:strict new_cipher with
      | PM.Proven_cipher ->
        VW.verify_encrypt_classified_with_priority ~keyed ~math worker_priority
          ~strict
          ~pubkey:new_pubkey
          ~cipher:new_cipher
          ~amount:Z.zero
          ~proof:new_zero_proof
          ~commitment:amount_commitment
          ~blinding:amount_blinding
      | _ ->
        Lwt.return_error (VW.Proof_rejected
          "legacy zero reset requires a v3 key-bound new cipher")
      end
    | _ ->
      Lwt.return_error (VW.Proof_rejected
        "legacy zero reset requires new_cipher, new_zero_proof, amount_commitment and amount_blinding")

let key_switch_value ~old_pubkey ~new_key_hash ~new_pubkey ~new_cipher
    ~source_cipher =
  let old_key_hash = key_hash_of_pubkey old_pubkey in
  Ok { old_key_hash; old_pubkey; new_key_hash; new_pubkey; new_cipher; source_cipher }

let verify_new_key new_pubkey label verify =
  let open Lwt.Syntax in
  let* result = verify new_pubkey in
  match result with
  | Error e ->
    Lwt.return (key_switch_worker_error label e)
  | Ok () ->
    Lwt.return_ok ()

let owner_fields payload =
  match payload.owner_cipher, payload.owner_proof with
  | Some cipher, Some proof -> Ok (cipher, proof)
  | _ -> error "key_switch_rejected" "key ownership proof is required"

let verify_key_owner ~keyed ~math ~worker_priority ~address ~pubkey payload =
  let open Lwt.Syntax in
  if not keyed then Lwt.return_ok ()
  else
    match owner_fields payload with
    | Error failure -> Lwt.return_error failure
    | Ok (cipher, proof) ->
      let blind = PR.owner_blinding address in
      let commitment = Pvac_ffi.pedersen_commit_amount 0L blind in
      let* checked =
        VW.verify_encrypt_classified_with_priority ~keyed ~math
          worker_priority ~strict:true ~pubkey ~cipher ~amount:Z.zero
          ~proof ~commitment:(Base64.encode_exn (Bytes.to_string commitment))
          ~blinding:(Base64.encode_exn (Bytes.to_string blind))
      in
      match checked with
      | Ok () -> Lwt.return_ok ()
      | Error failure ->
        Lwt.return (key_switch_worker_error "key ownership proof failed: " failure)

let prepared_legacy_zero_reset ~cap payload =
  match
    payload.old_bound_pubkey_b64,
    payload.old_bound_cipher,
    payload.old_zero_proof
  with
  | Some _, _, _
  | _, Some _, _
  | _, _, Some _ ->
    error
      "key_switch_rejected"
      "legacy zero reset must not include old ciphertext binding fields"
  | None, None, None ->
    match
      payload.new_cipher,
      payload.new_zero_proof,
      payload.amount_commitment,
      payload.amount_blinding
    with
    | Some new_cipher, Some _, Some _, Some _ ->
      begin
        match PM.classify_cipher ~cap new_cipher with
        | PM.Proven_cipher -> Ok new_cipher
        | _ ->
          error
            "key_switch_rejected"
            "legacy zero reset requires a v3 key-bound new cipher"
      end
    | _ ->
      error
        "key_switch_rejected"
        "legacy zero reset requires new_cipher, new_zero_proof, amount_commitment and amount_blinding"

let prepared_legacy_commitment ~cap payload =
  match payload.new_cipher, payload.new_zero_proof with
  | Some new_cipher, Some _ when FB.cipher_is_wrapped_scalar ~cap new_cipher ->
    begin
      match PM.classify_cipher ~cap new_cipher with
      | PM.Proven_cipher -> Ok new_cipher
      | _ ->
        error
          "key_switch_rejected"
          "legacy commitment migration requires a v3 key-bound new cipher"
    end
  | Some _, Some _ ->
    error
      "key_switch_rejected"
      "legacy commitment migration requires a wrapped scalar new cipher"
  | _ ->
    error
      "key_switch_rejected"
      "legacy commitment migration requires new_cipher and new_zero_proof"

let prepared_legacy_public ~cap payload =
  match
    payload.new_cipher,
    payload.new_zero_proof,
    payload.amount_commitment,
    payload.amount_blinding
  with
  | Some new_cipher, Some _, Some _, Some _ ->
    begin
      match PM.classify_cipher ~cap new_cipher with
      | PM.Proven_cipher -> Ok new_cipher
      | _ ->
        error
          "key_switch_rejected"
          "new encrypted balance must be v3 key-bound"
    end
  | _ ->
    error
      "key_switch_rejected"
      "legacy public migration requires new_cipher, new_zero_proof, amount_commitment and amount_blinding"

let prepared_bound_migration ~cap old_pk current_cipher payload =
  match payload.source_cipher_hash with
  | None ->
    error
      "key_switch_rejected"
      "encrypted balance migration requires source_cipher_hash"
  | Some source when not (String.equal source (digest current_cipher)) ->
    error
      "key_switch_rejected"
      "encrypted balance changed before key switch verification"
  | Some _ ->
    begin
      match guard_refresh_source ~cap current_cipher with
      | Error _ as result -> result
      | Ok () ->
        match
          old_pk,
          payload.new_cipher,
          payload.old_zero_proof,
          payload.new_zero_proof,
          payload.amount_commitment
        with
        | Some _, Some new_cipher, Some _, Some _, Some _
            when FB.cipher_is_wrapped_scalar ~cap new_cipher ->
          Ok new_cipher
        | Some _, Some _, Some _, Some _, Some _ ->
          error
            "key_switch_rejected"
            "new encrypted balance must be a wrapped scalar"
        | _ ->
          error
            "key_switch_rejected"
            "encrypted balance migration requires new_cipher, old_zero_proof, new_zero_proof and amount_commitment"
    end

let prepared_historical_owner ~cap current_cipher payload =
  match
    payload.old_bound_pubkey_b64,
    payload.old_bound_cipher,
    payload.old_zero_proof
  with
  | Some _, _, _
  | _, Some _, _
  | _, _, Some _ ->
    error
      "key_switch_rejected"
      "historical owner migration reads its authorization from finalized history"
  | None, None, None ->
    begin
      match payload.amount_blinding with
      | Some _ ->
        error
          "key_switch_rejected"
          "historical owner migration must not disclose amount blinding"
      | None ->
        match payload.source_cipher_hash with
        | None ->
          error
            "key_switch_rejected"
            "historical owner migration requires source_cipher_hash"
        | Some source when not (String.equal source (digest current_cipher)) ->
          error
            "key_switch_rejected"
            "encrypted balance changed before historical owner verification"
        | Some _ ->
          begin
            match guard_refresh_source ~cap current_cipher with
            | Error _ as result -> result
            | Ok () ->
              match
                payload.new_cipher,
                payload.new_zero_proof,
                payload.amount_commitment
              with
              | Some new_cipher, Some new_proof,
                Some commitment when FB.cipher_is_wrapped_scalar ~cap new_cipher ->
                Ok (new_cipher, new_proof, commitment)
              | Some _, Some _, Some _ ->
                error
                  "key_switch_rejected"
                  "historical owner migration requires a wrapped scalar new cipher"
              | _ ->
                error
                  "key_switch_rejected"
                  "historical owner migration requires new cipher, new proof and history-bound amount commitment"
          end
    end

let verify_historical_owner ~keyed ?(math = false)
    ~strict
    ~worker_priority
    ~legacy_public_replay
    ~current_cipher
    ~new_pubkey
    payload =
  let open Lwt.Syntax in
  match prepared_historical_owner ~cap:strict current_cipher payload with
  | Error failure -> Lwt.return (Error failure)
  | Ok (new_cipher, new_proof, commitment) ->
    begin
      match legacy_audit_commitment legacy_public_replay with
      | Error reason -> Lwt.return (error "key_switch_rejected" reason)
      | Ok trusted_commitment when not (String.equal commitment trusted_commitment) ->
        Lwt.return
          (error
             "key_switch_rejected"
             "historical owner commitment differs from finalized history")
      | Ok _ ->
        let* new_checked =
          VW.verify_claim_classified_with_priority ~keyed ~math
            worker_priority
            ~strict
            ~pubkey:new_pubkey
            ~cipher:new_cipher
            ~proof:new_proof
            ~commitment
        in
        match new_checked with
        | Error worker_failure ->
          Lwt.return
            (key_switch_worker_error
               "new encrypted balance proof failed: "
               worker_failure)
        | Ok () -> Lwt.return_ok new_cipher
    end

let cipher_proof_id =
  "ledger_source:historical_strict:current_range64:shared_commitment:source_sha256:record_recovery:zero_record"

let prepared_cipher_proof ~cap current_cipher payload =
  if Option.is_some payload.old_bound_pubkey_b64
     || Option.is_some payload.old_bound_cipher
     || Option.is_some payload.amount_blinding
     || Option.is_some payload.new_zero_proof then
    error "key_switch_rejected" "cipher migration has unexpected proof fields"
  else
    match payload.source_cipher_hash with
    | None -> error "key_switch_rejected" "cipher migration requires source_cipher_hash"
    | Some hash when hash <> Digestif.SHA256.(digest_string current_cipher |> to_hex) ->
      error "key_switch_rejected" "encrypted balance changed before cipher migration"
    | Some _ ->
      match guard_refresh_source ~cap current_cipher with
      | Error failure -> Error failure
      | Ok () ->
        match payload.new_cipher, payload.old_zero_proof,
              payload.new_range_proof, payload.amount_commitment with
        | Some cipher, Some old_proof, Some new_proof, Some commitment
          when FB.cipher_is_wrapped_scalar ~cap cipher ->
          Ok (cipher, old_proof, new_proof, commitment)
        | _ -> error "key_switch_rejected"
          "cipher migration requires scalar new_cipher, old_zero_proof, new_range_proof and amount_commitment"

let verify_cipher_proof ~keyed ~math ~worker_priority ~current_cipher ~old_key ~new_key payload =
  let open Lwt.Syntax in
  match prepared_cipher_proof ~cap:true current_cipher payload with
  | Error failure -> Lwt.return_error failure
  | Ok (cipher, old_proof, new_proof, commitment) ->
    let* old_checked =
      VW.verify_historical_migration_claim_classified_with_priority ~keyed ~math
        worker_priority ~strict:true ~pubkey:old_key ~cipher:current_cipher
        ~proof:old_proof ~commitment in
    match old_checked with
    | Error failure -> Lwt.return (key_switch_worker_error
        "old encrypted balance proof failed: " failure)
    | Ok () ->
      let* new_checked = VW.classified_result ~keyed ~math ~priority:worker_priority
        (Pvac_verify_protocol.Range_keyed {
          pubkey = new_key; cipher; proof = new_proof; commitment; strict = true;
        }) in
      match new_checked with
      | Error failure -> Lwt.return (key_switch_worker_error
          "new encrypted balance range proof failed: " failure)
      | Ok () -> Lwt.return_ok cipher

let record_matches mode decision =
  match mode, decision with
  | Public_history, Some _ -> Result.is_ok (legacy_public_replay_amount decision)
  | Commitment_history, Some _ -> Result.is_ok (legacy_audit_commitment decision)
  | Verified_zero_reset, Some row -> row.can_public_migrate && row.public_net = Some Z.zero
  | _ -> false

let verify_key_switch_plan ~registered ~keyed ?(math = false) ?(cipher_mode = Rule_graph.Prior)
    ~field_policy
    ~strict
    ?history
    ?snapshot
    ?(worker_priority = Compute_pool.Required)
    ledger
    tx =
  let open Lwt.Syntax in
  match parse_key_switch ~keyed field_policy tx.T.encrypted_data with
  | Error e -> Lwt.return (Error e)
  | Ok payload ->
    if payload.aes_kat <> PR.expected_kat () then
      Lwt.return
        (error "key_switch_rejected" "AES KAT mismatch - incompatible key")
    else begin
      let encoded_key = payload.new_pubkey_b64 in
      let* new_pubkey_result =
        Proof_pool.run ~priority:worker_priority ~bytes:(String.length encoded_key) (fun () ->
          match PR.decode_b64 encoded_key with
          | Error e -> Error e
          | Ok raw -> PR.key_blob ~keyed raw)
      in
      match new_pubkey_result with
      | Error e -> Lwt.return (error "key_switch_rejected" e)
      | Ok new_pubkey ->
          let* owner = verify_key_owner ~keyed ~math ~worker_priority
            ~address:tx.T.from ~pubkey:new_pubkey payload in
          match owner with
          | Error failure -> Lwt.return_error failure
          | Ok () ->
          let* old_pk =
            match snapshot with
            | Some value -> Lwt.return value.snapshot_pubkey
            | None -> Ledger.get_pvac_pubkey ~registered ledger tx.T.from
          in
          let new_key_hash = PR.key_hash new_pubkey in
          let current =
            match snapshot with
            | Some value -> Ok value.snapshot_cipher
            | None -> current_cipher ledger tx.T.from "key_switch_rejected"
          in
          match current with
          | Error e -> Lwt.return (Error e)
          | Ok current_cipher ->
            let source = {
              snapshot_cipher = current_cipher;
              snapshot_pubkey = old_pk;
            } in
            let legacy_public_replay = Option.map (fun lookup ->
              lookup ~address:tx.T.from ~cipher:source.snapshot_cipher) history in
            let* result =
            let* migration_status =
              Proof_pool.run
                ~priority:worker_priority
                ~bytes:(Compute_memory.strings [current_cipher; Option.value old_pk ~default:""])
                (fun () ->
                  PM.status_of_state
                    ~cap:strict
                    ~cipher:current_cipher
                    ~pubkey:old_pk)
            in
            let history = PM.history_route ~active:(cipher_mode = Rule_graph.Active)
              migration_status in
            if payload.migration = Cipher_proof then
              begin
                match migration_status.cipher_class, migration_status.key_class, old_pk with
                | PM.Proven_cipher, PM.Historical, Some old_key ->
                  let* checked = verify_cipher_proof ~keyed ~math ~worker_priority
                    ~current_cipher ~old_key ~new_key:new_pubkey payload in
                  Lwt.return (Result.bind checked (fun new_cipher ->
                    key_switch_value ~old_pubkey:old_pk ~new_key_hash ~new_pubkey
                      ~new_cipher:(Some new_cipher) ~source_cipher:current_cipher))
                | _ -> Lwt.return (error "key_switch_rejected"
                    "cipher migration requires a proven balance and historical registered key")
              end
            else if payload.migration = Verified_zero_reset
              && cipher_mode = Rule_graph.Active
              && (match legacy_public_replay with
                | Some replay -> not (replay.Pvac_legacy_public_replay.can_public_migrate
                    && replay.public_net = Some Z.zero)
                | None -> true)
            then
              Lwt.return (error "key_switch_rejected"
                "zero reset requires verified zero public history")
            else if payload.migration = Verified_zero_reset
              && not history
            then
              Lwt.return (error "key_switch_rejected" "legacy zero reset requires a legacy hfhe balance")
            else if PM.can_key_switch migration_status then
              Lwt.return
                (key_switch_value ~old_pubkey:old_pk ~new_key_hash ~new_pubkey
                  ~new_cipher:None ~source_cipher:current_cipher)
            else if history then
              if payload.migration = Verified_zero_reset then
                  let* checked =
                    verify_new_key new_pubkey "legacy zero reset failed: "
                    (fun pubkey -> verify_legacy_zero_reset ~keyed ~math ~worker_priority ~strict pubkey payload)
                in
                (match checked, payload.new_cipher with
                | Error e, _ -> Lwt.return (Error e)
                | Ok (), Some new_cipher ->
                  Lwt.return
                    (key_switch_value ~old_pubkey:old_pk ~new_key_hash ~new_pubkey
                      ~new_cipher:(Some new_cipher) ~source_cipher:current_cipher)
                | Ok (), None ->
                  Lwt.return (error "key_switch_rejected" "legacy zero reset lost new cipher"))
              else if payload.migration = Historical_owner_proof then
                if
                  migration_status.cipher_class <> PM.Proven_cipher
                  || migration_status.key_class <> PM.Historical
                then
                  Lwt.return
                    (error
                       "key_switch_rejected"
                       "historical owner proof requires a key-bound balance and historical registered key")
                else
                  let* checked =
                    verify_historical_owner ~keyed ~math
                      ~strict
                      ~worker_priority
                      ~legacy_public_replay
                      ~current_cipher
                      ~new_pubkey
                      payload
                  in
                  begin
                    match checked with
                    | Error failure -> Lwt.return (Error failure)
                    | Ok new_cipher ->
                      Lwt.return
                        (key_switch_value
                           ~old_pubkey:old_pk
                           ~new_key_hash
                           ~new_pubkey
                           ~new_cipher:(Some new_cipher)
                           ~source_cipher:current_cipher)
                  end
              else if payload.migration = Commitment_history then
                (match legacy_audit_commitment legacy_public_replay with
                | Error e -> Lwt.return (error "key_switch_rejected" e)
                | Ok commitment ->
                  let* checked =
                    verify_new_key new_pubkey "legacy commitment migration failed: "
                      (fun pubkey ->
                        verify_legacy_commitment_migration ~keyed ~math ~worker_priority
                          ~strict
                          pubkey
                          commitment
                          payload)
                  in
                  (match checked, payload.new_cipher with
                  | Error e, _ -> Lwt.return (Error e)
                  | Ok (), Some new_cipher ->
                    Lwt.return
                      (key_switch_value ~old_pubkey:old_pk ~new_key_hash ~new_pubkey
                        ~new_cipher:(Some new_cipher) ~source_cipher:current_cipher)
                  | Ok (), None ->
                    Lwt.return (error "key_switch_rejected" "legacy commitment migration lost new cipher")))
              else if payload.migration = Rejected_rebinding then
                Lwt.return
                  (error "key_switch_rejected"
                    "legacy ciphertext rebinding is not statement preserving; use public or commitment history migration")
              else if payload.migration = Public_history then
                match legacy_public_replay_amount legacy_public_replay with
                | Error e -> Lwt.return (error "key_switch_rejected" e)
                | Ok amount ->
                  let* checked =
                    verify_new_key new_pubkey "legacy public migration failed: "
                      (fun pubkey ->
                        verify_legacy_public_migration ~keyed ~math ~worker_priority
                          ~strict
                          pubkey
                          amount
                          payload)
                  in
                  (match checked, payload.new_cipher with
                  | Error e, _ -> Lwt.return (Error e)
                  | Ok (), Some new_cipher ->
                    Lwt.return
                      (key_switch_value ~old_pubkey:old_pk ~new_key_hash ~new_pubkey
                        ~new_cipher:(Some new_cipher) ~source_cipher:current_cipher)
                  | Ok (), None ->
                    Lwt.return (error "key_switch_rejected" "legacy public migration lost new cipher"))
              else
                Lwt.return
                  (error
                    "key_switch_rejected"
                    migration_status.reason)
            else if not (PM.can_keyed_migrate migration_status) then
              Lwt.return (error "key_switch_rejected" migration_status.reason)
            else
              (match payload.source_cipher_hash with
              | None ->
                Lwt.return
                  (error "key_switch_rejected"
                    "encrypted balance migration requires source_cipher_hash")
              | Some source when
                  not (String.equal source
                    Digestif.SHA256.(digest_string current_cipher |> to_hex)) ->
                Lwt.return
                  (error "key_switch_rejected"
                    "encrypted balance changed before key switch verification")
              | Some _ ->
                match guard_refresh_source ~cap:strict current_cipher with
                | Error e -> Lwt.return (Error e)
                | Ok () ->
                match old_pk, payload.new_cipher, payload.old_zero_proof, payload.new_zero_proof, payload.amount_commitment with
                | Some old_blob, Some new_cipher, Some old_zero_proof, Some new_zero_proof, Some amount_commitment ->
                  if not (FB.cipher_is_wrapped_scalar ~cap:strict new_cipher) then
                    Lwt.return
                      (error "key_switch_rejected"
                        "new encrypted balance must be a wrapped scalar")
                  else
                    let old_request =
                      if keyed then Pvac_verify_protocol.Stored_key_claim {
                        pubkey = old_blob;
                        cipher = current_cipher;
                        proof = old_zero_proof;
                        commitment = amount_commitment;
                        strict;
                      } else Pvac_verify_protocol.Key_switch_claim {
                        pubkey = old_blob;
                        cipher = current_cipher;
                        proof = old_zero_proof;
                        commitment = amount_commitment;
                        strict;
                      }
                    in
                    let* old_checked =
                      VW.classified_result ~keyed ~math
                        ~priority:worker_priority old_request
                    in
                    let* checked =
                      match old_checked with
                      | Error worker_failure ->
                        Lwt.return
                          (key_switch_worker_error
                             "old encrypted balance proof failed: "
                             worker_failure)
                      | Ok () ->
                        let* new_checked =
                          VW.verify_claim_classified_with_priority ~keyed ~math
                            worker_priority
                            ~strict
                            ~pubkey:new_pubkey
                            ~cipher:new_cipher
                            ~proof:new_zero_proof
                            ~commitment:amount_commitment
                        in
                        begin
                          match new_checked with
                          | Error worker_failure ->
                            Lwt.return
                              (key_switch_worker_error
                                 "new encrypted balance proof failed: "
                                 worker_failure)
                          | Ok () ->
                            Lwt.return_ok ()
                        end
                    in
                    (match checked with
                    | Error e -> Lwt.return (Error e)
                    | Ok () ->
                      Lwt.return
                        (key_switch_value ~old_pubkey:old_pk ~new_key_hash ~new_pubkey
                          ~new_cipher:(Some new_cipher) ~source_cipher:current_cipher))
                | _ ->
                  Lwt.return
                    (error "key_switch_rejected"
                      "encrypted balance migration requires new_cipher, old_zero_proof, new_zero_proof and amount_commitment"))
            in
            Lwt.return (Result.map (fun (plan : key_switch_plan) ->
              let recorded = strict && cipher_mode = Rule_graph.Active && Option.is_some plan.new_cipher
                && record_matches payload.migration legacy_public_replay in
              plan, source, recorded) result)
    end

let prepare_key_switch_plan_uncached ~registered ~keyed ~cipher_mode ~cap field_policy ledger tx =
  let open Lwt.Syntax in
  match parse_key_switch ~keyed field_policy tx.T.encrypted_data with
  | Error e -> Lwt.return (Error e)
  | Ok payload when payload.aes_kat <> PR.expected_kat () ->
    Lwt.return
      (error "key_switch_rejected" "AES KAT mismatch - incompatible key")
  | Ok payload ->
    let encoded_key = payload.new_pubkey_b64 in
    let* new_pubkey_result =
      Proof_pool.run ~bytes:(String.length encoded_key) (fun () ->
        match PR.decode_b64 encoded_key with
        | Error e -> Error e
        | Ok raw -> PR.key_blob ~keyed raw)
    in
    begin
      match new_pubkey_result with
      | Error e -> Lwt.return (error "key_switch_rejected" e)
      | Ok new_pubkey ->
        let owner =
          if keyed then Result.map (fun _ -> ()) (owner_fields payload)
          else Ok () in
        match owner with
        | Error failure -> Lwt.return_error failure
        | Ok () ->
        let* old_pk = Ledger.get_pvac_pubkey ~registered ledger tx.T.from in
        let old_key_hash =
          match old_pk with
          | Some blob -> PR.key_hash blob
          | None -> "none"
        in
        let new_key_hash = PR.key_hash new_pubkey in
        match current_cipher ledger tx.T.from "key_switch_rejected" with
        | Error e -> Lwt.return (Error e)
        | Ok current_cipher ->
          let* status =
            Proof_pool.run
              ~bytes:(Compute_memory.strings [current_cipher; Option.value old_pk ~default:""])
              (fun () ->
                PM.status_of_state
                  ~cap
                  ~cipher:current_cipher
                  ~pubkey:old_pk)
          in
          let history = PM.history_route ~active:(cipher_mode = Rule_graph.Active) status in
          let prepared =
            if payload.migration = Cipher_proof then
              if status.cipher_class <> PM.Proven_cipher || status.key_class <> PM.Historical then
                error "key_switch_rejected"
                  "cipher migration requires a proven balance and historical registered key"
              else
                Result.map (fun (cipher, _, _, _) -> Some cipher)
                  (prepared_cipher_proof ~cap current_cipher payload)
            else if payload.migration = Verified_zero_reset
              && not history
            then
              error
                "key_switch_rejected"
                "legacy zero reset requires a legacy hfhe balance"
            else if PM.can_key_switch status then
              Ok None
            else if history then
              if payload.migration = Verified_zero_reset then
                Result.map Option.some (prepared_legacy_zero_reset ~cap payload)
              else if payload.migration = Historical_owner_proof then
                if
                  status.cipher_class <> PM.Proven_cipher
                  || status.key_class <> PM.Historical
                then
                  error
                    "key_switch_rejected"
                    "historical owner proof requires a key-bound balance and historical registered key"
                else
                  Result.map
                    (fun (new_cipher, _, _) -> Some new_cipher)
                    (prepared_historical_owner ~cap current_cipher payload)
              else if payload.migration = Commitment_history then
                Result.map Option.some (prepared_legacy_commitment ~cap payload)
              else if payload.migration = Rejected_rebinding then
                error
                  "key_switch_rejected"
                  "legacy ciphertext rebinding is not statement preserving; use public or commitment history migration"
              else if payload.migration = Public_history then
                Result.map Option.some (prepared_legacy_public ~cap payload)
              else
                error
                  "key_switch_rejected"
                  status.reason
            else if not (PM.can_keyed_migrate status) then
              error "key_switch_rejected" status.reason
            else
              Result.map Option.some
                (prepared_bound_migration ~cap old_pk current_cipher payload)
          in
          Lwt.return
            (Result.map
               (fun new_cipher ->
                 {
                   old_key_hash;
                   old_pubkey = old_pk;
                   new_key_hash;
                   new_pubkey;
                   new_cipher;
                   source_cipher = current_cipher;
                 })
               prepared)
    end

let prepare_key_switch_plan ~registered ~keyed ?(math = false) ?(cipher_mode = Rule_graph.Prior)
    ~field_policy
    ?(cap = true)
    ledger
    tx =
  let open Lwt.Syntax in
  if key_switch_requests_legacy_audit ~cipher_mode ~field_policy tx then
    prepare_key_switch_plan_uncached ~registered ~keyed ~cipher_mode ~cap field_policy ledger tx
  else
    let* key = key_switch_cache_key ~registered ~keyed ~math ~cipher_mode field_policy cap ledger tx in
    match Hashtbl.find_opt key_switch_cache key with
    | Some entry when registered ->
      let* source = load_key_switch_snapshot ~registered ledger tx in
      begin match source with
      | Ok source when String.equal source.snapshot_cipher entry.plan.source_cipher
          && Option.equal String.equal source.snapshot_pubkey entry.plan.old_pubkey ->
        Lwt.return_ok entry.plan
      | _ -> prepare_key_switch_plan_uncached ~registered ~keyed ~cipher_mode ~cap field_policy ledger tx
      end
    | Some entry -> Lwt.return_ok entry.plan
    | None -> prepare_key_switch_plan_uncached ~registered ~keyed ~cipher_mode ~cap field_policy ledger tx

let key_switch_plan ~registered ~keyed ?(math = false) ?(cipher_mode = Rule_graph.Prior)
    ~field_policy
    ~strict
    ?history
    ledger
    tx =
  let open Lwt.Syntax in
  if cipher_proof_inactive ~field_policy ~cipher_mode ~strict tx then
    Lwt.return (error "key_switch_rejected" "unknown key_switch migration_mode = cipher_proof")
  else
  let legacy = key_switch_requests_legacy_audit ~cipher_mode ~field_policy tx in
  let* cache_key =
    if legacy then Lwt.return_none
    else
      let* key = key_switch_cache_key ~registered ~keyed ~math ~cipher_mode field_policy strict ledger tx in
      Lwt.return_some key
  in
  let* cached =
    match strict, cache_key with
    | true, Some key ->
      begin
        match Hashtbl.find_opt key_switch_cache key with
        | Some { plan; source = Some source } ->
          let* current = load_key_switch_snapshot ~registered ledger tx in
          Lwt.return
            (match current with
             | Ok current when key_source_equal source current -> Some plan
             | Ok _ | Error _ -> None)
        | Some { source = None; _ } | None -> Lwt.return_none
      end
    | false, _ | true, None -> Lwt.return_none
  in
  match cached with
  | Some plan -> Lwt.return_ok plan
  | None ->
    let* result =
      verify_key_switch_plan ~registered ~keyed ~math ~cipher_mode
        ~field_policy
        ~strict
        ?history:(if legacy then history else None)
        ledger
        tx
    in
    match result with
    | Error error -> Lwt.return_error error
    | Ok (plan, source, _) ->
      let* () =
        match cache_key with
        | None -> Lwt.return_unit
        | Some key ->
          let* current = key_switch_cache_key ~registered ~keyed ~math ~cipher_mode field_policy strict ledger tx in
          if not (String.equal key current) then Lwt.return_unit
          else begin
            let source = if strict then Some source else None in
            remember_key_switch_plan ?source key plan;
            Lwt.return_unit
          end
      in
      Lwt.return_ok plan

let preverify_key_switch_artifact ~registered ~keyed ?(math = false) ?(cipher_mode = Rule_graph.Prior)
    ~field_policy
    ~strict
    ?(worker_priority = Compute_pool.Speculative)
    ledger
    tx =
  let open Lwt.Syntax in
  if cipher_proof_inactive ~field_policy ~cipher_mode ~strict tx then
    Lwt.return (error "key_switch_rejected" "unknown key_switch migration_mode = cipher_proof")
  else if key_switch_requests_legacy_audit ~cipher_mode ~field_policy tx then
    Lwt.return
      (error
         "key_switch_artifact_rejected"
         "legacy key switch requires history-bound verification")
  else
    let* snapshot_result = load_key_switch_snapshot ~registered ledger tx in
    match snapshot_result with
    | Error failure -> Lwt.return_error failure
    | Ok snapshot ->
      let artifact_source = {
        source_cipher = snapshot.snapshot_cipher;
        source_pubkey = snapshot.snapshot_pubkey;
        source_fields = field_policy;
        source_strict = strict;
        source_math = math;
      source_keyed = keyed;
      source_registered = registered;
        source_mode = cipher_mode;
      } in
      let artifact_tx_hash = T.hash tx in
      let* result =
        verify_key_switch_plan ~registered ~keyed ~math ~cipher_mode
          ~field_policy
          ~strict
          ~snapshot
          ~worker_priority
          ledger
          tx
      in
      begin
        match result with
        | Ok (artifact_plan, artifact_snapshot, _) ->
          Lwt.return_ok
            (Verified_key_switch {
               artifact_tx_hash;
               artifact_fields = field_policy;
               artifact_strict = strict;
               artifact_math = math;
               artifact_keyed = keyed;
               artifact_registered = registered;
               artifact_mode = cipher_mode;
               artifact_plan;
               artifact_snapshot;
             })
        | Error artifact_failure when
            key_switch_failure_retryable artifact_failure ->
          Lwt.return_error artifact_failure
        | Error artifact_failure ->
          Lwt.return_ok
            (Rejected_key_switch {
               artifact_tx_hash;
               artifact_source;
               artifact_failure;
             })
      end

let bind_key_switch_artifact ~registered ~keyed ?(math = false) ?(cipher_mode = Rule_graph.Prior)
    ~field_policy
    ~strict
    ledger
    tx
    artifact =
  let open Lwt.Syntax in
  let artifact_tx_hash =
    match artifact with
    | Verified_key_switch verified -> verified.artifact_tx_hash
    | Rejected_key_switch rejected -> rejected.artifact_tx_hash
  in
  if not (String.equal artifact_tx_hash (T.hash tx)) then
    Lwt.return
      (Key_switch_artifact_invalid {
         tag = "key_switch_artifact_rejected";
         reason = "key switch artifact transaction mismatch";
         user_reason = "key switch artifact transaction mismatch";
       })
  else
    let* snapshot_result = load_key_switch_snapshot ~registered ledger tx in
    match snapshot_result with
    | Error _ -> Lwt.return Key_switch_source_changed
    | Ok snapshot ->
      let current_cipher = snapshot.snapshot_cipher in
      begin
        match artifact with
        | Verified_key_switch verified ->
          let plan = verified.artifact_plan in
          if
            verified.artifact_fields = field_policy
            && Bool.equal verified.artifact_strict strict
            && Bool.equal verified.artifact_math math
            && Bool.equal verified.artifact_registered registered
            && Bool.equal verified.artifact_keyed keyed
            && verified.artifact_mode = cipher_mode
            && String.equal current_cipher plan.source_cipher
            && key_source_equal snapshot verified.artifact_snapshot
          then begin
            let* () =
              if strict then Lwt.return_unit
              else
                let* key = key_switch_cache_key ~registered ~keyed ~math ~cipher_mode field_policy strict ledger tx in
                remember_key_switch_plan key plan;
                Lwt.return_unit
            in
            Lwt.return (Key_switch_prepared (Prepared_key_switch plan))
          end
          else
            Lwt.return Key_switch_source_changed
        | Rejected_key_switch rejected ->
          if
            rejected.artifact_source.source_fields = field_policy
            && Bool.equal rejected.artifact_source.source_strict strict
            && Bool.equal rejected.artifact_source.source_math math
            && Bool.equal rejected.artifact_source.source_registered registered
            && Bool.equal rejected.artifact_source.source_keyed keyed
            && rejected.artifact_source.source_mode = cipher_mode
            && String.equal current_cipher rejected.artifact_source.source_cipher
            && Option.equal String.equal
                 snapshot.snapshot_pubkey
                 rejected.artifact_source.source_pubkey
          then
            Lwt.return
              (Key_switch_artifact_invalid rejected.artifact_failure)
          else
            Lwt.return Key_switch_source_changed
      end

let key_switch_plan_for_apply ~registered ~keyed ?(math = false) ?(cipher_mode = Rule_graph.Prior)
    ~field_policy
    ~strict
    ?history
    ledger
    tx =
  let open Lwt.Syntax in
  if keyed || strict || key_switch_requests_legacy_audit ~cipher_mode ~field_policy tx
     || key_switch_requests_cipher_proof ~field_policy tx then
    key_switch_plan ~registered ~keyed ~math ~cipher_mode ~field_policy ~strict ?history ledger tx
  else
    let* key = key_switch_cache_key ~registered ~keyed ~math ~cipher_mode field_policy strict ledger tx in
    match Hashtbl.find_opt key_switch_cache key with
    | Some entry -> Lwt.return_ok entry.plan
    | None ->
      key_switch_plan ~registered ~keyed ~math ~cipher_mode ~field_policy ~strict ?history ledger tx

let write_key_switch ~recorded ~registered ~fee ledger tx (plan : key_switch_plan) =
  let open Lwt.Syntax in
  let reject reason = Key_switch_rejected {
    failure = {tag = "key_switch_rejected"; reason; user_reason = reason}; consume_nonce = false} in
  let* source_key = Ledger.get_pvac_key_hash ledger tx.T.from in
  let* same_key =
    if registered then
      Lwt.return (Option.equal String.equal source_key (Option.map PR.full_key_hash plan.old_pubkey))
    else
      let+ current = Ledger.get_pvac_pubkey ~registered ledger tx.T.from in
      Option.equal String.equal current plan.old_pubkey in
  match current_cipher ledger tx.T.from "key_switch_rejected" with
    | Error failure ->
      Lwt.return (Key_switch_rejected { failure; consume_nonce = false })
    | Ok current when not (String.equal current plan.source_cipher) ->
      let failure = {
        tag = "key_switch_rejected";
        reason = "encrypted balance changed during key switch verification";
        user_reason = "encrypted balance changed during key switch verification";
      } in
      Lwt.return (Key_switch_rejected { failure; consume_nonce = false })
    | Ok _ when not same_key ->
      Lwt.return (reject "source key changed during key switch verification")
    | Ok cipher when cipher <> "" && cipher <> "0" && Option.is_none source_key && not recorded ->
      Lwt.return (reject "encrypted balance has no registered source key")
    | Ok _ ->
      match Ledger.debit ledger tx.T.from fee tx.T.nonce with
      | Error reason ->
        let failure = { tag = "key_switch_failed"; reason; user_reason = reason } in
        Lwt.return (Key_switch_rejected { failure; consume_nonce = false })
      | Ok () ->
        let* () = Ledger.delete_pvac_pubkey ledger tx.T.from in
        let* () = Ledger.set_pvac_pubkey ledger tx.T.from plan.new_pubkey in
        let migrated_cipher = match plan.new_cipher with
          | None -> false
          | Some cipher ->
            (match Ledger.update_enc_balance ledger tx.T.from cipher with
            | Ok () -> true
            | Error e -> failwith (Printf.sprintf "key_switch update_enc_balance: %s" e))
        in
        Ledger.set_pvac_kat ledger tx.T.from (PR.expected_kat ());
        Lwt.return
          (Key_switch_applied {
            old_key_hash = plan.old_key_hash;
            new_key_hash = plan.new_key_hash;
            migrated_cipher;
          })

let apply_key_switch_plan ~registered ~fee ledger tx plan =
  write_key_switch ~recorded:false ~registered ~fee ledger tx plan

let record_switch ~registered ~keyed ~math ~field_policy ~history ~fee ledger tx =
  let open Lwt.Syntax in
  let+ result = verify_key_switch_plan ~registered ~keyed ~math ~cipher_mode:Rule_graph.Active
    ~field_policy ~strict:true ~history ledger tx in
  Result.map (fun (plan, _, recorded) ->
    plan, (fun () -> write_key_switch ~recorded ~registered ~fee ledger tx plan)) result

let apply_key_switch ~registered ~keyed ?(math = false) ?(cipher_mode = Rule_graph.Prior)
    ~field_policy
    ~strict
    ?history
    ledger
    tx =
  let open Lwt.Syntax in
  let* plan =
    key_switch_plan_for_apply ~registered ~keyed ~math ~cipher_mode
      ~field_policy
      ~strict
      ?history
      ledger
      tx
  in
  match plan with
  | Error failure ->
    Lwt.return (Key_switch_rejected { failure; consume_nonce = false })
  | Ok plan -> apply_key_switch_plan ~registered ~fee:tx.T.ou ledger tx plan

let prepare_stealth_plan ~registered
    ~field_policy
    ?(cap = true)
    ?(worker_priority = Compute_pool.Required)
    ?(result_policy = Private_result_policy.Recoverable)
    ledger
    tx =
  let open Lwt.Syntax in
  match parse_stealth field_policy tx.T.encrypted_data with
  | Error e -> Lwt.return (Error e)
  | Ok ptd ->
    let* blob_result =
      load_pk_blob_plain ~registered ledger tx.T.from
        "no_pvac_pubkey"
        "sender has no registered PVAC pubkey"
    in
    match blob_result with
    | Error e -> Lwt.return (Error e)
    | Ok blob ->
      match current_cipher ledger tx.T.from "encrypted_balance_update_failed" with
      | Error e -> Lwt.return (Error e)
      | Ok _ when not (FB.cipher_is_wrapped_scalar ~cap ptd.PT.delta_cipher) ->
        Lwt.return
          (error "bad_delta_cipher"
            "stealth delta cipher must be a wrapped scalar")
      | Ok current ->
        match guard_private_input ~cap current "encrypted_balance_update_failed" "stealth" with
        | Error e -> Lwt.return (Error e)
        | Ok () ->
          Proof_pool.run ~priority:worker_priority
            ~bytes:(Compute_memory.strings [blob; current; ptd.PT.delta_cipher;
              ptd.PT.range_proof_delta; ptd.PT.range_proof_balance; ptd.PT.stealth_tag;
              ptd.PT.eph_pub; ptd.PT.enc_amount; ptd.PT.claim_pub; ptd.PT.commitment;
              ptd.PT.amount_commitment; ptd.PT.send_zero_proof]) (fun () ->
            with_loaded_pk blob "bad_pvac_pubkey" (fun pk ->
              match FB.decode_cipher ~cap ptd.PT.delta_cipher with
              | Error e ->
                error "bad_delta_cipher" ("cannot decode delta cipher: " ^ e)
              | Ok delta ->
                match
                  FB.withdraw_with_pubkey
                    ~cap
                    ~result_policy
                    pk
                    ~current_cipher:(Some current)
                    ~delta_cipher:delta
                with
                | Error e ->
                  error
                    "encrypted_balance_update_failed"
                    ("sender encrypted balance update: " ^ e)
                | Ok next_cipher ->
                  Ok {
                    stealth_current_cipher = current;
                    stealth_next_cipher = next_cipher;
                    stealth_delta_cipher = ptd.PT.delta_cipher;
                    stealth_range_proof_delta = ptd.PT.range_proof_delta;
                    stealth_range_proof_balance = ptd.PT.range_proof_balance;
                    stealth_tag = ptd.PT.stealth_tag;
                    stealth_eph_pub = ptd.PT.eph_pub;
                    stealth_enc_amount = ptd.PT.enc_amount;
                    stealth_claim_pub = ptd.PT.claim_pub;
                    stealth_amount_commitment = ptd.PT.amount_commitment;
                  }))

let stealth_plan ~registered
    ~field_policy
    ?(cap = true)
    ?(worker_priority = Compute_pool.Required)
    ?(result_policy = Private_result_policy.Recoverable)
    ledger
    tx =
  let open Lwt.Syntax in
  let* plan =
    prepare_stealth_plan ~registered
      ~field_policy
      ~cap
      ~worker_priority
      ~result_policy
      ledger
      tx
  in
  match plan with
  | Error _ as result -> Lwt.return result
  | Ok plan ->
    match parse_stealth field_policy tx.T.encrypted_data with
    | Error e -> Lwt.return (Error e)
    | Ok ptd ->
      let* blob_result =
        load_pk_blob_plain ~registered ledger tx.T.from
          "no_pvac_pubkey"
          "sender has no registered PVAC pubkey"
      in
      begin
        match blob_result with
        | Error e -> Lwt.return (Error e)
        | Ok blob ->
          let cipher, commitment = ptd.PT.delta_cipher, ptd.PT.commitment in
          let* commitment =
            Proof_pool.run ~priority:worker_priority
              ~bytes:(Compute_memory.strings [blob; cipher; commitment]) (fun () ->
              with_loaded_pk blob "bad_pvac_pubkey" (fun pk ->
                if
                  FB.verify_commitment
                    ~cap
                    pk
                    cipher
                    commitment
                then
                  Ok ()
                else
                  error
                    "bad_commitment"
                    "delta cipher commitment verification failed"))
          in
          begin
            match commitment with
            | Error _ as result -> Lwt.return result
            | Ok () -> Lwt.return_ok plan
          end
      end

let range_status prefix = function
  | Ok () -> Ok true
  | Error (VW.Proof_rejected _) -> Ok false
  | Error worker_failure ->
    private_worker_error
      "bad_range_proof"
      prefix
      prefix
      worker_failure

let stealth_inline_range ~registered ~keyed ?(math = false)
    ~strict
    ?(worker_priority = Compute_pool.Required)
    ledger
    tx
    plan =
  let open Lwt.Syntax in
  let* blob_result =
    load_pk_blob_plain ~registered ledger tx.T.from
      "no_pvac_pubkey"
      "sender has no registered PVAC pubkey"
  in
  match blob_result with
  | Error e -> Lwt.return (Error e)
  | Ok blob ->
    let* delta =
      VW.verify_range_classified_with_priority ~keyed ~math
        worker_priority
        ~strict
        ~pubkey:blob
        ~cipher:plan.stealth_delta_cipher
        ~proof:plan.stealth_range_proof_delta
    in
    begin
      match range_status "stealth delta range: " delta with
      | Error failure -> Lwt.return_error failure
      | Ok delta_ok ->
        let* balance =
          VW.verify_range_classified_with_priority ~keyed ~math
            worker_priority
            ~strict
            ~pubkey:blob
            ~cipher:plan.stealth_next_cipher
            ~proof:plan.stealth_range_proof_balance
        in
        begin
          match range_status "stealth balance range: " balance with
          | Error failure -> Lwt.return_error failure
          | Ok balance_ok -> Lwt.return_ok { delta_ok; balance_ok }
        end
    end

let stealth_accept_range range =
  if not range.delta_ok then
    error "bad_range_proof_delta" "delta range proof failed: delta must be non-negative"
  else if not range.balance_ok then
    error "bad_range_proof_balance" "balance range proof failed: sender may have insufficient balance"
  else
    Ok ()

let stealth_binding ~registered ~keyed ?(math = false)
    ~field_policy
    ~strict
    ?(worker_priority = Compute_pool.Required)
    ledger
    tx
    plan =
  let open Lwt.Syntax in
  match parse_stealth field_policy tx.T.encrypted_data with
    | Error e -> Lwt.return (Error e)
    | Ok ptd ->
      if String.length ptd.PT.send_zero_proof = 0 then
        Lwt.return
          (error "bad_send_binding"
            "send_zero_proof does not bind delta_cipher to amount_commitment: send_zero_proof required but missing")
      else
        let* blob_result =
          load_pk_blob_plain ~registered ledger tx.T.from
            "no_pvac_pubkey"
            "sender has no registered PVAC pubkey"
        in
        match blob_result with
        | Error e -> Lwt.return (Error e)
        | Ok blob ->
          let* verified =
            VW.verify_claim_classified_with_priority ~keyed ~math
              worker_priority
              ~strict
              ~pubkey:blob
              ~cipher:plan.stealth_delta_cipher
              ~proof:ptd.PT.send_zero_proof
              ~commitment:plan.stealth_amount_commitment
          in
          begin
            match verified with
            | Ok () -> Lwt.return_ok ()
            | Error (VW.Proof_rejected reason) ->
              Lwt.return
                (error "bad_send_binding"
                  ("send_zero_proof does not bind delta_cipher to amount_commitment: " ^ reason))
            | Error worker_failure ->
              Lwt.return
                (private_worker_error
                   "bad_send_binding"
                   "stealth binding: "
                   "stealth binding: "
                   worker_failure)
          end

let prepare_claim_plan
    ~field_policy
    ?(cap = true)
    ledger
    tx =
  let open Lwt.Syntax in
  if not (String.equal tx.T.from tx.T.to_) then
    Lwt.return (error "claim_not_self" "claim operation must target sender (from == to)")
  else
    match parse_claim field_policy tx.T.encrypted_data with
    | Error e -> Lwt.return (Error e)
    | Ok claim ->
      let* so_opt = Ledger.get_stealth_output_by_id ledger claim.SC.output_id in
      match so_opt with
      | None ->
        Lwt.return
          (error "output_not_found"
            (Printf.sprintf "stealth output %d not found" claim.SC.output_id))
      | Some so ->
        match claim_gate tx.T.from so claim with
        | Error e -> Lwt.return (Error e)
        | Ok () when not (FB.cipher_is_wrapped_scalar ~cap claim.SC.claim_cipher) ->
          Lwt.return
            (error "bad_claim_cipher"
              "claim cipher must be a wrapped scalar")
        | Ok () ->
          Lwt.return_ok {
            claim_output_id = claim.SC.output_id;
            claim_cipher = claim.SC.claim_cipher;
          }

let claim_plan ~registered ~keyed ?(math = false)
    ~field_policy
    ~strict
    ?(worker_priority = Compute_pool.Required)
    ledger
    tx =
  let open Lwt.Syntax in
  let* plan = prepare_claim_plan ~field_policy ~cap:strict ledger tx in
  match plan with
  | Error _ as result -> Lwt.return result
  | Ok plan ->
    match parse_claim field_policy tx.T.encrypted_data with
    | Error e -> Lwt.return (Error e)
    | Ok claim ->
      let* so_opt = Ledger.get_stealth_output_by_id ledger claim.SC.output_id in
      begin
        match so_opt with
        | None ->
          Lwt.return
            (error "output_not_found"
              (Printf.sprintf "stealth output %d not found" claim.SC.output_id))
        | Some so ->
          let* blob_result =
            load_pk_blob_plain ~registered ledger tx.T.from
              "no_pvac_pubkey"
              "claimant has no registered PVAC pubkey"
          in
          begin
            match blob_result with
            | Error e -> Lwt.return (Error e)
            | Ok blob ->
              let cipher, commitment = claim.SC.claim_cipher, claim.SC.commitment in
              let* commitment =
                Proof_pool.run ~priority:worker_priority
                  ~bytes:(Compute_memory.strings [blob; cipher; commitment]) (fun () ->
                  with_loaded_pk blob "bad_pvac_pubkey" (fun pk ->
                    if
                      FB.verify_commitment
                        ~cap:strict
                        pk
                        cipher
                        commitment
                    then
                      Ok ()
                    else
                      error
                        "bad_commitment"
                        "claim cipher commitment verification failed"))
              in
              begin
                match commitment with
                | Error _ as result -> Lwt.return result
                | Ok () ->
                  let* verified =
                    VW.verify_claim_classified_with_priority ~keyed ~math
                      worker_priority
                      ~strict
                      ~pubkey:blob
                      ~cipher:claim.SC.claim_cipher
                      ~proof:claim.SC.zero_proof
                      ~commitment:so.Ledger_types.amount_commitment
                  in
                  begin
                    match verified with
                    | Error (VW.Proof_rejected reason) ->
                      Lwt.return
                        (error
                           "bad_zero_proof"
                           ("bound zero proof verification failed: " ^ reason))
                    | Error worker_failure ->
                      Lwt.return
                        (private_worker_error
                           "bad_zero_proof"
                           "claim proof: "
                           "claim proof: "
                           worker_failure)
                    | Ok () -> Lwt.return_ok plan
                  end
              end
          end
      end

let claim_balance_plan ~registered
    ?(cap = true)
    ?(worker_priority = Compute_pool.Required)
    ?(result_policy = Private_result_policy.Recoverable)
    ledger
    tx
    plan =
  let open Lwt.Syntax in
  let* blob_result =
    load_pk_blob_plain ~registered ledger tx.T.from
      "no_pvac_pubkey"
      "claimant has no registered PVAC pubkey"
  in
  match blob_result with
  | Error e -> Lwt.return (Error e)
  | Ok blob ->
    match current_cipher ledger tx.T.from "encrypted_balance_update_failed" with
    | Error e -> Lwt.return (Error e)
    | Ok current ->
      match guard_private_input ~cap current "encrypted_balance_update_failed" "claim" with
      | Error e -> Lwt.return (Error e)
      | Ok () ->
        let cipher = plan.claim_cipher in
        Proof_pool.run ~priority:worker_priority
          ~bytes:(Compute_memory.strings [blob; current; cipher]) (fun () ->
          with_loaded_pk blob "bad_pvac_pubkey" (fun pk ->
            match FB.decode_cipher ~cap cipher with
            | Error e ->
              error "bad_claim_cipher" ("cannot decode claim cipher: " ^ e)
            | Ok delta ->
              match
                FB.deposit_with_pubkey
                  ~cap
                  ~result_policy
                  pk
                  ~current_cipher:(Some current)
                  ~delta_cipher:delta
              with
              | Error e ->
                error "encrypted_balance_update_failed" ("claimant encrypted balance update: " ^ e)
              | Ok next_cipher ->
                Ok { current_cipher = current; next_cipher }))

let verify_private ~registered ~keyed ?(math = false)
    ~field_policy
    ~strict
    ?(worker_priority = Compute_pool.Required)
    ?(result_policy = Private_result_policy.Recoverable)
    ledger
    tx =
  let open Lwt.Syntax in
  match tx.T.op_type with
  | T.EncryptOp ->
    let* result =
      encrypt_plan ~registered ~keyed ~math
        ~field_policy
        ~strict
        ~worker_priority
        ~result_policy
        ledger
        tx
    in
    Lwt.return
      (result
       |> Result.map (fun plan -> Prepared_encrypt plan)
       |> Result.map_error private_reject)
  | T.DecryptOp ->
    let* result =
      decrypt_plan ~registered ~keyed ~math
        ~field_policy
        ~strict
        ~worker_priority
        ~result_policy
        ledger
        tx
    in
    Lwt.return
      (result
       |> Result.map (fun plan -> Prepared_decrypt plan)
       |> Result.map_error private_reject)
  | T.StealthOp ->
    let* plan =
      stealth_plan ~registered
        ~field_policy
        ~cap:strict
        ~worker_priority
        ~result_policy
        ledger
        tx
    in
    begin
      match plan with
      | Error failure -> Lwt.return_error (private_reject failure)
      | Ok plan ->
        let* range =
          stealth_inline_range ~registered ~keyed ~math ~strict ~worker_priority ledger tx plan
        in
        begin
          match range with
          | Error failure -> Lwt.return_error (private_reject failure)
          | Ok range ->
            begin
              match stealth_accept_range range with
              | Error failure -> Lwt.return_error (private_reject failure)
              | Ok () ->
                let* binding =
                  stealth_binding ~registered ~keyed ~math
                    ~field_policy
                    ~strict
                    ~worker_priority
                    ledger
                    tx
                    plan
                in
                Lwt.return
                  (binding
                   |> Result.map (fun () -> Prepared_stealth plan)
                   |> Result.map_error private_reject)
            end
        end
    end
  | T.ClaimOp ->
    let* claim =
      claim_plan ~registered ~keyed ~math ~field_policy ~strict ~worker_priority ledger tx
    in
    begin
      match claim with
      | Error failure ->
        Lwt.return_error
          (private_reject ~preverify_reason:failure.tag failure)
      | Ok claim ->
        let* balance =
          claim_balance_plan ~registered
            ~cap:strict
            ~worker_priority
            ~result_policy
            ledger
            tx
            claim
        in
        Lwt.return
          (balance
           |> Result.map (fun balance -> Prepared_claim (claim, balance))
           |> Result.map_error private_reject)
    end
  | _ ->
    let private_error = {
      tag = "private_artifact_rejected";
      reason = "private artifact operation is not supported";
      user_reason = "private artifact operation is not supported";
    } in
    Lwt.return_error (private_reject private_error)

let preverify_private_artifact ~registered ~keyed ?(math = false)
    ~field_policy
    ~strict
    ?(worker_priority = Compute_pool.Speculative)
    ?(result_policy = Private_result_policy.Recoverable)
    ledger
    tx =
  let open Lwt.Syntax in
  let* source =
    private_source ~registered ~keyed ~math ~field_policy ~strict ~result_policy ledger tx
  in
  match source with
  | Error failure -> Lwt.return_error failure
  | Ok private_source ->
    let* result =
      verify_private ~registered ~keyed ~math
        ~field_policy
        ~strict
        ~worker_priority
        ~result_policy
        ledger
        tx
    in
    begin
      match result with
      | Ok private_prepared ->
        Lwt.return_ok
          (Verified_private { private_source; private_prepared })
      | Error private_rejection
        when private_failure_retryable private_rejection.private_error ->
        Lwt.return_error private_rejection.private_error
      | Error private_rejection ->
        Lwt.return_ok
          (Rejected_private { private_source; private_rejection })
    end

let bind_private_artifact ~registered ~keyed ?(math = false)
    ~field_policy
    ~strict
    ?(result_policy = Private_result_policy.Recoverable)
    ledger
    tx
    artifact =
  let open Lwt.Syntax in
  let artifact_source =
    match artifact with
    | Verified_private verified -> verified.private_source
    | Rejected_private rejected -> rejected.private_source
  in
  let* current =
    private_source ~registered ~keyed ~math ~field_policy ~strict ~result_policy ledger tx
  in
  match current with
  | Error private_error ->
    Lwt.return
      (Private_artifact_invalid (private_reject private_error))
  | Ok current when not (private_source_equal artifact_source current) ->
    Lwt.return Private_source_changed
  | Ok _ ->
    begin
      match artifact with
      | Verified_private verified ->
        Lwt.return (Private_prepared verified.private_prepared)
      | Rejected_private rejected ->
        Lwt.return
          (Private_artifact_invalid rejected.private_rejection)
    end

let balance_current ledger tx plan =
  match current_plan ledger tx.T.from "preverify_state_changed" plan with
  | Ok () -> true
  | Error _ -> false

let key_switch_current ~registered ledger tx (plan : key_switch_plan) =
  let open Lwt.Syntax in
  let* source = load_key_switch_snapshot ~registered ledger tx in
  Lwt.return
    (match source with
     | Error _ -> false
     | Ok source ->
       String.equal source.snapshot_cipher plan.source_cipher
       && Option.equal String.equal source.snapshot_pubkey plan.old_pubkey)

let claim_current ~field_policy ~cap ledger tx claim balance =
  let open Lwt.Syntax in
  if not (balance_current ledger tx balance) then Lwt.return_false
  else
    let* current = prepare_claim_plan ~field_policy ~cap ledger tx in
    Lwt.return
      (match current with
       | Error _ -> false
       | Ok current ->
         current.claim_output_id = claim.claim_output_id
         && String.equal current.claim_cipher claim.claim_cipher)

let prepared_current ~registered ~field_policy ?(cap = true) ledger tx = function
  | Prepared_encrypt plan when tx.T.op_type = T.EncryptOp ->
    Lwt.return (balance_current ledger tx plan)
  | Prepared_decrypt plan when tx.T.op_type = T.DecryptOp ->
    Lwt.return (balance_current ledger tx plan)
  | Prepared_key_switch plan when tx.T.op_type = T.KeySwitch ->
    key_switch_current ~registered ledger tx plan
  | Prepared_stealth plan when tx.T.op_type = T.StealthOp ->
    Lwt.return
      (match current_cipher ledger tx.T.from "preverify_state_changed" with
       | Ok current -> String.equal current plan.stealth_current_cipher
       | Error _ -> false)
  | Prepared_claim (claim, balance) when tx.T.op_type = T.ClaimOp ->
    claim_current ~field_policy ~cap ledger tx claim balance
  | Prepared_encrypt _
  | Prepared_decrypt _
  | Prepared_key_switch _
  | Prepared_stealth _
  | Prepared_claim _ -> Lwt.return_false