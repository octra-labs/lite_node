(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module T = Transaction
module P = Private_ledger
module M = Pvac_migration
module F = Crypto.FheBalance

let refused reason = Error ("wallet_renewal_refused", reason)

let names = ["aes_kat"; "amount_commitment"; "new_cipher"; "new_pubkey"; "new_zero_proof";
  "old_zero_proof"; "owner_cipher"; "owner_proof"; "source_cipher_hash"]

let parsed = function
  | `Assoc fields when List.compare_length_with fields (List.length names) = 0
      && List.sort String.compare (List.map fst fields) = names
      && List.for_all (function _, `String s -> s <> "" | _ -> false) fields -> Some fields
  | _ -> None

let shaped json = Option.is_some (parsed json)

let inspect ~signing ~known tx key source raw =
  let ( let* ) = Result.bind in
  let* () = Tx_signature.check signing tx |> Result.map_error (fun why -> "wallet_renewal_refused", why) in
  try match parsed (Yojson.Safe.from_string raw) with
    | Some fields ->
      let field name = Yojson.Safe.Util.to_string (List.assoc name fields) in
      let next = field "new_cipher" in
      if String.length key > Pvac_registry.max_pubkey_bytes then refused "wallet public key profile differs"
      else if field "new_pubkey" <> Base64.encode_exn key then
        refused "registered wallet key differs"
      else if field "source_cipher_hash" <> Digestif.SHA256.(to_hex (digest_string source)) then refused "wallet source differs"
      else if not (Option.equal String.equal known (Some (Pvac_registry.full_key_hash key)) || Pvac_registry.wallet_wire key) then
        refused "wallet public key profile differs"
      else if M.classify_cipher source <> M.Proven_cipher then refused "wallet source differs"
      else if F.cipher_base_layers next <> Ok 2 || M.classify_cipher next <> M.Proven_cipher then
        refused "new wallet cipher is not compact"
      else Ok next
    | None -> refused "wallet renewal fields differ"
  with Yojson.Json_error _ -> refused "invalid wallet renewal"

let execute ?prepared ~fields ~ledger ~expected ~signing ~fee tx =
  let open Lwt.Syntax in
  if not (T.renews_wallet tx && tx.from = tx.to_ && Z.equal tx.amount Z.zero) then
    Lwt.return (refused "invalid wallet renewal request") else
  let current () = Option.bind (Ledger.find_opt ledger tx.from) (fun row -> row.Ledger_types.encrypted_balance) in
  let* key = Ledger.get_pvac_pubkey ~registered:true ledger tx.from in
  let* digest = Ledger.get_pvac_key_hash ledger tx.from in
  let slot fact = Option.map (fun digest -> Key_checks.slot fact ~address:tx.from ~digest) digest in
  let known = Option.bind digest (fun digest ->
    if List.exists (fun fact -> Option.fold ~none:false ~some:Key_checks.known (slot fact)) [Key_checks.Wire; Key_checks.Offered]
    then Some digest else None) in
  match key, current (), tx.encrypted_data with
  | Some key, Some source, Some raw ->
    let bytes = Compute_memory.add (Pvac_registry.wallet_work (String.length key)) (Compute_memory.strings [source; raw]) in
    let* next = Proof_pool.run ~bytes (fun () ->
      inspect ~signing ~known tx key source raw) in
    (match next with
    | Error reason -> Lwt.return_error reason
    | Ok cipher ->
      let* checked = Wallet_entry.plan ?prepared fields ledger tx in
      match checked with
      | Error error when P.failure_action error = P.Retry -> Lwt.fail (P.Worker_retry error.reason)
      | Error error -> Lwt.return_error (error.tag, error.reason)
      | Ok plan ->
        let* registered = Ledger.get_pvac_key_hash ledger tx.from in
        if registered <> Some (Pvac_registry.full_key_hash key) || current () <> Some source
          || plan.old_pubkey <> Some key || plan.new_pubkey <> key || plan.source_cipher <> source
          || plan.new_cipher <> Some cipher || P.hash_prepared (P.Prepared_key_switch plan) <> expected
        then Lwt.return (refused "verified wallet state differs")
        else begin
          Option.iter Key_checks.keep (slot Key_checks.Wire);
          Lwt.return (match Ledger.debit ~encrypted_balance:cipher ledger tx.from fee tx.nonce with
            | Ok () -> Ok fee | Error why -> refused why)
        end)
  | _ -> Lwt.return (refused "registered wallet balance missing")

let keep_wire ?priority ~address ~digest key =
  let open Lwt.Syntax in
  let slot fact = Key_checks.slot fact ~address ~digest in
  if List.exists (fun fact -> Key_checks.known (slot fact)) [Key_checks.Wire; Key_checks.Offered] then Lwt.return_unit else
  let+ wire = Proof_pool.try_run ?priority ~bytes:(Pvac_registry.wallet_work (String.length key)) (fun () ->
    String.equal (Pvac_registry.full_key_hash key) digest && Pvac_registry.wallet_wire key) in
  if wire = Some true then Key_checks.keep (slot Key_checks.Wire)

let check_wire ?priority ledger tx =
  let open Lwt.Syntax in
  Lwt.catch (fun () ->
    let* key = Ledger.get_pvac_pubkey ~registered:true ledger tx.T.from in
    let* digest = Ledger.get_pvac_key_hash ledger tx.from in
    match key, digest with
    | Some key, Some digest -> keep_wire ?priority ~address:tx.from ~digest key
    | _ -> Lwt.return_unit) (function
    | (Out_of_memory | Stack_overflow | Sys.Break | Lwt.Canceled) as exn -> Lwt.fail exn
    | _ -> Lwt.return_unit)

let policy rules ~epoch =
  match P.fields_at rules ~epoch with
  | Ok P.Public_debit_fields -> P.Public_debit_fields
  | Ok (P.First_field | P.Unique_fields) | Error _ -> P.Unique_fields

let apply ?prepared ~rules ~epoch ~ledger ~expected ~fee tx =
  if Rule_graph.chain_id rules <> "octra-mainnet" || Rule_graph.balance_mode rules ~epoch `Renew <> Rule_graph.Active then
    Lwt.return (refused "wallet renewal is not assigned")
  else match Tx_signature.assigned (Some rules) ~chain_id:(Rule_graph.chain_id rules) ~epoch:(Int64.of_int epoch) with
    | Error why -> Lwt.return (refused why)
    | Ok signing -> execute ?prepared ~fields:(policy rules ~epoch) ~ledger ~expected ~signing ~fee tx