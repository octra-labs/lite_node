(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module T = Transaction
module P = Private_ledger
module M = Pvac_migration
module F = Crypto.FheBalance

let refused reason = Error ("wallet_renewal_refused", reason)

let inspect ~signing tx key source raw =
  let ( let* ) = Result.bind in
  let* () = Tx_signature.check signing tx |> Result.map_error (fun why -> "wallet_renewal_refused", why) in
  let names = ["aes_kat"; "amount_commitment"; "new_cipher"; "new_pubkey"; "new_zero_proof";
    "old_zero_proof"; "owner_cipher"; "owner_proof"; "source_cipher_hash"] in
  try match Yojson.Safe.from_string raw with
    | `Assoc fields when List.compare_length_with fields (List.length names) = 0
        && List.sort String.compare (List.map fst fields) = names
        && List.for_all (function _, `String s -> s <> "" | _ -> false) fields ->
      let field name = Yojson.Safe.Util.to_string (List.assoc name fields) in
      let next = field "new_cipher" in
      if String.length key > Pvac_registry.max_pubkey_bytes then refused "wallet public key profile differs"
      else if field "new_pubkey" <> Base64.encode_exn key then
        refused "registered wallet key differs"
      else if field "source_cipher_hash" <> Digestif.SHA256.(to_hex (digest_string source)) then refused "wallet source differs"
      else if not (Pvac_registry.wallet_wire key) then refused "wallet public key profile differs"
      else if M.classify_cipher source <> M.Proven_cipher then refused "wallet source differs"
      else if F.cipher_base_layers next <> Ok 2 || M.classify_cipher next <> M.Proven_cipher then
        refused "new wallet cipher is not compact"
      else Ok next
    | _ -> refused "wallet renewal fields differ"
  with Yojson.Json_error _ -> refused "invalid wallet renewal"

let execute ~ledger ~expected ~signing ~fee tx =
  let open Lwt.Syntax in
  if not (T.renews_wallet tx && tx.from = tx.to_ && Z.equal tx.amount Z.zero) then
    Lwt.return (refused "invalid wallet renewal request") else
  let current () = Option.bind (Ledger.find_opt ledger tx.from) (fun row -> row.Ledger_types.encrypted_balance) in
  let* key = Ledger.get_pvac_pubkey ~registered:true ledger tx.from in
  match key, current (), tx.encrypted_data with
  | Some key, Some source, Some raw ->
    let bytes = Compute_memory.add (Pvac_registry.wallet_work (String.length key)) (Compute_memory.strings [source; raw]) in
    let* next = Proof_pool.run ~bytes (fun () ->
      inspect ~signing tx key source raw) in
    (match next with
    | Error reason -> Lwt.return_error reason
    | Ok cipher ->
      let* checked = P.key_switch_plan ~registered:true ~keyed:true ~math:true ~cipher_mode:Rule_graph.Active
        ~field_policy:P.Unique_fields ~strict:true ledger tx in
      match checked with
      | Error error when P.failure_action error = P.Retry -> Lwt.fail (P.Worker_retry error.reason)
      | Error error -> Lwt.return_error (error.tag, error.reason)
      | Ok plan ->
        let* registered = Ledger.get_pvac_key_hash ledger tx.from in
        if registered <> Some (Pvac_registry.full_key_hash key) || current () <> Some source
          || plan.old_pubkey <> Some key || plan.new_pubkey <> key || plan.source_cipher <> source
          || plan.new_cipher <> Some cipher || P.hash_prepared (P.Prepared_key_switch plan) <> expected
        then Lwt.return (refused "verified wallet state differs")
        else Lwt.return (match Ledger.debit ~encrypted_balance:cipher ledger tx.from fee tx.nonce with
          | Ok () -> Ok fee | Error why -> refused why))
  | _ -> Lwt.return (refused "registered wallet balance missing")

let apply ~rules ~epoch ~ledger ~expected ~fee tx =
  if Rule_graph.chain_id rules <> "octra-mainnet" || Rule_graph.balance_mode rules ~epoch `Renew <> Rule_graph.Active then
    Lwt.return (refused "wallet renewal is not assigned")
  else match Tx_signature.assigned (Some rules) ~chain_id:(Rule_graph.chain_id rules) ~epoch:(Int64.of_int epoch) with
    | Error why -> Lwt.return (refused why)
    | Ok signing -> execute ~ledger ~expected ~signing ~fee tx