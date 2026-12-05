(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module T = Transaction
module P = Private_ledger
module G = Rule_graph

let refused why = Error ("wallet_entry_refused", why)

let available record account =
  match record, account with
  | None, Some row -> row.Ledger_types.encrypted_balance = None && Z.equal row.decrypt_allowance Z.zero
  | _ -> false

let unused ledger address =
  let open Lwt.Syntax in
  let+ record = Store_irmin.read ledger.Ledger.store (Store_irmin.pvac_hash_path address) in
  available record (Ledger.find_opt ledger address)

let pin store ~head ~epoch address =
  let open Lwt.Syntax in
  let module S = Store_irmin in
  let unavailable = Error "wallet entry parent unavailable" in
  let read current =
    let* view = S.capture_read_snapshot_at ?index_root:current.Head_manifest.epoch_index_root
      ?unbranched_commit:current.irmin_commit store
      ~epoch_id:(Int64.pred epoch) ~state_root:current.state_root in
    match view with
    | Ok snap when Some snap.commit_hash = current.irmin_commit
      && snap.state_root = Head_manifest.ledger_state_root current ->
      let* record = S.read_snapshot snap (S.pvac_hash_path address) in
      let* fresh = match record with
        | Some _ -> Lwt.return (Ok false)
        | None ->
          let+ raw = S.read_snapshot snap (S.account_data_path address) in
          (match Option.map Account_pack.data raw with
          | Some (Ok (Old row)) -> Ok (available None (Some row))
          | Some (Ok (Parts _)) | None -> Ok false
          | Some (Error _) -> unavailable) in
      let stable at = at = epoch && head () = Some current in
      if not (stable epoch) then Lwt.return unavailable else
      Lwt.return (Result.bind fresh (function true -> Ok stable | false -> Error "wallet entry already occupied"))
    | _ -> Lwt.return unavailable in
  match head () with
  | Some current when epoch > 0L && Int64.of_int current.Head_manifest.epoch_id = Int64.pred epoch ->
    Lwt.catch (fun () -> read current) (function
      | (Out_of_memory | Stack_overflow | Sys.Break | Lwt.Canceled) as exn -> Lwt.fail exn
      | _ -> Lwt.return unavailable)
  | _ -> Lwt.return unavailable

let inspect signing tx raw =
  let ( let* ) = Result.bind in
  let* () = Tx_signature.check signing tx |> Result.map_error (fun why -> "wallet_entry_refused", why) in
  let names = ["aes_kat"; "new_pubkey"; "owner_cipher"; "owner_proof"] in
  match Yojson.Safe.from_string raw with
  | `Assoc fields when List.compare_length_with fields (List.length names) = 0
      && List.sort String.compare (List.map fst fields) = names
      && List.for_all (function _, `String s -> s <> "" | _ -> false) fields ->
    (match List.assoc "new_pubkey" fields with
     | `String encoded -> Ok encoded
     | _ -> refused "wallet entry fields differ")
  | _ -> refused "wallet entry fields differ"
  | exception Yojson.Json_error _ -> refused "invalid wallet entry"

let differs () = refused "wallet public key profile differs"

let decoded encoded =
  let limit = Pvac_registry.max_pubkey_bytes in
  if String.length encoded > 4 * ((limit + 2) / 3) then differs () else
  match Base64.decode encoded with
  | Ok raw when String.length raw <= limit && Base64.encode_exn raw = encoded -> Ok (raw, Pvac_registry.full_key_hash raw)
  | _ -> differs ()

let wire raw = if Pvac_registry.wallet_wire raw then Ok () else differs ()

let admit ~signing tx =
  let open Lwt.Syntax in
  match tx.T.encrypted_data with
  | None -> Lwt.return_error "wallet entry fields differ"
  | Some raw ->
    let busy = Error "pre_verify_busy: wallet entry" in
    let pool task = Proof_pool.try_run ~priority:Speculative ~bytes:(Pvac_registry.wallet_work (String.length raw)) task in
    Lwt.catch (fun () ->
      let* key = pool (fun () -> Result.bind (inspect signing tx raw) decoded) in
      match key with
      | None -> Lwt.return busy
      | Some (Error why) -> Lwt.return_error (snd why)
      | Some (Ok (key, digest)) ->
        let slot fact = Key_checks.slot fact ~address:tx.from ~digest in
        if Key_checks.known (slot Offered) || Key_checks.known (slot Wire) then Lwt.return_ok () else
        let+ shape = pool (fun () -> wire key) in
        match shape with
        | None -> busy
        | Some (Error why) -> Error (snd why)
        | Some (Ok ()) -> Key_checks.keep (slot Offered); Ok ()) (function
        | Exec_resource.Unavailable Host -> Lwt.return_error "pre_verify_unavailable: wallet entry"
        | exn -> Lwt.fail exn)

let install ~fee ledger tx plan =
  let open Lwt.Syntax in
  let* fresh = unused ledger tx.T.from in
  if not fresh then Lwt.return (refused "wallet entry already occupied") else
  match Ledger.debit ledger tx.from fee tx.nonce with
  | Error why -> Lwt.return (refused why)
  | Ok () ->
    let+ () = Ledger.set_pvac_pubkey ledger tx.from plan.P.new_pubkey in
    Ledger.set_pvac_kat ledger tx.from (Pvac_registry.expected_kat ());
    Ok fee

let plan ?prepared fields ledger tx =
  let open Lwt.Syntax in
  let verified () = P.key_switch_plan ~registered:true ~keyed:true ~math:true ~cipher_mode:G.Active
    ~field_policy:fields ~strict:true ledger tx in
  match prepared with
  | None -> verified ()
  | Some artifact ->
    let* binding = P.bind_key_switch_artifact ~registered:true ~keyed:true ~math:true ~cipher_mode:G.Active
      ~field_policy:fields ~strict:true ledger tx artifact in
    match binding with
    | P.Key_switch_prepared (P.Prepared_key_switch plan) -> Lwt.return_ok plan
    | _ -> verified ()

let verify ?prepared ~fee fields ledger tx expected encoded =
  let open Lwt.Syntax in
  let* fresh = unused ledger tx.T.from in
  if not fresh then Lwt.return (refused "wallet entry already occupied") else
  let work = Pvac_registry.wallet_work (String.length encoded) in
  let* key = Proof_pool.run ~bytes:work (fun () -> decoded encoded) in
  match key with Error failure -> Lwt.return_error failure | Ok (key, digest) ->
  let slot fact = Key_checks.slot fact ~address:tx.from ~digest in
  let* shape = if Key_checks.known (slot Wire) || Key_checks.known (slot Offered) then Lwt.return_ok ()
    else Proof_pool.run ~bytes:work (fun () -> wire key) in
  match shape with Error failure -> Lwt.return_error failure | Ok () ->
  Key_checks.keep (slot Wire);
  let* checked = plan ?prepared fields ledger tx in
  match checked with
  | Error failure when P.failure_action failure = P.Retry -> Lwt.fail (P.Worker_retry failure.reason)
  | Error failure -> Lwt.return_error (failure.tag, failure.reason)
  | Ok plan ->
    let current = Key_checks.known (slot Current) in
    let* matches = Proof_pool.run ~bytes:(Compute_memory.strings [plan.new_pubkey; key]) (fun () ->
      plan.old_pubkey = None && plan.new_cipher = None && plan.source_cipher = "0" && plan.new_pubkey = key
      && (current || Pvac_migration.classify_key (Some plan.new_pubkey) = Pvac_migration.Current)
      && P.hash_prepared (P.Prepared_key_switch plan) = expected) in
    if not matches then Lwt.return (refused "verified wallet entry differs") else begin
      Key_checks.keep (slot Current);
      install ~fee ledger tx plan
    end

let apply ?prepared ~rules ~epoch ~ledger ~expected ~least ~(due : Fee_policy.due) tx =
  let open Lwt.Syntax in
  let signing = Tx_signature.assigned (Some rules) ~chain_id:(G.chain_id rules) ~epoch:(Int64.of_int epoch) in
  match G.wallet_entry rules ~epoch, signing, P.fields_at rules ~epoch, tx.T.encrypted_data with
  | Ok G.Active, Ok signing, Ok (P.Unique_fields | P.Public_debit_fields as fields), Some raw
      when G.chain_id rules = "octra-mainnet" && T.enters_wallet tx
      && tx.from = tx.to_ && Z.equal tx.amount Z.zero && Z.geq tx.ou least ->
    let* input = Proof_pool.run ~bytes:(String.length raw) (fun () -> inspect signing tx raw) in
    (match input with Error why -> Lwt.return_error why | Ok encoded -> verify ?prepared ~fee:due.charge fields ledger tx expected encoded)
  | _ -> Lwt.return (refused "wallet entry not assigned or invalid")