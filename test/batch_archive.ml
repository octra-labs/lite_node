(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module S = K.Store_irmin
module T = K.Transaction
module C = Octra_consensus.C_types
module V = Octra_vm
module N = Octra_node_runtime
module P = Price_payment
module A = Opening_payment
module J = Yojson.Safe
module U = J.Util
module X = K.Epoch_exec
module G = Table_program
open Lwt.Syntax

let ok = A.ok
let need = A.require
let text name row = U.member name row |> U.to_string
let read path = In_channel.with_open_bin path In_channel.input_all
let limit = 1_000_000
let missing = "fhe pubkey not available"

let holds whole part =
  let size = String.length part in
  List.exists (fun at -> String.sub whole at size = part) (List.init (max 0 (String.length whole - size + 1)) Fun.id)

let body case = T.of_yojson (U.member "wire" case) |> ok

let targets case =
  let tx = body case in
  match J.from_string (Option.value tx.message ~default:"null") with
  | `List calls | `Assoc ["calls", `List calls] -> List.map (fun call -> text "to" call) calls
  | _ -> failwith "archived call list differs"

let within ?(failure = "archived parent proof is incomplete") store case action =
  let proof = S.proof_of_bin (Base64.decode_exn (text "proof" case)) |> Result.get_ok in
  need "archived parent differs" (S.proof_root (S.Store.Tree.Proof.before proof) = Some (text "prev_state_root" (U.member "header" case)));
  match Lwt_main.run (S.Store.Tree.verify_proof proof (fun tree ->
    store.S.batch_tree <- Some tree;
    let* outcome = Lwt.finalize action (fun () -> S.abort_epoch_batch store; Lwt.return_unit) in
    Lwt.return (tree, outcome))) with
  | Ok (_, outcome) -> outcome
  | Error _ -> failwith failure

let images parent cases =
  List.fold_left (fun found case -> List.fold_left (fun found address ->
    if List.mem_assoc address found then found else
    let image = within parent case (fun () ->
      let* meta = S.get_program_meta parent address in
      let+ code = S.load_bytecode parent address in
      match meta, code with
      | Some meta, Some code -> meta, code
      | _ -> failwith ("archived Program missing " ^ address)) in
    (address, image) :: found) found (targets case)) [] cases |> List.rev

let signed ?rules dir profile original members certify programs =
  let expected_commit = Lwt_main.run (S.get_commit_hash original) |> Option.get in
  let target = Filename.concat dir "irmin_store" in
  ignore (Lwt_main.run (S.create_compact_store original ~expected_commit ~target) |> ok);
  Opening_cipher.copy original target;
  Fee_store_case.open_store dir (fun store ->
    Fee_store_case.batch store (fun () ->
      List.iter (fun (address, ((meta : S.program_meta), code)) -> Lwt_main.run (S.deploy_program store ~address
        ~code_hash:meta.code_hash ~version:meta.version ~owner:meta.owner ~ctype:meta.ctype ~check:meta.check ~bytecode_b64:code))
        programs;
      Lwt_main.run (S.commit_epoch_batch store "archived Programs"));
    let first = P.anchor store in
    let graph = Price_lock.rules (G.packet ?rules ~deploy:true store first profile) in
    let opening = P.first_block store graph members first 0.001 certify in
    let head = P.point store 11 opening.C.certificate.header.ts in
    let book = K.Fee_opening.read graph |> ok |> Option.get in
    let block = Lwt_main.run (K.Fee_state.block store book ~parent:head) |> ok in
    let epoch = head.epoch_id + 1 in
    need "archive table is not signed" (K.Fee_opening.signed book T.MultiExec && K.Fee_state.pays_refusal (Some block) T.MultiExec
      && List.for_all (fun (address, _) -> K.Rule_graph.stored_program graph ~epoch address = Ok K.Rule_graph.Active) programs);
    need "archive table has no Program key reader" (K.Wallet_material.vm_keys graph ~epoch);
    graph, block, epoch)

let execute store rules block epoch meta (tx : T.t) =
  let chain_id = K.Rule_graph.chain_id rules in
  let fold = N.Set_rule.bind rules ~chain_id ~parent:None ~epoch |> ok in
  let policy = fold epoch |> ok in
  let ledger = K.Ledger.of_accounts ~rules store [] in
  let backend = {(X.make_live_backend ~rules ~fold ~proof_mode:policy.standard_mode ~math:policy.math store ledger)
    with X.prices = Some block} in
  let env = {X.chain_id; epoch_id = epoch; epoch_ts = U.member "finalized_at" meta |> U.to_number;
    prev_state_root = text "prev_state_root" meta; proposer_addr = text "creator_addr" meta; validator_addrs = [];
    validator_pubkeys = []; ready_state_root_at = None; ready_max_lag = -1} in
  let receipt = ref "{}" in
  let save_receipt_raw ~tx_hash ~json = if tx_hash = T.hash tx then receipt := json in
  let+ result = K.Tx_savepoint.run ~ledger ~store (fun () -> N.Consensus_vm_transition.process_tx ~save_receipt_raw
    ~backend ~env ~circle_mode:K.Rule_graph.Prior ~wasm_compute_mode:policy.wasm_float
    ~program_trust:V.Program_trust.empty ~object_cost:false tx) in
  let status = match result with
    | Ok (X.Confirmed _) -> "confirmed"
    | Ok (X.Rejected_after_fee row) -> "paid_refusal reason = " ^ row.reason
    | Error (kind, why) -> "refused kind = " ^ kind ^ " reason = " ^ why in
  status, !receipt

let replay ?ou parent keys rules block epoch case =
  let tx = body case in
  need "archived multi_exec differs" (tx.op_type = T.MultiExec && T.hash tx = text "tx" case
    && K.Tx_signature.check Historical tx = Ok ());
  let owner = text "owner" case and digest = text "digest" case in
  let key = read (Filename.concat keys (digest ^ ".pk")) in
  need "archived key differs" (S.pvac_hash key = digest);
  let prior = within ~failure:"archived parent hides the opening keys" parent case (fun () -> S.program_pubkey parent owner) in
  need "archived parent holds a Program key" (prior = None);
  tx, within parent case (fun () ->
    let* held = S.get_pvac_pubkey ~registered:true parent owner in
    need "archived parent holds a wallet key" (held = None);
    let* () = S.store_opening_key parent ~address:owner ~digest key in
    let* published = S.program_pubkey parent owner in
    need "archived Program key read differs" (Option.map S.pvac_hash published = Some digest);
    execute parent rules block epoch (U.member "header" case) (Option.fold ~none:tx ~some:(fun ou -> {tx with T.ou}) ou))

let first_work raw = match U.member "calls" (J.from_string raw) with
  | `List (call :: _) -> U.member "effort" call |> U.to_int
  | _ -> 0

let counted raw = match U.member "checks" (J.from_string raw) with
  | `Int count -> count
  | _ -> 0

let methods case = match J.from_string (Option.value (body case).message ~default:"null") with
  | `List calls | `Assoc ["calls", `List calls] -> List.map (fun call -> text "method" call) calls
  | _ -> []

let quoted ~count ~price ~work = Z.add (Z.mul (Z.of_int count) price)
  (if work <= 1_000_000 then Z.zero else Z.of_int ((work + 999) / 1000))

let check archive dir profile original members certify =
  if archive = "" then failwith "batch archive inputs missing";
  let dir = Filename.concat dir "archive" in
  Unix.mkdir dir 0o700;
  let cases = J.from_file (Filename.concat archive "cases.json") |> U.to_list in
  let keys = Filename.concat archive "keys" in
  let parent = Lwt_main.run (S.open_store ~fresh:true (Filename.concat dir "parent_store")) in
  let rows = Fun.protect ~finally:(fun () -> Lwt_main.run (S.close parent)) (fun () ->
    let programs = images parent cases in
    let rules, block, epoch = signed dir profile original members certify programs in
    let worked = Filename.concat dir "checks" in
    Unix.mkdir worked 0o700;
    let checked, checked_block, checked_epoch = signed ~rules:["fhe_work"] worked profile original members certify programs in
    let price = K.Fee_state.check_price (Some checked_block) |> Option.get in
    let spend = List.find (fun case -> methods case = ["spend_private"]) cases in
    let attempt ?ou () = replay ?ou parent keys checked checked_block checked_epoch spend |> snd in
    let status, receipt = attempt () in
    let count = counted receipt and work = U.member "effort" (J.from_string receipt) |> U.to_int in
    let ou = quoted ~count ~price ~work in
    let exact, _ = attempt ~ou () and short, _ = attempt ~ou:(Z.pred ou) () in
    Printf.printf "event = archive_checks status = %s checks = %d work = %d price = %s quoted = %s exact = %s short = %s\n"
      status count work (Z.to_string price) (Z.to_string ou) exact short;
    need ("archived spend checks differ status = " ^ status ^ " checks = " ^ string_of_int count) (count >= 1);
    need ("quoted spend differs exact = " ^ exact ^ " short = " ^ short)
      (exact = status && short = "paid_refusal reason = " ^ V.Check_meter.reason);
    List.map (fun case ->
      let tx, (status, receipt) = replay parent keys rules block epoch case in
      let work = first_work receipt and key_work = U.member "key_read_work" case |> U.to_int in
      let wallet = Option.is_some (K.Pvac_registry.read_wallet_key (read (Filename.concat keys (text "digest" case ^ ".pk")))) in
      let charged = work > limit && work >= key_work in
      let absent = missing ^ ": " ^ text "owner" case in
      let loaded = charged && not (holds receipt absent || holds status absent) in
      Printf.printf "event = batch_archive tx = %s ou = %s first_work = %d key_read_work = %d key_charged = %b key_loaded = %b wallet_profile = %b checks = %d status = %s\n"
        (T.hash tx) (Z.to_string tx.ou) work key_work charged loaded wallet (counted receipt) status;
      T.hash tx, charged, loaded, wallet, status) cases) in
  let count keep = List.length (List.filter keep rows) in
  let charged = count (fun (_, charged, _, _, _) -> charged) and loaded = count (fun (_, _, loaded, _, _) -> loaded) in
  let confirmed = count (fun (_, _, loaded, _, status) -> loaded && status = "confirmed") in
  let profile = count (fun (_, charged, loaded, wallet, _) -> charged && not loaded && not wallet) in
  List.iter (fun (hash, _, loaded, _, status) -> if loaded && status <> "confirmed" then
    Printf.printf "event = batch_archive_refused tx = %s status = %s\n" hash status) rows;
  Printf.printf "event = batch_archive cases = %d key_charged = %d key_loaded = %d confirmed = %d refused_after_key_read = %d key_profile_refused = %d\n"
    (List.length rows) charged loaded confirmed (loaded - confirmed) profile;
  need (Printf.sprintf "archived key read differs charged = %d loaded = %d key_profile_refused = %d" charged loaded profile)
    (List.length rows = 11 && charged = 11 && loaded = 11)