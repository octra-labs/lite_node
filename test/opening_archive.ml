(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module D = K.Store_chaindata
module H = K.Head_record
module I = K.Epoch_index_commitment
module Tx = K.Transaction

let need = Opening_chain.require

let read dir inspect =
  let db = D.open_chaindata ~readonly:true (Filename.concat dir "chaindata") in
  Fun.protect ~finally:(fun () -> D.close db) (fun () -> inspect db)

let order_lock dir ~rules ~members =
  let module Wire = Octra_consensus.C_codec in
  let module Offer = Octra_node_runtime.Opening_offer in
  let entry = match K.Wal.read_pending_commits dir with [row] -> row | _ -> failwith "expected one pending vote" in
  let decode read field = read (Base64.decode_exn (Option.get field)) in
  let vote = decode Wire.decode_vote entry.vote_b64 and proposal = decode Wire.decode_propose entry.proposal_b64 in
  let unsigned = {vote with signature = String.make 64 '\000'} in
  Test_workspace.with_dir "opening-order" (fun dir ->
    let save receipts = Lwt_main.run (Offer.save ~dir ~rules members unsigned proposal
      (entry.tx_hashes, entry.txs_json, receipts)) in
    let changed = "other receipt" :: entry.receipts_json in
    need "other receipts reached the signer" (save changed = Error "bundle receipt_root mismatch"
      && not (Sys.file_exists (Offer.path dir)));
    Opening_chain.get (save entry.receipts_json);
    need "modified opening receipts replaced the saved order" (save changed = Error "bundle receipt_root mismatch");
    need "opening order accepted an unsigned vote" (Result.is_error (Offer.complete ~dir ~rules members unsigned));
    let saved = Opening_chain.get (Offer.complete ~dir ~rules members vote) in
    need "saved opening order differs from the pending vote" (saved = entry))

let create ?(indexed = true) ?signing dir (head : H.t) ~before (tx : Tx.t) =
  let payment = if Option.is_some signing then 1 else 9 in
  let db = D.open_chaindata (Filename.concat dir "chaindata") in
  Fun.protect ~finally:(fun () -> D.close db) (fun () ->
    let add (prev, last) epoch =
      let start = D.next_txid db in
      let inputs = if epoch = payment then [tx] else [] in
      D.begin_batch db;
      List.iter (fun (tx : Tx.t) ->
        D.save_tx db ~hash:(Tx.hash tx) ~epoch_id:epoch ~from_addr:tx.from ~to_addr:tx.to_
          ~tx_json:(Yojson.Safe.to_string (Tx.to_yojson tx)) ~op_type:"standard" ~message:"" ~encrypted_data:"") inputs;
      let hash, index = I.next_root_from_hashes ~prev ~epoch_id:epoch ~start_txid:start (List.map Tx.hash inputs) in
      let ledger = if epoch < payment then before else H.ledger_state_root head in
      let state = if indexed then I.folded_state_root ~ledger_state_root:ledger ~epoch_index_root:index else ledger in
      let finalized_at, proposer = match signing with
        | None -> head.ts, K.Epochlog.empty_proposer_info
        | Some (time, set) ->
          let leader = Octra_consensus.C_types.leader_of set ~epoch_id:(Int64.of_int epoch) ~round:0 in
          time epoch, K.Epochlog.{creator_addr = leader.address; commit_round = 0} in
      D.set_epoch db {K.Epochlog.empty_epoch_header with id = epoch; start_txid = start; tx_count = List.length inputs;
        state_root = state; prev_state_root = last; finalized_at; proposer};
      if indexed then D.set_epoch_index_commitment db ~epoch_id:epoch ~epoch_hash:hash ~root:index;
      D.commit_batch db;
      index, state in
    let index, state = List.fold_left add (I.genesis_root, "") (List.init 10 succ) in
    D.fsync db;
    let segment, offset = D.txlog_position db in
    let hash, stored = D.get_epoch_index_commitment db 10 in
    need "historical journal differs" (stored = (if indexed then Some index else None) && D.next_txid db = 1L
      && offset > K.Txlog.header_size && D.epochlog_offset db > K.Epochlog.header_size);
    {head with state_root = state; ts = Option.fold ~none:head.ts ~some:(fun (time, _) -> time head.epoch_id) signing;
      epoch_index_hash = hash; epoch_index_root = stored;
      txlog_seg = Some segment; txlog_off = Some offset; epochlog_off = Some (D.epochlog_offset db)})

let copy source target =
  need "journal destination exists" (not (Sys.file_exists target));
  need "journal copy failed" (Lwt_main.run (Lwt_process.exec ("cp", [|"cp"; "-R"; source; target|])) = Unix.WEXITED 0)

let row_copy source target (head : H.t) change =
  copy source target;
  let db = D.open_chaindata (Filename.concat target "chaindata") in
  Fun.protect ~finally:(fun () -> D.close db) (fun () ->
    let row = Opening_chain.get (D.checked_epoch_header db head.epoch_id) in
    let offset = Option.get (D.epochlog_offset_after db (head.epoch_id - 1)) in
    let other = change row in
    K.Epochlog.truncate_to db.epochlog ~offset;
    D.begin_batch db;
    D.set_epoch db other;
    D.commit_batch db;
    D.fsync db;
    need "changed archive cursor or row differs" (head.epochlog_off = Some (D.epochlog_offset db)
      && D.checked_epoch_header db head.epoch_id = Ok other && row <> other))

let signed_before_opening (tx : Tx.t) =
  Option.fold ~none:false ~some:(fun key ->
    K.Crypto.Address.verify_address_pubkey tx.from key && Tx.verify tx key) tx.public_key

let prior db (head : H.t) =
  match D.get_tx_by_txid db 0L with
  | Some (hash, bytes) ->
    let tx = Tx.of_yojson (Yojson.Safe.from_string bytes) |> Opening_chain.get in
    need "retained transfer differs" (Tx.hash tx = hash && D.get_tx_by_hash db hash = Some (9, bytes)
      && signed_before_opening tx);
    need "retained index differs" (D.get_epoch_index_commitment db 10 = (head.epoch_index_hash, head.epoch_index_root));
    hash, bytes
  | None -> failwith "retained transfer missing"

let preview rules store head (tx : Tx.t) =
  let module L = K.Ledger in
  let at epoch_id value clean =
    Lwt_main.run (K.State_preview.with_state ~rules ~base_store:store ~epoch_id ~proposal_id:"archive"
      ~expected_prev_root:(H.ledger_state_root head) (fun _ ledger ->
        need "preview payer cipher differs" ((L.find ledger tx.from).encrypted_balance = value);
        need "preview recipient cipher differs" ((L.find ledger tx.to_).encrypted_balance = Some (Opening_chain.funded_cipher 600000L));
        need "preview has unexpected account writes" (Result.is_ok (L.freeze ledger) = clean);
        Lwt.return_ok ())) |> Opening_chain.get in
  at head.epoch_id None false;
  at (head.epoch_id + 1) (Some "0") true

let balances funds store (tx : Tx.t) author =
  let module S = K.Store_irmin in
  let module L = K.Ledger in
  let run = Lwt_main.run in
  let balance store who = run (S.get_balance store who) in
  let nonce store who = (L.find (L.create store) who).nonce in
  let meta store key = run (S.get_meta store key) |> Option.get |> Z.of_string in
  let pool = K.Reward_payout.escrow in
  List.iter (fun db ->
    let cipher address = Option.bind (run (S.get_account db address)) (fun a -> a.K.Ledger_types.encrypted_balance) in
    need "archived payer cipher differs" (cipher tx.from = Some "0");
    need "archived recipient cipher differs" (cipher tx.to_ = Some (Opening_chain.funded_cipher 600000L))) [funds; store];
  List.iter (fun who ->
    let amount = (if who = tx.from then -1014 else 0) + (if who = tx.to_ then 13 else 0)
      + (if who = author then 80 else 0) + (if who = pool then 720 else 0) in
    need "recovered opening balance differs" (balance store who = Z.add (balance funds who) (Z.of_int amount)))
    (List.sort_uniq String.compare [tx.from; tx.to_; author; pool]);
  need "recovered opening nonce differs" (nonce store tx.from = nonce funds tx.from + 1);
  need "recovered opening money differs" (meta store "total_supply" = Z.sub (meta funds "total_supply") (Z.of_int 201)
    && meta store "emission_remaining" = Z.add (meta funds "emission_remaining") (Z.of_int 201)
    && meta store K.Reward_epoch.pool_key = Z.of_int 720)