(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Lwt.Syntax

module R = Epoch_replay
module A = Epoch_store
module S = Octra_core.Store_irmin
module D = Octra_core.Store_chaindata
module L = Octra_core.Ledger
module C = Octra_consensus.C_types
module G = Octra_core.Rule_graph
module P = Pvac_ffi
module FB = Octra_core.Crypto.FheBalance
module T = Octra_core.Transaction

let expect = R.require

let certified (prepared : R.J.prepared) (signed : C.finalize) =
  let record = prepared.record in
  let wanted = record.finality.finalize in
  if signed.header <> wanted.header || signed.proposal_id <> wanted.proposal_id
    || signed.commit_round <> wanted.commit_round then Error "private pair signed header differs" else
  let ( let* ) = Result.bind in
  let validator_set = record.finality.validator_set in
  let* () = Octra_bootstrap.Sync_anchor.verify_finalize ~chain_id:wanted.chain_id ~validator_set signed in
  let* _ = Octra_node_runtime.Consensus_reward_attribution.prove_finality ~validator_set signed prepared.reward in
  Ok {prepared with record = {record with finality = {record.finality with finalize = signed}}}

open Cipher_payment

let denied_pair (context : A.context) (cursor : R.J.cursor) make txs ~wallets ~reserve ~prior =
  let epoch = Int64.to_int cursor.epoch and store = context.store and data = context.chaindata in
  let reason = "private transfers not active" in
  let refusal = "transaction envelope: " ^ reason in
  let signing = Octra_core.Tx_signature.Network context.chain_id in
  expect "denied pair scope differs" (context.chain_id = "octra-mainnet" && T.bft_crypto_active ()
    && List.sort compare (List.map (fun tx -> tx.T.op_type) txs) = List.sort compare [T.EncryptOp; T.DecryptOp]);
  List.iter (fun tx ->
    expect "denied private operation was not permitted by environment" (T.bft_consensus_admits_op tx.T.op_type);
    R.get (Octra_core.Tx_signature.check signing tx);
    expect ("private rule differs: " ^ T.op_type_to_string tx.op_type)
      (Octra_core.Tx_envelope.check_rule context.rules ~epoch [tx] = Error reason)) txs;
  let* head = S.get_commit_hash store in
  let* root = S.state_hash store in
  expect "denied pair parent differs" (Option.is_some head && snd prior = Some cursor.eic
    && cursor.prev_root = R.E.folded_state_root ~ledger_state_root:root ~epoch_index_root:cursor.eic);
  let unchanged () =
    let* commit = S.get_commit_hash store in
    let* actual = S.state_hash store in
    let* batch = S.get_batch_tree_hash store in
    let* supply = S.get_meta store "total_supply" in
    let* remaining = S.get_meta store "emission_remaining" in
    let* visible = S.sum_balances store in
    expect "denied pair changed money" (supply = Some "2000020" && remaining = Some (Z.to_string reserve)
      && visible = Z.of_int 2_000_000);
    expect "denied pair changed roots" (head = commit && actual = root && batch = None
      && D.get_epoch_index_commitment data (epoch - 1) = prior
      && D.get_epoch_index_commitment data epoch = (None, None) && Option.is_none data.index.batch);
    Lwt_list.iter_s (fun (wallet, cipher) ->
      let* row = S.get_account store wallet.address in
      let row = Option.get row in
      expect "denied pair changed account" (row.nonce = 0 && row.balance = Z.of_int 1_000_000
        && row.public_key = Some wallet.public && row.encrypted_balance = cipher
        && L.find context.ledger wallet.address = row);
      Lwt.return_unit) wallets in
  let prepared = make txs [] cursor.prev_root in
  let deps = A.deps context ~cursor ~prepared in
  let gate = R.G.create [] in
  let* () = unchanged () in
  let* preview = deps.preview gate txs in
  expect "private preview refusal differs" (preview = Error refusal);
  let* () = unchanged () in
  let* refused = Lwt.catch (fun () -> let+ _ = deps.apply gate prepared in false)
    (function Failure error when error = refusal -> Lwt.return_true | error -> Lwt.fail error) in
  expect "private apply accepted both operations" refused;
  unchanged ()

let check ~prepare ~keys ~remove ~with_env path ~cold =
  let chain_id = "octra-devnet-9871-cluster" in
  let epoch_id = (Option.get (G.proof_key_activation_for_chain chain_id)).activation_epoch in
  let live = Filename.concat path "live" and replay = Filename.concat path "replay" in
  let packet = Filename.concat path "block.json" in
  let open_parent dir f = A.with_stores dir (fun store chaindata ->
    let* (context : A.context), (cursor : R.J.cursor), make =
      prepare ~chain_id ~epoch_id ~eic:R.E.genesis_root store chaindata in
    f context cursor make) in
  if cold then Lwt_main.run (open_parent replay (fun context cursor make ->
    match Yojson.Safe.from_file packet with
    | `List [`String previous; `String root; `List body; `List proofs; `String proof] ->
      expect "private pair replay parent differs" (cursor.prev_root = previous);
      let txs = List.map (fun json -> R.get (T.of_yojson json)) body in
      let receipts_json = List.map Yojson.Safe.Util.to_string proofs in
      let prepared = make txs receipts_json root in
      let saved = Base64.decode_exn proof |> Octra_consensus.C_codec.decode_finalize in
      expect "private pair replay accepted no votes"
        (certified prepared {saved with precommits = []} = Error "finality qc quorum");
      let prepared = R.get (certified prepared saved) in
      let* trace = R.run (A.deps context ~cursor ~prepared) ~cursor ~prepared in
      expect "private pair replay accounting differs"
        (trace.confirmed = R.hashes txs && trace.rejections = [] && trace.fees = Z.of_int 6000);
      Lwt.return_unit
    | _ -> failwith "invalid private pair packet"))
  else begin
    let a = wallet 'A' 'a' and b = wallet 'B' 'b' in
    let opening = P.enc_value_seeded b.pk b.sk 20L (seed 'o') in
    let payments = pair a b ~opening ~amount:20L ~timestamp:(float_of_int (epoch_id * 10)) in
    let inputs rule = List.map (fun (tx : T.t) ->
      let signer = List.find (fun wallet -> wallet.address = tx.from) [a; b] in
      signed_for rule signer tx) payments |> T.consensus_order in
    let txs = inputs (Octra_core.Tx_signature.Network chain_id) in
    let hashes = R.hashes txs in
    let initialize ?(reserve = Z.zero) dir =
      Unix.mkdir dir 0o700;
      A.with_stores dir (fun store _ ->
        let ledger = L.create store in
        let* () = Lwt_list.iter_s (fun wallet ->
          R.get (L.add_account_with_pubkey ledger wallet.address (Z.of_int 1_000_000) wallet.public);
          L.set_pvac_pubkey ledger wallet.address (Bytes.to_string (P.serialize_pubkey wallet.pk))) [a; b] in
        R.get (L.update_enc_balance ledger b.address (FB.encode_cipher opening));
        let* () = L.flush_dirty_lwt ledger in
        let* () = S.begin_epoch_batch store in
        let* () = Lwt_list.iter_s (fun (key, value) -> S.set_meta store key value)
          ["total_supply", "2000020"; "emission_remaining", Z.to_string reserve;
           "last_epoch", string_of_int (epoch_id - 1); "current_epoch", string_of_int epoch_id] in
        S.commit_epoch_batch store "private pair parent") in
    Unix.mkdir path 0o700;
    Fun.protect ~finally:(fun () -> remove path) (fun () -> Lwt_main.run (
      let* () = initialize live in
      let* () = initialize replay in
      let* ledger_root, index_root = open_parent live (fun context cursor make ->
        let provisional = make [] [] cursor.prev_root in
        let deps = A.deps context ~cursor ~prepared:provisional in
        let* batch = deps.preverify txs in
        expect "private pair preverify omitted an input" (batch.skipped = [] && R.W.txs batch = txs);
        let receipts = R.W.receipts_for_hashes batch.ready hashes in
        expect "private pair proof receipts differ"
          (List.map (fun r -> r.Octra_core.Preverify_receipt.tx_hash) receipts = hashes);
        let gate = R.G.create receipts in
        let* preview = deps.preview gate txs in
        let preview = R.get preview in
        let* unchanged = S.state_hash context.store in
        expect "private pair preview changed its parent"
          (R.E.folded_state_root ~ledger_state_root:unchanged ~epoch_index_root:cursor.eic = cursor.prev_root);
        expect "private pair preview accounting differs" (List.map fst preview.artifacts.confirmed = txs
          && preview.artifacts.rejected = [] && preview.artifacts.confirmed_fees = Z.of_int 6000);
        let _, index_root = R.E.next_root_from_hashes_i64 ~prev:cursor.eic
          ~epoch_id:cursor.epoch ~start_txid:cursor.txid hashes in
        let root = R.E.folded_state_root ~ledger_state_root:preview.post_state_root ~epoch_index_root:index_root in
        let receipts_json = R.O.encode (R.W.json_of_receipts receipts) [] in
        let prepared = make txs receipts_json root in
        let bare = prepared.R.J.record.finality.finalize in
        let precommits = List.map (fun (member, key) ->
          let vote = C.{chain_id; epoch_id = bare.epoch_id; round = bare.commit_round; vote_type = Precommit;
            proposal_id = bare.proposal_id; validator = member.address; signature = ""} in
          {vote with signature = Mirage_crypto_ec.Ed25519.sign ~key (Octra_consensus.C_hash.vote_sign_bytes vote)}) keys in
        let signed = {bare with precommits} in
        let prepared = R.get (certified prepared signed) in
        let deposit = List.find (fun tx -> tx.T.op_type = T.EncryptOp) txs in
        let kept = R.W.receipts_for_hashes batch.ready [T.hash deposit] in
        let* one = deps.preview (R.G.create kept) [deposit] in
        let one = R.get one in
        expect "one operation kept the second fee or root" (List.map fst one.artifacts.confirmed = [deposit]
          && one.artifacts.rejected = [] && one.artifacts.confirmed_fees = Z.of_int 3000
          && one.post_state_root <> preview.post_state_root);
        let one_body = make [deposit] (R.O.encode (R.W.json_of_receipts kept) []) root in
        expect "private pair certificate accepted one operation"
          (certified one_body signed = Error "private pair signed header differs");
        let proof = Octra_consensus.C_codec.encode_finalize signed |> Base64.encode_exn in
        Yojson.Safe.to_file packet (`List [`String cursor.prev_root; `String root;
          `List (List.map T.to_yojson txs); `List (List.map (fun raw -> `String raw) receipts_json); `String proof]);
        let* applied = (A.deps context ~cursor ~prepared).apply gate prepared in
        expect "private pair apply differs" (applied.result.post_state_root = preview.post_state_root
          && applied.index_root = index_root && applied.result.artifacts.confirmed_fees = Z.of_int 6000);
        Lwt.return (preview.post_state_root, index_root)) in
      let image = Unix.realpath Sys.executable_name in
      let* status = Lwt_process.exec (image, [|image; "private-pair-replay"; path|]) in
      expect "cold private pair replay failed" (status = Unix.WEXITED 0);
      Lwt_list.iter_s (fun dir -> A.with_stores ~readonly:true dir (fun store chaindata ->
        let* actual = S.state_hash store in
        expect "private pair reopened roots differ" (actual = ledger_root
          && snd (D.get_epoch_index_commitment chaindata epoch_id) = Some index_root);
        let* supply = S.get_meta store "total_supply" in
        let* reserve = S.get_meta store "emission_remaining" in
        expect "private movement changed supply or reserve" (supply = Some "2000020" && reserve = Some "0");
        let* held = Lwt_list.map_s (fun (wallet, balance, hidden) ->
          let* row = S.get_account store wallet.address in
          let row = Option.get row in
          expect ("private pair public balance or nonce differs: " ^ wallet.address)
            (row.balance = Z.of_int balance && row.nonce = 1);
          let cipher = R.get (FB.decode_cipher ~strict:true (Option.get row.encrypted_balance)) in
          let held = P.dec_value wallet.pk wallet.sk cipher in
          expect ("private pair decrypted balance differs: " ^ wallet.address) (held = hidden);
          print_endline (Yojson.Safe.to_string (`Assoc ["case", `String "private_pair";
            "store", `String (Filename.basename dir); "owner", `String wallet.address;
            "public", `String (Z.to_string row.balance); "private", `String (Int64.to_string held);
            "nonce", `Int row.nonce; "ledger_root", `String actual; "index_root", `String index_root]));
          Lwt.return (Z.of_int64 held)) [a, 996_990, 10L; b, 997_005, 15L] in
        let* visible = S.sum_balances store in
        let hidden = List.fold_left Z.add Z.zero held in
        let counted = Z.add visible hidden in
        expect "private pair supply differs from reopened accounts"
          (visible = Z.of_int 1_999_995 && hidden = Z.of_int 25 && supply = Some (Z.to_string counted));
        Lwt.return_unit)) [live; replay]);
    with_env ["OCTRA_CHAIN_ID", "octra-mainnet"; "OCTRA_BFT_RELEASE_PROFILE", "devnet_full_v1";
      "OCTRA_BFT_CRYPTO_PROFILE", "private_v1"; "OCTRA_BFT_ADMIT_OPS", "encrypt,decrypt"] (fun () -> Lwt_main.run (
      let dir = Filename.concat path "denied" in
      let reserve = Z.sub Octra_core.Denomination.max_supply (Z.of_int 2_000_020) in
      let* () = initialize ~reserve dir in
      A.with_stores dir (fun store data ->
        let previous = epoch_id - 1 in
        let epoch_hash, eic = R.E.next_root_from_hashes_i64 ~prev:R.E.genesis_root
          ~epoch_id:(Int64.of_int previous) ~start_txid:1L [] in
        D.begin_batch data;
        D.set_epoch_index_commitment data ~epoch_id:previous ~epoch_hash ~root:eic;
        D.commit_batch data;
        let* context, cursor, make = prepare ~chain_id:"octra-mainnet" ~epoch_id ~eic store data in
        let rule = Octra_core.Tx_signature.of_graph context.rules in
        expect "other network accepted private pair signatures"
          (List.for_all (fun tx -> Result.is_error (Octra_core.Tx_signature.check rule tx)) txs);
        denied_pair context cursor make (inputs rule) ~wallets:[a, None; b, Some (FB.encode_cipher opening)]
          ~reserve ~prior:(Some epoch_hash, Some eic)))))
  end