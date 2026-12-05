(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module Fold = K.Set_fold
module J = Yojson.Safe
module U = J.Util
module E = Mirage_crypto_ec.Ed25519

let get = Opening_chain.get
let need = Opening_chain.require

let view ~sha256 ~address dir packet height f =
  Archive_signers.wallet_epoch ~member:true ~sha256 ~recipient:address dir packet height (fun final root wire leaf ->
    let state = Fold.of_string (leaf ["meta"; Fold.meta_key]) |> get in
    let account = match K.Account_pack.data (leaf (K.Store_irmin.account_data_path address)) |> get with
      | Old a | Parts (a, _) -> a in
    f final root account state wire)

let captured ~rules ~address ~epoch state raw =
  let chain_id = Opening_pair.chain in
  let source = J.from_string raw in
  let height = Int64.of_int U.(member "epoch" source |> to_int) in
  let mark = Fold.{epoch = height; signature = Base64.decode_exn U.(member "signature" source |> to_string)} in
  let origin = Option.get (K.Rule_graph.stopped_parent rules) in
  let final = match Fold.find_final height state with
    | Some final -> final | None -> failwith "held vote has no finalized reference" in
  need "held vote differs from certified round or proposal"
    (final.round = Some U.(member "round" source |> to_int)
      && Octra_consensus.Finality_log.hex final.proposal_id = U.(member "proposal_id" source |> to_string));
  get (Fold.verify_mark_claim Fold.participating ~chain_id ~epoch ~address
    ~sets:[height, chain_id, origin.voters] mark state);
  need "held vote already credited" (not (List.mem height (Fold.receipt ~address state).marked));
  mark

let offer ~sha256 ~address ~key ~proof dir packet height =
  let pubkey = E.pub_to_octets (E.pub_of_priv key) and chain_id = Opening_pair.chain in
  let head = U.(member "head" (J.from_string packet) |> to_string) in
  let rules = Octra_node_runtime.Opening_release.stopped ~sha256 ~head packet |> get in
  view ~sha256 ~address dir packet height (fun final root account state _ ->
    let epoch = Int64.succ final.epoch_id in
    let mark = captured ~rules ~address ~epoch state proof in
    let parent = `String (Int64.to_string final.epoch_id) in
    let message = J.to_string (`Assoc ["duty_marks", `String (Fold.encode_marks [mark]);
      "consensus_pubkey", `String (Base64.encode_exn pubkey); "head_epoch", parent; "state_root", `String root;
      "chain_id", `String chain_id; "config_hash", `String (Option.get (K.Rule_graph.ready_config_hash rules));
      "catchup_head_epoch", parent; "head_proposal_id", `String (Octra_consensus.Finality_log.hex final.proposal_id)]) in
    let draft = K.Transaction.{from = address; to_ = address; amount = Z.zero; ou = Z.zero; nonce = account.nonce + 1;
      op_type = ValidatorReady; public_key = Some (Base64.encode_exn pubkey); message = Some message;
      timestamp = Unix.gettimeofday (); encrypted_data = None; signature = ""} in
    let signing = K.Tx_signature.assigned (Some rules) ~chain_id ~epoch |> get in
    let tx = Octra_node_runtime.Set_delivery.sign ~timed:true ~marks:true ~at:None ~signing
      ~key:(Base64.encode_exn (E.priv_to_octets key)) draft |> get in
    need "held vote owner cannot pay the fee" (Z.geq account.balance tx.ou);
    print_endline (J.to_string (`Assoc ["vote", `Int (Int64.to_int mark.epoch); "tx", K.Transaction.to_yojson tx;
      "id", `String (K.Transaction.hash tx); "nonce", `Int account.nonce; "balance", `String (Z.to_string account.balance)])))

let receipt ~sha256 ~address dir packet height vote =
  view ~sha256 ~address dir packet height (fun final root account state wire ->
    let credits = List.filter ((=) vote) (Fold.receipt ~address state).marked in
    let timed (id, tx) =
      need "unexpected wallet activity in the paid vote run"
        (tx.K.Transaction.op_type = ValidatorReady && Z.equal tx.amount Z.zero && Z.sign tx.ou > 0);
      let split = get (K.Reward_cycle.fees tx.ou) in
      `Assoc ["hash", `String id; "own", `Bool (tx.from = address); "nonce", `Int tx.nonce;
        "fee", `String (Z.to_string tx.ou); "author_fee", `String (Z.to_string split.proposer)] in
    print_endline (J.to_string (`Assoc ["root", `String root; "marks", `Int (List.length credits); "balance", `String (Z.to_string account.balance);
      "nonce", `Int account.nonce; "author", `Bool (final.header.creator_addr = address); "txs", `List (List.map timed wire)])))