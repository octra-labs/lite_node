(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module W = K.Fee_state
module T = K.Transaction
module R = K.Preverify_receipt
module P = K.Preverify_worker

let ok = function Ok x -> x | Error reason -> failwith reason
let need reason value = if not value then failwith reason
let rules chain_id = K.Rule_graph.create ~chain_id ~root_at:(fun _ -> K.Rule_graph.Missing)

let offer ?(chain_id = "octra-mainnet") ?encrypted_data ?(nonce = 1) op_type ou =
  let module E = Mirage_crypto_ec.Ed25519 in
  let bytes = String.make 32 'T' in
  let pub = E.priv_of_octets bytes |> Result.get_ok |> E.pub_of_priv |> E.pub_to_octets |> Base64.encode_exn in
  let address = K.Crypto.Address.address_from_pubkey pub in
  let tx = T.{from = address; to_ = address; amount = Z.zero; nonce; ou = Z.of_int ou; timestamp = 1.;
    op_type; encrypted_data; message = None; public_key = Some pub; signature = ""} in
  let signing = K.Tx_signature.Network chain_id in
  let signed = K.Tx_signature.sign signing tx (Base64.encode_exn bytes) in
  K.Tx_signature.check signing signed |> ok; signed

let receipt ?private_work tx =
  let stamp = String.make 64 'c' in
  let state = R.{pre_state_hash = stamp; source_cipher_hash = stamp; pvac_key_hash = stamp; transition_hash = None} in
  match P.transition_receipt ?private_work tx state stamp with
  | P.Ready row -> row
  | P.Skip reason | P.Defer reason -> failwith reason

let sample scope (parent : K.Head_record.t) count =
  let rules = rules (K.Reward_time.chain_id scope.K.Fee_policy.clock) in
  let confirmed = List.init count (fun i -> offer ~chain_id:(K.Rule_graph.chain_id rules) ~nonce:(i + 1) T.EncryptOp 3000) |> T.consensus_order in
  let receipts = P.json_of_receipts (List.map receipt confirmed) in
  W.demand ~rules ~height:(Int64.succ (Int64.of_int parent.epoch_id)) ~parent_root:parent.state_root ~confirmed receipts |> ok

let stage store series ~parent ~epoch_ts count = W.stage store series ~parent ~epoch_ts (sample series parent count)

let sent ?(first = 1) op count = List.init count (fun i -> offer ~nonce:(first + i) op 1000)

let outcome ?(charged = []) ?(unpaid = []) confirmed =
  let confirmed = T.consensus_order confirmed in
  let refused = List.map (fun tx -> tx, "declined", "charged") charged @ List.map (fun tx -> tx, "declined", "unpaid") unpaid in
  let rejected = K.Tx_outcome.build ~charged ~inputs:(confirmed @ charged @ unpaid) refused |> ok in
  confirmed, K.Tx_outcome.encode (P.json_of_receipts []) rejected

let lane_demand ?charged ?unpaid scope (parent : K.Head_record.t) sent =
  let confirmed, rows = outcome ?charged ?unpaid sent in
  W.demand ~rules:(rules (K.Reward_time.chain_id scope.K.Fee_policy.clock)) ~height:(Int64.succ (Int64.of_int parent.epoch_id))
    ~parent_root:parent.state_root ~confirmed rows |> ok

let check () =
  need "fee work without opening accepted" (W.demand ~rules:(rules "octra-mainnet") ~height:18L
    ~parent_root:(String.make 64 'd') ~confirmed:[] [] = Error "fee work needs the active opening");
  let paid = offer ~nonce:2 T.DecryptOp 73000 and free = offer ~nonce:4 T.KeySwitch 5300 in
  let first = offer T.EncryptOp 3230 and ready = offer ~nonce:3 T.ValidatorReady 1100 in
  let confirmed = T.consensus_order [first; ready] in
  let rejected = K.Tx_outcome.build ~charged:[paid] ~inputs:(first :: ready :: [paid; free])
    [paid, "declined", "charged"; free, "declined", "unpaid"] |> ok in
  let body rows = K.Tx_outcome.encode (P.json_of_receipts rows) rejected in
  let a = receipt first and b = receipt paid in
  let read confirmed rows = W.demand ~rules:(rules "price-study") ~height:18L ~parent_root:(String.make 64 'd') ~confirmed rows in
  let rows = body [a; b] in
  let market = read confirmed rows |> ok in
  need "confirmed and paid demand differs" (W.units market Pvac = Z.of_int 2
    && W.units market Fhe = Z.zero && W.units market Standard = Z.zero);
  let single = read [free] (P.json_of_receipts [receipt free]) |> ok in
  need "verification price crossed lanes" (W.units single Fhe = Z.one && W.units single Pvac = Z.zero);
  let missing = "missing_receipt:" ^ T.hash paid in
  need "missing paid receipt accepted" (read confirmed (body [a]) = Error missing);
  need "repeated receipt accepted" (read confirmed (body [b; a; b]) = Error ("duplicate_receipt:" ^ T.hash paid));
  need "unpaid receipt accepted" (read confirmed (body [a; b; receipt free])
    = Error ("orphan_receipt:" ^ T.hash free));
  need "changed proof units accepted" (Result.is_error (read confirmed (body [a; {b with cost = {b.cost with proof = 2}}])));
  need "repeated transaction counted" (Result.is_error (read [first; first] (P.json_of_receipts [a])));
  let kept, rows = outcome ~charged:(sent ~first:20 T.Standard 2) ~unpaid:(sent ~first:30 T.Standard 3)
    (sent ~first:10 T.Standard 5 @ sent ~first:40 T.ValidatorReady 4) in
  let plain = read kept rows |> ok in
  need "standard lane load differs" (W.units plain Standard = Z.of_int 7 && W.units plain Circle_metadata = Z.zero
    && W.units plain Pvac = Z.zero && W.units plain Fhe = Z.zero)