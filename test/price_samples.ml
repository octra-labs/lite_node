(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module S = K.Store_irmin
module Tx = K.Transaction

let run = Lwt_main.run
let need = Opening_payment.require
let ok = Opening_payment.ok

let proof_ids tx =
  let fields = Yojson.Safe.from_string (Option.get tx.Tx.encrypted_data) in
  let names = match tx.op_type with
    | Tx.EncryptOp -> ["zero_proof"]
    | Tx.DecryptOp -> ["zero_proof"; "range_proof_balance"]
    | _ -> failwith "unexpected sample operation" in
  List.map (fun name -> Yojson.Safe.Util.(member name fields |> to_string) |> Opening_chain.digest) names

let time () =
  let cpu = Unix.times () in
  Mtime_clock.elapsed_ns (), cpu.tms_utime +. cpu.tms_stime, cpu.tms_cutime +. cpu.tms_cstime

let measure rules store root key source address index seen (op, tx) =
  need "sample transaction terms differ" (tx.Tx.op_type = op && tx.from = address && tx.to_ = address
    && tx.nonce = 1 && tx.amount = Z.of_int 10 && tx.ou = Z.of_int 5000);
  K.Tx_signature.check (Network (K.Rule_graph.chain_id rules)) tx |> ok;
  let proofs = proof_ids tx in
  need "proof sample repeated" (List.for_all (fun id -> not (List.mem id seen)) proofs);
  let start, parent, children = time () in
  let wire = Price_payment.prepare rules store 11 [tx] in
  let stop, own, waited = time () in
  let name = Tx.op_type_to_string tx.op_type in
  let receipt = match K.Preverify_commit.receipts_of_strings wire |> ok with
    | [one] -> one | _ -> failwith "sample needs one receipt" in
  let state = Option.get receipt.state in
  need "sample receipt belongs to other work" (receipt.ok && receipt.reason = "" && receipt.tx_hash = Tx.hash tx
    && receipt.lane = K.Resource_lanes.Pvac && receipt.cost.proof = 1 && state.pre_state_hash = K.Preverify_worker.state_hash root
    && state.source_cipher_hash = source && state.pvac_key_hash = key && Option.is_some state.transition_hash);
  let bytes = Yojson.Safe.to_string (Tx.to_yojson tx) in
  Printf.printf "event = price_sample op = %s pair = %d bytes = %d sha256 = %s elapsed_ns = %Ld node_us = %.0f worker_us = %.0f\n%!"
    name index (String.length bytes) (Opening_chain.digest bytes) (Int64.sub stop start) (1e6 *. (own -. parent)) (1e6 *. (waited -. children));
  proofs @ seen, (if index = 0 then 0. else waited -. children)

let check inputs _ profile store _ _ =
  let module W = K.Pvac_verify_worker in
  need "sample needs separate workers" (W.capacity = 2 && Option.is_some (W.worker_path ()));
  let rules = Price_payment.graph (Price_payment.anchor store) profile in
  let _, wallet = Opening_cipher.owners () in
  let raw = run (S.get_encrypted_balance store wallet.address) in
  let opening = K.Crypto.FheBalance.decode_cipher ~strict:true raw |> ok in
  need "sample opening amount differs" (Pvac_ffi.dec_value wallet.pk wallet.sk opening = 600000L);
  let root = run (S.state_hash store) and key = Option.get (run (S.get_pvac_hash store wallet.address)) in
  let source = Opening_chain.digest raw in
  let payload = In_channel.with_open_bin inputs In_channel.input_all in
  let rows = Yojson.Safe.(from_string payload |> Util.to_list) in
  need "sample pair count differs" (List.length rows = 7);
  let rec pairs i seen enc dec = function
    | [] ->
      need "sample had no worker CPU" (enc > 0. && dec > 0.);
      need "verification wrote to the ledger" (run (S.state_hash store) = root);
      Printf.printf "event = price_samples operations = 2 pairs = 6 warmup = 1 inputs = %s status = passed\n%!" (Opening_chain.digest payload)
    | `List [a; b] :: rest ->
      let sample raw =
        let tx = Tx.of_network_yojson raw |> ok in
        need "sample signer differs" (Tx.verify tx wallet.public);
        K.Tx_signature.sign (K.Tx_signature.of_graph rules) tx wallet.signing in
      let credit = Tx.EncryptOp, sample a and debit = Tx.DecryptOp, sample b in
      let trial = measure rules store root key source wallet.address i in
      let seen, a = trial seen (if i mod 2 = 0 then credit else debit) in
      let seen, b = trial seen (if i mod 2 = 0 then debit else credit) in
      let credit, debit = if i mod 2 = 0 then a, b else b, a in
      pairs (i + 1) seen (enc +. credit) (dec +. debit) rest
    | _ -> failwith "sample pair differs" in
  pairs 0 [] 0. 0. rows