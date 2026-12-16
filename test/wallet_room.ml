(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module T = Octra_core.Transaction
module N = Octra_node_runtime
module P = N.Consensus_proposal

let need reason ok = if not ok then failwith reason

let check () =
  let a, b = Opening_cipher.owners () in
  let first = First_wallet.entry a and second = First_wallet.entry b in
  let mode = Octra_core.Tx_signature.Network Opening_payment.chain in
  let payment = Octra_core.Tx_signature.sign mode {first with op_type = T.Standard; nonce = 2; to_ = b.address;
    amount = Z.one; message = None; encrypted_data = None; signature = ""} a.signing in
  let later = Octra_core.Tx_signature.sign mode {payment with from = b.address; to_ = a.address;
    public_key = Some b.public; signature = ""} b.signing in
  List.iter (fun tx -> need "wallet signature differs" (Octra_core.Tx_signature.verify mode tx (Option.get tx.T.public_key)))
    [first; second; payment; later];
  let env = N.Startup_runtime_limits.{int_value = (fun _ default -> default); opt = (fun _ -> None)} in
  let limits = N.Startup_runtime_limits.proposal_limits env ~default_max_ou:(Z.of_int 20_000_000) in
  let bytes tx = String.length (Yojson.Safe.to_string (T.to_yojson tx)) in
  let x = bytes first and y = bytes second and z = bytes payment in
  let room limit txs expected skipped =
    let result = P.cap ~limits:{limits with max_bytes = limit} txs in
    need "proposal selection differs" (result.txs = expected && result.skipped = skipped);
    need "proposal byte total differs" (result.totals.bytes = List.fold_left (fun total tx -> total + bytes tx) 0 expected) in
  let pair = [first; second] and all = [first; second; payment] in
  room (x + z) [first; payment] [first; payment] 0;
  room (x + y - 1) pair [first] 1;
  room (x + y) pair pair 0;
  let inputs = [first; second; later; payment] in
  let check limits =
    let result = P.cap ~limits inputs in
    need "selected payment or sender prefix differs" (result.txs = [first; payment] && result.skipped = 2);
    need "selected costs differ" (result.totals = P.totals [first; payment] && P.within_limits ~limits result.txs);
    let again = P.cap ~limits result.txs in
    need "selection changed on second pass" (again.txs = result.txs && again.skipped = 0) in
  let cost tx = Octra_core.Resource_lanes.proposal_ou tx in
  let byte_room = {limits with max_bytes = x + z + bytes later} in
  check byte_room;
  check {limits with max_bytes = x + y + z + bytes later; max_ou = Z.add (cost first) (cost payment)};
  room (x + y + z + bytes later) inputs inputs 0;
  let module W = Octra_core.Preverify_worker in
  let module R = Octra_core.Preverify_receipt in
  let ready tx =
    let receipt = if tx.T.op_type = T.Standard then None else Some (Result.get_ok
      (R.for_tx ~input_hash:(W.input_hash tx) ~output_hash:(W.output_hash tx "ok") ~ok:true ~reason:"" tx)) in
    ({tx; receipt} : W.ready) in
  let run_many txs = Lwt.return ({ready = List.map ready txs; skipped = []} : W.batch) in
  let proposal = Lwt_main.run (P.build_preverify ~limits:byte_room ~run_many inputs) in
  need "proposal inputs and receipts differ" (proposal.txs = [first; payment]
    && proposal.tx_hashes = List.map T.hash proposal.txs
    && List.map (fun r -> r.R.tx_hash) proposal.receipts = [T.hash first]);
  let mixed = P.cap ~limits all in
  let kept = List.fold_left (fun total tx -> total + bytes tx) 0 mixed.txs in
  need "default proposal byte count differs" (kept = mixed.totals.bytes && kept <= limits.max_bytes);
  Printf.printf "first_bytes = %d second_bytes = %d payment_bytes = %d pair_bytes = %d default_bytes = %d included = %d payment = %b\n"
    x y z (x + y) limits.max_bytes (List.length mixed.txs) (List.mem payment mixed.txs)