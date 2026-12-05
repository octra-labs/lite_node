(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module A = Opening_payment
module G = Table_program
module T = K.Transaction
module X = K.Epoch_exec

let run = Lwt_main.run
let need = A.require

let check graph store members parent height encrypt call =
  let root = run (K.Store_irmin.state_hash store) and stamp = 0.25 in
  let txs = [encrypt; call] in
  need "encrypt must precede Circle" (T.consensus_order txs = txs);
  let wire tx = G.prepare graph store members parent height stamp root [tx] in
  let native = wire encrypt and circle = wire call in
  let rows wire = K.Preverify_commit.receipts_of_strings wire |> A.ok in
  let receipts = rows (native @ circle) in
  need "block receipts differ" (List.map (fun (r : K.Preverify_receipt.t) -> r.tx_hash)
    receipts = List.map T.hash txs);
  let preview ~capture receipts items () =
    A.proposed ~capture ~receipts ~max_fhe:2 graph store (K.Ledger.create store)
      members (Some parent) height stamp root items in
  let author items =
    let held = ref [] in
    let result, partial = run (K.Exec_resource.preview ~accept:(fun () -> true)
      ~defer:(fun hash _ -> held := hash :: !held) (preview ~capture:true (rows native) items)) in
    result, partial, !held in
  let _, partial, held = author txs in
  need "author did not defer just the two-check Circle" (partial && held = [T.hash call]);
  let retry, partial, held = author [encrypt] in
  let only tx result =
    let result : X.exec_result = A.ok result in
    need "single transaction did not fit" (List.map fst result.artifacts.confirmed = [tx]
      && result.artifacts.rejected = [] && Z.equal result.artifacts.confirmed_fees tx.T.ou) in
  only encrypt retry;
  need "author deferred the encrypt on retry" (not partial && held = []);
  only call (run (preview ~capture:false (rows circle) [call] ()));
  let reason = Result.fold ~ok:(fun _ -> "accepted") ~error:Fun.id
    (run (preview ~capture:false receipts txs ())) in
  need ("checker slot result = " ^ reason) (G.holds reason "block private units exceed slots");
  need "slot previews moved the parent" (run (K.Store_irmin.state_hash store) = root)