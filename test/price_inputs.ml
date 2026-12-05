(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Pay = Cipher_payment
module Tx = Octra_core.Transaction

let () =
  let wallet = Pay.wallet 'B' 'k' in
  let opening = Pvac_ffi.enc_value_seeded wallet.pk wallet.sk 600000L (Pay.seed 'o') in
  let pairs = List.init 7 (fun i ->
    let seed k = Char.chr (5 * i + k + 1) in
    let credit = Pay.deposit ~fee:5000 ~timestamp:0.001 wallet (Pay.seed (seed 0)) (Pay.seed (seed 1)) in
    let debit = Pay.withdraw ~fee:5000 ~timestamp:0.001 ~nonce:1 wallet ~opening ~balance:600000L 10L (seed 2) (seed 3) (seed 4) in
    `List [Tx.to_yojson credit; Tx.to_yojson debit]) in
  Yojson.Safe.to_file Sys.argv.(1) (`List pairs)