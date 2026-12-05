(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Pay = Cipher_payment
module Tx = Octra_core.Transaction

let () =
  match Array.to_list Sys.argv with
  | [_; target] ->
    let inputs = List.init 65 (fun i ->
      Pay.deposit ~fee:5001 ~timestamp:0.001 (Pay.batch_wallet i)
        (Pay.seed (Char.chr (32 + i))) (Pay.seed (Char.chr (128 + i))) |> Tx.to_yojson) in
    Yojson.Safe.to_file target (`List inputs)
  | _ -> failwith "payment input path required"