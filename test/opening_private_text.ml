(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module P = K.Private_ledger
module T = K.Transaction

let run = Lwt_main.run
let need = Opening_chain.require

let check ledger address =
  let root () = run (K.Ledger.hash ledger) in
  let before = root () in
  List.iter (fun (op, expected) ->
    let tx = T.{from = address; to_ = address; amount = Z.zero; nonce = 1; ou = Z.of_int 1000;
      timestamp = 1.; signature = ""; public_key = None; message = None;
      encrypted_data = Some {|{"version":true}|}; op_type = op} in
    let field_policy = P.Unique_fields in
    let artifact = run (P.preverify_private_artifact ~registered:false ~keyed:false
      ~field_policy ~strict:true ledger tx) |> Result.get_ok in
    let result = run (P.bind_private_artifact ~registered:false ~keyed:false
      ~field_policy ~strict:true ledger tx artifact) in
    let fail = match result with
        | P.Private_artifact_invalid rejection -> rejection.private_error
        | _ -> failwith "malformed payment was not rejected" in
      let prepared = match op with
        | T.StealthOp -> Result.map ignore (run (P.prepare_stealth_plan ~registered:false ~field_policy ledger tx))
        | T.ClaimOp -> Result.map ignore (run (P.prepare_claim_plan ~field_policy ledger tx))
        | _ -> assert false in
      need "private preparation and verification differ" (prepared = Error fail);
      let row reason = K.Tx_outcome.{position = 0; tx; error_type = "version_rejected"; reason; charged = false} in
      need "private refusal at opening differs" (fail.tag = "version_rejected" && fail.user_reason = expected &&
        K.Tx_outcome.encode_rejection (row fail.reason) = K.Tx_outcome.encode_rejection (row expected)))
    T.[StealthOp, "unsupported stealth transfer format"; ClaimOp, "unsupported private claim format"];
  need "private refusal wrote wallet state" (root () = before)