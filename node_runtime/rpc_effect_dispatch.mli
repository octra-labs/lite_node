(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type 'handler route = string * 'handler

type 'handler handlers = {
  staging_remove : 'handler;
  register_public_key : 'handler;
  register_pvac_pubkey : 'handler;
  private_transfer : 'handler;
}

type 'handler groups = {
  staging : 'handler route list;
  mutation : 'handler route list;
}

val submission : program:Submit_rpc.program option -> validate:Submit_rpc.validate ->
  (Yojson.Safe.t -> Submit_rpc.rpc_result Lwt.t) route list

val priced_submission : required:(Octra_core.Transaction.t -> Tx_view.price Lwt.t) -> accept:Submit_rpc.accept ->
  program:Submit_rpc.program option -> (Yojson.Safe.t -> Submit_rpc.rpc_result Lwt.t) route list

val dispatch :
  'handler handlers ->
  'handler groups