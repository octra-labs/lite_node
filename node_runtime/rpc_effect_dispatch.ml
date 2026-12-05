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

let route name handler =
  [name, handler]

let priced_submission ~required ~accept ~program =
  [ "octra_submit", Submit_rpc.pinned ?program ~required ~accept;
    "octra_submitBatch", Submit_rpc.batch ?program ~accept ]

let submission ~program ~validate =
  priced_submission ~required:(fun _ -> Lwt.return Tx_view.Unpriced) ~accept:(Submit_rpc.unpinned validate) ~program

let dispatch h =
  {
    staging =
      route "staging_remove" h.staging_remove;
    mutation =
      route "octra_registerPublicKey" h.register_public_key
      @ route "octra_registerPvacPubkey" h.register_pvac_pubkey
      @ route "octra_privateTransfer" h.private_transfer;
  }