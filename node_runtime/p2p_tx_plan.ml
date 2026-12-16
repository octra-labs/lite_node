(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type action =
  | Request of { missing : string list; held : string list }
  | Serve of string list
  | Receive of {
      hash : string;
      tx_json : string;
    }
  | Refuse of {
      hash : string;
      reason : string;
    }
  | Legacy

type tx_check =
  | Decoded of Octra_core.Transaction.t
  | Order of Octra_core.Transaction.fee_order
  | Decode_error of string
  | Hash_mismatch of {
      advertised : string;
      actual : string;
    }

let plan_get ?cfg ~has hashes =
  match cfg with
  | None -> Octra_net.P2p_tx_gossip_guard.plan_get ~has hashes
  | Some cfg -> Octra_net.P2p_tx_gossip_guard.plan_get ~cfg ~has hashes

let plan ?cfg ~has payload =
  match Octra_net.P2p_tx_gossip.decode payload with
  | Octra_net.P2p_tx_gossip.Inv hashes ->
    let missing, held = Octra_net.P2p_tx_gossip_guard.inventory ?cfg ~has hashes in
    Request { missing; held }
  | Octra_net.P2p_tx_gossip.Get hashes -> Serve (plan_get ?cfg ~has hashes)
  | Octra_net.P2p_tx_gossip.Tx { hash; tx_json } -> Receive { hash; tx_json }
  | exception Octra_net.P2p_tx_gossip.Refused { hash; reason } -> Refuse { hash; reason }
  | exception ((Out_of_memory | Stack_overflow | Lwt.Canceled) as error) -> raise error
  | exception _ -> Legacy

let check_tx ~metered ~hash ~tx_json =
  try
    match Tx_view.read_member ~metered (Octra_core.Json_tree.read tx_json) with
    | Error e -> Decode_error e
    | Ok tx ->
      let actual = Octra_core.Transaction.request_id tx in
      if actual <> hash then Hash_mismatch { advertised = hash; actual }
      else (match tx with Exact item -> Decoded item | Budgeted order -> Order order)
  with
  | (Out_of_memory | Stack_overflow | Lwt.Canceled) as error -> raise error
  | error -> Decode_error (Printexc.to_string error)