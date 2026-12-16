(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Hand = Octra_net.P2p_handshake
module Peers = Octra_net.P2p_peer_record
module Plan = Octra_net.P2p_upgrade_plan

let check take ~chain_id ~who ~h ~k =
  let peer = Hand.node_id_of_pubkey k in
  let hello = Hand.{chain_id; proto_version = proto_version_current; node_id = peer; node_addr = who; pubkey = k;
    consensus_config_hash = h; listen_port = 4040; best_epoch = 7L; best_root = k; nonce = h; signature = ""} in
  take "peer_identity" (Digestif.SHA256.(to_raw_string (of_hex peer)));
  if Peers.node_id_of_pubkey k <> peer then failwith "peer identities differ";
  take "p2p_hello" (Hand.hello_sign_bytes hello);
  take "p2p_hello_ack" (Hand.hello_ack_sign_bytes {hello; challenge_nonce = k; signature = ""});
  take "p2p_hello_finish" (Hand.hello_finish_sign_bytes {chain_id; consensus_config_hash = h;
    initiator_node_id = peer; responder_node_id = "other"; initiator_nonce = h; responder_nonce = k; signature = ""});
  take "p2p_profile" (Hand.profile_sign_bytes ~chain_id ~node_id:peer {epoch = 7L; config_hash = h; signature = ""});
  take "p2p_transport_config" (Peers.transport_config_hash ~config_hash:h ~binary_hash:k);
  take "p2p_peer_record" (Peers.sign_bytes {chain_id; node_id = peer; node_addr = who; pubkey = k; binary_hash = h;
    config_hash = k; host = "localhost"; port = 4040; features = ["sync"]; ts = 11L; signature = ""});
  take "p2p_upgrade_schedule" (Plan.schedule_hash ~base_config_hash:h {activate_epoch = 7L; target_binary_hash = k;
    target_config_hash = h; rollback = None})