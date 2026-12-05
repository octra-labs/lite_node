(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module T = Octra_consensus.C_types
module D = Octra_consensus.C_driver
module H = Octra_consensus.C_hash
module Net = Octra_net
module Conn = Net.P2p_conn
module Frame = Net.P2p_frame
module A = Opening_payment

let node local (set : T.validator_set) epoch (member : T.validator_info) sign lookup =
  let chain_id = A.chain and id = Net.P2p_handshake.node_id_of_pubkey member.pubkey in
  let forbid () = failwith "unexpected method peer callback" in
  let swarm = Net.P2p_swarm.create ~local {listen_port = 1; chain_id; node_id = id;
    node_addr = member.address; pubkey_raw = member.pubkey; consensus_config_hash = String.make 32 'c';
    binary_hash = String.make 32 'b'; require_binary_hash = false; upgrade_plan = None; profile_plan = [];
    allowed_pubkeys = List.map (fun (m : T.validator_info) -> m.pubkey) set.validators;
    bootstrap_peers = []; max_peers = 1; sign_fn = sign; best_epoch_fn = (fun () -> Int64.pred epoch); best_root_fn = (fun () -> String.make 32 'r')} in
  let config = D.{chain_id; my_addr = member.address; sign_fn = sign;
    verify_fn = (fun who msg signature -> Option.fold ~none:false ~some:(fun pubkey_raw ->
      H.verify_ed25519 ~pubkey_raw ~msg ~signature) (T.pubkey_of_addr set who));
    role_can_vote = (fun () -> false); can_vote = (fun () -> false); execute_fn = (fun _ -> forbid ());
    verify_proposal = (fun _ -> forbid ()); verify_parent_commit = (fun ~epoch_id:_ _ -> forbid ());
    on_finalized = (fun ~validator_set:_ _ -> forbid ()); make_proposal = (fun _ -> forbid ());
    before_precommit_broadcast = (fun ~epoch_id:_ ~round:_ ~proposal_id:_ ~proposed_state_root:_ ~txid_hi:_
      ~proposal_wire:_ ~vote_wire:_ -> forbid ()); lookup_epoch_root = (fun _ -> None); local_head_epoch = (fun () -> Int64.pred epoch);
    lookup_bundle = lookup; lookup_catchup_range = (fun ~from_epoch:_ ~max_epochs:_ -> `NotFound);
    on_resource_attestation = (fun _ -> forbid ()); scheduled_validator_set_config = None;
    load_scheduled_validator_set_config = (fun () -> Lwt.return_none); resource_committee_config = None} in
  D.create ~config ~validator_set:set ~swarm ~start_height:epoch ~sync_log:(Octra_consensus.C_sync_log.memory ())
    ~relief_log:(Octra_consensus.C_relief_log.memory ()) ~vote_log:(Octra_consensus.C_vote_log.memory ())

let query ~owners ~members ~author ~voter ~body ~signed ~epoch_id ~proposal_id ~validate =
  let open Lwt.Syntax in
  let env = function "OCTRA_ADVERTISE_HOST" -> Some "127.0.0.1" | "OCTRA_PEERS" -> Some "127.0.0.1:2" | _ -> None in
  let* endpoint = Net.P2p_advertise.read ~env ~listen_port:1 in
  let local = A.ok endpoint and all = members.T.validators in
  let sender = List.find (fun (v : T.validator_info) -> v.address = author) all in
  let receiver = List.find (fun (v : T.validator_info) -> v.address = voter) all in
  A.require "method voter is author" (receiver.address <> sender.address);
  let sign (v : T.validator_info) = Mirage_crypto_ec.Ed25519.sign ~key:(List.assoc v.address owners) in
  let served = ref 0 in
  let b = node local members epoch_id sender (sign (if signed then sender else receiver))
    (fun id -> A.require "method peer queried another proposal" (id = proposal_id); incr served; Some body) in
  let a = node local members epoch_id receiver (sign receiver) (fun _ -> None) in
  let x, y = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let connect (d : D.t) (remote : T.validator_info) fd direction =
    let peer_id = Net.P2p_handshake.node_id_of_pubkey remote.pubkey in
    let conn = Conn.create ~peer_class:Net.P2p_frame_budget.Validator fd ~peer_id ~addr:"method-socket" ~direction in
    Hashtbl.add d.swarm.peers peer_id conn; conn in
  let left = connect a sender x Conn.Outbound and right = connect b receiver y Conn.Inbound in
  let start d conn msg = Conn.start conn ~on_message:(fun conn frame ->
    A.require "unexpected method peer frame" (frame.Frame.msg_type = msg); D.on_p2p_message d conn frame) in
  let readers = Lwt.join [start a left Frame.msg_bundle_response; start b right Frame.msg_query_bundle] in
  Lwt.finalize (fun () ->
    let+ reply = D.query_bundle a ~epoch_id ~proposal_id ~timeout_seconds:(if signed then 2. else 0.5) ~validate in
    A.require "method frame did not traverse both sockets"
      (!served = 1 && left.msg_count_in = 1 && right.msg_count_in = 1 && Hashtbl.length a.bundle_responses = 0);
    reply)
    (fun () -> let* () = Lwt.join [Conn.close left; Conn.close right] in readers)