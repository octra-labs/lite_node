(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module B = Octra_consensus.C_engine
module C = Octra_consensus.C_types
module H = Octra_consensus.C_hash
module P = Octra_consensus.C_parent_commit
module R = Octra_node_runtime.Opening_release
module Wire = Octra_consensus.C_codec

let need why holds = if not holds then failwith why
let ok = function Ok x -> x | Error why -> failwith why
let hex = Octra_consensus.Finality_log.hex
let line () = Base64.decode_exn (read_line ())
let output = Unix.out_channel_of_descr (Unix.dup Unix.stdout)
let sign_fn _ = failwith "opening vote used the wallet signer"

let check dir address =
  let row = match Octra_core.Wal.read_pending_commits dir with
    | [r] -> r | _ -> failwith "expected one saved proposal" in
  let p = Wire.decode_propose (Base64.decode_exn (Option.get row.proposal_b64)) in
  let epoch = p.epoch_id and pid = H.proposal_id p.header in
  let archive = ok (R.archive ()) in
  let trust, _ = ok (R.sealed ~predecessor:archive.predecessor ~sha256:archive.sha256 archive.raw) in
  let parent = Option.get (Octra_core.Rule_graph.first_parent trust.rules ~epoch) in
  let set = parent.voters and policy = Option.get (Octra_core.Rule_graph.table_quorum (Option.get trust.rules)) in
  let allowed = ref true in
  let engine () = B.create_for_policy ~opening_height:epoch policy ~chain_id:p.chain_id ~my_addr:address
    ~validator_set:set ~start_height:epoch ~can_vote:(fun () -> !allowed) in
  let node = engine () in
  let verify_fn who msg signature = Option.fold ~none:false ~some:(fun pubkey_raw ->
    H.verify_ed25519 ~pubkey_raw ~msg ~signature) (C.pubkey_of_addr set who) in
  let execute_fn (q : C.propose) = q.parent_commit = None && q.tx_hashes = []
    && hex (H.proposal_id q.header) = row.proposal_id && q.epoch_id = Int64.succ (Int64.of_int parent.head.epoch_id) in
  need "expected four opening members" (set.n = 4 && C.is_validator set address);
  B.on_propose node p ~verify_fn ~execute_fn ~sign_fn;
  let sent () = List.filter_map (function B.SendVote (v, _) -> Some v | _ -> None) (B.drain_outputs node) in
  let phase kind =
    let count () = (B.vote_set_for node kind).count_total in
    need "unsigned opening vote counted or sent" (count () = 0 && sent () = []);
    let request = Option.get (B.current_vote_request node) in
    let v = request.unsigned in
    need "engine requested another vote" (v.proposal_id = pid && v.vote_type = kind && v.validator = address);
    Printf.fprintf output "ask %d %d %s\n%!" v.round (C.vote_type_to_u8 kind) (hex v.proposal_id);
    let foreign = line () in
    let signature = line () in
    if kind = C.Prevote then begin
      let other = engine () in
      B.on_propose other p ~verify_fn ~execute_fn ~sign_fn;
      let original = Option.get (B.current_vote_request other) in
      need "another request accepted the reply" (not (B.receive_local_signature other ~request ~signature ~sign_fn));
      B.realign_round other 1;
      need "old round accepted the signer reply"
        (not (B.receive_local_signature other ~request:original ~signature ~sign_fn) && other.prevotes.count_total = 0)
    end;
    let receive signature = B.receive_local_signature node ~request ~signature ~sign_fn in
    need "foreign opening signature was not from a peer" (List.exists (fun (peer : C.validator_info) ->
      peer.address <> address && H.verify_vote ~pubkey_raw:peer.pubkey {v with signature = foreign}) set.validators);
    need "foreign opening signature counted" (not (receive foreign));
    need "incorrect opening signature counted" (not (receive (String.make 64 '\000')));
    allowed := false;
    need "signer reply ignored readiness" (not (receive signature));
    allowed := true;
    need "refused reply changed the vote set" (count () = 0 && sent () = []);
    need "opening vote reply was not accepted once" (receive signature && not (receive signature) && count () = 1);
    (match sent () with
     | [vote] when vote = {v with signature} ->
       Printf.fprintf output "vote %s\n%!" (Base64.encode_exn (Wire.encode_vote vote))
     | _ -> failwith "accepted opening vote was not sent once");
    let peer () =
      let q = Wire.decode_vote (line ()) in
      need "foreign peer vote differs" (q.epoch_id = epoch && q.round = v.round && q.chain_id = v.chain_id
        && q.proposal_id = pid && q.vote_type = kind && q.validator <> address
        && H.verify_vote ~pubkey_raw:(Option.get (C.pubkey_of_addr set q.validator)) q);
      B.on_vote node q ~sign_fn in
    peer ();
    need "two members advanced the opening quorum" (count () = 2 && node.pending_finalized = None
      && B.current_vote_request node = None);
    peer ();
    need "three member votes were not counted" (count () = 3) in
  phase C.Prevote;
  phase C.Precommit;
  let f = Option.get node.pending_finalized in
  let cert = C.{validator_set = set; certificate = certificate_of_finalize f} in
  let expect = P.{chain_id = p.chain_id; epoch_id = epoch; proposal_id = pid;
    state_root = p.header.proposed_state_root; validator_set_hash = Octra_consensus.C_config.validator_set_hash set} in
  need "opening certificate differs" (P.validate ~policy expect cert = P.Valid && List.length (P.participants cert) = 3);
  Printf.fprintf output "cert %s\n%!" (String.concat "," (List.sort String.compare (P.participants cert)))

let () = match Array.to_list Sys.argv with
  | [_; dir; address] -> Unix.dup2 Unix.stderr Unix.stdout; check dir address
  | _ -> failwith "expected opening archive and signer address"