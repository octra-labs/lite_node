(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Octra_consensus
module C = C_types
module D = C_driver
module E = C_engine
module V = C_vote_log
module W = Octra_core.Wal
module F = Octra_net.P2p_frame

type outcome = Saved | Refused | Moved | Foreign | Silent | Closed | Unstored | Superseded | Late | Late_foreign
  | Late_nil | Wrong_nil | Late_lock | Step_block | Step_nil | Step_foreign | Saved_reply | Other_receipt | Other_vote

let need message value = if not value then failwith message
let run task = Lwt_main.run (Lwt_unix.with_timeout 5. (fun () -> task))

let rec until check =
  if check () then Lwt.return_unit else Lwt.bind (Lwt_unix.sleep 0.001) (fun () -> until check)

let check_output_owner () =
  let module A = C_output_actor in
  let open Lwt.Syntax in
  let first, finish = Lwt.task () in
  let turns = ref 0 and failures = ref 0 in
  let fail _ = incr failures in
  let step () =
    incr turns;
    match !turns with
    | 1 -> let+ () = first in A.Continue
    | 2 -> Lwt.return A.Stop
    | _ -> failwith "extra output turn"
  in
  let task = A.drain ~step ~fail in
  Lwt.cancel task;
  need "caller cancelled active output" (Lwt.is_sleeping first);
  Lwt.wakeup finish ();
  Lwt.cancel task;
  run task;
  need "output lost between turns" (!turns = 2 && !failures = 0);
  let exception Closed in
  let wait, stop = Lwt.task () in
  let failed = A.drain ~step:(fun () -> wait) ~fail in
  Lwt.wakeup_exn stop Closed;
  need "output error lost" (match Lwt.state failed with Lwt.Fail Closed -> true | _ -> false);
  need "output error counted twice or omitted" (!failures = 1)

let check make (offer : C.propose) signed verify_fn =
  check_output_owner ();
  let chain_id = offer.chain_id and epoch_id = offer.epoch_id and round = offer.round in
  let pid = C_hash.proposal_id offer.header in
  List.iter (fun outcome -> Test_workspace.with_dir "opening-delivery" (fun data ->
    let asks, output = Lwt_unix.pipe ~cloexec:true () and input, replies = Lwt_unix.pipe ~cloexec:true () in
    let preparing = ref false in
    let writing, resume = Lwt.wait () in
    let preserve members vote proposal contents =
      preparing := true;
      let open Lwt.Syntax in
      let* () = if outcome = Superseded then writing else Lwt.return_unit in
      Octra_node_runtime.Opening_offer.save ~dir:data members vote proposal contents in
    let delayed = List.mem outcome [Saved_reply; Other_receipt; Other_vote] in
    let signer = C_opening_pipe.create ~preserve ~timeout:(if outcome = Silent || delayed then 0.2 else 10.) ~input ~output in
    let reads = Lwt_io.of_fd ~mode:Lwt_io.Input asks and writes = Lwt_io.of_fd ~mode:Lwt_io.Output replies in
    let waiting, release = Lwt.wait () in
    let entered = ref false in
    let live = ref None in
    let before ~epoch_id ~round ~proposal_id ~proposed_state_root ~txid_hi ~proposal_wire ~vote_wire =
      entered := true;
      let open Lwt.Syntax in
      let* ok = waiting in
      Lwt.return (ok && Octra_node_runtime.Consensus_proposal.handle_before_precommit
        {chain_id; validator_set = (fun () -> (Option.get !live).D.engine.vs); current_tx_hashes = (fun () -> []);
         cached_bundle = (fun id -> if id = pid then Some ([], [], []) else None);
         sync_bundle = (fun ~tx_hashes:_ ~txs:_ ~receipts_json:_ -> failwith "unexpected bundle write");
         mark_unsynced = (fun () -> ()); write_pending = W.write_pending_commit data; now = (fun () -> offer.header.ts)}
        ~epoch_id ~round ~proposal_id ~proposed_state_root ~txid_hi ~validator_addr:"val0" ~proposal_wire ~vote_wire) in
    let node : D.t = make signer (V.disk ~data_dir:data) before in
    live := Some node;
    let e = node.engine in
    let fd, peer = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
    let conn = Octra_net.P2p_conn.create ~peer_class:Octra_net.P2p_frame_budget.Validator fd
      ~peer_id:"opening-peer" ~addr:"local" ~direction:Octra_net.P2p_conn.Inbound in
    Hashtbl.add node.swarm.peers conn.peer_id conn;
    let votes = ref [] in
    let rec hear () = let open Lwt.Syntax in
      let* frame = Lwt_mvar.take conn.write_queue in
      if frame.F.msg_type = F.msg_cons_vote then votes := C_codec.decode_vote frame.payload :: !votes;
      hear () in
    let hearing = hear () in
    let saved () = V.round_votes (V.disk ~data_dir:data) ~chain_id ~validator:"val0" ~epoch_id ~round |> Result.get_ok in
    let poll () = run (D.process_outputs node) in
    let ask ?(turn = round) ?(id = pid) kind =
      let row = Bytes.create 37 in
      run (Lwt_io.read_into_exactly reads row 0 37);
      need "signer received another decision" (Bytes.get_int32_be row 0 = Int32.of_int turn
        && Char.code (Bytes.get row 4) = C.vote_type_to_u8 kind && Bytes.sub_string row 5 32 = id) in
    let reply (vote : C.vote) = run (Lwt_io.write writes vote.signature); run (Lwt_io.flush writes) in
    let previous = Sys.signal Sys.sigpipe Sys.Signal_default in
    Fun.protect ~finally:(fun () ->
      Sys.set_signal Sys.sigpipe previous;
      Lwt.cancel hearing; run (D.stop node); run (Lwt_io.abort reads); run (Lwt_io.abort writes);
      run (Octra_net.P2p_conn.close conn); run (Lwt_unix.close peer)) (fun () ->
      if outcome = Closed then run (Lwt_io.abort reads);
      E.on_propose e offer ~verify_fn ~execute_fn:(fun _ -> true) ~sign_fn:node.config.sign_fn;
      let started = D.process_outputs node in
      run (Lwt.pick [started; Lwt.map (fun () -> failwith "driver waited for signer") (Lwt_unix.sleep 0.05)]);
      if outcome <> Closed then ask C.Prevote;
      poll ();
      need "unsigned prevote acquired weight" (e.prevotes.count_total = 0 && !votes = [] && saved () = []);
      let first = signed C.Prevote "val0" and final = signed C.Precommit "val0" in
      let local vote turn id =
        let unsigned = {vote with C.round = turn; proposal_id = id; signature = ""} in
        {unsigned with C.signature = node.config.sign_fn (C_hash.vote_sign_bytes unsigned)} in
      let advance () =
        let turn = e.state.round + 1 in
        E.realign_round e turn;
        E.on_timeout e ~step:C.ProposeStep ~round:turn ~generation:e.generation ~sign_fn:node.config.sign_fn in
      let next_prevote expected =
        let turn = e.state.round and id = Octra_net.Hash_domain.nil_hash in
        ask ~turn ~id C.Prevote;
        let next = local first turn id in
        reply next;
        run (until (fun () -> List.mem next !votes));
        let current = V.round_votes (V.disk ~data_dir:data) ~chain_id ~validator:"val0" ~epoch_id ~round:turn in
        need "replacement prevote differs from disk" (current = Ok [next] && !votes = next :: expected
          && node.vote_log_issue = None) in
      if outcome = Late || outcome = Late_foreign then advance ();
      let stepped = delayed || List.mem outcome [Step_block; Step_nil; Step_foreign] in
      if stepped then begin
        if outcome = Step_nil then E.on_timeout e ~step:C.PrevoteStep ~round ~generation:e.generation ~sign_fn:node.config.sign_fn
        else List.iter (fun who -> E.on_vote e (signed C.Prevote who) ~sign_fn:node.config.sign_fn) ["val1"; "val2"; "val3"];
        need "precommit did not supersede the pending prevote" (e.state.step = C.PrecommitStep && e.state.round = round)
      end;
      let lock = e.state.locked_round, e.state.locked_value in
      if delayed then begin
        let write raw = run (Lwt_io.write writes raw); run (Lwt_io.flush writes) in
        let signature = (if outcome = Other_vote then signed C.Prevote "val1" else first).signature in
        write (String.sub signature 0 11);
        let frame = Bytes.create 69 in
        (try run (Lwt_io.read_into_exactly reads frame 0 69) with End_of_file -> failwith "no saved-decision query after the vote deadline");
        let row = Bytes.to_string frame in
        need "timed out request was issued as another vote" (String.get_int32_be row 0 = Int32.of_int round
          && Char.code row.[4] = 65 && String.sub row 5 32 = pid);
        need "partial response acquired a vote" (saved () = [] && !votes = [] && node.vote_log_issue = None);
        write (String.sub signature 11 53);
        let nonce = Bytes.sub frame 37 32 in
        if outcome = Other_receipt then Bytes.set_uint8 nonce 0 (Bytes.get_uint8 nonce 0 lxor 1);
        let nonce = Bytes.to_string nonce in
        let payload = "octra:opening:decision-receipt\x00" ^ C_hash.vote_sign_bytes first ^ nonce in
        write (node.config.sign_fn Digestif.SHA256.(to_raw_string (digest_string payload)))
      end else if outcome <> Silent && outcome <> Closed then
        reply (if List.mem outcome [Foreign; Late_foreign; Step_foreign] then signed C.Prevote "val1" else first);
      if stepped then begin
        run (until (fun () -> node.vote_log_issue <> None || saved () <> []));
        let intact () = not (Hashtbl.mem e.prevotes.votes "val0") && e.prevotes.count_total = (if outcome = Step_nil then 0 else 3)
          && lock = (e.state.locked_round, e.state.locked_value) in
        need "superseded prevote changed the lock or peer weight" (intact () && !votes = [] && W.read_pending_commits data = []);
        if List.mem outcome [Step_foreign; Other_receipt; Other_vote] then
          let reason = if outcome = Other_receipt then "opening signer decision receipt differs"
            else "opening signature is not for the current request" in
          need "foreign reply recorded on the precommit step" (node.vote_log_issue = Some reason && saved () = [])
        else begin
          need "same-round prevote did not reach the journal" (node.vote_log_issue = None && saved () = [first]);
          let id = if outcome = Step_nil then Octra_net.Hash_domain.nil_hash else pid in
          ask ~id C.Precommit;
          let ballot = local final round id in
          reply ballot;
          if outcome = Step_block || outcome = Saved_reply then begin
            run (until (fun () -> !entered));
            need "unsigned storage released the block vote" (!votes = [] && saved () = [first] && e.precommits.count_total = 0);
            Lwt.wakeup release true
          end;
          run (until (fun () -> !votes = [ballot] || node.vote_log_issue <> None));
          need "successor precommit differs from the journal" (node.vote_log_issue = None && !votes = [ballot]
            && saved () = [first; ballot] && intact () && e.precommits.count_total = 1);
          match outcome, W.read_pending_commits data with
          | Step_nil, [] -> ()
          | (Step_block | Saved_reply), [pending] ->
            let recovered = Octra_node_runtime.Consensus_pending_commit_recovery.recover_record
              ~chain_id ~validator_set:e.vs pending |> Result.get_ok in
            need "reopened lock differs from the delivered vote" (recovered.vote = ballot && recovered.proposal = offer);
            let accept who = E.on_vote e (signed C.Precommit who) ~sign_fn:node.config.sign_fn in
            accept "val1";
            need "two of four finalized the opening" (e.pending_finalized = None);
            accept "val2";
            let final = Option.get e.pending_finalized in
            let verify_vote (v : C.vote) = Option.fold ~none:false
              ~some:(fun pubkey_raw -> C_hash.verify_vote ~pubkey_raw v) (C.pubkey_of_addr e.vs v.validator) in
            need "successor certificate differs from the durable vote" (final.header = offer.header
              && List.length final.precommits = 3 && List.mem recovered.vote final.precommits
              && C_qc.validate_persisted_finalize ~policy:e.policy ~chain_id ~validator_set:e.vs ~verify_vote final = C_qc.Valid)
          | _ -> failwith "unexpected same-round lock record"
        end
      end else if outcome = Foreign || outcome = Late_foreign || outcome = Silent || outcome = Closed then begin
        run (until (fun () -> node.vote_log_issue <> None || !votes <> [] || saved () <> []));
        if outcome = Silent then need "missing signer receipt did not expire"
          (node.vote_log_issue = Some "opening signer decision receipt timed out");
        need "failed signer acquired a vote" (saved () = [] && !votes = [] && e.prevotes.count_total = 0)
      end else if outcome = Late then begin
        run (until (fun () -> saved () <> [] || node.vote_log_issue <> None));
        need "late prevote was not retained" (saved () = [first] && node.vote_log_issue = None);
        need "late prevote reached the new round" (!votes = [] && e.prevotes.count_total = 0);
        next_prevote [];
        need "late prevote changed after advancing" (saved () = [first] && W.read_pending_commits data = [])
      end else if List.mem outcome [Late_nil; Wrong_nil; Late_lock] then begin
        run (until (fun () -> !votes = [first]));
        let nil = Octra_net.Hash_domain.nil_hash in
        let id = if outcome = Late_lock then pid else nil in
        if outcome = Late_lock then
          List.iter (fun who -> E.on_vote e (signed C.Prevote who) ~sign_fn:node.config.sign_fn) ["val1"; "val2"]
        else E.on_timeout e ~step:C.PrevoteStep ~round ~generation:e.generation ~sign_fn:node.config.sign_fn;
        poll ();
        ask ~id C.Precommit;
        let ballot = local final round id in
        advance ();
        let lock = e.state.locked_round, e.state.locked_value in
        reply (if outcome = Wrong_nil then final else ballot);
        run (until (fun () -> saved () <> [first] || node.vote_log_issue <> None));
        if outcome = Late_nil then begin
          need "late nil precommit was not retained" (saved () = [first; ballot] && node.vote_log_issue = None);
          next_prevote [first]
        end else need "unmatched precommit was retained" (saved () = [first] && node.vote_log_issue <> None && !votes = [first]);
        need "late precommit changed round safety" (e.precommits.count_total = 0 && lock = (e.state.locked_round, e.state.locked_value)
          && not !entered && W.read_pending_commits data = [])
      end else begin
        run (until (fun () -> !votes <> []));
        need "published prevote differs from disk" (saved () = [first] && !votes = [first] && e.prevotes.count_total = 1);
        List.iter (fun who -> E.on_vote e (signed C.Prevote who) ~sign_fn:node.config.sign_fn) ["val1"; "val2"];
        let module Offer = Octra_node_runtime.Opening_offer in
        if outcome = Unstored then Unix.mkdir (Offer.path data) 0o700;
        poll ();
        if outcome = Unstored || outcome = Superseded then begin
          if outcome = Superseded then begin
            run (until (fun () -> !preparing));
            advance ();
            Lwt.wakeup resume ();
            poll ();
            next_prevote [first]
          end else begin
            run (until (fun () -> node.vote_log_issue <> None));
            need "precommit requested without a saved proposal" (run (Lwt_io.read_char_opt reads) = None)
          end;
          need "unissued precommit changed the journal" (saved () = [first] && W.read_pending_commits data = [])
        end else begin
          ask C.Precommit;
          let draft = Offer.complete ~dir:data e.vs final |> Result.get_ok in
          need "prepared proposal differs" (draft.proposal_b64 = Some (Base64.encode_exn (C_codec.encode_propose offer))
            && draft.tx_hashes = [] && draft.txs_json = [] && draft.receipts_json = [] && W.read_pending_commits data = []);
          need "prepared proposal accepted another signature" (Result.is_error (Offer.complete ~dir:data e.vs
            {final with signature = first.signature}));
          reply final;
          run (until (fun () -> !entered));
          poll ();
          need "vote persistence blocked consensus outputs" (C_output_actor.is_idle node.output_actor);
          need "precommit acquired weight before storage" (e.precommits.count_total = 0);
          need "precommit escaped before storage" (!votes = [first] && saved () = [first] && W.read_pending_commits data = []);
          if outcome = Moved then E.realign_round e 1;
          Lwt.wakeup release (outcome <> Refused);
          if outcome = Saved then begin
            run (until (fun () -> List.length !votes = 2));
            let pending = match W.read_pending_commits data with [p] -> p | _ -> failwith "precommit proposal missing" in
            let restored = Octra_node_runtime.Consensus_pending_commit_recovery.recover_record
              ~chain_id ~validator_set:e.vs pending |> Result.get_ok in
            need "published precommit differs from disk" (saved () = [first; final] && !votes = [final; first]
              && e.precommits.count_total = 1 && restored.vote = final && restored.proposal = offer);
            advance (); poll (); next_prevote [final; first];
            let turn = e.state.round and id = Octra_net.Hash_domain.nil_hash in
            E.on_timeout e ~step:C.PrevoteStep ~round:turn ~generation:e.generation ~sign_fn:node.config.sign_fn;
            poll (); ask ~turn ~id C.Precommit;
            let past = local final turn id and published = !votes in
            advance (); reply past;
            let position = C_opening_pipe.{latest = past; locked = Some final} in
            run (until (fun () -> D.restored_position node position || node.vote_log_issue <> None));
            need "late nil precommit lost the prior block lock" (D.restored_position node position
              && W.read_pending_commits data = [pending] && saved () = [first; final] && !votes = published);
            next_prevote published;
            E.start_height e (Int64.succ epoch_id); poll ();
            need "next height retained opening signer" (run (Lwt_io.read_char_opt reads) = None)
          end else begin
            run (until (fun () -> node.vote_log_issue <> None));
            need "refused precommit acquired weight" (e.precommits.count_total = 0 && !votes = [first]);
            if outcome = Refused then need "failed write kept precommit" (saved () = [first] && W.read_pending_commits data = [])
          end
        end
      end))) [Saved; Refused; Moved; Foreign; Silent; Closed; Unstored; Superseded; Late; Late_foreign; Late_nil; Wrong_nil; Late_lock;
        Step_block; Step_nil; Step_foreign; Saved_reply; Other_receipt; Other_vote];
  print_endline "event = opening_delivery cases = 19 storage = checked peer = checked"