(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_consensus.C_types
module B = Octra_consensus.C_engine
module H = Octra_consensus.C_hash
module V = Octra_consensus.C_vote_log

let ok = Opening_chain.get
let need = Opening_chain.require

let certify dir rules voters keys (header : C.epoch_header) =
  let chain_id = header.chain_id and epoch_id = header.epoch_id and round = 0 in
  let verify who msg signature = Option.fold ~none:false ~some:(fun pubkey_raw ->
    H.verify_ed25519 ~pubkey_raw ~msg ~signature) (C.pubkey_of_addr voters who) in
  let policy = Option.get (Octra_core.Rule_graph.table_quorum rules) in
  let active, others = List.partition (fun ((v : C.validator_info), _) -> v.address = header.creator_addr) keys in
  let members = List.map (fun ((v : C.validator_info), priv_raw) ->
    let data_dir = Filename.concat dir v.address in
    Unix.mkdir data_dir 0o700;
    B.create_for_policy policy ~chain_id ~my_addr:v.address ~validator_set:voters ~start_height:epoch_id
      ~can_vote:(fun () -> true), (fun msg -> H.sign_ed25519 ~priv_raw ~msg), data_dir)
    (active @ List.filteri (fun i _ -> i < 4) others) in
  let leader, sign, _ = List.hd members in
  need "opening leader differs" (List.length members = 5 && B.am_i_leader leader);
  B.do_propose leader header [] ~sign_fn:sign;
  let proposal = Option.get leader.current_proposal and proposal_id = H.proposal_id header in
  let accept (p : C.propose) = p.header = header && p.tx_hashes = [] && p.parent_commit = None in
  need "opening leader signature differs" (accept proposal && H.verify_propose
    ~pubkey_raw:(Option.get (C.pubkey_of_addr voters proposal.proposer)) proposal);
  List.iter (fun (node, sign_fn, _) -> B.on_propose node proposal ~sign_fn ~verify_fn:verify ~execute_fn:accept) (List.tl members);
  let emitted kind (node, _, data_dir) =
    let votes = List.filter_map (function B.SendVote (v, _) when v.vote_type = kind -> Some v | _ -> None) (B.drain_outputs node) in
    match votes with
    | [v] when v.proposal_id = proposal_id && v.validator = node.my_addr
      && H.verify_vote ~pubkey_raw:(Option.get (C.pubkey_of_addr voters v.validator)) v ->
      ok (V.keep (V.disk ~data_dir) v)
    | _ -> failwith "opening signer did not vote for the checked proposal" in
  let send votes (node, sign_fn, _) = List.iter (fun v -> B.on_vote node v ~sign_fn) votes in
  let prevotes = List.map (emitted C.Prevote) members in
  List.iter (send prevotes) members;
  let votes = List.map (emitted C.Precommit) members in
  let first, fifth = match votes with
    | [a; b; c; d; e] -> [a; b; c; d], [e]
    | _ -> failwith "opening vote count differs" in
  send first (List.hd members);
  let finals node = List.filter_map (function B.Finalized {finalize; _} -> Some finalize | _ -> None) (B.drain_outputs node) in
  need "four votes finalized the opening" (finals leader = []);
  send fifth (List.hd members);
  List.iter (send votes) (List.tl members);
  let saved = List.map (fun (node, _, data_dir) ->
    let own = ok (V.round_votes (V.disk ~data_dir) ~chain_id ~validator:node.B.my_addr ~epoch_id ~round) in
    need "opening votes were not saved" (List.map (fun (v : C.vote) -> v.vote_type) own = [C.Prevote; C.Precommit]
      && List.for_all (fun (v : C.vote) -> v.proposal_id = proposal_id) own);
    match finals node with
    | [f] when f.proposal_id = proposal_id && List.length f.precommits = 5 -> f
    | _ -> failwith "opening did not finalize with five votes") members in
  List.hd saved

let before_write rules (head : Octra_core.Head_manifest.t) set other (f : C.finalize) =
  let module N = Octra_node_runtime in
  let module F = N.Consensus_finality_state in
  let module A = N.Consensus_epoch_apply_preflight in
  let epoch = head.epoch_id + 1 and ledger = Octra_core.Head_manifest.ledger_state_root head in
  let trial ?(prior = head) ?(root = ledger) label record accept =
    let state = F.create () and writes = ref [] and stopped = ref false in
    (match record with
     | None -> ()
     | Some (f, None) -> F.store_finalized state epoch f
     | Some (f, Some voters) -> F.store_finalized_with_set state epoch voters f);
    let advance step = writes := step :: !writes in
    let effects = A.{ledger_hash = (fun () -> Lwt.return root); cached_head = (fun () -> Some prior);
      check_execution = (fun _ _ -> Lwt.return_ok ()); expected_prev_root = N.Consensus_parent_commit.apply_parent ~rules state;
      begin_store_batch = (fun () -> advance `Store; Lwt.return_unit); begin_chaindata_batch = (fun () -> advance `Chain);
      fatal = (fun _ -> ()); require_sync = (fun _ -> ()); exit = (fun () -> stopped := true)} in
    let result = try Some (Lwt_main.run (A.run effects {epoch_id = epoch})) with Failure _ -> None in
    if accept then need "opening preflight changed the physical parent" (not !stopped && !writes = [`Chain; `Store]
      && Option.fold ~none:false ~some:(fun (out : A.result) ->
        out.pre_state.consensus_root = head.state_root && out.pre_state.ledger_root = ledger) result)
    else need (label ^ " reached the writer") (!stopped && !writes = [] && result = None) in
  let signed = Some (f, Some set) in
  trial "first block" signed true;
  trial "missing certificate" None false;
  trial "missing members" (Some (f, None)) false;
  trial "four votes" (Some ({f with precommits = List.tl f.precommits}, Some set)) false;
  trial "different weights" (Some (f, Some other)) false;
  let vote = {(List.hd f.precommits) with signature = String.make 64 'x'} in
  trial "different signature" (Some ({f with precommits = vote :: List.tl f.precommits}, Some set)) false;
  trial ~prior:{head with state_root = String.sub head.state_root 0 64 ^ String.make 64 'b'} "different HEAD" signed false;
  trial ~root:(ledger ^ "0") "different account tree" signed false

let duty rules voters prior other (f : C.finalize) dir =
  let module X = Octra_core.Epoch_exec in
  let module D = Octra_core.Set_fold in
  let module S = Octra_core.Store_irmin in
  let run = Lwt_main.run in
  let ledger_path = Filename.concat dir "irmin" in
  let first = Int64.to_int f.epoch_id and chain_id = f.chain_id in
  let bind epoch parent = Octra_node_runtime.Set_rule.bind rules ~chain_id ~parent ~epoch in
  let fold = ok (bind first None) in
  let addresses = List.map (fun (v : C.validator_info) -> v.address) voters.C.validators |> List.sort String.compare in
  need "opening duty members differ" ((ok (fold first)).members = addresses);
  need "opening accepted a historical duty certificate" (Result.is_error (bind first (Some prior)));
  need "later duty accepted missing votes" (Result.is_error (bind (first + 1) None));
  need "later duty accepted the wrong height" (Result.is_error (bind (first + 1) (Some prior)));
  need "later duty accepted votes for another opening" (Result.is_error (bind (first + 1) (Some other)));
  let cert = C.{validator_set = voters; certificate = certificate_of_finalize f} in
  let signers = List.map (fun (v : C.vote) -> v.validator) f.precommits in
  let cfg = X.set_fold_cfg (ok (fold first)) in
  let advance ~chain_id ~start state = D.advance ~rules cfg ~chain_id ~start ~at:f.epoch_id ~parent:None state in
  let stored = ok (D.note_set cfg ~epoch:(Int64.pred f.epoch_id) ~active:addresses D.empty) in
  need "opening replaced existing duty" (advance ~chain_id ~start:f.epoch_id stored = Error "opening duty state differs");
  need "opening duty used a different assignment" (Result.is_error (advance ~chain_id:"other" ~start:f.epoch_id D.empty)
    && Result.is_error (advance ~chain_id ~start:(Int64.pred f.epoch_id) D.empty));
  let persist epoch fold =
    let store = run (S.open_store ledger_path) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      if epoch = first then run (S.set_meta store "epoch_id" (string_of_int (first - 1)));
      let ledger = Octra_core.Ledger.create store in
      let backend = X.make_live_backend ~rules ~fold store ledger in
      let env = X.{chain_id; epoch_id = epoch; epoch_ts = f.header.ts; proposer_addr = f.header.creator_addr;
        validator_addrs = addresses; validator_pubkeys = []; prev_state_root = ""; ready_state_root_at = None; ready_max_lag = 0} in
      let apply (backend : X.backend) =
        let open Lwt.Syntax in
        let* () = S.begin_epoch_batch backend.store in
        let* () = X.apply_set_fold ~backend ~env in
        let* once = S.get_batch_tree_hash backend.store in
        let* () = X.apply_set_fold ~backend ~env in
        let+ twice = S.get_batch_tree_hash backend.store in
        if once = twice then Ok (Option.get once) else Error "duty changed on repeat" in
      let ctx = ok (fold epoch) in
      let preview = run (Octra_core.State_preview.with_preview ~rules ~base_store:store ~base_ledger:ledger
        ~proof_mode:ctx.standard_mode ~math:ctx.math ~fold ~epoch_id:epoch ~proposal_id:f.proposal_id apply) |> ok in
      need "preview differs from written duty" (ok (run (apply backend)) = preview);
      run (S.commit_epoch_batch store "validator duty"); preview) in
  let read signed expected =
    let store = run (S.open_store ~readonly:true ledger_path) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      let state = run (S.get_meta store D.meta_key) |> Option.get |> D.of_string |> ok in
      need "reopened duty root differs" (run (S.get_head_hash store) = Some expected);
      need "opening recorded a historical vote" (D.find_final (Int64.pred f.epoch_id) state = None);
      need "opening duty certificate differs" (Option.map (fun (v : D.final) -> v.proposal_id) (D.find_final f.epoch_id state)
        = if signed then Some f.proposal_id else None);
      List.iter (fun address -> need "opening duty credited a different signer"
        ((D.receipt ~address state).marked = if signed && List.mem address signers then [f.epoch_id] else [])) addresses) in
  read false (persist first fold);
  read true (persist (first + 1) (ok (bind (first + 1) (Some cert))))

let head_voters rules expected =
  let hash = Octra_consensus.C_config.validator_set_hash in
  let physical = Octra_node_runtime.Text.hex_to_raw32_lossy in
  let s = Option.get (Octra_core.Rule_graph.stopped_parent rules) in
  let height = Int64.of_int s.head.epoch_id and root = Some (physical s.head.state_root) in
  let served ?(graph = Some rules) ?(epoch = height) ?(head = Some s.head) root =
    Octra_core.Opening_successor.root_set graph ~epoch ~head:(fun () -> head) ~physical root |> Option.map hash in
  need "stopped head lost its voters" (served root = Some (hash expected));
  need "stopped voters served another height" (List.for_all (fun epoch -> served ~epoch root = None)
    [Int64.pred height; Int64.succ height]);
  need "stopped voters served another HEAD" (List.for_all (fun head -> served ~head root = None)
    [None; Some {s.head with generation = s.head.generation + 1}]);
  need "stopped voters served another root" (List.for_all (fun root -> served root = None) [None; Some (String.make 32 'z')]);
  need "stopped voters served unassigned rules" (served ~graph:None root = None)