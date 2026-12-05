(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module S = K.Store_irmin
module H = K.Head_record
module T = K.Transaction
module C = Octra_consensus.C_types
module N = Octra_node_runtime
module P = Price_payment
module A = Opening_payment
module G = Table_program
module Q = K.Tx_staging
module E = K.Exec_resource
module V = N.Consensus_proposal_preview_shell
module W = N.Consensus_driver_wiring

let run = Lwt_main.run
let ok = A.ok
let need = A.require

let phase = "vm_commit_after_program"

let chaos action =
  Unix.putenv "OCTRA_CHAOS_FAIL_AT" phase;
  Fun.protect ~finally:(fun () -> Unix.putenv "OCTRA_CHAOS_FAIL_AT" "") action

let commit = Octra_vm.Tx_effects.Commit_failed "journal"

let store_write = Octra_vm.Tx_effects.Commit_failed (Printexc.to_string (S.Irmin_write_failed "contracts"))

let rule = N.Local_fault.Policy_unavailable "rules"

let shown tx ~preview error =
  let work () = V.tx_work ~epoch:12 ~tx ~capture:false ~circle:(fun () -> Lwt.fail error) (fun () -> Lwt.fail error) in
  let action () = if preview then Lwt.map fst (E.preview ~accept:(fun () -> true) ~defer:(fun _ _ -> ()) work) else work () in
  match run (action ()) with
  | () -> "returned"
  | exception E.Exhausted (hash, E.Host) when hash = T.hash tx -> "held"
  | exception error -> Printexc.to_string error

let named () =
  List.iter (fun (error, expected) ->
    need ("named decision differs error = " ^ Printexc.to_string error) (N.Local_fault.named error = expected))
    [commit, true; store_write, true; rule, false; Sys_error "disk", false;
      Unix.Unix_error (Unix.EIO, "write", "store"), false; E.Unavailable E.Host, false; Out_of_memory, false;
      Lwt.Canceled, false; Failure "other", false];
  "passed"

let wrapped (tx : T.t) =
  let disk = Sys_error "disk" in
  List.iter (fun (preview, error, expected) ->
    let found = shown tx ~preview error in
    need ((if preview then "author" else "checker") ^ " fault differs found = " ^ found) (found = expected))
    [true, commit, "held"; true, store_write, "held"; true, rule, Printexc.to_string rule;
      true, disk, Printexc.to_string disk; false, commit, Printexc.to_string commit];
  "unchanged"

let broken (tx : T.t) error (backend : V.backend) =
  let fail txs next = if List.mem tx txs
    then V.tx_work ~epoch:0 ~tx ~capture:false ~circle:(fun () -> Lwt.fail error) (fun () -> Lwt.fail error) else next () in
  {backend with V.run = (fun ~epoch_id ~proposal_id ~expected_prev_root ~preverify ~parent_commit ~reward ~env ~txs ->
      fail txs (fun () -> backend.run ~epoch_id ~proposal_id ~expected_prev_root ~preverify ~parent_commit ~reward ~env ~txs));
    prepare = (fun ~epoch_id ~proposal_id ~expected_prev_root ~preverify ~parent_commit ~reward ~env ~txs ->
      fail txs (fun () -> backend.prepare ~epoch_id ~proposal_id ~expected_prev_root ~preverify ~parent_commit ~reward ~env ~txs))}

let engine graph store ledger members height root =
  let read = N.Consensus_profile.result_env ~rules:graph ~chain_id:A.chain Sys.getenv_opt |> ok in
  let activation_epoch = K.Private_result_policy.activation_epoch_of read |> ok in
  let backend = V.node_backend ~rules:graph ~voting_set:(fun ~epoch ->
    need "unexpected fault voting height" (epoch = height); Ok (Some members))
    ~closing_parent:(fun ~epoch ~root:at parent -> K.Epoch_exec.{quorum_at = K.Rule_graph.table_quorum graph;
      parent = (fun clock -> if at <> A.raw root then Lwt.return_error "fault proposal parent differs"
        else A.signed_parent graph store members parent epoch root clock)})
    ~program_trust:Octra_vm.Program_trust.empty ~legacy_replay:(fun ~epoch:_ ~address:_ ~cipher:_ ->
      failwith "unexpected fault cipher") ~private_result_policy:(K.Private_result_policy.for_epoch ~activation_epoch)
    ~max_fhe:8 ~max_stealth:0 store ledger in
  V.{chain_id = A.chain; rules = graph; backend; ready_state_root_at = (fun _ -> Lwt.return_none); ready_max_lag = 0; warn = ignore}

let author ?fault ?(ordered = false) graph store members (parent : C.parent_commit) (head : H.t) stamp =
  let height = head.epoch_id + 1 in
  let epoch = Int64.of_int height and ledger = K.Ledger.create store in
  let root = run (S.state_hash store) in
  let shell = engine graph store ledger members height root in
  let shell = Option.fold ~none:shell ~some:(fun (tx, error) -> {shell with V.backend = broken tx error shell.backend}) fault in
  let _, env = A.context graph store members (Some parent) height stamp root store ledger in
  let book = K.Fee_opening.read graph |> ok |> Option.get in
  let fees = run (K.Fee_state.block store book ~parent:head) |> ok in
  let view = W.node_standard_adapters ~rules:graph ~fees {W.chain_id = A.chain; getenv = (fun _ -> None);
    get_meta = (fun _ -> None); duty_state = (fun _ -> failwith "unexpected duty read"); wallet_addr = env.proposer_addr;
    wallet_pub = List.assoc env.proposer_addr env.validator_pubkeys; find_account = K.Ledger.find_opt ledger;
    cached_head = (fun () -> Some head); read_prev_ledger_root = (fun () -> Lwt.return_some (H.ledger_state_root head));
    next_txid = (fun () -> Int64.succ head.txid_hi); proposal_state = N.Consensus_proposal_state.create ();
    catchup_active = ref false; staging_epoch_capacity = Q.max_ou_per_epoch; save_drops = ignore;
    write_pending = (fun _ -> failwith "unexpected pending vote");
    validator_pubkeys_for_epoch = (fun ~wallet_addr:_ ~wallet_pub:_ ~epoch:_ -> [])} in
  let held = ref [] and published = ref None in
  let deps = N.Consensus_proposal.{current = (fun () -> true); start_height = (fun _ -> Lwt.return_unit);
    current_epoch = (fun () -> height); state_attested = (fun () -> true); quarantine_active = (fun () -> false);
    quarantine_reason = (fun () -> ""); read_prev_ledger_root = (fun () -> Lwt.return_some (H.ledger_state_root head));
    cached_head = (fun () -> Some head); current_round = (fun () -> 0);
    parent_commit = (fun ~epoch_id:_ -> Ok (Some parent)); parent_txs = (fun _ -> None); frozen_bundle = (fun _ -> None);
    publish_bundle = (fun block -> published := Some (block.txs, block.receipts_json); Ok ());
    staging_txs = view.staging_epoch_txs;
    evict_preview = (fun ?epoch:_ tx -> failwith ("unexpected eviction hash = " ^ T.hash tx));
    hold_preview = (fun ~epoch tx -> held := tx :: !held; view.hold_preview ~epoch tx);
    admits_tx = K.Tx_envelope.permits_tx ~rules:graph ~chain_id:A.chain ~epoch;
    build_preverify_once = (fun ~state_root:_ ~tx_hashes:_ txs -> P.checks graph store height txs);
    staging_total = Q.staging_size; proposer = (fun () -> env.proposer_addr);
    validator_pubkeys = (fun _ -> env.validator_pubkeys); preview = V.run shell ~catch_exn:true;
    prev_eic_root = (fun () -> K.Epoch_index_commitment.genesis_root); next_txid = (fun () -> Int64.succ head.txid_hi);
    head_txid_hi = (fun () -> Some head.txid_hi); set_proposal = (fun _ _ -> ()); freeze = (fun _ _ -> ());
    now = (fun () -> stamp); previous_epoch_ts = (fun _ -> Some head.ts)} in
  let prepare = if ordered then Some (V.prepare shell ~catch_exn:true)
    else V.prepare_at ~mode:(K.Rule_graph.circle_batch graph) shell epoch |> ok in
  let limits = N.Startup_runtime_limits.proposal_limits {int_value = N.Env.int_value; opt = Sys.getenv_opt}
    ~default_max_ou:Q.max_ou_per_epoch in
  let plan = run (N.Consensus_proposal.make_proposal ~rules:graph ~fees ?prepare deps ~chain_id:A.chain
    ~root_to_raw32:N.Consensus_epoch_apply_guard.raw32_of_pre_root ~limits ~epoch_id:epoch) in
  let block = match plan, !published with
    | Some row, Some (txs, receipts) -> Some (row.header, txs, receipts)
    | None, _ -> None
    | Some _, None -> failwith "fault block not published" in
  block, List.rev !held

let settle dir graph store members certify (parent : C.parent_commit) (head : H.t) stamp (header, txs, receipts) =
  let height = head.epoch_id + 1 and ledger = K.Ledger.create store in
  let root = run (S.state_hash store) in
  let wire = P.prepare graph store height txs in
  let gate = K.Preverify_commit.receipts_of_strings wire |> ok in
  let result = run (A.proposed ~receipts:gate ~max_fhe:8 graph store ledger members (Some parent) height stamp root txs) |> ok in
  need "checker refused the fault block" (result.artifacts.rejected = [] && List.map fst result.artifacts.confirmed = txs);
  let _, index = K.Epoch_index_commitment.next_root_from_hashes ~prev:K.Epoch_index_commitment.genesis_root
    ~epoch_id:height ~start_txid:(Int64.succ head.txid_hi) (List.map T.hash txs) in
  let folded = K.Epoch_index_commitment.folded_state_root ~ledger_state_root:result.post_state_root ~epoch_index_root:index in
  need "fault block differs from checker preview" (receipts = wire
    && header.C.receipt_root = Octra_consensus.C_hash.receipt_root wire
    && header.proposed_state_root = A.raw folded);
  let next = result.post_state_root in
  let cert = certify wire (fun (p : C.propose) -> p.header.proposed_state_root = A.raw next) stamp (Some parent) height root next txs in
  P.apply dir ~commit:true ~fees:result.artifacts.confirmed_fees graph store members parent cert txs wire (fun _ -> ());
  Q.remove_processed (List.map T.hash txs);
  P.point store height stamp, cert

let account store (wallet : Cipher_payment.wallet) = K.Ledger.find (K.Ledger.create store) wallet.address

let waiting store (head : H.t) (owner : Cipher_payment.wallet) (tx : T.t) =
  match Q.queue_state ~head:(Int64.of_int head.epoch_id) ~confirmed:(account store owner).nonce (T.hash tx) with
  | Some (Q.Wait_preview {after; attempts; _}) -> Some (Int64.to_int after, attempts)
  | _ -> None

let ready store (head : H.t) (owner : Cipher_payment.wallet) (tx : T.t) =
  match Q.queue_state ~head:(Int64.of_int head.epoch_id) ~confirmed:(account store owner).nonce (T.hash tx) with
  | Some (Q.Ready _) -> true
  | _ -> false

let transfer store graph (head : H.t) (other : Cipher_payment.wallet) target nonce =
  let book = K.Fee_opening.read graph |> ok |> Option.get in
  let fees = run (K.Fee_state.block store book ~parent:head) |> ok in
  let tx = T.{from = other.address; to_ = target; public_key = Some other.public; amount = Z.of_int 7; nonce; ou = Z.zero;
    timestamp = 0.25; signature = ""; op_type = Standard; message = None; encrypted_data = None} in
  G.sign other tx (Z.to_int (K.Fee_state.required fees tx |> ok))

let window ?(ordered = false) dir graph store members certify owner other target call start =
  let before = account store owner and first = (account store other).nonce and origin = (fst start).H.epoch_id in
  let rec step round blocks tried (head, parent) =
    if round > 3 then blocks, tried, (head, parent) else
    let stamp = head.H.ts +. 20. in
    let pay = First_wallet.with_head head (fun () -> transfer store graph head other target (first + round)) in
    Proof_offer.insert (K.Ledger.create store) head.epoch_id [pay];
    let block, held = First_wallet.with_head head (fun () -> chaos (fun () -> author ~ordered graph store members parent head stamp)) in
    match block with
    | None -> step (round + 1) blocks tried (head, parent)
    | Some ((_, txs, _) as found) ->
      let expected = List.nth [Some (origin + 1, 1); Some (origin + 3, 2); Some (origin + 3, 2)] (round - 1) in
      let state = waiting store head owner call in
      need ("fault round differs round = " ^ string_of_int round ^ " txs = " ^ string_of_int (List.length txs)) (txs = [pay]);
      need ("fault hold differs round = " ^ string_of_int round)
        (List.map T.hash held = (if round < 3 then [T.hash call] else []) && state = expected
          && Q.find_by_hash (T.hash call) = Some call);
      let next = First_wallet.with_head head (fun () -> chaos (fun () ->
        settle dir graph store members certify parent head stamp found)) in
      let now = account store owner in
      need ("held call charged round = " ^ string_of_int round) (now.nonce = before.nonce && Z.geq now.balance before.balance);
      need ("held call receipt round = " ^ string_of_int round)
        (G.receipts dir graph [call] = [None] && G.rejected dir graph [call] = [None]);
      step (round + 1) (blocks + 1) (tried + List.length held) next in
  step 1 0 0 start

let release ?(ordered = false) dir graph store members certify owner call (head, parent) =
  let start = account store owner and stamp = head.H.ts +. 20. in
  let block, held = First_wallet.with_head head (fun () -> author ~ordered graph store members parent head stamp) in
  let found = Option.get block in
  let _, txs, _ = found in
  need "released call differs" (txs = [call] && held = []);
  let next = First_wallet.with_head head (fun () -> settle dir graph store members certify parent head stamp found) in
  let after = account store owner in
  need "released call payment differs" (after.nonce = start.nonce + 1 && Z.lt after.balance start.balance
    && G.receipts dir graph [call] <> [None] && Q.find_by_hash (T.hash call) = None);
  next

let lost name dir graph store members certify owner tx error (head, parent) =
  let stamp = head.H.ts +. 20. in
  Proof_offer.insert (K.Ledger.create store) head.epoch_id [tx];
  let block, held = First_wallet.with_head head (fun () ->
    author ~fault:(tx, error) graph store members parent head stamp) in
  need (name ^ " fault author built a block") (block = None);
  need (name ^ " fault held the transaction") (held = [] && ready store head owner tx);
  let block, held = First_wallet.with_head head (fun () -> author graph store members parent head stamp) in
  let found = Option.get block in
  let _, txs, _ = found in
  need (name ^ " fault next author block differs") (txs = [tx] && held = []);
  First_wallet.with_head head (fun () -> settle dir graph store members certify parent head stamp found)

let check dir profile original members certify =
  let dir = Filename.concat dir "fault_hold" in
  Unix.mkdir dir 0o700;
  let expected_commit = run (S.get_commit_hash original) |> Option.get in
  let target = Filename.concat dir "irmin_store" in
  ignore (run (S.create_compact_store original ~expected_commit ~target) |> ok);
  Opening_cipher.copy original target;
  let owner, other = Opening_cipher.owners () in
  let named = named () in
  let (blocks, tried), (ordered, again), batch, checker = Fee_store_case.open_store dir (fun store ->
    Fun.protect ~finally:Q.clear (fun () ->
      Q.clear ();
      let recorded = G.record store owner in
      let first = P.anchor store in
      let graph = Price_lock.rules (G.packet ~deploy:true store first profile) in
      let opening = P.first_block store graph members first 0.001 certify in
      let head = P.point store 11 opening.C.certificate.header.ts in
      let receiver = (List.hd members.C.validators).address in
      let place (wallet : Cipher_payment.wallet) =
        G.body wallet T.ProgramExec ~target:recorded ((account store wallet).nonce + 1) 5000 (Some "[true]") "place" in
      let call = place owner in
      Proof_offer.insert (K.Ledger.create store) head.epoch_id [call];
      let blocks, tried, point = window dir graph store members certify owner other receiver call (head, opening) in
      need ("fault window progress differs blocks = " ^ string_of_int blocks ^ " rounds = 3") (blocks = 3);
      let head, parent = release dir graph store members certify owner call point in
      let pay = First_wallet.with_head head (fun () ->
        transfer store graph head other receiver ((account store other).nonce + 1)) in
      let point = lost "read" dir graph store members certify other pay (Sys_error "store read failed") (head, parent) in
      let point = lost "rule" dir graph store members certify owner (place owner) rule point in
      let later = place owner in
      Proof_offer.insert (K.Ledger.create store) (fst point).H.epoch_id [later];
      let ordered, again, point = window ~ordered:true dir graph store members certify owner other receiver later point in
      need ("ordered window progress differs blocks = " ^ string_of_int ordered ^ " rounds = 3") (ordered = 3);
      let head, _ = release ~ordered:true dir graph store members certify owner later point in
      let batch = match K.Rule_graph.circle_batch graph ~epoch:(head.epoch_id + 1) with
        | Ok K.Rule_graph.Active -> "active" | Ok Prior -> "prior" | Error _ -> "unread" in
      (blocks, tried), (ordered, again), batch, wrapped call)) in
  Printf.printf "event = fault_hold named = %s window = 3 blocks = %d tried = %d released = confirmed read_fault = deferred rule_fault = deferred commit_store = held ordered_blocks = %d ordered_tried = %d ordered_released = confirmed batch = %s checker = %s status = passed\n%!"
    named blocks tried ordered again batch checker