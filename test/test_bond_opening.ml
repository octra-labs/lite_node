(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_core
module X = C.Epoch_exec
module V = C.Validator_policy
module R = C.Validator_registry
module J = Yojson.Safe
module P = Opening_pair
module W = Octra_net.Oce1
module K = Mirage_crypto_ec.Ed25519
module Set = Octra_consensus.C_types
module Profile = Octra_node_runtime.Consensus_profile

let require why value = if not value then failwith why
let ok = function Ok value -> value | Error why -> failwith why
let run = Lwt_main.run
let chain = P.chain
let members = ["set_fold"; "set_live"; "set_open"; "set_fold_cap"; "validator_ready";
  "ready_ref"; "ready_exec"; "duty_marks"; "set_plan"; "exit"; "epoch_time"]
let suffix = W.encode (fun b -> W.put_string b "bonded_entry")
let wire rows tag head = P.table ~timed:false ~extra:rows head ^ tag

let owner = K.priv_of_octets (String.make 32 'Y') |> Result.get_ok

let terms = J.to_string (`List (List.map (fun (name, value) -> `List [`String name; `String value])
  ["cadence", "4"; "challenge", "16"; "delay", "8"; "exit_wait", "300"; "exit_window", "200"; "max_members", "200";
   "max_validators", "64"; "min_bond", "5000000"; "pulse_gap", "8"; "rejoin_span", "64"; "share_denominator", "2";
   "share_numerator", "1"; "window", "32"]))
let termed = W.encode (fun b -> W.put_string b "bonded_entry"; W.put_string b "set_terms"; W.put_string b terms)

let wide = J.to_string (`List (List.map (fun (name, value) -> `List [`String name; `String value])
  ["cadence", "4"; "challenge", "40"; "delay", "8"; "exit_wait", "300"; "exit_window", "200"; "max_members", "200";
   "max_validators", "64"; "min_bond", "5000000"; "pulse_gap", "12"; "rejoin_span", "70"; "share_denominator", "2";
   "share_numerator", "1"; "window", "64"]))
let spread = W.encode (fun b -> W.put_string b "bonded_entry"; W.put_string b "set_terms"; W.put_string b wide)

let signed ?(amount = V.min_bond) ?(nonce = 1) epoch =
  let key = owner in
  let raw = K.pub_to_octets (K.pub_of_priv key) in
  let public = Base64.encode_exn raw in
  let address = C.Crypto.Address.address_from_pubkey public in
  let proof = R.bond_message ~chain_id:chain ~address ~amount ~nonce ~pubkey:raw |> K.sign ~key in
  let message = J.to_string (`Assoc ["consensus_pubkey", `String public; "proof", `String (Base64.encode_exn proof)]) in
  let tx = C.Transaction.{from = address; to_ = R.escrow_address; amount; nonce;
    ou = Z.of_int 1000; timestamp = 360.; signature = ""; public_key = Some public; message = Some message;
    op_type = ValidatorBond; encrypted_data = None} in
  let mode = C.Tx_signature.Network chain in
  let tx = C.Tx_signature.sign mode tx (Base64.encode_exn (K.priv_to_octets key)) in
  ok (C.Tx_signature.check mode tx);
  tx

let signer i =
  let key = K.priv_of_octets (String.make 32 (Char.chr (65 + i))) |> Result.get_ok in
  K.pub_to_octets (K.pub_of_priv key), key

let certificate (set : Set.validator_set) epoch =
  let module H = Octra_consensus.C_hash in
  let keys = List.init set.n signer in
  let epoch_id = Int64.of_int epoch in
  let header = Set.{proto_version = proto_version_current; chain_id = chain; epoch_id;
    prev_state_root = String.make 32 'a'; tx_list_hash = H.receipt_root []; receipt_root = H.receipt_root [];
    proposed_state_root = String.make 32 'b'; parent_commit_hash = Octra_net.Hash_domain.nil_hash;
    creator_addr = (Set.leader_of set ~epoch_id ~round:0).address; txid_hi = 0L; ts = 359.} in
  let proposal_id = H.proposal_id header in
  let precommits = List.map (fun (who : Set.validator_info) ->
    let key = List.assoc who.pubkey keys in
    let vote = Set.{chain_id = chain; epoch_id; round = 0; vote_type = Precommit;
      proposal_id; validator = who.address; signature = ""} in
    {vote with signature = K.sign ~key (H.vote_sign_bytes vote)}) set.validators in
  Set.{validator_set = set; certificate = {chain_id = chain; epoch_id; commit_round = 0; header; proposal_id; precommits}}

let journal rules label (parent : Set.parent_commit) =
  let module Log = Octra_node_runtime.Consensus_finality_journal in
  let c = parent.certificate in
  let final = Set.{chain_id = c.chain_id; epoch_id = c.epoch_id; commit_round = c.commit_round;
    header = c.header; proposal_id = c.proposal_id; precommits = c.precommits; parent_commit = None} in
  Test_workspace.with_dir label (fun dir ->
    Log.persist_certificate dir ~validator_set:parent.validator_set final;
    match Log.read_validated ~rules ~chain_id:chain ~validator_set:parent.validator_set dir with
    | Log.Valid record -> Ok (Set.certificate_of_finalize record.finalize)
    | Log.Invalid why -> Error why | Log.Missing -> failwith "missing persisted test certificate")

let check_execution_parent graph previous fold (parent : Set.parent_commit) weak (vote : Set.vote) dir =
  let module F = C.Set_fold in
  let at = Int64.to_int parent.certificate.epoch_id + 1 in
  let ctx = ok (fold at) in
  let env = X.{chain_id = chain; epoch_id = at; proposer_addr = parent.certificate.header.creator_addr;
    validator_addrs = ctx.X.members; validator_pubkeys = []; prev_state_root = String.make 64 'b';
    epoch_ts = 360.; ready_state_root_at = None; ready_max_lag = 0} in
  let store = run (C.Store_irmin.open_store (Filename.concat dir "irmin")) in
  Fun.protect ~finally:(fun () -> run (C.Store_irmin.close store)) (fun () ->
    let ledger = C.Ledger.create store in
    let predecessor = certificate parent.validator_set (at - 2) in
    let seed rules =
      let fold = ok (Octra_node_runtime.Set_rule.bind rules ~chain_id:chain ~parent:(Some predecessor) ~epoch:(at - 1)) in
      let backend = X.make_live_backend ~rules ~fold store ledger in
      let env = {env with epoch_id = at - 1} in
      let previous_ctx = ok (fold (at - 1)) in
      let cap_mode = X.duty_order previous_ctx C.Validator_registry.empty in
      let prior, reason, changed = ok (X.next_set_fold ~backend ~env ~cap_mode previous_ctx F.empty) in
      require "previous duty epoch delayed" (reason = None && changed);
      prior in
    let prior = seed graph in
    let backend = X.make_live_backend ~rules:graph ~fold store ledger in
    let held = X.capture_execution ~backend ~env in
    require "execution did not prepare duty parent" (Option.is_some held.fold_parent);
    let cap_mode = X.duty_order ctx C.Validator_registry.empty in
    let advance backend = X.next_set_fold ~backend ~env ~cap_mode ctx prior in
    let state, reason, changed = ok (advance held) in
    require "parent was not recorded" (reason = None && changed && Option.is_some (F.find_final parent.certificate.epoch_id state));
    require "prepared and direct parent differ" (advance held = advance backend);
    require "parent reused with different quorum"
      (advance {held with rules = None} = Error "validator duty prepared parent differs");
    let fold = ok (Octra_node_runtime.Set_rule.bind previous ~chain_id:chain ~parent:(Some parent) ~epoch:at) in
    let backend = X.make_live_backend ~rules:previous ~fold store ledger in
    run (X.save_set_fold backend (seed previous));
    run (X.apply_set_fold ~backend ~env);
    let stored = run (X.load_set_fold backend) |> ok in
    let address = vote.Set.validator and height = parent.certificate.epoch_id in
    let before = (F.receipt ~address stored).marked in
    require "unseen vote was credited" (before = [Int64.pred height]);
    let claim commit = run (X.update_ready_fold ~backend ~env ~registry:C.Validator_registry.empty ~head_epoch:height ~address
      (F.Commit {vote; commit})) in
    require "credit accepted weight eight" (claim weak = Error "validator duty commit is invalid: quorum");
    let updated = Option.get (ok (claim parent)) in
    require "weight twelve did not credit the signer" ((F.receipt ~address updated).marked = before @ [height]))

let check_node_apply rules (parent : Set.parent_commit) dir =
  let module S = C.Store_irmin in
  let module D = C.Store_chaindata in
  let module N = Octra_node_runtime in
  let module U = C.Validator_set_update in
  let open Lwt.Syntax in
  let set = parent.validator_set and height = parent.certificate.epoch_id in
  let epoch = Int64.to_int (Int64.succ height) in
  let bind p e = ok (N.Set_rule.bind rules ~chain_id:chain ~parent:(Some p) ~epoch:e) in
  let fold = bind parent epoch in
  let keys = List.map (fun (who : Set.validator_info) -> who.address, Base64.encode_exn who.pubkey) set.validators in
  let env = X.{chain_id = chain; epoch_id = epoch; proposer_addr = parent.certificate.header.creator_addr;
    validator_addrs = List.map fst keys; validator_pubkeys = keys; prev_state_root = String.make 64 'b';
    epoch_ts = 360.; ready_state_root_at = None; ready_max_lag = 0} in
  let store = run (S.open_store (Filename.concat dir "irmin")) in
  let data = D.open_chaindata (Filename.concat dir "history") in
  Fun.protect ~finally:(fun () -> D.close data; run (S.close store)) (fun () ->
    let ledger = C.Ledger.create store in
    let prev = epoch - 1 in
    let first = bind (certificate set (prev - 1)) prev in
    let backend = X.make_live_backend ~rules ~fold:first store ledger in
    let ctx = ok (first prev) in
    let cap_mode = X.duty_order ctx C.Validator_registry.empty in
    let state, reason, changed = ok (X.next_set_fold ~backend ~env:{env with epoch_id = prev}
      ~cap_mode ctx C.Set_fold.empty) in
    require "previous duty missing" (reason = None && changed);
    run (X.save_set_fold backend state);
    let members = Set.weights_of_set set |> List.map (fun ((v : Set.validator_info), weight) ->
      C.Validator_entry.{address = v.address; pubkey = v.pubkey; weight}) in
    let pending = U.make_weighted ~source_epoch:height ~activate_epoch:(Int64.succ height) members |> ok |> U.to_string in
    run (S.set_meta store U.pending_meta_key pending);
    let view store =
      let* root = S.get_batch_tree_hash store in
      let* duty = S.get_meta store C.Set_fold.meta_key in
      let+ active = S.get_meta store U.active_meta_key in
      Option.get root, Option.get duty, active in
    let ctx = ok (fold epoch) and voting_set = epoch, set in
    let preview = run (C.State_preview.with_preview ~rules ~base_store:store ~base_ledger:ledger
      ~proof_mode:ctx.standard_mode ~math:ctx.math ~fold ~epoch_id:epoch ~proposal_id:parent.certificate.proposal_id
      (fun backend ->
        let backend = {backend with voting_set = Some voting_set} in
        let* () = S.begin_epoch_batch backend.store in
        let* () = X.prepare_validator_penalties ~backend ~env in
        let* () = X.advance_validator_set ~backend ~env in
        let+ value = view backend.store in Ok value)) |> ok in
    let _, duty, active = preview in
    require "preview did not record weighted parent" (Option.is_some (C.Set_fold.find_final height (ok (C.Set_fold.of_string duty))));
    require "preview did not promote scheduled snapshot" (active = Some pending);
    run (S.begin_epoch_batch store);
    let _ = run (N.Consensus_epoch_apply_shared.run_node ~parent_commit:parent ~voting_set
      {ledger; store; chaindata = data; rules; program_trust = Octra_vm.Program_trust.empty;
       wallet_addr = env.proposer_addr; pre_state_hash = env.prev_state_root; standard_env = (fun () -> env);
       current_epoch = (fun () -> epoch); consensus_mode = true; max_fhe_per_epoch = 1; max_stealth_per_epoch = 1;
       max_stealth_defer = 0; stealth_inline_verify_allowed = false; fhe_in_epoch_counter = ref 0;
       stealth_in_epoch_counter = ref 0; stealth_defer_count = Hashtbl.create 1; pending_tx_saves = ref [];
       total_tx_count = ref 0; confirmed_fees = ref Z.zero; paid_fees = ref []; processed_hashes = ref [];
       short = Fun.id; log_shared = (fun ~tx_count:_ -> ()); fatal = failwith; exit = (fun () -> failwith "node apply stopped");
       notify_new_account = ignore; notify_confirmed = (fun _ _ -> ()); notify_rejected = (fun _ _ -> ());
       legacy_replay = (fun ~epoch:_ ~address:_ ~cipher:_ -> failwith "unexpected cipher");
       private_result_policy = (fun _ -> C.Private_result_policy.Recoverable)} []) in
    require "live root, duty or promoted snapshot differs from preview" (run (view store) = preview))

let check_quorum graph previous duty at =
  let entries = List.mapi (fun i weight ->
    let pubkey, _ = signer i in
    let address = C.Crypto.Address.address_from_pubkey (Base64.encode_exn pubkey) in
    Set.{address; pubkey}, Z.of_int weight) [4; 4; 4; 1; 1; 1; 1] in
  let set = ok (Set.make_weighted_validator_set entries) in
  let full = certificate set at in
  let signed voters =
    let names = List.map (fun i -> (fst (List.nth entries i)).Set.address) voters in
    let precommits = List.filter (fun (v : Set.vote) -> List.mem v.validator names) full.certificate.precommits in
    {full with certificate = {full.certificate with precommits}} in
  let strong = signed [0; 1; 2] and weak = signed [0; 3; 4; 5; 6] in
  let epoch = at + 1 in
  let resolve parent = Octra_node_runtime.Set_rule.bind graph ~chain_id:chain ~parent:(Some parent) ~epoch in
  let subsets = List.init 128 (fun bits ->
    let voters = List.init 7 Fun.id |> List.filter (fun i -> bits land (1 lsl i) <> 0) in
    let weight = List.fold_left (fun n i -> n + if i < 3 then 4 else 1) 0 voters in
    let accepted = match resolve (signed voters) with
      | Ok _ -> true | Error "validator duty commit is invalid: quorum" -> false | Error why -> failwith why in
    require ("signed weight differs at mask " ^ string_of_int bits) (accepted = (3 * weight > 32));
    accepted) in
  require "signed subset count differs" (List.length (List.filter Fun.id subsets) = 31);
  require "journal refused weight twelve" (journal graph "duty-heavy" strong = Ok strong.certificate);
  require "journal accepted weight eight" (journal graph "duty-light" weak = Error "finality qc quorum");
  let fold = ok (resolve strong) in
  require "duty set differs" (List.length (ok (fold epoch)).members = 7);
  let vote = List.hd (signed [3]).certificate.precommits in
  Test_workspace.with_dir "duty-capture" (check_execution_parent graph previous fold strong weak vote);
  Test_workspace.with_dir "duty-apply" (check_node_apply duty strong);
  let old = Set.make_validator_set set.validators in
  let prior = certificate old (at - 1) in
  let first = ok (Octra_node_runtime.Set_rule.bind graph ~chain_id:chain ~parent:(Some prior) ~epoch:at) in
  require "previous certificate used current rules" (List.length (ok (first at)).members = 7);
  require "undeclared weights accepted after opening" (Result.is_error (resolve (certificate old at)));
  require "insufficient signing weight accepted" (match resolve weak with
    | Error "validator duty commit is invalid: quorum" -> true | _ -> false)

let execute set at graph closed penalized dir =
  let tx = signed at in
  let store = run (C.Store_irmin.open_store (Filename.concat dir "irmin")) in
  Fun.protect ~finally:(fun () -> run (C.Store_irmin.close store)) (fun () ->
    let ledger = C.Ledger.create store in
    let initial = Z.add tx.amount (Z.mul (Z.of_int 2) tx.ou) in
    C.Ledger.add_account ledger tx.from initial |> ok;
    if penalized then run (C.Store_irmin.set_meta store (X.validator_penalty_key tx.from) "record");
    let apply rules epoch prior =
      let parent = if epoch = at + 1 then Some (certificate set at) else None in
      let fold = Octra_node_runtime.Set_rule.bind rules ~chain_id:chain ~parent ~epoch |> ok in
      let backend = X.make_live_backend ~rules ~fold ~validator_policy:prior ~voting_set:(epoch, set) store ledger in
      let keys = List.map (fun (who : Set.validator_info) -> who.address, Base64.encode_exn who.pubkey) set.validators in
      let env = X.{chain_id = chain; epoch_id = epoch; proposer_addr = fst (List.hd keys);
        validator_addrs = List.map fst keys; validator_pubkeys = keys; prev_state_root = String.make 64 'b';
        epoch_ts = 360.; ready_state_root_at = None; ready_max_lag = 0} in
      run (X.process_validator_bond_tx ~backend ~env tx) in
    let untouched () =
      let sender = C.Ledger.find ledger tx.from in
      sender.nonce = 0 && Z.equal sender.balance initial && not (C.Ledger.mem ledger tx.to_)
      && run (C.Store_irmin.get_meta store R.meta_key) = None in
    let local = V.of_env_exn (fun _ -> Some "100") in
    let refused = function Error ("validator_bond_rejected", _) -> untouched () | _ -> false in
    require "bond accepted before first epoch" (refused (apply graph (at - 1) local));
    require "bond accepted without assignment" (refused (apply closed (at + 1) local));
    require "missing duty parent accepted" (Octra_node_runtime.Set_rule.bind graph ~chain_id:chain
      ~parent:None ~epoch:at = Error "validator set fold parent commit missing" && untouched ());
    let result = apply graph (at + 1) V.Inactive in
    if penalized then require "penalized bond changed registry or balances"
      (result = Error ("validator_bond_rejected", "validator was disqualified by evidence") && untouched ())
    else begin
      (match result with Ok fee -> require "bond fee differs" (Z.equal fee tx.ou)
       | Error (_, why) -> failwith ("assigned bond refused: " ^ why));
      let sender = C.Ledger.find ledger tx.from and escrow = C.Ledger.find ledger tx.to_ in
      let registry = run (C.Store_irmin.get_meta store R.meta_key) |> Option.get |> R.of_string |> ok in
      require "bond accounting differs" (Z.equal escrow.balance V.min_bond && sender.nonce = 1
        && Z.equal sender.balance tx.ou && List.exists (fun (entry : C.Validator_entry.entry) ->
          entry.address = tx.from && Z.equal entry.bond V.min_bond) (R.entries registry))
    end)

let check_signing_report (ctx : Octra_node_runtime.Status_read_rpc.read_ctx) =
  let module N = Octra_node_runtime.Status_read_rpc in
  let head = ref 9L and domain = "octra-copy-test" in
  let signing () = if Int64.succ !head >= 11L then C.Tx_signature.Scoped (chain, domain) else Network chain in
  let ctx = {ctx with signing} in
  let methods = N.core_dispatch {status_read = Fun.id; node_read = (fun _ _ _ -> failwith "unexpected route")} in
  let read = List.assoc "octra_runtimeVersion" methods in
  let unsigned = {(signed 10) with C.Transaction.op_type = Standard; message = None} in
  let body = C.Transaction.serialize_for_signing unsigned in
  let frame fields = W.encode (fun b -> List.iter (W.put_string b) fields) in
  let network = frame ["octra:transaction:network"; chain; body] in
  let scoped = frame ["octra:transaction:scope"; chain; domain; body] in
  List.iter (fun (height, expected_domain, accepted) ->
    head := height;
    let reply = run (read (`List []) ctx) |> Result.get_ok in
    let report = J.Util.member "tx_signing" reply in
    require "signing report chain differs" (J.Util.member "chain_id" reply = `String chain);
    require "signing report mode differs" (J.Util.member "mode" report = `String "opening");
    require "signing report domain differs" (J.Util.member "domain" report = `String expected_domain);
    List.iter (fun bytes ->
      let tx = {unsigned with signature = Base64.encode_exn (K.sign ~key:owner bytes)} in
      let checked = Octra_node_runtime.Tx_view.signature_check ~signing:(signing ())
        ~account_public_key:None tx in
      let expected = if bytes = accepted then Ok () else Error ("invalid_signature", "signature verification failed") in
      require "reported signing policy differs from acceptance" (checked = expected))
      [body; network; scoped])
    [9L, chain, network; 10L, domain, scoped]

let bonded_terms ?plain (set : Set.validator_set) at graph dir =
  let store = run (C.Store_irmin.open_store (Filename.concat dir "irmin")) in
  Fun.protect ~finally:(fun () -> run (C.Store_irmin.close store)) (fun () ->
    let ledger = C.Ledger.create store in
    let least = Z.of_int 5_000_000 and fee = Z.of_int 1000 in
    let low = signed ~amount:(Z.pred least) (at + 1) and equal = signed ~amount:least (at + 1) in
    C.Ledger.add_account ledger equal.from (Z.add least (Z.of_int 10_000)) |> ok;
    let keys = List.map (fun (who : Set.validator_info) -> who.address, Base64.encode_exn who.pubkey) set.validators in
    let env epoch = X.{chain_id = chain; epoch_id = epoch; proposer_addr = fst (List.hd keys);
      validator_addrs = List.map fst keys; validator_pubkeys = keys; prev_state_root = String.make 64 'b';
      epoch_ts = 360.; ready_state_root_at = None; ready_max_lag = 0} in
    let backend rules epoch =
      let fold = Octra_node_runtime.Set_rule.bind rules ~chain_id:chain ~parent:(Some (certificate set (epoch - 1))) ~epoch |> ok in
      X.make_live_backend ~rules ~fold ~validator_policy:V.Inactive ~voting_set:(epoch, set) store ledger in
    let apply ?(rules = graph) process epoch tx = run (process ~backend:(backend rules epoch) ~env:(env epoch) tx) in
    let state () = let row = C.Ledger.find ledger equal.from in row.nonce, row.balance in
    require "bond before the table read the table minimum" (V.min_bond_at graph (Int64.of_int (at - 1)) = V.min_bond
      && Z.equal (V.min_bond_at graph (Int64.of_int at)) least);
    let before = state () in
    require "bond under the table minimum accepted" (apply X.process_validator_bond_tx (at + 1) low
      = Error ("validator_bond_rejected", "validator bond is below minimum") && state () = before);
    require "bond at the table minimum refused" (apply X.process_validator_bond_tx (at + 1) equal = Ok fee);
    let registry = run (C.Store_irmin.get_meta store R.meta_key) |> Option.get |> R.of_string |> ok in
    let exit = Int64.of_int (at + 2) in
    let registry = R.request_exit ~epoch:exit ~address:equal.from registry |> ok in
    run (C.Store_irmin.set_meta store R.meta_key (R.to_string registry));
    let leave = C.Transaction.{equal with to_ = equal.from; amount = Z.zero; nonce = 2; op_type = ValidatorWithdraw;
      message = None; signature = ""} in
    let due = at + 2 + 300 in
    let early = state () in
    let refused = Error ("validator_withdraw_rejected", "validator unbonding period is not complete") in
    Option.iter (fun plain -> require "withdraw at the table wait accepted without terms"
      (apply ~rules:plain X.process_validator_withdraw_tx due leave = refused && state () = early)) plain;
    require "withdraw before the table wait accepted" (apply X.process_validator_withdraw_tx (due - 1) leave = refused
      && state () = early);
    let report =
      let signer = K.priv_of_octets (String.make 32 'Z') |> Result.get_ok in
      let public = Base64.encode_exn (K.pub_to_octets (K.pub_of_priv signer)) in
      let vote proposal =
        let vote = Set.{chain_id = chain; epoch_id = exit; round = 1; vote_type = Precommit; proposal_id = proposal;
          validator = equal.from; signature = ""} in
        {vote with signature = K.sign ~key:owner (Octra_consensus.C_hash.vote_sign_bytes vote)} in
      let conflict = Octra_consensus.C_evidence.vote_conflict (vote (String.make 32 '\x01')) (vote (String.make 32 '\x02'))
        |> Option.get in
      C.Transaction.{from = C.Crypto.Address.address_from_pubkey public; to_ = equal.from; amount = Z.zero; nonce = 1;
        ou = fee; timestamp = 360.; signature = ""; public_key = Some public; message = Some (C.Validator_evidence.message conflict);
        op_type = ValidatorEvidence; encrypted_data = None} in
    let evidence ?rules epoch =
      run (C.Store_irmin.begin_epoch_batch store);
      C.Ledger.begin_journal ledger |> ok;
      Fun.protect ~finally:(fun () -> C.Store_irmin.abort_epoch_batch store; ignore (C.Ledger.abort_journal ledger))
        (fun () -> apply ?rules X.process_validator_evidence_tx epoch report) in
    let expired = Error ("validator_evidence_rejected", "validator evidence expired") in
    let edge = Int64.to_int exit + 200 in
    require "executor evidence window differs from the table" (evidence edge = expired && evidence (edge - 1) <> expired
      && state () = early);
    Option.iter (fun plain -> require "executor evidence window without terms differs"
      (evidence ~rules:plain edge <> expired)) plain;
    require "withdraw at the table wait refused" (apply X.process_validator_withdraw_tx due leave = Ok fee
      && state () = (2, Z.add (snd early) (Z.sub least fee)));
    let window rules = match V.at (Some rules) ~chain_id:chain ~epoch:(at + 1) V.Inactive with
      | Ok (V.Bonded value) -> V.evidence_window C.Rule_graph.Active value, value.parameters.min_bond
      | _ -> failwith "bonded policy missing" in
    require "evidence window differs from the table" (window graph = (200L, least));
    Option.iter (fun plain -> require "evidence window without terms differs" (window plain = (4096L, Z.of_int 1_000_000))) plain;
    Printf.printf "event = bond_terms min_bond = 5000000 exit_wait = 300 exit_window = 200 bond = %d withdraw = %d\n%!" (at + 1) due)

let duty_status rules set height dir =
  let module N = Octra_node_runtime.Status_read_rpc in
  let store = run (C.Store_irmin.open_store (Filename.concat dir "irmin")) in
  Fun.protect ~finally:(fun () -> run (C.Store_irmin.close store)) (fun () ->
    let data = C.Store_chaindata.open_chaindata (Filename.concat dir "history") in
    Fun.protect ~finally:(fun () -> C.Store_chaindata.close data) (fun () ->
      let who = List.hd set.Set.validators in
      let entry = C.Validator_entry.{address = who.address; pubkey = who.pubkey; bond = V.min_bond;
        bonded_epoch = 1L; ready_epoch = Some 2L; exit_epoch = None} in
      let ctx = N.{rules; signing = (fun () -> (C.Tx_signature.Network chain));
        data_dir = dir; ledger = C.Ledger.create store; store; chaindata = data;
        tree_ref = ref (C.Tree.create ~epoch_id:height ~parent_commit:""); validator_address = who.address;
        validator_pubkey = Base64.encode_exn who.pubkey; validator_priv_b64 = ""; chain_id = chain;
        program_trust_hash = None; profile = None; runtime_profile_hash = None; validator_view_pub = "";
        validator_set_ref = ref set; scheduled_validator_set_ref = ref None; current_epoch = ref height;
        total_tx_count = ref 0; supply = (fun () -> failwith "duty read supply"); swarm = (fun () -> None);
        driver_ref = ref None; validator_enrollment = (fun () -> Ok {head_epoch = height; state_root = String.make 64 'a';
          chain_id = chain; config_hash = String.make 64 'c'; head_proposal_id = None; recent = [];
          duty = Some C.Set_fold.{marked = []; pulse = Some 5L}; entry = Some entry; sets = None, None})} in
      let reply = match run (N.validator_enrollment_params (`List []) ctx) with
        | Ok json -> json | Error error -> failwith error.message in
      let duty = J.Util.member "duty" reply in
      J.Util.member "set_terms" reply, J.Util.member "max_gap" duty, J.Util.member "required_span" duty))

let duty_terms graph plain set at =
  let module D = Octra_node_runtime.Duty_rules in
  let cfg rules = (ok (D.read rules ~lifecycle:true (Some at))).cfg in
  let table = cfg graph in
  require "duty rules left the table terms" (table.challenge = 40L && table.window = 64L && table.pulse_gap = 12L
    && table = C.Set_terms.duty (Some graph) ~epoch:(at + 1) && cfg plain = C.Set_fold.participating);
  require "status duty left the table terms" (Test_workspace.with_dir "duty-table" (duty_status graph set at)
    = (J.from_string wide, `String "12", `String "70"));
  require "status duty without terms differs" (Test_workspace.with_dir "duty-plain" (duty_status plain set at)
    = (`Null, `String "8", `String "64"));
  print_endline "event = duty_terms challenge = 40 window = 64 pulse_gap = 12 rejoin_span = 70"

let withdrawal rules set dir =
  let module N = Octra_node_runtime.Status_read_rpc in
  let store = run (C.Store_irmin.open_store (Filename.concat dir "irmin")) in
  Fun.protect ~finally:(fun () -> run (C.Store_irmin.close store)) (fun () ->
    let data = C.Store_chaindata.open_chaindata (Filename.concat dir "history") in
    Fun.protect ~finally:(fun () -> C.Store_chaindata.close data) (fun () ->
      let who = List.hd set.Set.validators in
      let entry = C.Validator_entry.{address = who.address; pubkey = who.pubkey; bond = V.min_bond;
        bonded_epoch = 1L; ready_epoch = Some 2L; exit_epoch = Some 10L} in
      let context height =
        N.{rules; signing = (fun () -> (C.Tx_signature.Network chain));
          data_dir = dir; ledger = C.Ledger.create store; store; chaindata = data;
          tree_ref = ref (C.Tree.create ~epoch_id:height ~parent_commit:""); validator_address = who.address;
          validator_pubkey = Base64.encode_exn who.pubkey; validator_priv_b64 = ""; chain_id = chain;
          program_trust_hash = None; profile = None; runtime_profile_hash = None; validator_view_pub = "";
          validator_set_ref = ref set; scheduled_validator_set_ref = ref None; current_epoch = ref height;
          total_tx_count = ref 0; supply = (fun () -> failwith "withdrawal read supply"); swarm = (fun () -> None);
          driver_ref = ref None; validator_enrollment = (fun () -> Ok {head_epoch = height; state_root = String.make 64 'a';
            chain_id = chain; config_hash = String.make 64 'c'; head_proposal_id = None; recent = []; duty = None;
            entry = Some entry; sets = None, None})} in
      check_signing_report (context 9);
      List.iter (fun (height, due, left) ->
        let ctx = context height in
        let reply = match run (N.validator_enrollment_params (`List []) ctx) with
          | Ok json -> json | Error error -> failwith error.message in
        let field name = J.Util.member name reply in
        require "withdrawal RPC height differs" (field "head_epoch" = `Int height);
        require "withdrawal RPC due differs" (field "withdraw_epoch" = `String due);
        require "withdrawal RPC wait differs" (field "withdraw_remaining_epochs" = `String left))
        [9998, "172810", "162812"; 9999, "10000", "1"; 10000, "10000", "0"]))

let check file =
  let raw = J.from_file file in
  let field name = J.Util.(member name raw |> to_string) in
  let head = C.Head_manifest.of_json (field "head") and profile = field "profile" and ready = field "ready" in
  let set = (C.Reward_profile.decode ~chain_id:chain profile |> ok).context.validators in
  let record wire = P.payment_record head ~wire ~ready ~profile ~payments:false in
  let read wire pin = C.Opening_rules.read ~chain_id:chain ~head:(field "head") ~profile ~table:(wire head)
    ~ready_config_hash:ready ~encrypt:false ~decrypt:false ~renew:false ~continuation_hash:pin in
  let active = wire members suffix and prior = wire members "" in
  let decode input = read input (record input) in
  let graph = ok (decode active) and closed = ok (decode prior) in
  let at = head.epoch_id + 1 in
  let limited = ok (decode (wire members termed)) in
  require "table with terms read the constants" (C.Rule_graph.set_terms limited = Some terms
    && C.Rule_graph.set_terms graph = None);
  let widened = ok (decode (wire members spread)) in
  let return = Bond_return.check ~rules:graph ~chain ~set ~parent:(certificate set) ~owner ~bond:(signed (at + 1)) (at + 1) in
  (match Array.to_list Sys.argv with
   | [_; _; "--return"; dir] -> print_endline (return dir Bond_return.Resume); exit 0
   | [_; _; "--paid"; dir] -> print_endline (return dir Bond_return.Paid); exit 0
   | [_; _; "--terms"] -> Test_workspace.with_dir "bond-terms" (bonded_terms set at limited); exit 0
   | [_; _] -> ()
   | _ -> failwith "unexpected opening arguments");
  Test_workspace.with_dir "return-mainnet" (fun dir ->
    let full = return (Filename.concat dir "full") Bond_return.Full in
    let path = Filename.concat dir "reopened" in
    let prior = return path Bond_return.Prefix in
    List.iter (fun command ->
      let args = [|Sys.executable_name; file; command; path|] in
      let root, status = run (Lwt_process.with_process_in ~timeout:30. ("", args) (fun child ->
        let open Lwt.Syntax in
        let* output = Lwt_io.read child#stdout in
        let+ status = child#status in String.trim output, status)) in
      require ("fresh process withdrawal differs: " ^ command) (status = Unix.WEXITED 0 && root = full && root <> prior))
      ["--return"; "--paid"];
    Printf.printf "event = opening_withdrawal exit = %d due = %d cold_reads = 2 root = %s\n%!" (at + 2) (at + 2 + 8192) full);
  check_quorum graph (ok (decode (wire (List.filter ((<>) "duty_marks") members) "")))
    (ok (decode (wire (List.filter ((<>) "epoch_time") members) ""))) at;
  require "changed assignment retained old pin" (read active (record prior) = Error "balance continuation hash differs");
  require "duplicate assignment accepted" (Result.is_error (decode (wire members (suffix ^ suffix))));
  List.iter (fun missing ->
    require ("missing required rule: " ^ missing) (decode (wire (List.filter ((<>) missing) members) suffix)
      = Error "bonded entry requires membership, exit and timed duty rules")) members;
  let packet = P.snapshot ~wire:active head ~ready ~profile ~config:(field "config") ~validators:set ~exporters:set in
  require "unfunded operator opening accepted"
    (Octra_node_runtime.Opening_release.read packet = Error "bonded entry requires opening funding");
  let peer rules = Profile.assigned_profile (Some rules) ~chain_id:chain ~height:(Int64.of_int head.epoch_id)
    (fun _ -> None) |> ok in
  let peer_hash rules epoch = Profile.peer_hash ?profile:(peer rules) ~chain_id:chain ~epoch (fun _ -> None) in
  require "membership changed parent profile" (peer_hash graph (at - 1) = peer_hash closed (at - 1));
  require "membership missing from opening profile" (peer_hash graph at <> peer_hash closed at);
  let policy = V.configured (Profile.peer_enrollment (peer graph)) (fun _ -> failwith "read local policy") |> ok in
  require "peer membership epoch differs" (V.activation_epoch policy = Some at);
  require "foreign membership accepted" (Result.is_error (V.at (Some graph) ~chain_id:"other" ~epoch:at V.Inactive));
  Test_workspace.with_dir "bond-opening" (execute set at graph closed false);
  Test_workspace.with_dir "bond-penalty" (execute set at graph closed true);
  Test_workspace.with_dir "bond-terms" (bonded_terms ~plain:graph set at limited);
  duty_terms widened graph set at;
  let point = {head with epoch_id = 9999} in
  let first = P.payment_record point ~wire:active ~ready ~profile ~payments:false in
  let late = C.Opening_rules.read ~chain_id:chain ~head:(C.Head_manifest.to_json point) ~profile
    ~table:(active point) ~ready_config_hash:ready ~encrypt:false ~decrypt:false ~renew:false ~continuation_hash:first |> ok in
  Test_workspace.with_dir "withdraw-opening" (withdrawal late set);
  Printf.printf "event = bonded_entry epoch = %d required_rows = %d status = passed\n%!" at (List.length members)

let () = check Sys.argv.(1)