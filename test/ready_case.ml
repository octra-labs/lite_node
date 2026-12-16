(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module G = K.Rule_graph
module B = K.Fee_opening
module W = K.Fee_state
module X = K.Epoch_exec
module F = K.Set_fold
module V = K.Validator_registry
module L = K.Ledger
module S = K.Store_irmin
module T = K.Transaction
module C = Octra_consensus.C_types
module Hc = Octra_consensus.C_hash
module E = Mirage_crypto_ec.Ed25519
module Case = Fee_store_case

let run = Lwt_main.run
let ok = Case.ok
let need = Case.need
let z = Z.of_int
let chain_id = "ready-effect"
let funds = z 2_000_000
let signed = z 5000
let floor = z 1000

let identity index =
  let key = E.priv_of_octets (String.make 32 (Char.chr (97 + index))) |> Result.get_ok in
  let public = E.pub_of_priv key |> E.pub_to_octets in
  K.Crypto.Address.address_from_pubkey (Base64.encode_exn public), public, key

let validators = List.init 4 identity
let members = List.map (fun (address, _, _) -> address) validators
let sitting = identity 5
let fresh = identity 4
let proposer = let address, _, _ = List.nth validators 1 in address
let policy = K.Validator_policy.of_env_exn (fun name -> if name = K.Validator_policy.env_name then Some "64" else None)

let parent ?(signers = validators) epoch =
  let set = C.make_validator_set (List.map (fun (address, pubkey, _) -> C.{address; pubkey}) validators) in
  let header = C.{proto_version = proto_version_current; chain_id; epoch_id = epoch;
    prev_state_root = String.make 32 'a'; tx_list_hash = Hc.receipt_root []; receipt_root = Hc.receipt_root [];
    proposed_state_root = String.make 32 'b'; parent_commit_hash = Octra_net.Hash_domain.nil_hash;
    creator_addr = List.hd members; txid_hi = 0L; ts = 1.} in
  let proposal_id = Hc.proposal_id header in
  let precommits = List.map (fun (validator, _, key) ->
    let vote = C.{chain_id; epoch_id = epoch; round = 0; vote_type = Precommit; proposal_id; validator; signature = ""} in
    {vote with signature = E.sign ~key (Hc.vote_sign_bytes vote)}) signers in
  C.{validator_set = set; certificate = {chain_id; epoch_id = epoch; commit_round = 0; header; proposal_id; precommits}}

let fold ?(marks = false) epoch = X.prior_fold epoch |> Result.map (fun ctx -> X.{ctx with mode = G.Active; start = 100L;
  profile_start = 100L; parent = Some (parent (Int64.of_int (epoch - 1)));
  members = members @ [let address, _, _ = sitting in address]; duty_marks = if marks then G.Active else G.Prior})

let claimer = List.hd validators

let others = List.tl validators

let vote epoch =
  let address, _, key = claimer in
  let proposal_id = (parent ~signers:others epoch).certificate.proposal_id in
  let vote = C.{chain_id; epoch_id = epoch; round = 0; vote_type = Precommit; proposal_id; validator = address; signature = ""} in
  let signature = E.sign ~key (Hc.vote_sign_bytes vote) in
  F.{epoch; signature}

let ready ?claims epoch nonce (address, public, key) =
  let marks = Option.fold ~none:[] ~some:(fun claims -> ["duty_marks", `String (F.encode_marks (List.map vote claims))]) claims in
  let message = Yojson.Safe.to_string (`Assoc (["consensus_pubkey", `String (Base64.encode_exn public);
    "head_epoch", `String (string_of_int (epoch - 1)); "state_root", `String (String.make 64 'a')] @ marks)) in
  let tx = T.{from = address; to_ = address; public_key = Some (Base64.encode_exn public); amount = Z.zero; nonce;
    ou = signed; timestamp = float_of_int epoch; signature = ""; op_type = ValidatorReady; message = Some message;
    encrypted_data = None} in
  K.Tx_signature.sign (Network chain_id) tx (Base64.encode_exn (E.priv_to_octets key))

let env epoch = X.{chain_id; epoch_id = epoch; proposer_addr = proposer; validator_addrs = members;
  validator_pubkeys = List.map (fun (address, public, _) -> address, public) validators;
  prev_state_root = String.make 64 'a'; epoch_ts = float_of_int epoch; ready_state_root_at = None; ready_max_lag = 0}

let accounts ?(marks = false) ledger = List.map (fun (address, _, _) ->
  let row = L.find ledger address in row.L.nonce, row.L.balance) (if marks then [claimer] else [fresh; sitting])

let bonded registry (address, public, key) =
  let amount = K.Validator_policy.min_bond and encoded = Base64.encode_exn public in
  let proof = V.bond_message ~chain_id ~address ~amount ~nonce:1 ~pubkey:public |> E.sign ~key in
  let payload = V.bond_payload_of_message (Some (Yojson.Safe.to_string
    (`Assoc ["consensus_pubkey", `String encoded; "proof", `String (Base64.encode_exn proof)]))) |> ok in
  V.apply_bond K.Validator_policy.parameters ~chain_id ~epoch:100L ~address ~sender_pubkey_b64:encoded ~amount ~nonce:1
    payload registry |> ok

let prepare ?(marks = false) store =
  let ledger = L.create store in
  let bonds = if marks then [sitting; fresh; claimer] else [sitting; fresh] in
  List.iter (fun (address, _, _) -> L.add_account ledger address funds |> ok) (fresh :: sitting :: validators);
  L.add_account ledger V.escrow_address (Z.mul K.Validator_policy.min_bond (z (List.length bonds))) |> ok;
  run (L.flush_dirty_lwt ledger);
  let registry = List.fold_left bonded V.empty bonds in
  let address, public, _ = sitting in
  let registry = V.mark_ready ~epoch:150L ~address ~consensus_pubkey_b64:(Base64.encode_exn public) registry |> ok in
  let state = List.fold_left (fun state at ->
    let signers = if marks then others else validators in
    let state, _, _ = F.advance ~marks F.standard ~chain_id ~start:198L ~at ~parent:(Some (parent ~signers (Int64.pred at))) state |> ok in
    state) F.empty [198L; 199L; 200L] in
  if marks then List.iter (fun at ->
    run (S.set_meta store "last_epoch" (Int64.to_string at));
    run (S.begin_epoch_batch store);
    run (K.Compute_input.remember store ~epoch:(Int64.to_int at + 1) ~state:(String.make 32 'b') (parent ~signers:others at));
    run (S.set_meta store "last_epoch" (Int64.to_string (Int64.succ at)));
    run (S.commit_epoch_batch store "retained duty set")) [197L; 198L; 199L];
  run (S.set_meta store V.meta_key (V.to_string registry));
  run (S.set_meta store F.meta_key (F.to_string state))

let execute ?marks prices store epoch txs =
  let ledger = L.create store in
  let backend = X.make_live_backend ~emission_policy:K.Emission_policy.Guard
    ~emission_schedule:K.Emission_schedule.inactive ~legacy_total_supply:(Z.to_string (L.get_total_supply ledger))
    ~validator_policy:policy ~fold:(fold ?marks) store ledger in
  let process_tx ~backend ~env tx = X.process_standard_tx ~backend:{backend with X.prices} ~env tx in
  let result = run (X.run ~backend ~env:(env epoch) ~txs ~process_tx) |> ok in
  let read key = run (S.get_meta store key) |> Option.get in
  result, read F.meta_key, read V.meta_key, accounts ?marks ledger

let replay ?marks prices store epoch txs =
  let copy = store.S.store_path ^ "_cold" ^ string_of_int epoch in
  let commit = run (S.get_commit_hash store) |> Option.get in
  ignore (run (S.create_compact_store store ~expected_commit:commit ~target:copy) |> ok);
  let restored = run (S.open_store copy) in
  Fun.protect ~finally:(fun () -> run (S.close restored)) (fun () ->
    need "cold parent root differs" (run (S.state_hash restored) = run (S.state_hash store));
    execute ?marks prices restored epoch txs)

let block ?marks prices store epoch txs =
  let cold = replay ?marks prices store epoch txs in
  let live = execute ?marks prices store epoch txs in
  need ("live and cold block differ at " ^ string_of_int epoch) (live = cold);
  live

let refused (result : X.exec_result) =
  List.map (fun (row : X.tx_reject) -> T.hash row.tx, row.error_type, row.reason, row.charged) result.artifacts.rejected

let nothing tx = T.hash tx, "validator_ready_rejected", "validator ready changes nothing", false

let scenario ~full label prices =
  Test_workspace.with_dir ("ready-" ^ label) (fun dir ->
    let store = run (S.open_store (Filename.concat dir "irmin")) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      prepare store;
      let fee = if full then floor else signed in
      let first = ready 201 1 fresh and again = ready 201 2 fresh and pulse = ready 201 1 sitting in
      let result, _, registered, balances = block prices store 201 [first; again; pulse] in
      let marked = V.find (let address, _, _ = fresh in address) (V.of_string registered |> ok) |> Option.get in
      need "first ready left the registry" (marked.K.Validator_entry.ready_epoch = Some 201L);
      if full then begin
        need ("full table refusals differ: " ^ String.concat "," (List.map (fun (_, _, why, _) -> why) (refused result)))
          (refused result = List.map nothing [again; pulse]);
        need "full table charged a ready without effect" (Z.equal result.artifacts.confirmed_fees fee
          && List.map (fun (tx, _) -> T.hash tx) result.artifacts.confirmed = [T.hash first]
          && balances = [1, Z.sub funds fee; 0, funds])
      end else
        need "ready outside a full table differs" (refused result = [] && Z.equal result.artifacts.confirmed_fees (Z.mul fee (z 3))
          && balances = [2, Z.sub funds (Z.mul fee (z 2)); 1, Z.sub funds fee]);
      let count = if full then 1 else 2 in
      let pulse = ready 202 count sitting and next = ready 202 (count + 1) fresh in
      let result, _, _, balances = block prices store 202 [next; pulse] in
      if full then
        need "full table pulse after a change differs" (refused result = [nothing pulse]
          && Z.equal result.artifacts.confirmed_fees fee && balances = [2, Z.sub funds (Z.mul fee (z 2)); 0, funds])
      else
        need "second block outside a full table differs" (refused result = []
          && balances = [3, Z.sub funds (Z.mul fee (z 3)); 2, Z.sub funds (Z.mul fee (z 2))]);
      Printf.printf "event = ready_effect book = %s full = %b fee = %s root = %s\n%!" label full (Z.to_string fee)
        result.post_state_root;
      result.post_state_root))

let claims ~full label prices =
  Test_workspace.with_dir ("claims-" ^ label) (fun dir ->
    let store = run (S.open_store (Filename.concat dir "irmin")) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      prepare ~marks:true store;
      let fee = if full then floor else signed in
      let first = ready ~claims:[197L] 201 1 claimer and again = ready ~claims:[197L] 201 2 claimer in
      let result, _, _, balances = block ~marks:true prices store 201 [first; again] in
      if full then
        need ("credited claim on a full table differs: " ^ String.concat "," (List.map (fun (_, _, why, _) -> why) (refused result)))
          (refused result = [nothing again] && Z.equal result.artifacts.confirmed_fees fee && List.map fst balances = [1])
      else
        need "credited claim outside a full table differs" (refused result = []
          && Z.equal result.artifacts.confirmed_fees (Z.mul fee (z 2)) && List.map fst balances = [2]);
      let count = if full then 2 else 3 in
      let next = ready ~claims:[197L; 198L] 202 count claimer in
      let result, _, _, balances = block ~marks:true prices store 202 [next] in
      need ("claim with one new mark differs: " ^ String.concat "," (List.map (fun (_, _, why, _) -> why) (refused result))) (refused result = [] && Z.equal result.artifacts.confirmed_fees fee
        && List.map fst balances = [count]);
      Printf.printf "event = ready_claims book = %s full = %b fee = %s root = %s\n%!" label full (Z.to_string fee)
        result.post_state_root;
      result.post_state_root))

let decision () =
  let refuse = K.Ready_effect.check in
  need "ready decision differs" (refuse [Some "a", "a"; Some "b", "b"] = Error "validator ready changes nothing"
    && refuse [Some "a", "a"; Some "b", "c"] = Ok () && refuse [None, "a"] = Ok ());
  let address, _, _ = sitting in
  let state = F.note_pulse F.standard ~epoch:150L ~active:false ~address F.empty |> ok in
  let held = F.note_pulse F.standard ~epoch:151L ~active:true ~address state |> ok in
  let moved = F.note_pulse F.standard ~epoch:151L ~active:false ~address state |> ok in
  need "pulse effect differs" (K.Ready_effect.same [Some (F.to_string state), F.to_string held]
    && not (K.Ready_effect.same [Some (F.to_string state), F.to_string moved]))

let check ~opening ~graph ~height:x =
  decision ();
  let clock = (K.Reward_profile.decode ~chain_id:(G.chain_id graph) (Option.get (G.opening_profile graph)) |> ok).context.clock in
  let first = (B.at graph ~epoch:(x - 1) |> ok |> Option.get).plan.activation_epoch in
  let line, full = Test_workspace.with_dir "ready-prices" (fun dir -> Case.open_store dir (fun store ->
    let start = Price_switch.open_lanes store opening clock first in
    let line = Price_switch.execution store graph start [] |> ok |> Option.get in
    let before, _ = Price_switch.block store graph start (Price_switch.stamp clock 1) [Price_switch.send 1 1300] in
    line, Price_switch.execution store graph before [] |> ok |> Option.get)) in
  let none = scenario ~full:false "none" None and lines = scenario ~full:false "line" (Some line) in
  let priced = scenario ~full:true "full" (Some full) in
  need "price blocks differ from the books" (not (W.full_book (Some line)) && W.full_book (Some full)
    && not (W.full_book None) && W.due (Some full) (ready 201 1 fresh) = Ok {K.Fee_policy.required = floor; charge = floor});
  need "line table root differs from the network without prices" (none = lines && priced <> none);
  let unpriced = claims ~full:false "none" None and lined = claims ~full:false "line" (Some line) in
  let charged = claims ~full:true "full" (Some full) in
  need "claim roots differ across books" (unpriced = lined && charged <> unpriced);
  Printf.printf "event = ready_case blocks = 2 none = %s line = %s full = %s\n%!" none lines priced