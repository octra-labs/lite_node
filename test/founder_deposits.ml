(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module X = K.Epoch_exec
module S = K.Store_irmin
module V = K.Validator_registry
module P = K.Reward_payout
module E = Mirage_crypto_ec.Ed25519
module C = Octra_consensus.C_types

let run = Lwt_main.run
let get = Opening_chain.get
let need = Opening_chain.require
let z = Z.of_int
let public key = Base64.encode_exn (E.pub_to_octets (E.pub_of_priv key))
let address key = K.Crypto.Address.address_from_pubkey (public key)

let first ~opening ~book ~source ~amount =
  let members = List.map fst (C.weights_of_set opening) in
  let ready = List.fold_left (fun rows (v : C.validator_info) ->
    V.mark_ready ~epoch:source ~address:v.address ~consensus_pubkey_b64:(Base64.encode_exn v.pubkey) rows |> get) book members in
  let roster count value = List.filteri (fun i _ -> i < count) members
    |> List.mapi (fun i v -> v, value i) |> C.make_weighted_validator_set |> get in
  let choose ?(rows = ready) opening set = K.Reward_wait.first_funded ~opening ~source ~registry:rows set in
  let five = roster 5 (fun _ -> amount) in
  need "registered bonds alone enabled votes"
    (choose ~rows:book opening five = Error "first election lacks ready backing");
  need "first funded stake differs" (choose opening five = Ok (Z.mul (z 5) amount));
  need "first election used the child's denominator"
    (choose opening (roster 4 (fun _ -> amount)) = Error "first election lacks opening quorum");
  need "first election accepted unbacked weight"
    (choose opening (roster 5 (fun _ -> Z.succ amount)) = Error "first election lacks ready backing");
  need "first election changed relative voting power"
    (choose opening (roster 5 (fun i -> if i = 2 then Z.pred amount else amount))
      = Error "first election changes voting proportions");
  let unit = function 6 -> 3 | _ -> 1 in
  let weighted = roster 7 (fun i -> z (unit i)) in
  need "six names replaced opening weight"
    (choose weighted (roster 6 (fun _ -> amount)) = Error "first election lacks opening quorum");
  let original = roster 7 (fun i -> z (2 * unit i)) in
  let backing = List.mapi (fun i (v : C.validator_info) ->
    K.Validator_entry.{address = v.address; pubkey = v.pubkey; weight = z (if i = 6 then 17 else 8 + i)}) members in
  let check rows = match K.Reward_wait.allot original rows with
    | None -> false
    | Some chosen ->
      let totals s = List.map (fun (v : K.Validator_entry.member) -> v.address, v.weight) s |> List.sort compare in
      let expected = List.mapi (fun i (v : C.validator_info) -> v.address, z (5 * unit i)) members |> List.sort compare in
      totals chosen = expected in
  need "founder funding did not use the largest common backed unit" (check backing && check (List.rev backing));
  for bits = 1 to 127 do
    let rows = List.mapi (fun i v -> i, v) members
      |> List.filter (fun (i, _) -> bits land (1 lsl i) <> 0) in
    let votes = List.fold_left (fun n (i, _) -> n + unit i) 0 rows in
    let set = C.make_weighted_validator_set (List.map (fun (i, v) -> v, z (3 * unit i)) rows) |> get in
    need "fractional unit handoff differs" (choose original set =
      if votes > 6 then Ok (z (3 * votes)) else Error "first election lacks opening quorum")
  done

let deposits ?evidence ?readiness ?(sample = false) ~amount ~rules ~(terms : K.Reward_profile.t) ~epoch ~donor operators =
  let chain = K.Rule_graph.chain_id rules and set = terms.context.validators in
  let keys = List.map (fun (v : C.validator_info) -> v.address, Base64.encode_exn v.pubkey) set.validators in
  let proposer = fst (List.hd keys) and fee = z 1001 in
  let identities = List.sort_uniq String.compare in
  need "deposit wallets differ from founders" (List.length operators = 7 && not (List.mem_assoc (address donor) keys)
    && identities (List.map address operators) = identities (List.map fst keys) && List.length keys = 7);
  let stamp = Z.to_float (K.Reward_time.opening_ms terms.context.clock Z.zero) /. 1000. +. 1. in
  let mode = K.Tx_signature.assigned (Some rules) ~chain_id:chain ~epoch:(Int64.of_int epoch) |> get in
  let sign key to_ value nonce op_type message =
    let tx = K.Transaction.{from = address key; to_; amount = value; nonce; ou = fee; timestamp = stamp;
      signature = ""; public_key = Some (public key); message; op_type; encrypted_data = None} in
    let signed = K.Tx_signature.sign mode tx (Base64.encode_exn (E.priv_to_octets key)) in
    let received = K.Transaction.of_yojson (K.Transaction.to_yojson signed) |> get in
    get (K.Tx_signature.check mode received);
    need "operator payment not isolated" (Result.is_error (K.Tx_signature.check (Network chain) received));
    received in
  let deposit key =
    let pubkey = E.pub_to_octets (E.pub_of_priv key) in
    let msg = V.bond_message ~chain_id:chain ~address:(address key) ~amount ~nonce:1 ~pubkey in
    let body = Yojson.Safe.to_string (`Assoc ["consensus_pubkey", `String (public key);
      "proof", `String (Base64.encode_exn (E.sign ~key msg))]) in
    sign key V.escrow_address amount 1 ValidatorBond (Some body) in
  let cash = if Option.is_some readiness then 10000 else 0 in
  let transfers = List.mapi (fun i key -> let n = i + 1 in
    sign donor (address key) Z.(amount + fee + z cash + z n) n Standard None) operators in
  let bonds = List.map deposit operators in
  let opening = K.Opening_funds.assigned (Some rules) |> Option.get in
  let money = K.Reward_cycle.observed terms.policy opening |> get in
  let principal = Z.mul (z 7) amount in
  let change = if Option.is_some evidence then 2021 else 19 in
  let initial = Z.add principal (z (14 * 1001 + 28 + change + 7 * cash)) in
  let retire = K.Rule_graph.unearned_burn rules in
  let burned, kept = if retire then 12894, 0 else 2814, 10080 in
  Test_workspace.with_dir "founder-deposits" (fun dir ->
    let use f = let db = run (S.open_store (Filename.concat dir "store")) in
      Fun.protect ~finally:(fun () -> run (S.close db)) (fun () -> f db) in
    let root = use (fun db ->
      let ledger = K.Ledger.create db and write = S.set_meta db in
      get (K.Ledger.add_account ledger (address donor) initial);
      run (K.Ledger.flush_dirty_lwt ledger);
      List.iter (fun (k, v) -> run (write k v)) ([K.Opening_funds.origin, opening;
        K.Reward_profile.key, K.Reward_profile.encode terms; K.Reward_ready.meta_key, K.Reward_ready.awaiting_bonds;
        K.Reward_epoch.epoch_key, string_of_int (epoch - 1); V.meta_key, V.to_string V.empty;
        P.money_key, K.Reward_cycle.encode money; P.absent_key, "0"; P.burn_key, "0"; K.Reward_fee_settle.pool_key, "0"]
        @ K.Reward_cycle.counters money);
      let prev_state_root = run (S.state_hash db) in
      let env = X.{chain_id = chain; epoch_id = epoch; epoch_ts = stamp; proposer_addr = proposer;
        validator_pubkeys = keys; validator_addrs = List.map fst keys; prev_state_root;
        ready_max_lag = 0; ready_state_root_at = None} in
      let fold = Octra_node_runtime.Set_rule.bind rules ~chain_id:chain ~epoch ~parent:None |> get in
      let backend = X.make_live_backend ~rules ~fold ~voting_set:(epoch, set) db ledger in
      let apply tx = run (X.process_standard_tx ~backend ~env tx) in
      run (S.begin_epoch_batch db);
      ignore (run (K.Reward_origin.prepare ~rules db ~write ~epoch ~epoch_ts:stamp terms));
      let before = run (S.get_batch_tree_hash db) in
      let unfunded = apply (List.hd bonds) in
      run (K.Ledger.flush_dirty_lwt ledger);
      need "unfunded founder affected state" ((match unfunded with Error ("insufficient_balance", _) -> true | _ -> false)
        && before = run (S.get_batch_tree_hash db));
      let dispatch tx = match apply tx with Ok n -> n | Error (_, why) -> failwith why in
      if K.Rule_graph.founder_entry rules then begin
        let apply_bond key = apply (deposit key) in
        need "waiting bond changed the donor account" (apply_bond donor =
          Error ("validator_bond_rejected", "validator bond requires an opening member")
          && before = run (S.get_batch_tree_hash db))
      end;
      let funded = List.map dispatch transfers in
      if K.Rule_graph.founder_entry rules then begin
        let module N = Octra_node_runtime in
        let height = Int64.of_int epoch in
        let phase = N.Reward_pool.Unopened (terms.context, height, fun ~automatic:_ ~address:_ ~pubkey:_ -> Ok None) in
        let runtime = N.Node_rest_facade.{swarm_ref = ref None; signing = (fun () -> mode);
          duty = (fun () -> Ok N.Duty_rules.empty); pin_duty = Test_workspace.no_duty_read;
          reward_state = (fun () -> Ok (Some phase)); proof_mode = (fun _ -> Ok K.Rule_graph.Active);
          check_ingress = N.Node_rest_facade.check_ingress rules ~head:(fun () -> Some (epoch - 1));
          queue_head = (fun () -> Some (Int64.pred height)); preverify_admit = (fun _ -> Ok ());
          save_drops = ignore; find_drop = (fun _ -> None); drops_by_addr = (fun _ ~limit:_ ~offset:_ -> [])} in
        let admit tx = run (N.Node_rest_facade.stage_tx ~relay:false ~bft_mode:true runtime ledger tx) in
        let bond = List.hd bonds in
        need "pool accepted bond from outside opening" (admit (deposit donor) = Error "validator bond requires an opening member");
        let id = admit bond |> get in
        need "founder bond missing from staging" (id = K.Transaction.hash bond && Option.is_some (K.Tx_staging.find_by_hash id));
        K.Tx_staging.remove_processed [id]
      end;
      let paid = funded @ List.map dispatch bonds in
      if K.Rule_graph.founder_entry rules then begin
        let book = get (run (X.load_validator_registry backend)) and prior = S.save_batch db |> get in
        let schedule count =
          let ready = List.filteri (fun i _ -> i < count) operators |> List.fold_left (fun rows key ->
            V.mark_ready ~epoch:(Int64.of_int epoch) ~address:(address key) ~consensus_pubkey_b64:(public key) rows |> get) book in
          if count = 5 then begin
            let key = List.hd operators and extra = Z.mul (z 4) amount in
            let pubkey = E.pub_to_octets (E.pub_of_priv key) in
            let msg = V.bond_message ~chain_id:chain ~address:(address key) ~amount:extra ~nonce:2 ~pubkey in
            let payload = V.{consensus_pubkey_b64 = public key; proof_b64 = Base64.encode_exn (E.sign ~key msg)} in
            let policy = match X.enrollment_policy backend env with K.Validator_policy.Bonded p -> p
              | Inactive -> failwith "founder policy is inactive" in
            let raised = V.apply_bond policy.parameters ~chain_id:chain ~epoch:(Int64.of_int epoch)
              ~address:(address key) ~sender_pubkey_b64:(public key) ~amount:extra ~nonce:2 payload ready |> get in
            need "extra backing changed the first voting proportions"
              (run (X.check_registry_change ~backend ~env policy ~before:ready ~after:raised ()) = Ok ())
          end;
          run (write V.meta_key (V.to_string ready));
          run (X.advance_validator_set ~backend ~env);
          let update = run (S.get_meta db K.Validator_set_update.pending_meta_key) in
          get (S.restore_batch db prior);
          Option.map (fun raw -> let row = K.Validator_set_update.of_string raw |> get in
            K.Validator_set_update.validator_set row |> get) update in
        need "four ready founders changed the opening set" (schedule 4 = None);
        need "five ready founders were not scheduled" (match schedule 5 with
          | Some selected -> selected.n = 5 && Z.equal selected.total_weight (Z.mul (z 5) amount)
            && List.for_all (fun (v, weight) -> Z.equal weight amount &&
              List.exists (fun key -> address key = v.C.address) (List.filteri (fun i _ -> i < 5) operators))
              (C.weights_of_set selected)
          | None -> false)
      end;
      let finish () = run (K.Reward_epoch.apply_with ~rules None ~voting_set:set ~context:terms.context ~policy:terms.policy
        ~store:db ~ledger ~write ~epoch ~epoch_ts:stamp ~proposer ~paid) in
      let receipt = finish () |> get in
      need "founder payment charges differ" (List.for_all (Z.equal fee) paid && receipt.issued = Z.zero
        && receipt.burned = z burned && receipt.fees.burned = z burned && receipt.amounts = [proposer, z 1120]
        && receipt.fees.security = z kept);
      run (K.Ledger.flush_dirty_lwt ledger);
      let settled = run (S.get_batch_tree_hash db) in
      need "repeated waiting fees changed state" (finish () = Error "reward epoch cursor differs"
        && settled = run (S.get_batch_tree_hash db));
      if Option.is_some readiness then run (X.advance_validator_set ~backend ~env);
      if Option.is_some evidence || Option.is_some readiness then run (X.finish_epoch ~backend ~env);
      run (S.commit_epoch_batch db "founder deposits");
      run (S.state_hash db)) in
    use (fun db ->
      let balance = S.get_balance db and read = S.get_meta db in
      let account who = Option.get (run (S.get_account db who)) in
      let payer = account (address donor) in
      let book = Option.get (run (read V.meta_key)) |> V.of_string |> get in
      need "deposits differ after reopen" (root = run (S.state_hash db) && payer.balance = z change && payer.nonce = 7
        && run (balance V.escrow_address) = principal && List.length (V.entries book) = 7
        && run (balance P.escrow) = z kept && run (read P.held_key) = (if retire then None else Some "10080")
        && run (read "emission_remaining") = Some (string_of_int burned) && run (read P.shares_key) = None);
      if retire then begin
        let read key = if key = P.held_key then Lwt.return_some "1" else read key in
        let balance key = if key = P.escrow then Lwt.return (z 1) else balance key in
        need "restart accepted an unassigned held fee" (run (K.Reward_restart.check rules ~read ~balance ~epoch ~stamp)
          = Error "unearned fees remain held")
      end;
      List.iteri (fun i key -> let who = address key in
        let wallet = account who and row = Option.get (V.find who book) in
        need "founder principal or wallet differs" (row.bond = amount && row.pubkey = E.pub_to_octets (E.pub_of_priv key)
          && row.ready_epoch = None && row.bonded_epoch = Int64.of_int epoch && wallet.nonce = 1
          && wallet.balance = z (i + 1 + cash + if who = proposer then 1120 else 0))) operators;
      get (run (K.Reward_restart.check rules ~read ~balance ~epoch ~stamp));
      first ~opening:(Option.get (K.Rule_graph.stopped_parent rules)).voters ~book
        ~source:(Int64.of_int epoch) ~amount;
      Printf.printf "event = founder_deposits transfers = 7 bonds = 7 principal = %s fees = 14014 burned = %d kept = %d issued = 0 root = %s\n%!"
        (Z.to_string principal) burned kept root);
    match readiness, evidence with
    | Some path, None -> Founder_ready.check ~sample ~path ~dir ~rules ~terms ~epoch ~stamp ~operators ~amount
      ~deposits:(transfers @ bonds)
    | None, Some (accepted, path) -> Bond_retirement.check ~accepted ~path ~dir ~rules ~terms ~epoch
      ~stamp ~donor ~operators ~amount ~deposits:(transfers @ bonds)
    | None, None -> []
    | Some _, Some _ -> invalid_arg "separate founder scenarios required")

let check ~rules ~terms ~epoch ~donor operators =
  List.iter (fun amount -> ignore (deposits ~amount ~rules ~terms ~epoch ~donor operators))
    [K.Validator_policy.min_bond; Z.mul (z 10_000) K.Denomination.units_per_oct]