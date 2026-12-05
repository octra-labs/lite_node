(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module N = Octra_node_runtime
module C = Octra_consensus.C_types
module X = K.Epoch_exec
module S = K.Store_irmin
module V = K.Validator_registry
module U = K.Validator_set_update
module E = Mirage_crypto_ec.Ed25519

let get = Opening_chain.get
let need = Opening_chain.require
let run = Lwt_main.run
let address = Bond_retirement.address
let public = Bond_retirement.public

let relay_mark runtime ledger ~current tx =
  let module F = Octra_net.P2p_frame in
  let module G = Octra_net.P2p_tx_gossip in
  let module R = N.Set_delivery.Relay in
  let open Lwt.Syntax in
  let writer, reader = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let relay = R.create ~broadcast:(F.write_frame writer)
    ~post:(fun posted -> Lwt.return (if posted = tx then Ok () else Error (N.Set_post.Refused "restored submission differs")))
    ~warn:failwith () in
  Lwt.finalize (fun () ->
    let* result = R.retry ~current ~bft_mode:true runtime ledger relay tx in
    match result with
    | Error (N.Set_post.Refused reason | Wait reason | Retry reason) -> Lwt.return_error reason
    | Ok () ->
      let fence = F.{msg_type = msg_ping; payload = "end"} in
      let* () = F.write_frame writer fence in
      let* frame = F.read_frame ~timeout_s:2. reader in
      if frame.msg_type <> F.msg_tx_gossip then Lwt.return_error "restored mark missing on peer" else
      let* last = F.read_frame ~timeout_s:2. reader in
      match G.decode frame.payload with
      | Tx wire when last = fence && wire.hash = K.Transaction.hash tx
        && wire.tx_json = Yojson.Safe.to_string (K.Transaction.to_yojson tx) -> Lwt.return_ok ()
      | _ -> Lwt.return_error "restored mark differs on peer")
    (fun () -> let* () = R.shutdown relay in Lwt.join [Lwt_unix.close writer; Lwt_unix.close reader])

let send_mark ~rules ~head ~parent ~proposal ~db ~key ~bond ~deliver tx =
  let module O = N.Ready_sender in
  let chain_id = K.Rule_graph.chain_id rules and address = address key in
  let height = Int64.succ (Int64.of_int head.K.Head_manifest.epoch_id) in
  let signing = K.Tx_signature.assigned (Some rules) ~chain_id ~epoch:height |> get in
  let marks = K.Rule_graph.paid_marks (Some (rules, height)) in
  let timed epoch = K.Reward_profile.active (Some rules) ~chain_id ~epoch |> get in
  let snapshot = run (N.Status_read_rpc.load_validator_enrollment ~store:db ~head:(Some head)
    ~validator_address:address ~chain_id ~config_hash:(Option.get (K.Rule_graph.ready_config_hash rules)) ~automatic:true) |> get in
  let snapshot = {snapshot with head_proposal_id = Some proposal} in
  let decide snapshot bonded_epoch = N.Set_control.delivery_at ~rules ~signing:(fun () -> signing) ~timed
    ~head:(Some head.epoch_id) ~bonded_epoch ~snapshot:(Ok snapshot) in
  need "paid sender rejected its committed parent" (decide snapshot bond tx = N.Set_post.Eligible);
  need "paid sender did not detect a replaced parent" (decide {snapshot with state_root = String.make (String.length snapshot.state_root) '0'}
    bond tx = N.Set_post.Replaced);
  let sign (request : O.request) ~nonce =
    let draft = {tx with K.Transaction.message = Some request.message; nonce; signature = ""} in
    N.Set_delivery.sign ~timed:(timed (Int64.to_int height)) ~marks ~at:None ~signing ~key:(Base64.encode_exn (E.priv_to_octets key)) draft
    |> Result.map Option.some in
  Test_workspace.with_dir "founder-mark" (fun directory ->
    let hash = K.Transaction.hash tx in
    let cycle phase =
      let posted, finish = Lwt.wait () and checked = ref false in
      let check generation signed =
        let result = decide snapshot generation signed in
        checked := result = N.Set_post.Eligible;
        result in
      let post ~current generation signed =
        need "queued claim changed" (!checked && current () && generation = bond && K.Transaction.to_yojson signed = K.Transaction.to_yojson tx);
        match phase with
        | `Save -> Lwt.wakeup_later finish (Ok ()); fst (Lwt.wait ())
        | `Resume -> Lwt.map (fun result -> Lwt.wakeup_later finish result; result) (deliver ~current signed) in
      let sign = match phase with `Save -> sign | `Resume -> (fun _ ~nonce:_ -> Error "saved claim signed again") in
      let control = {O.reward_only with rewards = false; sign; check; post} in
      let sender = O.start_wallet_with ~rules parent ~control ~chain_id ~store:db ~head:(fun () -> Some head)
        ~address ~key ~now_ms:(fun () -> Z.of_float (tx.timestamp *. 1000.)) ~directory
        ~send:(fun _ -> failwith "unexpected reward transaction") ~warn:(fun why ->
          if Lwt.is_sleeping posted then Lwt.wakeup_later finish (Error why)) in
      Fun.protect ~finally:(fun () -> run (O.shutdown sender)) (fun () ->
        if phase = `Save then begin
          let message = Option.get tx.message in
          need "claim queue stopped" (O.offer sender {height; bond; root = head.state_root; proposal = Some proposal; message})
        end;
        let missing = match phase with `Save -> "wallet did not save the claim" | `Resume -> "wallet did not restore the saved claim" in
        get (run (Lwt.pick [Lwt.protected posted; Lwt.map (fun () -> Error missing) (Lwt_unix.sleep 3.)]))) in
    cycle `Save;
    need "claim sent before wallet restart" (K.Tx_staging.find_by_hash hash = None);
    cycle `Resume;
    Printf.printf "event = resumed_mark height = %Ld hash = %s\n%!" height hash)

let check ~sample ~path:(path, transfers) ~dir ~rules ~(terms : K.Reward_profile.t) ~epoch ~stamp ~operators ~amount ~deposits =
  let chain_id = K.Rule_graph.chain_id rules and opening = terms.context.validators in
  let use f = let db = run (S.open_store (Filename.concat dir "store")) in
    Fun.protect ~finally:(fun () -> run (S.close db)) (fun () -> f db) in
  let five = List.filteri (fun i _ -> i < 5) operators in
  let selected = C.weights_of_set opening |> List.filter_map (fun (v, _) ->
    if List.exists (fun key -> address key = v.C.address) five then Some (v, amount) else None)
    |> C.make_weighted_validator_set |> get in
  let scheduled = epoch + 8 and active = epoch + 16 in
  let issuer = address (List.hd five) in
  let signing = K.Tx_signature.assigned (Some rules) ~chain_id ~epoch:(Int64.of_int epoch) |> get in
  let config = K.Rule_graph.ready_config_hash rules |> Option.get in
  let missed = ref None in
  let claims height = K.Rule_graph.paid_marks (Some (rules, Int64.of_int height)) in
  let ready ?(fields = []) ?(nonce = 2) ~height ~proposal ~root key =
    let at = `String (string_of_int (height - 1)) in
    let message = Yojson.Safe.to_string (`Assoc (fields @ ["consensus_pubkey", `String (public key); "head_epoch", at;
      "state_root", `String root; "chain_id", `String chain_id; "config_hash", `String config;
      "catchup_head_epoch", at; "head_proposal_id", `String proposal])) in
    let tx = K.Transaction.{from = address key; to_ = address key; amount = Z.zero; ou = Z.zero; nonce;
      op_type = ValidatorReady; public_key = Some (public key); message = Some message; encrypted_data = None;
      timestamp = stamp +. float_of_int (height - epoch); signature = ""} in
    let tx = N.Set_delivery.sign ~timed:true ~marks:(List.mem_assoc "duty_marks" fields) ~at:None ~signing
      ~key:(Base64.encode_exn (E.priv_to_octets key)) tx |> get in
    K.Transaction.of_yojson (K.Transaction.to_yojson tx) |> get in
  let balances db = List.map (fun k -> let a = run (S.get_account db (address k)) |> Option.get in
    address k, (a.balance, a.nonce)) operators in
  let rec blocks height previous included roots =
    let claims = claims height in
    if claims && height > active + 2 then List.rev roots
    else if not claims && height > active + 1 then
      List.rev_append roots (Founder_window.check ~transfers ~path ~dir ~rules ~terms ~epoch ~stamp ~proposer:issuer ~voters:selected
        ~signers:five ~operators ~amount ~previous ~included ~height) else
    let signers, voters = if height > active then five, selected else operators, opening in
    let next = if height >= active then selected else opening in
    let parent, confirmed, block_root, before, paid = use (fun db ->
      let proposer = if previous = None then (List.hd opening.validators).address else issuer in
      let delayed = ref None in
      let votes rows = if not (claims || sample) || height <> epoch + 3 && height <> active + 1 then rows else
        let late, rest = List.partition (fun (v : C.vote) -> v.validator = address (List.nth five 4)) rows in
        match late with [v] -> delayed := Some v; rest | _ -> failwith "missing saved precommit" in
      let snap, root, parent, closing_source = Bond_retirement.certified ~votes ~path ~dir ~rules ~epoch ~stamp
        ~proposer ~voters ~signers db ~previous ~included ~height in
      let proposal = Digestif.SHA256.(to_hex (of_raw_string parent.certificate.proposal_id)) in
      let scheduled_keys = if height = epoch + 1 then List.filteri (fun i _ -> i < 4) five
        else if height = epoch + 5 || claims && height = active + 2 then [List.nth five 4] else [] in
      Option.iter (fun vote -> missed := Some K.Set_fold.{vote; commit = parent}) !delayed;
      let early = sample && height = epoch + 4 in
      let fields = match !missed with
        | Some proof when early || claims && (height = epoch + 5 || height = active + 2) ->
          let owner = proof.vote.validator in
          let state = run (S.get_meta db K.Set_fold.meta_key) |> Option.get |> K.Set_fold.of_string |> get in
          need "omitted vote already credited" (not (List.mem proof.vote.epoch_id (K.Set_fold.receipt ~address:owner state).marked));
          N.Set_delivery.mark_fields ~epoch:(Int64.of_int height) ~chain_id ~address:owner ~state [proof] |> get
        | _ -> [] in
      let nonce = if height = active + 2 then 3 else 2 in
      let expected = List.map (ready ~fields ~nonce ~height ~root ~proposal) scheduled_keys in
      let repeated = if sample && claims && height = epoch + 6 then begin match included with
        | [tx] when K.Tx_payload.paid_claim ~chain_id tx.message -> [tx]
        | _ -> failwith "signed mark missing from preceding block"
      end else [] in
      let premature = if early then begin
        need "early case lacks a saved mark" (not claims && List.mem_assoc "duty_marks" fields);
        [ready ~fields ~nonce ~height ~root ~proposal (List.nth five 4)]
      end else [] in
      let other = if height = epoch + 1 then [ready ~height ~root ~proposal:(String.make 64 '0') (List.nth operators 5)]
        else [] in
      let fold = N.Set_rule.bind rules ~chain_id ~epoch:height ~parent:(Some parent) |> get in
      let members = List.map (fun (v : C.validator_info) -> v.address, Base64.encode_exn v.pubkey) next.validators in
      let ledger = K.Ledger.create db in
      if expected <> [] || early then begin
        let prior = height - 1 in
        let stop = K.Rule_graph.stopped_parent rules |> Option.get in
        let head = {stop.head with epoch_id = prior; state_root = root; irmin_commit = Some snap.commit_hash;
          ledger_state_root = Some snap.state_root; ts = parent.certificate.header.ts; txid_hi = parent.certificate.header.txid_hi} in
        let read key = S.read_snapshot snap ["meta"; key] in
        let context = run (N.Reward_pool.profile ~rules:(Some rules) ~chain_id ~epoch:prior
          ~at:(K.Reward_assignment.at_snapshot snap) ~read) |> get in
        let phase = run (N.Reward_pool.load_parent ~rules ~parent:(fun clock -> Lwt_result.map fst (closing_source.parent clock))
          ~read ~balance:(S.get_balance ~snapshot:snap db) ~finalized:(K.Reward_assignment.finalized_snapshot snap)
          ~epoch:prior context (run (read K.Reward_ready.meta_key))) |> get in
        let pin_duty = N.Duty_rules.reference ~head:(fun () -> Some head) ~current:(fun _ -> Ok proposal)
          ~history:(fun _ -> Error "unexpected ready history request") in
        let runtime = N.Node_rest_facade.{swarm_ref = ref None; signing = (fun () -> signing);
          duty = (fun () -> N.Duty_rules.read rules ~lifecycle:true (Some prior)); pin_duty;
          reward_state = (fun () -> Ok (Some phase)); proof_mode = (fun _ -> Ok K.Rule_graph.Active);
          check_ingress = N.Node_rest_facade.check_ingress rules ~head:(fun () -> Some prior);
          queue_head = (fun () -> Some (Int64.of_int prior)); preverify_admit = (fun _ -> Ok ());
          save_drops = ignore; find_drop = (fun _ -> None); drops_by_addr = (fun _ ~limit:_ ~offset:_ -> [])} in
        let stage tx = run (N.Set_delivery.stage ~bft_mode:true runtime ledger tx) in
        List.iter (fun tx ->
          need "pool admitted a mark before its assigned height" (stage tx = Error "invalid reward ready fields"
            && Option.is_none (K.Tx_staging.find_by_hash (K.Transaction.hash tx)))) premature;
        List.iter (fun tx -> need "pool accepted another proposal" (stage tx = Error "head_proposal_id mismatch")) other;
        List.iter2 (fun key tx ->
          (if fields = [] || path = `Replay then ignore (stage tx |> get) else
            let row = run (S.get_meta db V.meta_key) |> Option.get |> V.of_string |> get |> V.find (address key) |> Option.get in
            send_mark ~rules ~head ~proposal ~parent:(fun _ clock -> Lwt_result.map fst (closing_source.parent clock))
              ~db ~key ~bond:row.bonded_epoch ~deliver:(relay_mark runtime ledger) tx);
          need "signed readiness did not enter pool" (Option.is_some (K.Tx_staging.find_by_hash (K.Transaction.hash tx)))) scheduled_keys expected
      end;
      let backend = X.make_live_backend ~rules ~fold ~voting_set:(height, next) ~closing_source db ledger in
      let env = X.{chain_id; epoch_id = height; epoch_ts = stamp +. float_of_int (height - epoch); proposer_addr = issuer;
        validator_pubkeys = members; validator_addrs = List.map fst members; prev_state_root = root;
        ready_max_lag = 0; ready_state_root_at = None} in
      let before = balances db in
      let applied = run (X.run ~backend ~env ~txs:(expected @ other @ premature @ repeated) ~process_tx:X.process_standard_tx) |> get in
      let receipt = applied.artifacts in
      let confirmed = List.map fst receipt.confirmed in
      K.Tx_staging.remove_processed (List.map K.Transaction.hash confirmed);
      let paid = List.fold_left (fun sum tx -> Z.add sum tx.K.Transaction.ou) Z.zero expected in
      if fields <> [] && not early && confirmed = [] then failwith (String.concat "; " (List.map (fun (r : X.tx_reject) -> r.reason) receipt.rejected));
      if early then begin match receipt.rejected, premature with
        | [r], [tx] when r.error_type = "validator_ready_rejected" && not r.charged && K.Transaction.hash r.tx = K.Transaction.hash tx ->
          Printf.printf "event = early_mark path = %s head = %d height = %d pool = %S executor = %S charged = false\n%!"
            (match path with `Node -> "node" | `Replay -> "replay") (height - 1) height "invalid reward ready fields" r.reason
        | _ -> failwith "early mark lacked an uncharged refusal"
      end;
      if repeated <> [] then begin match receipt.rejected, repeated with
        | [r], [tx] when not r.charged && K.Transaction.hash r.tx = K.Transaction.hash tx ->
          Printf.printf "event = repeated_mark path = %s height = %d charged = false error = %s reason = %S\n%!"
            (match path with `Node -> "node" | `Replay -> "replay") height r.error_type r.reason
        | _ -> failwith "same signed mark did not receive one uncharged refusal"
      end;
      need "signed readiness receipt differs" (List.map K.Transaction.hash confirmed = List.map K.Transaction.hash expected
        && receipt.confirmed_fees = paid && List.map (fun (r : X.tx_reject) -> r.reason) receipt.rejected =
          List.map (fun _ -> "head_proposal_id mismatch") other @ List.map (fun _ -> "invalid reward time encoding") premature
          @ List.map (fun _ -> "Invalid nonce") repeated);
      parent, confirmed, applied.post_state_root, before, paid) in
    use (fun db ->
      let read = S.get_meta db in
      let latest = balances db in
      (match !missed with
       | Some proof when sample && height = epoch + 4 ->
         let state = run (read K.Set_fold.meta_key) |> Option.get |> K.Set_fold.of_string |> get in
         let owner = proof.vote.validator in
         need "early mark changed reopened state" (List.assoc owner before = List.assoc owner latest
           && not (List.mem proof.vote.epoch_id (K.Set_fold.receipt ~address:owner state).marked))
       | Some proof when sample && claims && height = epoch + 6 ->
         let state = run (read K.Set_fold.meta_key) |> Option.get |> K.Set_fold.of_string |> get in
         let owner = proof.vote.validator in
         need "repeated mark changed reopened state" (List.assoc owner before = List.assoc owner latest
           && List.filter ((=) proof.vote.epoch_id) (K.Set_fold.receipt ~address:owner state).marked = [proof.vote.epoch_id])
       | Some proof when claims && (height = epoch + 5 || height = active + 2) ->
         let state = run (read K.Set_fold.meta_key) |> Option.get |> K.Set_fold.of_string |> get in
         need "paid precommit missing after restart"
           (List.filter ((=) proof.vote.epoch_id) (K.Set_fold.receipt ~address:proof.vote.validator state).marked = [proof.vote.epoch_id]);
         need "credited precommit selected for a second payment"
           (Result.is_error (N.Set_delivery.mark_fields ~epoch:(Int64.succ (Int64.of_int height))
             ~chain_id ~address:proof.vote.validator ~state [proof]));
         Printf.printf "event = paid_mark path = %s vote = %Ld height = %d fee = %s root = %s\n%!"
           (match path with `Node -> "node" | `Replay -> "replay") proof.vote.epoch_id height (Z.to_string paid) block_root
       | _ -> ());
      let book = run (read V.meta_key) |> Option.get |> V.of_string |> get in
      let pending = Option.map (fun s -> U.of_string s |> get) (run (read U.pending_meta_key)) in
      let author = List.fold_left (fun sum tx -> Z.add sum (Z.div (Z.mul tx.K.Transaction.ou (Z.of_int 2)) (Z.of_int 25))) Z.zero confirmed in
      List.iteri (fun i key ->
        let who = address key in
        let row = V.find who book |> Option.get in
        let first = if i < 4 then Some (epoch + 1) else if i = 4 then Some (epoch + 5) else None in
        let charged = List.find_opt (fun tx -> tx.K.Transaction.from = who) confirmed in
        let old, nonce = List.assoc who before in
        let fee = Option.fold ~none:Z.zero ~some:(fun t -> t.K.Transaction.ou) charged in
        let balance = Z.add (Z.sub old fee) (if issuer = who then author else Z.zero) in
        need "reopened founder readiness or fee differs" (row.bond = amount
          && row.ready_epoch = Option.bind first (fun h -> if h <= height then Some (Int64.of_int h) else None)
          && List.assoc who latest = (balance, nonce + Bool.to_int (Option.is_some charged)))) operators;
      need "signed readiness custody differs" (run (S.state_hash db) = block_root
        && run (S.get_balance db V.escrow_address) = Z.mul (Z.of_int 7) amount);
      if height < scheduled then need "premature funded roster" (pending = None)
      else if height < active then need "scheduled founder set differs" (Option.fold ~none:false ~some:(fun row ->
        row.U.source_epoch = Some (Int64.of_int scheduled) && row.activate_epoch = Int64.of_int active
        && C.same_voting_set (U.validator_set row |> get) selected) pending);
      need "funded period height differs" (Option.is_some (run (read K.Reward_assignment.funding_key)) = (height >= active));
      let origin = Option.get (K.Opening_funds.assigned (Some rules)) in
      let money = K.Reward_cycle.decode ~origin terms.policy (Option.get (run (read K.Reward_payout.money_key))) |> get in
      need "first funded stake differs from receipts"
        (Option.map (fun period -> period.K.Reward_cycle.stake) money.period =
          (if height >= active then Some (Z.mul (Z.of_int 5) amount) else None));
      let burned = 12894 + (if height < epoch + 5 then 4 else 5) * 920 in
      let burn = if height <> active + 2 then burned else begin
        let period = Option.get money.period in
        let clock = terms.context.clock in
        let funding = run (K.Reward_assignment.funded_period read ~rules ~clock ~epoch:height period) |> Option.get in
        let slot = K.Reward_time.fee_slot clock ~epoch_ts:(stamp +. float_of_int (height - epoch)) |> get in
        need "claim should precede the first paid window" (Z.succ slot.index = funding.first);
        burned + 920
      end in
      let reserve = run (read "emission_remaining") and held = run (S.get_balance db K.Reward_payout.escrow) in
      need (Printf.sprintf "fee split differs at %d: reserve = %s escrow = %s" height
        (Option.value ~default:"absent" reserve) (Z.to_string held)) (reserve = Some (string_of_int burn) && held = Z.zero);
      get (run (K.Reward_restart.check rules ~read ~balance:(S.get_balance db) ~epoch:height
        ~stamp:(stamp +. float_of_int (height - epoch))));
      Printf.printf "event = signed_founder_ready height = %d count = %d paid = %s root = %s\n%!"
        height (List.length confirmed) (Z.to_string paid) block_root);
    blocks (height + 1) (Some parent) confirmed (block_root :: roots) in
  blocks (epoch + 1) None deposits []