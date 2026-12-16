(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module N = Octra_node_runtime
module S = K.Store_irmin
module L = K.Ledger
module D = K.Store_chaindata
module H = K.Head_record
module I = K.Epoch_index_commitment
module C = Octra_consensus.C_types
module P = Opening_pair
module A = Opening_payment
module J = N.Consensus_finality_journal

let run = Lwt_main.run
let ok = A.ok
let need = A.require
let read path = In_channel.with_open_bin path In_channel.input_all
let write path bytes = Out_channel.with_open_bin path (fun out -> output_string out bytes)
let stamp = 0.001
let env = function "OCTRA_CHAIN_ID" -> Some P.chain | _ -> None
let ready = snd (N.Consensus_profile.ready_inputs ~chain_id:P.chain env |> ok)

let switch_inputs source pins packet output =
  let module G = K.Rule_graph in
  let module J = Yojson.Safe in
  let raw = read source in
  let rows = J.Util.to_assoc (J.from_string raw) in
  let field k = J.Util.to_string (List.assoc k rows) in
  let head = field "head" and profile = field "profile" in
  let rules = N.Opening_release.stopped ~head ~sha256:(Opening_chain.digest raw) raw |> ok in
  let old, ledger = Option.get (G.opening_ledger rules) in
  let fees = snd (Option.get (G.opening_prices rules)) in
  let domain = K.Opening_funds.domain (Opening_chain.digest head) (Option.get (G.stopped_parent rules)).voters in
  let wire marks = Price_import.linked (Price_opening.wire ~bonded:true ~domain ~retain:true ~marks fees)
    ledger.ledger ledger.money ledger.amounts in
  let digest marks = Octra_net.Hash_domain.hash_hex "octra:continuation_rules" (wire marks old) in
  let record = P.payment_record ~head_bytes:head old ~wire:(wire false) ~ready:(field "ready") ~profile
    ~payments:(J.Util.to_bool (List.assoc "encrypt" rows)) in
  let data = J.to_string (`Assoc (List.map (function
    | "exporters", _ -> "exporters", List.assoc "validators" rows
    | "record", _ -> "record", `String record
    | "table", _ -> "table", `String (Base64.encode_exn (wire false old))
    | entry -> entry) rows)) in
  let sha = Opening_chain.digest data and height = old.epoch_id + 48 in
  let table = N.Opening_release.stopped ~head ~sha256:sha data |> ok in
  ignore (G.schedule_marks table ~chain_id:P.chain ~domain ~packet:sha ~height ~prior:(digest false) ~next:(digest true) |> ok);
  write packet data;
  write output (J.to_string (`Assoc ["package_sha256", `String sha;
    "opening_set_hash", J.Util.member "opening_set_hash" (J.from_file pins);
    "paid_marks", `Assoc ["epoch", `Int height; "prior", `String (digest false); "next", `String (digest true)]]))

let inputs ?domain ?terms ?(payments = false) ?(bonded = false) dir old profile record opened =
  let amounts = Opening_chain.amounts P.chain (read (K.Head_manifest.path (Filename.concat dir "old"))) in
  let circle, pvac, fhe, raw = Price_opening.terms "2" in
  let rows = [circle; pvac "17"; fhe] in
  let prices = match domain with None -> rows | Some _ -> Price_opening.standard_row :: rows in
  let fees = Price_opening.wire ?domain ?terms ~bonded (raw prices) in
  let wire = Price_import.linked fees opened (Opening_chain.digest record) (Opening_chain.digest amounts) in
  let pin = P.payment_record old ~wire ~ready:ready ~profile ~payments in
  amounts, wire old, pin

let using ?(readonly = false) path f =
  let store = run (S.open_store ~readonly path) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () -> f store)

let root old ledger txs =
  let _, index = I.next_root_from_hashes ~prev:(Option.get old.H.epoch_index_root)
    ~epoch_id:(old.epoch_id + 1) ~start_txid:(Int64.succ old.txid_hi) (List.map K.Transaction.hash txs) in
  I.folded_state_root ~ledger_state_root:ledger ~epoch_index_root:index

let apply ?cut ?(history = `Floor) ?(write = `Separate) dir store rules old opened members parent cert txs =
  let ledger = L.load ~rules store and header = cert.C.certificate.header in
  A.verify rules members (Some parent) 11 old.H.state_root cert txs;
  let backend, env = A.context rules store members (Some parent) 11 header.ts old.state_root store ledger in
  let env = {env with ready_state_root_at = Some (fun _ -> Lwt.fail_with "unexpected opening mark")} in
  let reward = N.Consensus_reward_attribution.resolve_for_epoch ~rules ~chain_id:P.chain ~epoch_id:11L
    ~proposer_addr:env.proposer_addr ~validator_pubkeys:env.validator_pubkeys (Some parent) |> ok in
  let opening = match write with `First frame -> Some frame | `Separate | `Refuse -> None in
  if Option.is_none opening then Unix.mkdir dir 0o700;
  let db = Filename.concat dir "chaindata" in
  (match history with `Copy path -> Opening_archive.copy path db | `Floor | `Resume | `Owned _ -> ());
  let data = match history with `Owned data -> data | _ -> D.open_chaindata ~rules db in
  Fun.protect ~finally:(fun () ->
    if S.batch_open store then (S.abort_epoch_batch store; ignore (L.abort_journal ledger); D.abort_batch data);
    match history with `Owned _ -> () | _ -> D.close data) (fun () ->
    if history = `Floor then begin
      let floor = K.History_floor.create ~rules:(Some rules) ~chain_id:P.chain ~epoch:old.epoch_id
        ~state_root:old.state_root ~ledger_state_root:(H.ledger_state_root old) ~txid_hi:old.txid_hi
        ~config_hash:ready ~validator_set_hash:(Octra_consensus.Finality_log.hex
          (Octra_consensus.C_config.validator_set_hash parent.validator_set))
        ~epoch_index_hash:(Option.get old.epoch_index_hash) ~epoch_index_root:(Option.get old.epoch_index_root)
        ~parent_commit:parent |> ok in
      D.seed_history_floor data floor |> ok
    end;
    (match write with
     | `Separate -> ()
     | `Refuse | `First _ ->
       (match history with `Resume | `Owned _ -> () | _ -> K.Head_manifest.atomic_write dir old);
       need "write copy parent differs" (K.Head_manifest.load_to_cache dir = Some old));
    Option.iter (fun _ ->
      let q = cert.certificate in
      let final = C.{chain_id = P.chain; epoch_id = q.epoch_id; commit_round = q.commit_round;
        header; proposal_id = q.proposal_id; precommits = q.precommits; parent_commit = Some parent} in
      if history <> `Resume then ignore (J.stage ~rules dir ~chain_id:P.chain ~validator_set:members
        ~bundle:{txs = List.map (fun tx -> K.Transaction.Exact tx) txs; tx_hashes = List.map K.Transaction.hash txs; receipts_json = []} final)) opening;
    need "first transaction cursor differs" (D.next_txid data = Int64.succ old.txid_hi);
    let prior_epoch = run (S.get_meta store "last_epoch") |> Option.get |> int_of_string in
    let base = run (S.state_hash store) in
    let fees_before = K.Metrics.global_stats.total_fees in
    let body = match opening with
      | None -> Reward_journal.apply_body ?stage:None ~refused:[]
      | Some frame ->
        let module Start = N.Consensus_epoch_apply_preflight in
        let head = K.Head_manifest.get_cached in
        let check = N.Consensus_profile.check_execution_parent ~rules ~chain_id:P.chain Sys.getenv_opt in
        let start = run (Start.run {begin_store_batch = (fun () -> Start.store_batch ~opening:frame ~rules ~epoch:11 ~head ledger store);
          begin_chaindata_batch = (fun () -> D.begin_batch data); ledger_hash = (fun () -> L.hash ledger); cached_head = head;
          expected_prev_root = (fun _ _ -> Ok (Some header.prev_state_root)); check_execution = (fun epoch prior ->
            N.Opening_frame.inspect frame ~rules ~epoch ~head store (fun view -> check ~epoch ~store:view ~head:prior));
          fatal = failwith; require_sync = (fun _ -> failwith "opening preflight requires sync"); exit = (fun () -> failwith "opening preflight stopped")}
          {epoch_id = 11}) in
        need "opening preflight changed write parent" (start.pre_state.ledger_root = base && start.pre_state.consensus_root = old.state_root);
        Payment_body.apply ?compute:None ~recorded:[] ~refused:[] in
    let confirmed, fees, settled = run (body ~rules ~store ~ledger ~data ~reward ~parent:(Some parent)
      ~closing_source:(Option.get backend.closing_source) ~gate:(K.Preverify_commit.create []) ~max_fhe:0
      ~ledger_root:(if Option.is_some opening then base else opened) ~parent_root:old.state_root ~env ~set:members txs) in
    need "first block payments differ" (confirmed = txs && fees = Z.of_int (if txs = [] then 0 else 1001));
    need "pending payment changed collected fees" (Z.equal K.Metrics.global_stats.total_fees fees_before);
    run (L.flush_dirty_lwt ledger);
    let full = run (S.get_batch_tree_hash store) |> Option.get in
    need "signed transition root differs" (A.raw (root old full confirmed) = header.proposed_state_root);
    let module Write = N.Consensus_epoch_commit in
    let plan = Write.prepare_commit {head = K.Head_manifest.get_cached; irmin_last_epoch = (fun () -> prior_epoch);
      next_txid = (fun () -> D.next_txid data); commit_id = K.Commit_journal.mk_commit_id}
      {epoch_id = 11; finalized_at = header.ts; pre_state_hash = base; confirmed_count = List.length confirmed;
        confirmed_txs = List.map (fun tx -> K.Transaction.Exact tx) confirmed} in
    need "first block write parent differs" (plan.head_before_commit = Some old
      && (if Option.is_some opening then plan.parent.kind = K.Epoch_parent.Aligned && base = H.ledger_state_root old
          else plan.parent.kind = K.Epoch_parent.Root_mismatch && not plan.parent.rollback_to_head));
    need "first block write index differs" (plan.index.start_txid = Int64.succ old.txid_hi
      && plan.index.planned_txid_hi = header.txid_hi && A.raw (I.folded_state_root ~ledger_state_root:full
        ~epoch_index_root:plan.index.epoch_index_root) = header.proposed_state_root);
    if write <> `Separate then begin
      let module W = N.Consensus_epoch_apply_commit in
      let sync = ref None and stops = ref 0 in
      let effects = W.node_effects {data_dir = dir; store; ledger; chaindata = data;
        finality_state = N.Consensus_finality_state.create (); irmin_last_epoch = (fun () -> prior_epoch);
        require_sync = (fun reason -> sync := Some reason); exit = (fun () -> incr stops)} in
      let effects = match cut with
        | None -> effects
        | Some point -> {effects with commit = {effects.commit with chaos = (fun where ->
            if where = point then Unix.kill (Unix.getpid ()) Sys.sigkill else effects.commit.chaos where)}} in
      let result = try ignore (run (W.run effects {epoch_id = 11; epoch_ts = header.ts; current_epoch = 12;
        consensus_mode = true; layera_diag = false; replay_trace = false; pre_state_hash = base;
        pre_consensus_root = old.state_root; expected_root = Some header.proposed_state_root;
        parent_commit = settled.tree.new_commit; proposer_addr = header.creator_addr;
        proposer_info = {creator_addr = header.creator_addr; commit_round = cert.certificate.commit_round};
        proposer_source = "certificate"; round = cert.certificate.commit_round; validators = members.n;
        validators_sha = Octra_consensus.C_config.validator_set_hash members; ordered_txs_count = List.length txs;
        confirmed_txs = List.map (fun tx -> K.Transaction.Exact tx) confirmed;
        confirmed_count = List.length confirmed; confirmed_fees = fees; plan = settled.plan;
        prev_supply = settled.reward_meta.prev_supply; emission_remaining = settled.reward_meta.emission_remaining;
        reward_recipients = settled.reward_recipients; reward_source = N.Consensus_reward_attribution.to_source reward |> ok;
        epoch_receipts_json = []; account_addrs = env.validator_addrs; short = Fun.id; find_account = (fun addr ->
          Option.map N.Consensus_epoch_apply_guard.account_view_of_ledger_account (L.find_opt ledger addr));
        progress = Write.commit_progress ()})); Ok () with Failure why -> Error why in
      match opening with
      | None -> need "first writer did not refuse the root difference" (result = Error "epoch commit head root mismatch"
          && !sync = Some (N.Sync_need.root ~epoch:11 ~head:10) && !stops = 1 && K.Head_manifest.load dir = Some old
          && Z.equal K.Metrics.global_stats.total_fees fees_before)
      | Some _ ->
        ok result;
        let written = Option.get (K.Head_manifest.load dir) in
        let row = Option.get (K.Epochlog.get data.epochlog written.epoch_id) in
        need "published transfer fee differs from epoch record" (Z.equal (Z.of_string row.fees_total) fees
          && Z.equal (Z.sub K.Metrics.global_stats.total_fees fees_before) fees);
        need "first writer published another block" (!sync = None && !stops = 0 && written.epoch_id = 11
          && A.raw written.state_root = header.proposed_state_root && written.txid_hi = header.txid_hi
          && written.irmin_commit = run (S.get_commit_hash store) && H.ledger_state_root written = full)
    end else begin
      run (S.commit_epoch_batch store "first priced block");
      L.commit_journal ledger |> ok;
      D.commit_batch data;
      need "first block cursor differs" (D.next_txid data = Int64.succ header.txid_hi)
    end;
    let visible = Option.map fst (D.get_tx_by_txid data (Int64.succ old.txid_hi)) in
    need "first transfer visibility differs" (visible = Option.bind opening (fun _ -> List.nth_opt txs 0 |> Option.map K.Transaction.hash));
    full)

let transition ?cut ~owner ~signers dir copy journal pin txs choose =
  let path = Filename.concat dir in
  let head = read (K.Head_manifest.path (path "old")) and profile = read (path "bridge-profile") in
  let old = H.of_json head and terms = read (path "bridge-table") in
  let rules = K.Opening_rules.read ~chain_id:P.chain ~head ~profile ~table:terms ~ready_config_hash:ready
    ~encrypt:false ~decrypt:false ~renew:false ~continuation_hash:pin |> ok in
  let _, assignment = K.Rule_graph.opening_ledger rules |> Option.get in
  let opened = assignment.ledger in
  let members = (K.Reward_profile.decode ~chain_id:P.chain profile |> ok).context.validators in
  let parent = Bridge_parent.load rules (path "old") old in
  let proof = parent.certificate in
  let module Parent = Octra_consensus.C_parent_commit in
  let expected = Parent.{chain_id = P.chain; epoch_id = Int64.of_int old.epoch_id; state_root = A.raw old.state_root;
    proposal_id = Octra_consensus.C_hash.proposal_id proof.header; validator_set_hash = signers} in
  let policy = N.Consensus_finality_journal.quorum ~rules ~chain_id:P.chain expected.epoch_id |> ok in
  need "transition predecessor differs" (Parent.validate ?policy expected parent = Parent.Valid
    && proof.header.ts = old.ts && proof.header.txid_hi = old.txid_hi);
  let record = read (path "bridge-record") and amounts = read (path "bridge-amounts") in
  using ~readonly:true (path "old/irmin_store") (fun source -> using (path copy) (fun store ->
    let book = K.Fee_opening.read rules |> ok |> Option.get in
    let read_fee = Price_parent.reader rules store (fun () -> Some old) in
    let unavailable () = run (read_fee Price_parent.claim) = Error K.Rpc.service_unavailable in
    need "unprepared ledger returned a quote" (unavailable ());
    let before = run (S.state_hash store) in
    need "unprepared funding acquired prices" (run (K.Fee_state.block store book ~parent:old) = Error "opening fee ledger differs");
    run (S.begin_epoch_batch store);
    run (K.Reward_origin.install ~rules store ~source ~chain_id:P.chain ~head ~record ~expected:assignment.money ~profile
      ~amounts ~amounts_hash:assignment.amounts) |> ok;
    run (S.commit_epoch_batch store "import checked opening");
    need "opening roots not distinct" (run (S.state_hash store) = opened && opened <> H.ledger_state_root old && before <> opened);
    need "other opening HEAD used the same price" (run (K.Fee_state.block store book
      ~parent:{old with generation = old.generation + 1}) = Error "opening fee HEAD differs");
    need "opening quote unavailable" (Result.is_ok (run (read_fee Price_parent.claim)));
    ignore (Price_parent.quoted read_fee old Price_parent.claim 17 0);
    let other = String.sub opened 0 127 ^ (if opened.[127] = '0' then "1" else "0") in
    let _, wire, seal = inputs dir old profile record other in
    let separate = K.Opening_rules.read ~chain_id:P.chain ~head ~profile ~table:wire ~ready_config_hash:ready
      ~encrypt:false ~decrypt:false ~renew:false ~continuation_hash:seal |> ok in
    let wrong = K.Fee_opening.read separate |> ok |> Option.get in
    need "opening accepted a ledger prefix" (run (K.Fee_state.block store wrong ~parent:old) = Error "opening fee ledger differs");
    let sum name = run (S.get_meta store name) |> Option.get |> Z.of_string in
    let supply = sum "total_supply" and reserve = sum "emission_remaining" in
    let old_cipher = run (S.get_encrypted_balance store owner) in
    need "transition cipher differs" (old_cipher = Opening_chain.funded_cipher 600000L);
    let tag () = run (S.Store.Branch.find store.repo "epoch_10") in
    need "prepared tree tagged as historical" (Option.is_none (tag ()));
    First_wallet.with_head old (fun () ->
      let preview prior = run (A.proposed ~parent_root:old.state_root rules store (L.load ~rules store) members prior 11 stamp opened txs) in
      need "missing weighted predecessor passed" (preview None = Error (Printexc.to_string
        (Failure "reward attribution rejected: weighted reward requires current parent commit")));
      let cert, expected = choose old parent (fun () -> A.applied txs (preview (Some parent))) in
      let cash who = run (S.get_balance store who) in
      let account who = L.find_opt (L.load ~rules store) who in
      let nonce who = Option.fold ~none:0 ~some:(fun a -> a.L.nonce) (account who) in
      let author = cert.C.certificate.header.creator_addr in
      let wallets set = List.map (fun (v : C.validator_info) -> v.address) set.C.validators in
      let before = List.sort_uniq String.compare (wallets members @ wallets parent.validator_set)
        |> List.map (fun who -> who, cash who, nonce who) in
      let escrow = cash K.Reward_payout.escrow in
      if txs <> [] then begin
        let trial = path (journal ^ "-writer") in
        ignore (apply ~write:`Refuse trial store rules old opened members parent cert txs);
        let db = D.open_chaindata ~readonly:true ~rules (Filename.concat trial "chaindata") in
        Fun.protect ~finally:(fun () -> D.close db) (fun () ->
          need "refused writer published first block" (D.next_txid db = Int64.succ old.txid_hi
            && run (S.state_hash store) = opened && K.Head_manifest.load trial = Some old));
        let dir = path (journal ^ "-first") in
        Unix.mkdir dir 0o700;
        let at = Filename.concat dir "irmin_store" in
        ignore (run (S.create_compact_store source ~expected_commit:(Option.get old.irmin_commit) ~target:at) |> ok);
        First_wallet.with_head old (fun () -> using at (fun target -> using ~readonly:true (path "bridge-funds") (fun funded ->
          let module Frame = N.Opening_frame in
          let registry = run (S.get_meta funded K.Validator_registry.meta_key) in
          let prepare money = run (Frame.prepare ~rules target ~registry ~head ~record:money ~profile ~amounts) in
          need "opening frame accepted a different record" (Result.is_error (prepare (record ^ " ")));
          let bytes = read (path "bridge-package") and sha256 = read (path "bridge-digest") in
          let frame = run (N.Opening_release.frame ~sha256 ~head bytes target) |> ok in
          need "package changed first payment tree" (Frame.root frame = opened);
          let wallet ?frame db parent =
            run (N.Wallet_pool.pin ?frame db ~head:(fun () -> Some parent) ~rules ~epoch:11L owner) in
          need "unprepared tree decided the wallet check" (wallet target old = Error N.Wallet_pool.unavailable);
          need "wallet read another opening parent" (wallet ~frame target {old with generation = old.generation + 1}
            = Error N.Wallet_pool.unavailable);
          need "opening wallet read another repository" (wallet ~frame store old = Error N.Wallet_pool.unavailable);
          need "prepared wallet absence not checked" (wallet ~frame target old = Error "wallet public key not registered");
          let opening = Option.get (Frame.prices frame) in
          let tariff = K.Fee_opening.select book old K.Transaction.EncryptOp |> ok |> Option.get in
          let ask db book parent = run (K.Fee_state.price ~opening ~book db tariff.priced ~parent) in
          need "opening price from another HEAD" (ask target book {old with generation = old.generation + 1}
            = Error "opening fee HEAD differs");
          need "opening price from another book" (ask target wrong old = Error "opening fee HEAD differs");
          need "opening price survived another commit" (ask store book old = Error "opening fee ledger differs");
          need "opening price not at its floor" (ask target book old = Ok (Z.of_int 7));
          need "opening reward came from another parent" (run (Frame.reward frame ~rules ~head:(fun () -> None) target)
            = Error "opening reward parent differs");
          need "opening reward came from another store" (run (Frame.reward frame ~rules ~head:(fun () -> Some old) store)
            = Error "opening reward parent differs");
          need "package ignored the historical HEAD" (run (N.Opening_release.frame ~sha256 ~head:(head ^ " ") bytes target)
            = Error "opening HEAD bytes differ");
          let preview capture = run (A.proposed ~opening:frame ~capture ~parent_root:old.state_root rules target (L.load ~rules target)
            members (Some parent) 11 stamp (H.ledger_state_root old) txs) in
          let planned = A.applied txs (preview false) in
          need "opening frame preview differs" (planned = expected && A.raw (root old planned txs) = cert.certificate.header.proposed_state_root);
          need "opening author and verifier differ" (A.applied txs (preview true) = planned);
          let changed = {old with generation = old.generation + 1} in
          First_wallet.with_head changed (fun () ->
            need "opening preview accepted a different HEAD" (preview false = Error "opening frame HEAD differs"));
          let ledger = L.load ~rules target in
          let live, _ = A.context rules target members (Some parent) 11 stamp (H.ledger_state_root old) target ledger in
          let untouched rules epoch why =
            let result = run (Frame.preview (Some frame) ~rules ~epoch live (fun _ -> failwith "unexpected opening preview")) in
            need "opening preview refusal differs" (result = Error why && not (S.batch_open target)) in
          untouched rules 11 "opening preview requires a detached store";
          untouched separate 12 "opening frame rules differ";
          let start () =
            Lwt.catch (fun () -> Lwt.map Result.ok (N.Consensus_epoch_apply_preflight.store_batch ~opening:frame
              ~rules ~epoch:11 ~head:(fun () -> Some changed) ledger target))
              (function Failure why -> Lwt.return_error why | error -> Lwt.fail error) in
          need "opening refusal left a write active" (run (start ()) = Error "opening frame HEAD differs"
            && not (L.journal_active ledger) && not (S.batch_open target));
          need "opening preview changed historical store" (run (S.get_commit_hash target) = old.irmin_commit
            && run (S.state_hash target) = H.ledger_state_root old && not (S.batch_open target));
          let check_batch () =
            let open Lwt.Syntax in
            let mode = K.Rule_graph.account_pack rules ~epoch:11 |> Result.map_error K.Rule_graph.fault_message |> ok in
            let* () = S.begin_epoch_batch ~mode target in
            let enter rules = Frame.enter frame ~rules ~epoch:11 ~head:K.Head_manifest.get_cached target in
            let* denied = K.Reward_origin.stage ~rules target ~funded ~chain_id:P.chain ~head ~record:(record ^ " ") ~profile ~amounts in
            let* initial = S.get_batch_tree_hash target in
            need "refused opening changed parent" (denied = Error "reward opening record differs" && initial = Some (H.ledger_state_root old));
            let* other = enter separate in
            need "opening frame accepted different rules" (other = Error "opening frame rules differ");
            let prior = S.save_batch target |> ok in
            let* () = S.set_meta target "different_input" "1" in
            let* busy = start () in
            need "opening refusal took another write" (busy = Error "store epoch batch is already active"
              && not (L.journal_active ledger) && S.batch_open target);
            let* rejected = enter rules in
            let* kept = S.get_meta target "different_input" in
            need "opening frame replaced another batch" (rejected = Error "opening frame batch differs" && kept = Some "1");
            S.restore_batch target prior |> ok;
            let* accepted = enter rules in
            ok accepted;
            let saved = S.save_batch target |> ok in
            let* () = S.set_meta target "different_input" "1" in
            let* wrong = K.Fee_state.execution target ~rules:(Some rules) ~chain_id:P.chain ~epoch:11L
              ~root:old.state_root ~head:(fun () -> Some old) (List.map (fun tx -> K.Transaction.Exact tx) txs) in
            need "unassigned fee tree accepted" (wrong = Error "opening fee ledger differs");
            S.restore_batch target saved |> ok;
            let* prepared = S.get_batch_tree_hash target in
            let* persisted = S.get_commit_hash target in
            let+ quote = K.Fee_state.block target book ~parent:old in
            need "opening published before first block" (prepared = Some opened && persisted = old.irmin_commit
              && quote = Error "opening fee ledger differs") in
          Fun.protect ~finally:(fun () -> S.abort_epoch_batch target) (fun () -> run (check_batch ()));
          let history = if old.epochlog_off = None then `Floor else `Copy (path "old/chaindata") in
          let state = apply ?cut ~history ~write:(`First frame) dir target rules old opened members parent cert txs in
          need "first write differs from signed preview" (state = expected))))
      end;
      let live = apply (path journal) store rules old opened members parent cert txs in
      need "first block ledger differs from preview" (live = expected && run (S.state_hash store) = expected);
      let snapshot = run (S.capture_read_snapshot store) |> ok in
      need "restart inspection read another tree" (snapshot.state_root = live && snapshot.epoch_id = 11L);
      let read key = S.Store.Tree.find snapshot.tree ["meta"; key] in
      let inspect read = run (K.Reward_restart.check rules ~read ~balance:(S.get_balance ~snapshot store)
        ~epoch:11 ~stamp:cert.certificate.header.ts) in
      inspect read |> ok;
      need "restart accepted an absent price" (inspect (function "work_price:pvac" -> Lwt.return_none | key -> read key)
        = Error "fee window missing: work_price:pvac");
      let burned, pool = match txs with
        | [] -> 0, 0
        | [tx] ->
          need "first fee leaders not distinct" (author <> proof.header.creator_addr);
          need "first fee roster unchanged" (members <> parent.validator_set);
          need "first transfer accounts differ" (tx.to_ = owner && tx.from <> owner && tx.amount = Z.of_int 13
            && List.exists (fun (who, _, _) -> who = tx.from) before);
          List.iter (fun (who, balance, seq) ->
            let value = (if who = tx.from then -1014 else 0) + (if who = owner then 13 else 0)
              + (if who = author then 80 else 0) in
            need "first fee recipient differs" (cash who = Z.add balance (Z.of_int value));
            need "first fee nonce differs" (nonce who = seq + if who = tx.from then 1 else 0)) before;
          201, 720
        | _ -> failwith "unexpected first block size" in
      need "first block pool differs" (cash K.Reward_payout.escrow = Z.add escrow (Z.of_int pool)
        && sum K.Reward_epoch.pool_key = Z.of_int pool);
      need "first block supply differs" (sum "total_supply" = Z.sub supply (Z.of_int burned)
        && sum "emission_remaining" = Z.add reserve (Z.of_int burned)
        && Z.sub (sum "total_supply") (run (S.sum_balances store)) = Z.of_int 600000
        && old_cipher = run (S.get_encrypted_balance store owner));
      need "previous opening quote survived commit" (unavailable ());
      need "application tagged prepared tree as historical" (Option.is_none (tag ()));
      live)))

let cold ?cut dir pin full signers count =
  let owner = read (Filename.concat dir "bridge-owner") in
  let cert, txs = Opening_chain.read (Filename.concat dir "bridge-block") in
  need "unexpected transition inputs" (List.length txs = count);
  let choose _ _ preview =
    need "first replay preview differs" (preview () = full);
    cert, full in
  let signers = Digestif.SHA256.(to_raw_string (of_hex signers)) in
  let copy, journal = match cut with
    | None -> "bridge-copy", "bridge-cold-journal"
    | Some point -> "funds-" ^ point, point in
  ignore (transition ?cut ~owner ~signers dir copy journal pin txs choose)

let early dir point pin pass =
  let path = Filename.concat dir in
  let input = path (point ^ "-first") and source = path "old" in
  let head = read (K.Head_manifest.path source) and profile = read (path "bridge-profile") in
  let old = H.of_json head and owner = read (path "bridge-owner") in
  let rules = K.Opening_rules.read ~chain_id:P.chain ~head ~profile ~table:(read (path "bridge-table"))
    ~ready_config_hash:ready ~encrypt:false ~decrypt:false ~renew:false ~continuation_hash:pin |> ok in
  let _, assignment = K.Rule_graph.opening_ledger rules |> Option.get in
  let members = (K.Reward_profile.decode ~chain_id:P.chain profile |> ok).context.validators in
  let parent = Bridge_parent.load rules source old in
  let expected, inputs = Opening_chain.read (path "bridge-block") in
  let prefix = Opening_archive.read source (fun db -> Opening_archive.prior db old) in
  let packet () = match J.read_validated ~rules ~chain_id:P.chain ~validator_set:members input with
    | J.Valid {finalize; validator_set; bundle = Some body} ->
      let cert = C.{certificate = certificate_of_finalize finalize; validator_set} in
      let txs = List.map (function K.Transaction.Exact tx -> tx | Budgeted _ -> failwith "unexpected fee order") body.txs in
      need "retained signed block differs" (cert = expected && finalize.parent_commit = Some parent
        && txs = inputs && body.tx_hashes = List.map K.Transaction.hash inputs && body.receipts_json = []);
      A.verify rules members finalize.parent_commit 11 old.state_root cert txs;
      cert, Option.get finalize.parent_commit, txs
    | _ -> failwith "stored opening certificate missing" in
  let at = Filename.concat input "irmin_store" in
  using at (fun store ->
    let db = D.open_chaindata ~rules (Filename.concat input "chaindata") in
    Fun.protect ~finally:(fun () -> D.close db) (fun () ->
      let intact () =
        need "historical HEAD changed" (read (K.Head_manifest.path input) = head
          && run (S.get_commit_hash store) = old.irmin_commit && run (S.state_hash store) = H.ledger_state_root old
          && run (S.get_encrypted_balance store owner) = Opening_chain.funded_cipher 600000L
          && Opening_archive.prior db old = prefix) in
      intact ();
      let next = Int64.succ old.txid_hi and limit = Option.get old.txlog_seg, Option.get old.txlog_off in
      let _, _, rows = packet () in
      let tx = List.hd rows in
      if pass = "cut" then begin
        need "first payment was not persisted before rollback" (D.next_txid db = Int64.succ next
          && D.txlog_position db > limit && D.epochlog_offset db > Option.get old.epochlog_off
          && Option.map fst (D.get_tx_by_txid db next) = Some (K.Transaction.hash tx));
        need "opening rollback intent missing" (match K.Wal.read_pending input with
          | [row] -> row.irmin_parent = old.irmin_commit && row.pre_state_root = H.ledger_state_root old
          | _ -> false)
      end;
      let clean () =
        need "rollback left successor rows" (D.next_txid db = next && D.get_tx_by_txid db next = None
          && D.get_tx_by_hash db (K.Transaction.hash tx) = None && D.txlog_position db = limit
          && D.epochlog_offset db = Option.get old.epochlog_off && D.get_epoch_index_commitment db 11 = (None, None)
          && K.Wal.read_pending input = []
          && J.read_committed_epoch_validated ~rules ~chain_id:P.chain ~validator_set:members ~epoch:11L input = J.Missing) in
      if pass <> "cut" then clean ();
      ignore (run (K.Startup_recovery.recover ~data_dir:input ~chaindata:db ~store));
      intact ();
      clean ();
      ignore (run (K.Startup_recovery.inspect_store ~strict:true ~data_dir:input ~chaindata:db ~store));
      need "recovered opening parent differs" (K.Head_manifest.get_cached () = Some old);
      ignore (packet ()));
    if pass = "apply" then begin
      let cert, parent, txs = packet () in
      let frame = run (N.Opening_release.frame ~sha256:(read (path "bridge-digest"))
        ~head:(read (K.Head_manifest.path input)) (read (path "bridge-package")) store) |> ok in
      ignore (apply ~history:`Resume ~write:(`First frame) input store rules old assignment.ledger members parent cert txs)
    end);
  Printf.printf "event = opening_cut pass = %s status = passed\n%!" pass

let recover ?(written = false) dir point pin first =
  let path = Filename.concat dir in
  let input = path (point ^ "-first") in
  let head = read (K.Head_manifest.path (path "old")) in
  let old = H.of_json head and profile = read (path "bridge-profile") in
  let rules = K.Opening_rules.read ~chain_id:P.chain ~head ~profile ~table:(read (path "bridge-table"))
    ~ready_config_hash:ready ~encrypt:false ~decrypt:false ~renew:false ~continuation_hash:pin |> ok in
  let cert, txs = Opening_chain.read (path "bridge-block") in
  let members = (K.Reward_profile.decode ~chain_id:P.chain profile |> ok).context.validators in
  A.verify rules members (Some (Bridge_parent.load rules (path "old") old)) 11 old.state_root cert txs;
  let height () = (Option.get (K.Head_manifest.load input)).epoch_id in
  need "unexpected opening restart point" (height () = if first && point = "before_head_write" then 10 else 11);
  let pending = K.Wal.read_pending input in
  need "opening restart WAL differs" (match pending with
    | [] -> not first || written
    | [row] -> first && not written && row.irmin_parent = old.irmin_commit && row.pre_state_root = H.ledger_state_root old
    | _ -> false);
  using (Filename.concat input "irmin_store") (fun store ->
    let db = D.open_chaindata ~rules (Filename.concat input "chaindata") in
    Fun.protect ~finally:(fun () -> D.close db) (fun () ->
      ignore (run (K.Startup_recovery.recover ~data_dir:input ~chaindata:db ~store));
      let saved = Option.get (K.Head_manifest.load_to_cache input) and block = cert.certificate.header in
      let snapshot = run (S.capture_read_snapshot store) |> ok in
      if old.epochlog_off <> None then begin
        need "replay changed historical transfer" (Opening_archive.prior db old
          = Opening_archive.read (path "old") (fun prior -> Opening_archive.prior prior old));
        using ~readonly:true (path "bridge-funds") (fun funded ->
          Opening_archive.balances funded store (List.hd txs) block.creator_addr)
      end;
      need "opening recovery published another state" (saved.epoch_id = 11 && snapshot.epoch_id = 11L
        && A.raw saved.state_root = block.proposed_state_root && root old snapshot.state_root txs = saved.state_root
        && saved.irmin_commit = Some snapshot.commit_hash && H.ledger_state_root saved = snapshot.state_root
        && saved.txid_hi = block.txid_hi && D.next_txid db = Int64.succ saved.txid_hi && K.Wal.read_pending input = []);
      let pending = J.read_pending_epoch input |> ok in
      need "opening certificate visibility differs" (pending = (if first then Some 11L else None));
      if point = "opening-start" then begin
        let set_hash epoch =
          if epoch = block.epoch_id then Ok (Octra_consensus.C_config.validator_set_hash members)
          else Error "unexpected opening recovery height" in
        J.resume_join ~rules ~chain_id:P.chain ~set_hash ~head:saved.epoch_id
          ~root:block.proposed_state_root ~txid:saved.txid_hi input
      end else Option.iter (fun epoch ->
        J.promote_applied ~rules input ~epoch ~state_root:block.proposed_state_root) pending;
      (match J.read_at_head ~rules ~chain_id:P.chain ~epoch:11L ~state_root:saved.state_root ~txid_hi:saved.txid_hi input with
       | J.Valid {finalize; bundle = Some body; _} ->
         need "opening recovery certificate differs" (finalize.proposal_id = cert.certificate.proposal_id
           && finalize.precommits = cert.certificate.precommits && body.txs = List.map (fun tx -> K.Transaction.Exact tx) txs && body.receipts_json = [])
       | _ -> failwith "opening recovery lacks a certified body");
      List.iteri (fun i tx ->
        let hash, bytes = Option.get (D.get_tx_by_txid db (Int64.add (Int64.succ old.txid_hi) (Int64.of_int i))) in
        need "opening recovery payment differs" (hash = K.Transaction.hash tx && D.get_tx_by_hash db hash = Some (11, bytes)
          && K.Transaction.of_yojson (Yojson.Safe.from_string bytes) = Ok tx)) txs;
      let owner = read (path "bridge-owner") in
      need "opening recovery cipher differs" (run (S.get_encrypted_balance store owner) = Opening_chain.funded_cipher 600000L)));
  if point = "opening-start" && not first then begin
    let trust, _ = N.Opening_release.funding ~sha256:(read (path "bridge-digest")) ~head (read (path "bridge-package")) |> ok in
    let grant = N.Startup_store_shell.reserve_restart ~trust ~env ~lock_wait:0. input in
    Fun.protect ~finally:(fun () -> N.Startup_store_shell.release_restart grant) (fun () ->
      let data, store = N.Startup_store_shell.open_stores ~restart:grant input in
      Fun.protect ~finally:(fun () -> Fun.protect ~finally:(fun () -> D.close data) (fun () -> run (S.close store))) (fun () ->
        let member = List.hd members.validators in
        let raw = K.Head_manifest.contents input and commit = run (S.get_commit_hash store) in
        let ledger, epoch, genesis = N.Startup_node_boot_shell.run_node {
          data_dir = input; store; chaindata = data; total_tx_count = ref 0; observer_mode = true;
          wallet = {address = member.address; pub = Base64.encode_exn member.pubkey};
          consensus_mode = true; voting_consensus_mode = false; consensus_port_configured = (fun () -> true);
          validators = (fun () -> []); int_value = (fun _ value -> value); env; exit_fatal = (fun () -> failwith "ordinary boot refused")} in
        let tx = List.hd txs in
        need "reopened payment ciphers differ" (Result.is_ok (L.freeze ledger)
          && (L.find ledger tx.from).encrypted_balance = Some "0"
          && (L.find ledger tx.to_).encrypted_balance = Some (Opening_chain.funded_cipher 600000L));
        need "ordinary boot changed the first payment" (epoch = 12 && genesis = None
          && K.Head_manifest.contents input = raw && run (S.get_commit_hash store) = commit)))
  end;
  Printf.printf "event = first_write_restart point = %s first = %b height = 11 status = passed\n%!" point first

let start_archive node dir old opened signers members expected pin =
  let path = Filename.concat dir in
  let copy = path "opening-start-first" in
  Opening_archive.copy (path "old") copy;
  let package = read (path "bridge-package") and sha256 = read (path "bridge-digest") in
  let inspect ?extra ?(dir = copy) ?(hash = sha256) ?(set = signers) expectation =
    Bridge_parent.inspect ?extra node dir (path "bridge-package") hash set expectation in
  let failure why = Error (Printexc.to_string (Failure why)) in
  let index = Filename.concat copy "chaindata/index/data.mdb" in
  let mode = (Unix.stat index).st_perm in
  Unix.chmod index 0o400;
  Fun.protect ~finally:(fun () -> Unix.chmod index mode) (fun () ->
    inspect (Ok (old.H.epoch_id, old.epoch_id + 1, old.state_root, opened)));
  inspect ~set:(Opening_chain.digest "next roster") (failure "opening parent signer set differs");
  inspect ~hash:(Opening_chain.digest "other pin") (failure "opening file digest differs");
  let usage = "usage: octra_node --check-archive <offline_data> [<opening> <sha256> <set_hash> | <opening> <sha256> --stopped <set_hash> [--bond-release] | --pinned <head_sha256> <sha256> --stopped <set_hash>]" in
  List.iter (fun flag -> inspect ~extra:[flag] (Error (Printexc.to_string (Invalid_argument usage))))
    ["--observer"; "--bond-release"];
  let record = Octra_consensus.Finality_log.path copy and held = path "held-finality" in
  Unix.rename record held;
  Fun.protect ~finally:(fun () -> Unix.rename held record) (fun () ->
    inspect (failure "parent finality entry is missing"));
  let start ?(env = env) ?(roster = signers) ?(pin = sha256) bytes f =
    N.Opening_start.with_writer ~env ~dir:copy ~predecessor:(`Certified roster) ~sha256:pin bytes f in
  let unused ~epoch:_ _ _ _ _ _ : unit = failwith "unexpected opening writer" in
  let changed_row name why change =
    let data = path name in
    Opening_archive.row_copy copy data old change;
    inspect ~dir:data (failure why);
    let before = P.files data in
    let refused = try N.Opening_start.with_writer ~env ~dir:data ~predecessor:(`Certified signers) ~sha256 package unused; false
      with Failure reason when reason = why -> true in
    need "archive row reached the writer or changed files" (refused && before = P.files data) in
  changed_row "archive-link" "opening parent previous root differs" (fun row ->
    {row with prev_state_root = Opening_chain.digest "another historical root"});
  changed_row "archive-clock" "opening parent journal time differs" (fun row ->
    {row with finalized_at = row.finalized_at +. 0.5});
  let deny reason call =
    let before = P.files copy in
    let why = try call (); "opening accepted" with Failure why -> why in
    need ("opening refusal differs: " ^ why) (why = reason && P.files copy = before) in
  deny "opening parent signer set differs" (fun () -> start ~roster:(Opening_chain.digest "next roster") package unused);
  deny "opening file digest differs" (fun () -> start ~pin:(Opening_chain.digest "other pin") package unused);
  let foreign name = if name = "OCTRA_CHAIN_ID" then Some "other" else env name in
  deny "opening network differs" (fun () -> start ~env:foreign package unused);
  let changed name = if name = "OCTRA_FEE_RECIPIENT" then Some "different" else env name in
  deny "opening ready configuration differs" (fun () -> start ~env:changed package unused);
  let trust, _ = N.Opening_release.funding ~sha256 ~head:(K.Head_manifest.contents copy) package |> ok in
  deny "ordinary restart requires HEAD after the transition anchor" (fun () ->
    try N.Startup_store_shell.release_restart (N.Startup_store_shell.reserve_restart ~trust ~env ~lock_wait:0. copy)
    with K.Startup_recovery.Refused why -> failwith why);
  let busy () = match K.Store_lock.acquire (Filename.concat copy "chaindata") with
    | owner -> K.Store_lock.release owner; false
    | exception Unix.Unix_error ((Unix.EAGAIN | Unix.EWOULDBLOCK), "flock", _) -> true in
  let owner = K.Store_lock.acquire (Filename.concat copy "chaindata") in
  Fun.protect ~finally:(fun () -> K.Store_lock.release owner) (fun () ->
    inspect (Error "archive is in use");
    let before = P.files copy in
    let blocked = try start package unused; false with Unix.Unix_error ((Unix.EAGAIN | Unix.EWOULDBLOCK), "flock", _) -> true in
    need "opening did not respect owner" (blocked && before = P.files copy));
  List.iter (fun marker ->
    write marker "required";
    Fun.protect ~finally:(fun () -> Unix.unlink marker) (fun () ->
      deny "opening requires completed recovery" (fun () -> start package unused)))
    [K.Epoch_commit_marker.recovery_path copy; J.path copy; K.Fork_repair_log.path copy];
  let suffix = path "opening-suffix" in
  Opening_archive.copy copy suffix;
  let data = D.open_chaindata (Filename.concat suffix "chaindata") in
  Fun.protect ~finally:(fun () -> D.close data) (fun () ->
    ignore (K.Txlog.append data.txlog ~epoch_id:11 ~payload:(Opening_chain.digest "uncommitted" ^ "{}")));
  let before = P.files suffix in
  let refused = try N.Opening_start.with_writer ~env ~dir:suffix ~predecessor:(`Certified signers) ~sha256 package unused; false
    with Failure why when why = "opening requires clean archived HEAD" -> true in
  need "opening trimmed an uncommitted suffix" (refused && P.files suffix = before);
  inspect ~dir:suffix (failure "opening requires clean archived HEAD");
  let cert, txs = Opening_chain.read (path "bridge-block") in
  First_wallet.with_head old (fun () -> start package (fun ~epoch rules parent frame data store ->
    need "opening lost store ownership" (busy ());
    Opening_archive.preview rules store old (List.hd txs);
    need "opening selected another start epoch" (epoch = 11
      && run (N.Startup_epoch_shell.committed old store) = Error "execution profile current epoch differs");
    need "opening published before its first payment" (run (S.get_commit_hash store) = old.irmin_commit
      && run (S.get_meta store "current_epoch") = None && N.Opening_frame.root frame = opened);
    let full = apply ~history:(`Owned data) ~write:(`First frame) copy store rules old opened members (Option.get parent) cert txs in
    need "opening writer ledger differs" (full = expected)));
  need "completed opening retained writer" (not (busy ()));
  deny "opening HEAD bytes differ" (fun () -> start package unused);
  inspect (failure "opening HEAD bytes differ");
  let exe = Unix.realpath Sys.executable_name in
  List.iter (fun pass -> need "owned writer did not survive restart"
    (run (Lwt_process.exec (exe, [|exe; "--recover-bridge"; dir; "opening-start"; pin; pass|])) = Unix.WEXITED 0))
    ["written"; "repeat"];
  Printf.printf "event = opening_start epoch = 11 root = %s transactions = %d\n%!" expected (List.length txs)

let parent_package ?domain ?terms ?(payments = false) ?(bonded = false) ~owner ~prior ~active dir old opened profile record =
  let path = Filename.concat dir in
  let amounts, table, pin = inputs ?domain ?terms ~payments ~bonded dir old profile record opened in
  let packet = P.snapshot ~payments old ~wire:(fun _ -> table) ~ready:ready ~profile ~config:ready ~validators:active ~exporters:prior in
  need "price inspection approved a prepared ledger" (N.Opening_release.store_rules ~sha256:(Opening_chain.digest packet) packet
    = Error "opening ledger is not released");
  List.iter (fun (name, bytes) -> write (path name) bytes)
    ["bridge-profile", profile; "bridge-record", record; "bridge-amounts", amounts; "bridge-table", table; "bridge-owner", owner];
  using ~readonly:true (path "copy") (fun store ->
    let registry = Option.get (run (S.get_meta store K.Validator_registry.meta_key)) in
    let bytes = Price_import.funding packet record amounts (`String registry) in
    write (path "bridge-package") bytes;
    write (path "bridge-digest") (Opening_chain.digest bytes);
    need "frame inputs enabled node startup" (N.Opening_release.read bytes = Error "opening release fields differ"));
  pin, Octra_consensus.C_config.validator_set_hash prior

let stopped_reward ?certify ~owner ~copy ~stamp dir old packet signers members =
  let path = Filename.concat dir in
  let trust, prepare = N.Opening_release.sealed ~predecessor:(`Stopped signers)
    ~sha256:(Opening_chain.digest packet) ~head:(read (path "old/HEAD.json")) packet |> ok in
  let rules = Option.get trust.rules and height = old.H.epoch_id + 1 in
  let base = H.ledger_state_root old and target = path copy in
  Opening_archive.copy (path "old") target;
  let irmin = Filename.concat target "irmin_store" in
  let expected = using irmin (fun store -> First_wallet.with_head old (fun () ->
    let frame = run (prepare store) |> ok and ledger = L.load ~rules store in
    let planned capture = run (A.proposed ~opening:frame ~capture ~parent_root:old.state_root
      rules store ledger members None height stamp base []) |> A.applied [] in
    let after = planned false in
    need "opening proposal differs from verifier" (planned true = after && run (S.state_hash store) = base);
    Option.iter (fun sign ->
      let module F = Octra_consensus.Finality_log in
      let origin = Option.get (K.Rule_graph.stopped_parent rules) in
      need "first certificate needs an unindexed parent" (old.epoch_index_root = None && origin.head = old);
      let _, index = I.next_root_from_hashes ~prev:I.genesis_root ~epoch_id:height ~start_txid:(Int64.succ old.txid_hi) [] in
      let folded ledger_state_root = I.folded_state_root ~ledger_state_root ~epoch_index_root:index in
      let checked = ref 0 in
      let verify (p : C.propose) =
        incr checked;
        Result.is_ok (K.Opening_successor.header origin p.header) && p.parent_commit = None &&
          p.header.proposed_state_root = A.raw (folded (planned true)) in
      let proof : C.parent_commit = sign rules stamp verify (F.hex origin.previous) (folded after) in
      need "first certificate skipped verifier execution" (!checked = members.n - 1);
      let c = proof.certificate in
      let final = C.{chain_id = c.chain_id; epoch_id = c.epoch_id; commit_round = c.commit_round;
        header = c.header; proposal_id = c.proposal_id; precommits = c.precommits; parent_commit = None} in
      let dir = path "first-signed" in
      Unix.mkdir dir 0o700;
      ignore (J.stage ~rules dir ~chain_id:P.chain ~validator_set:members ~bundle:{txs = []; tx_hashes = []; receipts_json = []} final);
      F.write dir (F.of_finalize final)) certify;
    let backend, env = A.context rules store members None height stamp old.state_root store ledger in
    let env = {env with ready_state_root_at = Some (fun _ -> Lwt.fail_with "unexpected first mark")} in
    let reward = N.Consensus_reward_attribution.resolve_for_epoch ~rules ~chain_id:P.chain ~epoch_id:(Int64.of_int height)
      ~proposer_addr:env.proposer_addr ~validator_pubkeys:env.validator_pubkeys None |> ok in
    let rows () = List.map (fun k -> run (S.get_meta store k)) ["total_supply"; "emission_remaining"]
      and balances () = List.map (fun (v : C.validator_info) -> run (S.get_balance store v.address)) members.validators in
    let data = D.open_chaindata ~rules (Filename.concat target "chaindata") in
    Fun.protect ~finally:(fun () -> D.abort_batch data; D.close data) (fun () ->
      run (N.Consensus_epoch_apply_preflight.store_batch ~opening:frame ~rules ~epoch:height ~head:(fun () -> Some old) ledger store);
      D.begin_batch data;
      let amounts = rows () and accounts = balances () in
      let cipher () = run (S.get_encrypted_balance store owner) in
      let private_balance = Opening_chain.funded_cipher 600000L in
      need "opening reward cipher missing" (cipher () = private_balance);
      let confirmed, fees, result = run (Payment_body.apply ~rules ~store ~ledger ~data ~reward ~parent:None
        ~closing_source:(Option.get backend.closing_source) ~gate:(K.Preverify_commit.create []) ~max_fhe:0
        ~recorded:[] ~refused:[] ~ledger_root:base ~parent_root:old.state_root ~env ~set:members []) in
      run (L.flush_dirty_lwt ledger);
      need "opening minted or paid for old epochs" (confirmed = [] && fees = Z.zero && result.plan.base_reward = Z.zero &&
        result.reward_recipients = [] && rows () = amounts && List.for_all Option.is_some amounts && balances () = accounts &&
        cipher () = private_balance);
      need "opening footer root differs" (run (S.get_batch_tree_hash store) = Some after);
      run (S.commit_epoch_batch store "first reward");
      L.commit_journal ledger |> ok;
      after))) in
  using ~readonly:true irmin (fun store -> need "reopened reward root differs" (run (S.state_hash store) = expected));
  using ~readonly:true (path "old/irmin_store") (fun store -> need "opening changed archive" (run (S.state_hash store) = base))

let prepare_parent ~owner ~tool ~prior ~active certify dir old opened profile record =
  let path = Filename.concat dir in
  let pins = parent_package ~owner ~prior ~active dir old opened profile record in
  let historical = using ~readonly:true (path "old/irmin_store") (fun store ->
    let snapshot = run (S.capture_read_snapshot store) |> ok in
    let previous = if old.H.epochlog_off = None then Opening_chain.digest "prior lab epoch" else
      Opening_archive.read (path "old") (fun db -> (D.checked_epoch_header db old.epoch_id |> ok).prev_state_root) in
    certify ~stamp:old.H.ts (fun (p : C.propose) -> p.header.proposed_state_root = A.raw old.state_root
      && snapshot.state_root = H.ledger_state_root old && old.irmin_commit = Some snapshot.commit_hash)
      previous old.state_root) in
  Bridge_parent.prepare tool (path "old") old prior historical;
  pins

let check ~node ~owner ~tool ~prior ~active ~txs certify dir old _funded opened profile record =
  let path = Filename.concat dir in
  let archived = Option.is_some node in
  if archived then need "historical journals required" (List.length txs = 1 && old.H.txlog_seg <> None
    && old.txlog_off <> None && old.epochlog_off <> None && old.txid_hi = 0L);
  let historical ~stamp execute before after = certify ~stamp execute None old.H.epoch_id before after [] in
  let pin, signers = prepare_parent ~owner ~tool ~prior ~active historical dir old opened profile record in
  using ~readonly:true (path "copy") (fun store ->
    let expected_commit = run (S.get_commit_hash store) |> Option.get in
    if txs <> [] then ignore (run (S.create_compact_store store ~expected_commit ~target:(path "bridge-funds")) |> ok);
    ignore (run (S.create_compact_store store ~expected_commit ~target:(path "bridge-copy")) |> ok));
  let unchanged = P.files (path "old") in
  let choose head parent preview =
    let expected = preview () in
    let next = root head expected txs in
    let cert = certify ~stamp (fun (p : C.propose) -> p.header.prev_state_root = A.raw old.H.state_root
      && p.header.proposed_state_root = A.raw (root head (preview ()) txs)) (Some parent) 11 head.H.state_root next txs in
    Opening_chain.save (path "bridge-block") cert txs;
    cert, expected in
  let live = transition ~owner ~signers dir "copy" "bridge-live-journal" pin txs choose in
  Option.iter (fun exe -> start_archive exe dir old opened (Octra_consensus.Finality_log.hex signers)
    (K.Reward_profile.decode ~chain_id:P.chain profile |> ok).context.validators live pin) node;
  let exe = Unix.realpath Sys.executable_name in
  let args = [|exe; "--read-bridge"; dir; pin; live; Octra_consensus.Finality_log.hex signers;
    string_of_int (List.length txs)|] in
  need "first block cold replay differs" (run (Lwt_process.exec (exe, args)) = Unix.WEXITED 0);
  if txs <> [] then List.iter (fun point ->
    using ~readonly:true (path "bridge-funds") (fun funds ->
      let expected_commit = Option.get (run (S.get_commit_hash funds)) in
      ignore (run (S.create_compact_store funds ~expected_commit ~target:(path ("funds-" ^ point))) |> ok));
    let child args = run (Lwt_process.exec (exe, Array.of_list (exe :: args))) in
    need "first writer passed interruption" (child ["--cut-bridge"; dir; pin; live;
      Octra_consensus.Finality_log.hex signers; point] = Unix.WSIGNALED Sys.sigkill);
    let passes = if point <> "after_chaindata_committed" then ["first"; "repeat"] else begin
      List.iter (fun pass -> need "opening cut recovery failed"
        (child ["--early-bridge"; dir; point; pin; pass] = Unix.WEXITED 0)) ["cut"; "repeat"; "apply"];
      ["written"; "repeat"]
    end in
    List.iter (fun pass ->
      need "first writer restart failed" (child ["--recover-bridge"; dir; point; pin; pass] = Unix.WEXITED 0))
      passes)
    (if archived then ["after_chaindata_committed"] else ["before_head_write"; "after_head_write"]);
  need "source H changed across first block" (P.files (path "old") = unchanged);
  Printf.printf "event = first_price_block height = 11 transfers = %d ledger = %s state = %s cold = passed\n%!"
    (List.length txs) live (root old live txs)