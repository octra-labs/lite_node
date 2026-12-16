(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_core
module N = Octra_node_runtime
module G = C.Rule_graph
module T = C.Transaction
module S = C.Store_irmin
module A = Opening_payment
module V = Octra_consensus.C_types
module Pay = Cipher_payment
module Pool = N.Consensus_private_preverify

let run = Lwt_main.run
let get = A.ok
let require = A.require
let root store = run (S.state_hash store)
let read dir name = In_channel.with_open_bin (Filename.concat dir name) In_channel.input_all
let prefix height = "output-signed-" ^ string_of_int height
let stamp height = float_of_int (height - 11) /. 4.

let rules ?private_work ?(first = 8L) ?(public = true) ?(entry = false) dir =
  let head = read dir "old/HEAD.json" and profile = read dir "terms" in
  let old = C.Head_manifest.of_json head and ready = Opening_pair.ready in
  let table ?(public = false) ?first ?at () = Opening_pair.table ?private_work ~wallet_outputs:true ~wallet_entry:entry ~public_debit:public
    ?result_epoch:at ?first_output:first ~extra:["private_payload"] in
  let open_rules wire payments =
    let pin = Opening_pair.payment_record old ~wire ~ready ~profile ~payments in
    C.Opening_rules.read ~chain_id:A.chain ~head ~profile ~table:(wire old) ~ready_config_hash:ready
      ~encrypt:payments ~decrypt:payments ~renew:false ~continuation_hash:pin in
  let wire = table ~public ~first ~at:0 () in
  let graph = get (open_rules wire true) in
  require "output scope accepted missing terms" (List.for_all (fun wire -> open_rules wire true
    = Error "wallet outputs require an opening and result schedule") [table ~at:0 (); table ~first:8L ()]);
  require "output scope accepted closed payments" (open_rules (table ~first:8L ~at:0 ()) false = Error "wallet outputs require private payments");
  graph, (get (C.Reward_profile.decode ~chain_id:A.chain profile)).context.validators

let row store id = Option.get (run (S.get_stealth_output_by_id store id))
let signed owner height tx = C.Tx_signature.sign (Network A.chain) {tx with T.timestamp = stamp height; signature = ""} owner.Pay.signing

let denied graph store height preview tx reason =
  let before = root store and epoch = Int64.of_int height in
  require ("wallet entry: " ^ reason) (not (C.Tx_envelope.permits_tx ~rules:graph ~chain_id:A.chain ~epoch tx)
    && C.Tx_envelope.check_block_payments ~rules:graph ~chain_id:A.chain ~epoch:height [tx] = Error reason);
  require ("wallet preview: " ^ reason) (preview tx [] = Error (T.bft_reject_reason tx.T.op_type) && root store = before)

let balances store members height =
  let a, b = Opening_cipher.owners () in
  let left, left_value = Opening_pending.account store a and right, right_value = Opening_pending.account store b in
  let outstanding id =
    let r = row store id in
    require "output exposed its value" (r.amount = "0");
    let value, _, _ = Option.get (Wallet_opening.open_note b r) in
    if r.claimed = 0 then value else 0L in
  let old = outstanding 7 in
  let fresh = if height = 12 then begin
    require "output allocated before send" (run (S.get_stealth_output_by_id store 8) = None); 0L
  end else outstanding 8 in
  let wanted = match height with
    | 12 -> 10L,599993L,0L,1,0
    | 13 -> 3L,599993L,7L,2,0
    | 14 -> 3L,600000L,0L,2,1
    | 15 -> 3L,0L,0L,2,2
    | _ -> invalid_arg "unknown output step" in
  require "wallet or pending amounts differ" (old = 7L && (left_value, right_value, fresh, left.nonce, right.nonce) = wanted);
  let cash wallet cost =
    let tips = List.init (height - 11) (fun i ->
      if wallet.Pay.address = (V.leader_of members ~epoch_id:(Int64.of_int (12 + i)) ~round:0).address then 400 else 0) in
    Z.of_int (List.fold_left (+) (2000000 + cost) tips) in
  require "private payment credited the wrong public balance"
    (left.balance = cash a (if height = 12 then -5010 else -10010)
    && right.balance = cash b (if height < 14 then 0 else if height = 14 then -5000 else 590000));
  let funded = Z.of_int (9000000 - (height - 11) * 1000) in
  let values = List.map Z.of_int64 [left_value; right_value; old; fresh] in
  require "private supply differs" (List.fold_left Z.add (run (S.sum_balances store)) values = funded
    && run (S.get_meta store "total_supply") = Some (Z.to_string funded)
    && run (S.get_meta store "emission_remaining") = Some (Z.to_string (Z.sub C.Denomination.max_supply funded)))

let commit ?worker dir graph store members parent cert tx wire =
  let h = Int64.to_int cert.V.certificate.header.epoch_id in
  let charges txs = require "signed output fees differ" (txs = [tx] && tx.T.ou = Z.of_int 5000); 5000,1000 in
  get (C.Tx_signature.check (Network A.chain) tx);
  let after, _, _ = Opening_cipher.commit_block ?worker ~charges dir graph store members h parent cert [tx] wire in
  run (S.tag_epoch store h);
  balances store members h;
  after

let work_journal dir = Filename.concat dir "work-finality"

let save_work dir graph other members parent (cert : V.parent_commit) txs wire =
  let module Cache = N.Consensus_bundle_cache in
  let module J = N.Consensus_finality_journal in
  let module Apply = N.Consensus_finalized_apply in
  let module Log = Octra_consensus.Finality_log in
  let c = cert.certificate and base = work_journal dir in
  Unix.mkdir base 0o700;
  let final = V.{chain_id = c.chain_id; epoch_id = c.epoch_id; commit_round = c.commit_round;
    header = c.header; proposal_id = c.proposal_id; precommits = c.precommits; parent_commit = Some parent} in
  let cache = Cache.create ~cap:4 in
  let access rules = Cache.node_runtime ~rules cache in
  let node = access graph and changed = access other in
  let write receipts_json = node.store_bundle ~proposal_id:c.proposal_id ~tx_hashes:(List.map T.hash txs) ~txs ~receipts_json in
  let wait = node.wait_bundle c.header in
  write [];
  run (Lwt.pause ());
  require "missing work woke reader" (Lwt.is_sleeping wait && node.cached_bundle c.header = None);
  let refused = changed.wait_bundle c.header in
  write wire;
  run (Lwt.pause ());
  require "signed work unavailable" (Lwt.state wait = Lwt.Return () && node.cached_bundle c.header = Some (List.map T.hash txs, txs, wire));
  require "other assigned work woke reader" (Lwt.is_sleeping refused && changed.cached_bundle c.header = None);
  Lwt.cancel refused;
  let deps = Apply.node_deps ~rules:graph {
    check_finality = (fun f -> Log.check_write base (Log.of_finalize f));
    finish_applied = (fun _ -> false);
    write_finality = (fun f -> Log.write base (Log.of_finalize f));
    persist_finality_certificate = J.prepare ~rules:graph base ~chain_id:A.chain;
    persist_finality_bundle = J.persist_bundle ~rules:graph base;
    store_proposer = ignore; chaos_after_finality_log = (fun () -> ());
    cached_bundle_data = node.saved_members; checked_bundle_data = node.checked_members;
    wait_bundle = node.wait_members;
    header_has_empty_bundle = node.header_has_empty_bundle; store_empty_bundle = node.store_empty_bundle;
    driver = (fun () -> failwith "cached work requested from peers");
    set_proposal = (fun _ _ -> failwith "cached work changed proposal"); store_proposal_bundle = node.restore_members;
    sleep = Lwt_unix.sleep; bundle_wait_timeout_seconds = 2.;
    bundle_wait_expired = (fun ~epoch_id:_ -> failwith "work wait expired");
    post_finalize = (fun ~epoch_id ~proposed_root ->
      require "wrong payment released" (epoch_id = c.epoch_id && proposed_root = c.header.proposed_state_root);
      Lwt.return N.Consensus_post_finalize.Applied)} in
  require "signed work not released" (run (Apply.run ~rules:graph deps ~validator_set:members final) = N.Consensus_post_finalize.Applied)

let journal_work dir rules members =
  let module J = N.Consensus_finality_journal in
  let module E = N.Consensus_epoch_apply_source in
  let module Cache = N.Consensus_bundle_cache in
  match J.read_validated ~rules ~chain_id:A.chain ~validator_set:members (work_journal dir) with
  | J.Valid {finalize; bundle = Some b; _} ->
    let access = Cache.node_runtime ~rules (Cache.create ~cap:2) in
    access.restore_members ~proposal_id:finalize.proposal_id ~tx_hashes:b.tx_hashes ~txs:b.txs ~receipts_json:b.receipts_json;
    let find_finalized h = if Int64.of_int h = finalize.epoch_id then Some finalize else None in
    let deps = E.{rules; find_finalized; cached_bundle = access.cached_bundle;
      receipt_root_matches = access.receipt_root_matches; header_has_empty_bundle = access.header_has_empty_bundle;
      staging_txs = (fun () -> failwith "journal selected staging")} in
    begin match E.choose deps {epoch_id = 13; override_ordered_txs = None; override_receipts_json = None; consensus_mode = true} with
    | Ok {txs = [tx]; receipts_json; _} -> tx, receipts_json
    | _ -> failwith "journal work selection differs"
    end
  | J.Invalid reason -> failwith reason
  | _ -> failwith "signed work absent from journal"

let staged_budget graph head (tx : T.t) =
  let module D = N.Consensus_driver_wiring in
  let account = {C.Ledger.empty_account with nonce = tx.nonce - 1; balance = Z.of_int 2000000} in
  let find_account address = if address = tx.from then Some account else None in
  let lookup address = Option.map (fun (a : C.Ledger.account) -> a.balance, a.nonce) (find_account address) in
  let point = Int64.of_int head.C.Head_manifest.epoch_id in
  ignore (C.Tx_staging.add_smart ~head:point ~lookup tx |> get);
  Fun.protect ~finally:(fun () -> ignore (C.Tx_staging.remove_by_hash (T.hash tx))) (fun () ->
    List.iter (fun limit ->
      let deps = D.node_standard_adapters ~rules:graph D.{chain_id = A.chain; getenv = (fun _ -> None);
        get_meta = (fun _ -> None); duty_state = (fun _ -> failwith "payment read duty");
        wallet_addr = tx.from; wallet_pub = Option.get tx.public_key; find_account; cached_head = (fun () -> Some head);
        read_prev_ledger_root = (fun () -> Lwt.return_some (C.Head_manifest.ledger_state_root head));
        next_txid = (fun () -> Int64.succ head.txid_hi); proposal_state = N.Consensus_proposal_state.create ();
        catchup_active = ref false; staging_epoch_capacity = Z.of_int limit; save_drops = ignore;
        write_pending = (fun _ -> failwith "selection wrote pending record"); validator_pubkeys_for_epoch = (fun ~wallet_addr:_ ~wallet_pub:_ ~epoch:_ -> [])} in
      require "staging proposal work differs" (deps.staging_epoch_txs () = if limit = 8123 then [tx] else []))
      [8122; 8123])

let read_budget dir =
  let module P = N.Consensus_proposal in
  let module Worker = C.Preverify_worker in
  let path = Filename.concat dir in
  let graph, members = rules ~private_work:8123L dir in
  let parent, _ = Opening_chain.read (path (prefix 12)) and cert, txs = Opening_chain.read (path (prefix 13)) in
  let header = cert.certificate.header in
  let before = Digestif.SHA256.(to_hex (of_raw_string parent.certificate.header.proposed_state_root)) in
  let wire = Yojson.Safe.from_file (path (prefix 13 ^ "-receipts")) |> Yojson.Safe.Util.to_list |> List.map Yojson.Safe.Util.to_string in
  A.verify ~receipts:wire graph members (Some parent) 13 before cert txs;
  let tx = match txs with [tx] when tx.T.ou = Z.of_int 5000 -> tx | _ -> failwith "unexpected work offer" in
  let prior = parent.certificate.header and base = C.Head_manifest.of_json (read dir "old/HEAD.json") in
  staged_budget graph {base with epoch_id = Int64.to_int prior.epoch_id; ts = prior.ts; txid_hi = prior.txid_hi; state_root = before} tx;
  let private_work = get (G.private_work ~rules:graph ~chain_id:A.chain header.epoch_id) in
  let gate = C.Preverify_commit.create ?private_work (get (C.Preverify_commit.receipts_of_strings wire)) in
  get (C.Preverify_commit.check gate txs);
  let row = get (C.Preverify_commit.receipt_for_tx gate tx) in
  let checks = P.{public_key_for_tx = (fun t -> t.T.public_key);
    verify_address_pubkey = (fun ~addr ~pubkey -> C.Crypto.Address.verify_address_pubkey addr pubkey);
    verify_tx_signature = (fun ~signing t ~pubkey -> C.Tx_signature.verify signing t pubkey)} in
  let batch items =
    require "proposal work inputs differ" (items = txs);
    Lwt.return Worker.{ready = [{tx; receipt = Some row}]; skipped = []} in
  List.iter (fun limit ->
    let limits = P.limits ~max_txs:1 ~max_bytes:1000000 ~max_ou:(Z.of_int limit) in
    let picked = run (P.build_preverify ?private_work ~run_many:batch ~limits txs) in
    require "proposal selection work differs" (if limit = 8122 then picked.txs = [] && picked.capped.skipped = 1
      else picked.txs = txs && picked.capped.totals.ou = Z.of_int 8123);
    match P.verify_bundle ~rules:graph checks ~limits ~header ~expected_tx_count:1 txs wire with
    | Ok verified -> require "proposal accepted excess work" (limit = 8123 && verified.txs = txs)
    | Error (P.Bundle_limit {totals; _}) -> require "wrong proposal work refusal" (limit = 8122 && totals.ou = Z.of_int 8123)
    | Error _ -> failwith "unexpected proposal work refusal") [8122; 8123]

let read_work dir =
  let path = Filename.concat dir in
  let graph, members = rules ~private_work:8123L dir in
  let at graph epoch = G.private_work ~rules:graph ~chain_id:A.chain epoch |> get in
  let old, _ = rules dir in
  require "private work opening differs" (at graph 10L = None && at graph 11L = Some 8123 && at old 13L = None);
  List.iter (fun units -> require "invalid private work assignment accepted" (match rules ~private_work:units dir with
    | _ -> false | exception Failure reason -> reason = "private verification work differs")) [0L; 20_000_001L];
  let parent, _ = Opening_chain.read (path (prefix 12)) and cert, body = Opening_chain.read (path (prefix 13)) in
  let tx = match body with [tx] -> tx | _ -> failwith "wallet work body differs" in
  let before = Digestif.SHA256.(to_hex (of_raw_string parent.certificate.header.proposed_state_root)) in
  let wire = Yojson.Safe.from_file (path (prefix 13 ^ "-receipts")) |> Yojson.Safe.Util.to_list |> List.map Yojson.Safe.Util.to_string in
  A.verify ~receipts:wire graph members (Some parent) 13 before cert body;
  require "reader local relay cost differs" (T.ou_cost tx = Z.of_int 74001);
  let verify graph receipts = C.Preverify_receipt_policy.check ~rules:graph ~chain_id:A.chain ~rejections:[] ~epoch_id:13 ~receipts body in
  require "signed receipt not verified" (verify graph wire = Ok () && verify graph [] = Error ("missing_receipt:" ^ T.hash tx));
  let other, _ = rules ~private_work:8124L dir in
  require "other work assignment accepted" (G.table_hash graph <> G.table_hash other && verify other wire = Error ("receipt_cost_mismatch:" ^ T.hash tx));
  save_work dir graph other members parent cert body wire;
  let units = C.Fee_state.demand ~rules:graph ~height:13L ~parent_root:before ~confirmed:body wire |> get in
  require "signed receipt work differs" (C.Fee_state.units units Pvac = Z.one)

let cold dir =
  let graph, members = rules ~private_work:8123L dir and path = Filename.concat dir in
  Output_block.with_store (path "spend-cold") (fun store ->
    let parent, txs = Opening_chain.read (path (prefix 11)) in
    let prior = root store in
    A.verify graph members None 11 prior parent txs;
    require "signed opening body differs" (txs = []);
    let first = A.applied [] (run (A.execute graph store members None 11 parent.certificate.header.ts prior store (C.Ledger.create store) [])) in
    require "cold opening root differs" (A.raw first = parent.certificate.header.proposed_state_root);
    run (S.tag_epoch store 11);
    ignore (List.fold_left (fun parent height ->
      let cert, body = Opening_chain.read (path (prefix height)) in
      let tx = match body with [tx] -> tx | _ -> failwith "cold output body differs" in
      let wire = Yojson.Safe.from_file (path (prefix height ^ "-receipts")) |> Yojson.Safe.Util.to_list
        |> List.map Yojson.Safe.Util.to_string in
      let tx, wire = if height <> 13 then tx, wire else
        let saved = journal_work dir graph members in
        require "journal body differs from signed payment" (saved = (tx, wire));
        saved in
      if height = 14 then begin
        let old = get (T.of_yojson (Yojson.Safe.from_file (path "old-output-claim"))) in
        get (C.Tx_signature.check (Network A.chain) old);
        require "cold replay admitted old claim" (C.Tx_envelope.check_outcome ~rules:graph ~chain_id:A.chain
          ~epoch:14L ~receipts:[] [old] = Error "claim predates wallet opening")
      end;
      ignore (commit dir graph store members parent cert tx wire);
      cert) parent [12; 13; 14; 15]))

let moving_wallet graph store address (first : C.Head_record.t) (next : C.Head_record.t) =
  let module W = N.Wallet_pool in
  let check ?(rules = graph) ?(owner = address) target =
    let attempts = ref 0 and current = ref first in
    let read expected =
      incr attempts;
      let parent = !current in
      let epoch = Int64.succ (Int64.of_int parent.epoch_id) in
      let head () = let seen = !current in current := target; Some seen in
      let rules = if !attempts = 1 then graph else rules in
      let open Lwt_result.Syntax in
      let* status = W.pin ?expected store ~head ~rules ~epoch owner in
      match status with
      | `Advanced _ as moved -> Lwt.return_ok moved
      | `Pinned valid -> Lwt.return_ok (`Done (valid (graph, 13L) && not (valid (graph, 12L)))) in
    let result = run (W.with_retries read) in
    result, !attempts in
  require "wallet did not reread the advanced parent" (check next = (Ok true, 2));
  require "wallet retried same-height replacement"
    (check {first with generation = first.generation + 1} = (Error W.unavailable, 1));
  require "wallet retried absent key"
    (check ~owner:"absent" next = (Error "wallet public key not registered", 1));
  require "wallet accepted a different table"
    (check ~rules:(G.create ~chain_id:A.chain ~root_at:(fun _ -> G.Missing)) next = (Error W.unavailable, 2));
  List.iter (fun parent -> require "wallet accepted a mismatched retry snapshot"
    (check parent = (Error W.unavailable, 2)))
    [{next with irmin_commit = first.irmin_commit}; {next with state_root = first.state_root};
     {next with ledger_state_root = first.ledger_state_root}];
  let tries = ref 0 in
  let moving = run (W.with_retries (fun _ -> incr tries; Lwt.return_ok (`Advanced next))) in
  require "wallet retry count differs" (moving = Error W.unavailable && !tries = 3)

let prepare graph store members parent height tx =
  let ledger = C.Ledger.create store in
  let head = Opening_ingress.point store (height - 1) in
  let resolve current clock = A.authority graph store members (Some parent) height current.C.Head_manifest.state_root clock in
  let runtime, worker = Opening_ingress.pool graph ledger (height - 1) (Opening_ingress.profile graph store head resolve) in
  require "wallet staging not empty" (C.Tx_staging.staging_size () = 0);
  Fun.protect ~finally:C.Tx_staging.clear (fun () ->
    let now () = tx.T.timestamp in
    let moved = {runtime with preverify_admit = (fun _ ->
      C.Head_manifest.set_cached {head with generation = head.generation + 1}; Ok ())} in
    Opening_ingress.with_head head (fun () ->
      Opening_ingress.relay ~refused:N.Wallet_pool.unavailable moved ledger now tx);
    require "payment from an old parent entered staging" (C.Tx_staging.staging_size () = 0);
    Opening_ingress.with_head head (fun () -> Opening_ingress.roles runtime ledger tx);
    Opening_ingress.with_head head (fun () -> Opening_ingress.relay runtime ledger now tx);
    require "signed wallet operation not staged" (C.Tx_staging.find_by_hash (T.hash tx) = Some tx);
    let unread = {runtime with reward_state = (fun () -> Ok None)} in
    Opening_ingress.with_head head (fun () ->
      require "staged wallet operation reached the wallet pin"
        (run (N.Node_rest_facade.stage_tx ~relay:false ~bft_mode:true unread ledger tx)
          = Error "duplicate nonce (fee rate bump < 10%)")));
  let term = N.Set_rule.policy graph height |> get in
  let mode f = f graph ~epoch:height |> Result.map_error G.fault_message |> get in
  let fields = mode C.Private_ledger.fields_at in
  let private_work = get (G.private_work ~rules:graph ~chain_id:A.chain (Int64.of_int height)) in
  let run_many items = C.Preverify_worker.run_many ~at:(graph, height) ?private_work ~ledger ~registered:term.registered ~keyed:(term.proof_key = G.Active)
    ~math:term.math ~strict:(term.standard_mode = G.Active) ~field_policy:fields ~cipher_mode:(mode G.cipher_migration)
    ~prepared:(Pool.await worker) items in
  let bundle = run (N.Consensus_proposal.local_preverify_bundle ~rules:graph ~chain_id:A.chain ~epoch:(Int64.of_int height)
    ~run_many ~tx_hashes:[T.hash tx] [tx]) in
  require ("output bundle refused: " ^ bundle.skipped_sample) (bundle.ready_txs = [tx] && bundle.skipped_count = 0);
  require "worker output missing" (List.map fst (run (Pool.collect worker [tx])) = [T.hash tx]);
  worker, bundle.receipts_json

let slots graph store members parent tx records =
  let h = 13 and ledger = C.Ledger.create store in
  let backend, env = A.context graph store members (Some parent) h (stamp h) (root store) store ledger in
  let make mode =
    C.Private_transition.create ~rules:(Some graph) ~registered:true ~keyed:true ~math:true
      ~preverify:(Some (C.Preverify_commit.create records)) ~ledger ~epoch_id:h
      ~owner_migration_mode:G.Prior ~cipher_mode:G.Active ~proof_mode:mode
      ~field_policy:C.Private_ledger.Unique_fields ~result_policy:C.Private_result_policy.Recoverable
      ~limits:C.Private_transition.{max_fhe = 0; max_stealth = 0}
      ~legacy_replay:(fun ~epoch:_ ~address:_ ~cipher:_ -> failwith "unexpected history") in
  let attempt mode = run (C.Private_transition.process (make mode) ~backend ~env tx) in
  require "output used unchecked receipt" (attempt G.Prior = Error ("wallet_output_refused", "wallet output requires checked payment terms"));
  let check write why =
    run (S.begin_epoch_batch store);
    Fun.protect ~finally:(fun () -> S.abort_epoch_batch store) (fun () ->
      run (write ());
      let before = run (S.get_batch_tree_hash store) and account = C.Ledger.find ledger tx.T.from in
      require "output cursor admitted inconsistent state" (attempt G.Active = Error ("output_number", why)
        && run (S.get_batch_tree_hash store) = before && C.Ledger.find ledger tx.from = account)) in
  let counter text () = S.write store ["index"; "stealth_counter"] text in
  List.iter (fun text -> check (counter text) "new output number differs from opening")
    ["7"; "08"; "4611686018427387904"];
  check (fun () -> S.write store ["stealth"; "8"] "occupied") "new output number is occupied"

let before_claim dir graph store tx =
  let cert, _ = Opening_chain.read (Filename.concat dir (prefix 13)) in
  let head = Option.get (run (S.Store.Branch.find store.S.repo "epoch_13")) in
  let prior = C.State_preview.view store (run (S.Store.of_commit head)) in
  let before = root prior and current = root store in
  require "wrong parent for withdrawal" (A.raw before = cert.certificate.header.proposed_state_root
    && run (S.get_meta prior "last_epoch") = Some "13" && current <> before);
  get (C.Tx_signature.check (Network A.chain) tx);
  let fields = C.Private_ledger.fields_at graph ~epoch:15 |> Result.map_error G.fault_message |> get in
  let result = run (C.Preverify_worker.run ~registered:true ~keyed:true ~math:true ~strict:true
    ~field_policy:fields ~ledger:(C.Ledger.create prior) tx) in
  (match result with
  | C.Preverify_worker.Skip "decrypt: range_proof_balance verification failed: remaining balance may be negative" -> ()
  | C.Preverify_worker.Skip why | C.Preverify_worker.Defer why -> failwith ("previous withdrawal check: " ^ why)
  | C.Preverify_worker.Ready _ -> failwith "withdrawal used funds before receipt");
  require "previous withdrawal changed funds" (root prior = before && root store = current)

let status_rules dir graph store owner =
  let module Sign = Mirage_crypto_ec.Ed25519 in
  let key = Sign.priv_of_octets (String.make 32 'C') |> Result.get_ok in
  let addr = Sign.pub_of_priv key |> Sign.pub_to_octets |> Base64.encode_exn |> C.Crypto.Address.address_from_pubkey in
  require "wallet entry account already has a key" (addr <> owner && run (S.get_pvac_hash store addr) = None);
  let request rules chain_id epoch params = run (N.Account_read_rpc.pvac_status ~rules ~chain_id ~epoch store ~params) in
  let read rules epoch address = request rules A.chain epoch (`List [`String address]) |> Result.get_ok in
  let member = Yojson.Safe.Util.member in
  let check rules height address known debit outputs first =
    let json = read rules height address in
    let payments = member "payment_rules" json in
    require "wallet key status differs" (member "address" json = `String address
      && member "has_pvac_pubkey" json = `Bool known);
    require "wallet rule epoch differs" (member "epoch" payments = `Int height
      && member "chain_id" payments = `String A.chain);
    require "wallet payment rights differ" (member "public_debit" payments = `Bool debit
      && member "wallet_outputs" payments = `Bool outputs);
    require "first wallet output differs" (member "first_output" payments = first) in
  let before = root store in
  let unused, _, _ = Output_block.rules dir in
  let distinct, _ = rules ~first:9007199254740993L ~public:false dir in
  List.iter (fun (address, known) ->
    check graph 10 address known false false `Null;
    List.iter (fun height -> check graph height address known true true (`String "8")) [11; 12];
    check unused 11 address known false false `Null;
    check distinct 11 address known false true (`String "9007199254740993")
  ) [owner, true; addr, false];
  let old = G.create ~chain_id:A.chain ~root_at:(fun _ -> G.Missing) in
  require "historical wallet declared payment rights" (member "payment_rules" (read old 10 addr) = `Null);
  require "wallet status accepted no address" (match request graph A.chain 11 (`List []) with
    | Error e -> e.code = -32602 | Ok _ -> false);
  require "wallet rules accepted another chain" (match request graph "other" 11 (`List [`String addr]) with
    | Error e -> e.code = -32005 && e.message = "transaction rule network differs" | Ok _ -> false);
  require "wallet status changed root" (root store = before)

let stored_key key graph store members parent height tx records =
  let head = run (S.Store.Head.get store.S.store) in
  let view = C.State_preview.view store (run (S.Store.of_commit head)) in
  let ledger = C.Ledger.create view and before = root store in
  let backend, env = A.context graph view members (Some parent) height (stamp height) (root view) view ledger in
  let transition = C.Private_transition.create ~rules:(Some graph) ~registered:true ~keyed:true ~math:true
    ~preverify:(Some (C.Preverify_commit.create records)) ~ledger ~epoch_id:height
    ~owner_migration_mode:G.Prior ~cipher_mode:G.Active ~proof_mode:G.Active
    ~field_policy:(get (C.Private_ledger.fields_at graph ~epoch:height |> Result.map_error G.fault_message))
    ~result_policy:C.Private_result_policy.Recoverable ~limits:{max_fhe = 8; max_stealth = 8}
    ~legacy_replay:(fun ~epoch:_ ~address:_ ~cipher:_ -> failwith "unexpected history") in
  let reader = Option.get (C.Wallet_material.reader (Some graph) ~epoch:height view) in
  require "wallet reader selected before opening" (C.Wallet_material.reader (Some graph) ~epoch:10 view = None);
  require "missing rules selected the wallet reader" (C.Wallet_material.reader None ~epoch:height view = None);
  require "registered payment key refused" (run (C.Wallet_material.check reader tx.T.from) = Ok ());
  run (S.set_pvac_pubkey view tx.T.from key);
  let state () = root view, C.Ledger.find ledger tx.from, run (S.get_stealth_output_by_id view 8),
    run (S.get_meta view "total_supply"), run (S.get_meta view "emission_remaining") in
  let initial = state () in
  require "wallet reader retained an earlier key" (run (C.Wallet_material.check reader tx.from)
    = Error ("wallet_key_refused", "wallet public key profile differs"));
  let batch () = run (C.Preverify_worker.run_many ~at:(graph, height) ~ledger ~registered:true ~keyed:true
    ~math:true ~strict:true ~field_policy:C.Private_ledger.Unique_fields
    ~prepared:(fun _ -> Lwt.return C.Preverify_availability.Pending) [tx]) in
  let skipped batch kind why = match batch.C.Preverify_worker.ready, batch.skipped with
    | [], [item] -> item.kind = kind && item.reason = why && item.tx = tx
    | _ -> false in
  require "proposal did not omit the payment" (skipped (batch ()) Invalid "wallet public key profile differs");
  let result = run (C.Private_transition.process transition ~backend ~env tx) in
  require ("payment key profile not checked: " ^ T.op_type_to_string tx.op_type)
    (result = Error ("wallet_key_refused", "wallet public key profile differs"));
  require "refused payment changed funds" (state () = initial && root store = before);
  run (S.write view (S.pvac_hash_path tx.from) "not a digest");
  let malformed = state () in
  require "malformed reference deferred" (skipped (batch ()) Invalid "wallet key reference is invalid");
  require "malformed reference accepted" (run (C.Private_transition.process transition ~backend ~env tx)
    = Error ("wallet_key_refused", "wallet key reference is invalid"));
  require "malformed reference changed payment" (state () = malformed && root store = before);
  let missing = C.Pvac_registry.full_key_hash ("absent payment key " ^ tx.from) in
  run (S.write view (S.pvac_hash_path tx.from) missing);
  let saved = state () in
  require "missing material classified as invalid" (skipped (batch ()) Unavailable "wallet public key unavailable");
  require "executor charged missing local material" (match run (C.Private_transition.process transition ~backend ~env tx) with
    | exception C.Exec_resource.Unavailable Host -> true | _ -> false);
  require "missing material changed payment" (state () = saved && root store = before)

let payment_input dir graph store members parent key tx =
  let height = 11 and now () = tx.T.timestamp in
  let head = Opening_ingress.point store height in
  let resolve current clock = A.authority graph store members (Some parent) (height + 1) current.C.Head_manifest.state_root clock in
  let state = Opening_ingress.profile graph store head resolve () in
  Opening_ingress.other dir store "payment-input" (fun disk ->
    let ledger = C.Ledger.create disk and queued = ref 0 in
    let runtime, _ = Opening_ingress.pool graph ledger height (fun () -> state) in
    let runtime = {runtime with preverify_admit = (fun _ -> incr queued; Ok ())} in
    let account = C.Ledger.find ledger tx.from in
    let refused point code why =
      let before = root disk in
      Opening_ingress.with_head point (fun () ->
        require "payment entered RPC queue" (run (N.Node_rest_facade.validate_and_submit_tx ~now runtime ledger tx) = Error (code, why));
        Opening_ingress.relay ~refused:why runtime ledger now tx);
      require "refused payment entered worker" (!queued = 0 && C.Tx_staging.staging_size () = 0
        && C.Ledger.find ledger tx.from = account && root disk = before) in
    Fun.protect ~finally:C.Tx_staging.clear (fun () ->
      let point = Opening_ingress.point disk height in
      refused point "pre_verify_unavailable" "pre_verify_unavailable: wallet key";
      run (S.set_pvac_pubkey disk tx.from key);
      let changed = Opening_ingress.point disk height in
      refused changed "malformed_transaction" "wallet public key profile differs";
      refused {changed with irmin_commit = point.irmin_commit} "pre_verify_unavailable" "pre_verify_unavailable: wallet key";
      require "payment entered directly without a key check"
        (N.Node_rest_facade.add_tx_to_staging ~relay:false ~bft_mode:true runtime ledger tx
         = Error "pre_verify_unavailable: wallet key" && !queued = 0 && C.Tx_staging.staging_size () = 0)))

let disk_key dir graph store address =
  Opening_ingress.other dir store "payment-key" (fun disk ->
    let original = Option.get (run (S.get_pvac_pubkey ~registered:true store address)) in
    run (S.set_pvac_pubkey disk address original);
    let reader = Option.get (C.Wallet_material.reader (Some graph) ~epoch:12 disk) in
    let check () = run (C.Wallet_material.check reader address) in
    require "registered disk key refused" (check () = Ok ());
    let path = S.pvac_blob_path disk (C.Pvac_registry.full_key_hash original) in
    Out_channel.with_open_bin path (fun channel -> output_string channel (String.make (String.length original) 's'));
    let missing () = match check () with exception C.Exec_resource.Unavailable Host -> true | _ -> false in
    require "known key bytes not read" (missing ());
    Sys.remove path;
    require "known key file not read" (missing ());
    let cap = max (Pvac_ffi.balance_key_size ()) C.Pvac_verify_protocol.max_pubkey_bytes in
    let bytes = String.make (cap + 1) 'k' in
    run (S.set_pvac_pubkey disk address bytes);
    let saved = root disk in
    require "unsupported stored size accepted" (check () = Error ("wallet_key_refused", "wallet key exceeds stored monetary formats"));
    let digest = C.Pvac_registry.full_key_hash bytes in
    let path = S.pvac_blob_path disk digest in
    Out_channel.with_open_bin path (fun channel -> output_string channel (String.make (cap + 1) 's'));
    require "local file changed the payment decision" (match check () with
      | exception C.Exec_resource.Unavailable Host -> root disk = saved | _ -> false))

let check key_path dir opening certify =
  let key = In_channel.with_open_bin key_path In_channel.input_all in
  let sample = Pvac_ffi.deserialize_pubkey (Bytes.of_string key) in
  require "expected another monetary profile"
    (Pvac_ffi.pubkey_supports_alias_rejection sample && not (Pvac_ffi.balance_key sample));
  let graph, members = rules ~private_work:8123L dir and path = Filename.concat dir in
  let a, b = Opening_cipher.owners () in
  let origin = root opening and expected_commit = Option.get (run (S.get_commit_hash opening)) in
  disk_key dir graph opening a.address;
  status_rules dir graph opening a.address;
  let old = signed b 14 (Wallet_opening.claim b (row opening 7)) in
  get (C.Tx_signature.check (Network A.chain) old);
  require "old claim accepted by wallet rules" (C.Tx_envelope.check_block_payments ~rules:graph
    ~chain_id:A.chain ~epoch:14 [old] = Error "claim predates wallet opening");
  require "output scope active before opening" (G.wallet_outputs graph ~epoch:10 = None);
  List.iter (fun target ->
    ignore (get (run (S.create_compact_store opening ~expected_commit ~target:(path target))));
    Opening_cipher.copy opening (path target)) ["spend-live"; "spend-cold"];
  let final = Output_block.with_store (path "spend-live") (fun store ->
    let ledger = C.Ledger.create store in
    let first = Opening_pending.first_block graph store ledger members origin certify in
    Opening_chain.save (path (prefix 11)) first [];
    let opening_head = Opening_ingress.point store 11 in
    ignore (List.fold_left (fun parent height ->
      let before = root store and ts = stamp height in
      let preview tx receipts = run (A.proposed ~receipts graph store (C.Ledger.create store) members
        (Some parent) height ts before [tx]) in
      let accepted tx = C.Tx_envelope.permits_tx ~rules:graph ~chain_id:A.chain ~epoch:(Int64.of_int height) tx in
      let tx = match height with
        | 12 -> signed a height (Pay.deposit ~fee:5000 ~timestamp:ts a (Pay.seed 'e') (Pay.seed 'i'))
        | 13 ->
          let cipher = run (S.get_encrypted_balance store a.address) |> C.Crypto.FheBalance.decode_cipher ~strict:true |> get in
          signed a height (Wallet_opening.send a ~address:b.address ~public:b.public ~opening:cipher)
        | 14 ->
          let raw = run (C.Preverify_worker.run ~ledger:(C.Ledger.create store) ~registered:true ~keyed:true
            ~math:true ~strict:true ~field_policy:C.Private_ledger.Unique_fields old) in
          require "old claim lacked a native proof" (match raw with C.Preverify_worker.Ready _ -> true | _ -> false);
          denied graph store height preview old "claim predates wallet opening";
          Yojson.Safe.to_file (path "old-output-claim") (T.to_yojson old);
          signed b height (Wallet_opening.claim b (row store 8))
        | 15 ->
          let opening = run (S.get_encrypted_balance store b.address) |> C.Crypto.FheBalance.decode_cipher ~strict:true |> get in
          let tx = Pay.withdraw ~public:true ~fee:5000 ~timestamp:ts ~nonce:2 b ~opening ~balance:600000L 600000L 'f' 'g' 'h' in
          let tx = signed b height tx in
          before_claim dir graph store tx;
          tx
        | _ -> invalid_arg "unknown signed output" in
      require "wallet operation refused" (accepted tx);
      if height = 12 then payment_input dir graph store members parent key tx;
      if height = 13 then moving_wallet graph store a.address opening_head (Opening_ingress.point store 12);
      let worker, wire = prepare graph store members parent height tx in
      let receipts = C.Preverify_commit.receipts_of_strings wire |> get in
      stored_key key graph store members parent height tx receipts;
      if height = 13 then begin
        require "producer local relay cost differs" (T.ou_cost tx = Z.of_int 41);
        require "assigned work charged as money" (tx.ou = Z.of_int 5000);
        require "wallet resource assignment differs" (match receipts with
          | [r] -> r.cost.ou = Z.of_int 8123 && r.cost.proof = 1 | _ -> false);
        slots graph store members parent tx receipts
      end;
      if height = 13 || height = 14 then begin
        let owner = if height = 13 then a else b in
        let paid = signed owner height {tx with amount = Z.one} in
        denied graph store height preview paid "wallet output fields differ";
        let target = signed owner height {tx with to_ = a.address} in
        denied graph store height preview target "wallet output target differs"
      end;
      if height = 14 then begin
        let fields = Yojson.Safe.from_string (Option.get tx.encrypted_data) |> Yojson.Safe.Util.to_assoc in
        let data = Yojson.Safe.to_string (`Assoc (("output_id", `Int 8) :: fields)) in
        let other = signed b height {tx with encrypted_data = Some data} in
        denied graph store height preview other "claim output number is invalid";
        let not_owner = signed a height {tx with from = a.address; to_ = a.address; public_key = Some a.public; nonce = 3} in
        get (C.Tx_signature.check (Network A.chain) not_owner);
        let result = run (C.Preverify_worker.run ~registered:true ~keyed:true ~strict:true ~math:true
          ~field_policy:C.Private_ledger.Unique_fields ~ledger:(C.Ledger.create store) not_owner) in
        require "other wallet collected output" (result = C.Preverify_worker.Skip "invalid_claim_secret" && root store = before)
      end;
      require "output receipt lacks transition" (match receipts with
        | [r] -> Option.is_some (Option.bind r.state (fun s -> s.transition_hash))
        | _ -> false);
      let after = A.applied [tx] (preview tx receipts) in
      let cert = certify wire (fun (p : V.propose) -> A.raw (A.applied [tx] (preview tx receipts)) = p.header.proposed_state_root)
        ts (Some parent) height before after [tx] in
      require "output vote changed parent" (root store = before);
      Opening_chain.save (path (prefix height)) cert [tx];
      Yojson.Safe.to_file (path (prefix height ^ "-receipts")) (`List (List.map (fun r -> `String r) wire));
      require "wallet live root differs" (commit ~worker dir graph store members parent cert tx wire = after);
      if height = 14 then begin
        let again = signed b 15 {tx with nonce = 2} in
        get (C.Tx_signature.check (Network A.chain) again);
        let result = run (C.Preverify_worker.run ~registered:true ~keyed:true ~math:true ~strict:true
          ~field_policy:C.Private_ledger.Unique_fields ~ledger:(C.Ledger.create store) again) in
        require "second claim changed funds" (result = C.Preverify_worker.Skip "already_claimed" && root store = after)
      end;
      cert) first [12; 13; 14; 15]);
    root store) in
  let exe = Unix.realpath Sys.executable_name in
  let name = "OCTRA_STEALTH_MIN_OU=" in
  let env = Unix.environment () |> Array.to_list |> List.filter (fun value -> not (String.starts_with ~prefix:name value)) in
  List.iter (fun local -> require "output budget reader failed" (run (Lwt_process.exec ~env:(Array.of_list ((name ^ local) :: env))
    (exe, [|exe; "--read-output-budget"; dir|])) = Unix.WEXITED 0)) ["41"; "4999"];
  require "output work reader failed" (run (Lwt_process.exec ~env:(Array.of_list ((name ^ "74001") :: env))
    (exe, [|exe; "--read-output-work"; dir|])) = Unix.WEXITED 0);
  require "output replay failed" (run (Lwt_process.exec (exe, [|exe; "--read-output-spend"; dir|])) = Unix.WEXITED 0);
  Output_block.with_store (path "spend-cold") (fun store ->
    require "wallet replay root differs" (root store = final && root opening = origin));
  Printf.printf "event = output_spend old = 7 new = 8 confirmed = 4 burn = 4000 supply = 8996000 root = %s\n%!" final