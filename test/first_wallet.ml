(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_core
module N = Octra_node_runtime
module G = C.Rule_graph
module T = C.Transaction
module S = C.Store_irmin
module L = C.Ledger
module A = Opening_payment
module Pay = Cipher_payment
module V = Octra_consensus.C_types

let run = Lwt_main.run
let require = A.require
let get = A.ok
let root = Output_spend.root

let entry owner =
  let zero = Pvac_ffi.enc_value_seeded owner.Pay.pk owner.sk 0L (Pay.seed 'j') in
  let fields = ["aes_kat", C.Pvac_registry.expected_kat (); "new_pubkey", Pay.b64 (Pvac_ffi.serialize_pubkey owner.pk);
    "owner_cipher", C.Crypto.FheBalance.encode_cipher zero;
    "owner_proof", Pay.amount_proof owner zero 0L (C.Pvac_registry.owner_blinding owner.address)] in
  let body = `Assoc (List.map (fun (name, value) -> name, `String value) fields) in
  C.Tx_signature.sign (Network A.chain) T.{from = owner.address; to_ = owner.address; public_key = Some owner.public;
    amount = Z.zero; nonce = 1; ou = Z.of_int 5000; timestamp = 0.25; signature = ""; op_type = KeySwitch;
    message = Some "wallet_entry"; encrypted_data = Some (Yojson.Safe.to_string body)} owner.signing

let with_head = Opening_ingress.with_head

let offer rules store height address =
  let actor = N.Pvac_status_actor.create {load_pubkey = (fun ~registered ~addr -> S.get_pvac_pubkey ~registered store addr);
    hash_pubkey = S.pvac_hash; inspect_key = C.Pvac_migration.inspect_key} in
  Fun.protect ~finally:(fun () -> run (N.Pvac_status_actor.shutdown actor)) (fun () ->
    run (N.Account_read_rpc.pvac_migration_status ~bft_rules:rules ~registered:true ~keyed:true actor store
      (C.Pvac_migration_check.disabled ~chain_id:A.chain) ~epoch:height ~math:true ~owner_migration_mode:G.Active
      ~cipher_mode:G.Active ~proof_mode:G.Active ~addr:address ~account:(L.find (L.create store) address))
    |> Result.get_ok |> Yojson.Safe.Util.member "wallet_entry")

let prepare graph store members parent epoch tx =
  let ledger = L.create store in
  let head = Opening_ingress.point store (epoch - 1) in
  let resolve current clock = A.authority graph store members (Some parent) epoch current.C.Head_manifest.state_root clock in
  let runtime, _ = Opening_ingress.pool graph ledger (epoch - 1) (Opening_ingress.profile graph store head resolve) in
  let term = get (N.Set_rule.policy graph epoch) in
  let mode read = read graph ~epoch |> Result.map_error G.fault_message |> get in
  let fields = mode C.Private_ledger.fields_at and cipher_mode = mode G.cipher_migration in
  let pool = N.Consensus_key_switch_preverify.create ~registered:(fun () -> term.registered)
    ~keyed:(fun () -> term.proof_key = G.Active) ~field_policy:(fun () -> fields)
    ~math:(fun () -> term.math) ~strict:(fun () -> term.standard_mode = G.Active) ~cipher_mode:(fun () -> cipher_mode) ledger in
  let runtime = {runtime with preverify_admit = (fun item -> ignore (N.Consensus_key_switch_preverify.admit pool item); Ok ())} in
  with_head head (fun () ->
    let offered = offer (Some graph) store epoch tx.T.from in
    require "first key registration missing from account RPC" (offered = `Assoc ["chain_id", `String A.chain; "domain", `String A.chain]);
    require "first key offered outside BFT" (offer None store epoch tx.from = `Null);
    let reads = ref 0 in
    let counted store ~head ~epoch address = incr reads; C.Wallet_entry.pin store ~head ~epoch address in
    let ask () = run (N.Account_read_rpc.entry_offer ~pin:counted (Some graph) store ~epoch tx.T.from) in
    with_head {head with generation = head.generation + 2} (fun () ->
      let first = ask () in
      require "entry offer repeated the wallet read" (first = ask () && first <> Ok None && Result.is_ok first && !reads = 1));
    let pin = run (C.Wallet_entry.pin store ~head:C.Head_manifest.get_cached ~epoch:(Int64.of_int epoch) tx.T.from) |> get in
    require "wallet parent not current" (pin (Int64.of_int epoch));
    with_head {head with generation = head.generation + 1} (fun () ->
      require "wallet retained another generation" (not (pin (Int64.of_int epoch))));
    with_head {head with irmin_commit = Some (String.make 64 '0')} (fun () ->
      require "first key offered on another commit" (offer (Some graph) store epoch tx.from = `Null);
      require "wallet accepted another commit" (match run (C.Wallet_entry.pin store ~head:C.Head_manifest.get_cached
        ~epoch:(Int64.of_int epoch) tx.from) with Error "wallet entry parent unavailable" -> true | _ -> false));
    with_head head (fun () ->
      let called = ref false in
      let changed = {runtime with duty = (fun () ->
        C.Head_manifest.set_cached {head with generation = head.generation + 1};
        runtime.duty ()); preverify_admit = (fun _ -> called := true; Ok ())} in
      let validate = N.Node_rest_facade.validate_and_submit_tx ~now:(fun () -> tx.timestamp) changed ledger in
      let result = run (N.Submit_rpc.submit ~validate (`List [T.to_yojson tx])) in
      require "wallet used expired parent at insertion" (result = Error (C.Rpc.err 110 "service unavailable"
        (Some (`String "wallet entry parent unavailable"))) && not !called && C.Tx_staging.staging_size () = 0));
    with_head head (fun () ->
      let moved = ref false in
      let shifted = {runtime with signing = (fun () ->
        if not !moved then (moved := true; C.Head_manifest.set_cached {head with generation = head.generation + 1});
        runtime.signing ())} in
      Fun.protect ~finally:C.Tx_staging.clear (fun () ->
        let result = run (N.Node_rest_facade.stage_pinned ~bft_mode:true shifted ledger tx) in
        require "wallet acceptance did not refresh the parent"
          (!moved && match result with Ok (hash, _) -> hash = T.hash tx | Error _ -> false);
        let other = {runtime with signing = (fun () -> C.Tx_signature.Network "other-network")} in
        require "staged wallet entry reached the key check"
          (match run (N.Node_rest_facade.stage_pinned ~bft_mode:true other ledger tx) with
            | Error "duplicate nonce (fee rate bump < 10%)" -> true
            | Ok _ | Error _ -> false)));
    Opening_ingress.roles runtime ledger tx);
  let run_many = C.Preverify_worker.run_many ~ledger ~registered:term.registered ~keyed:(term.proof_key = G.Active)
    ~math:term.math ~strict:(term.standard_mode = G.Active) ~field_policy:fields ~cipher_mode
    ~prepared:(N.Consensus_key_switch_preverify.await pool) in
  let bundle = run (N.Consensus_proposal.local_preverify_bundle ~rules:graph ~chain_id:A.chain ~epoch:(Int64.of_int epoch)
    ~run_many:(fun items -> run_many items) ~tx_hashes:[T.hash tx] [tx]) in
  require ("first wallet not ready: " ^ bundle.skipped_sample) (bundle.ready_txs = [tx]);
  bundle.receipts_json

let occupied graph store members parent tx =
  let head = Opening_ingress.point store 12 and ledger = L.create store in
  let state current clock = A.authority graph store members (Some parent) 13 current.C.Head_manifest.state_root clock in
  let runtime, _ = Opening_ingress.pool graph ledger 12 (Opening_ingress.profile graph store head state) in
  let calls = ref 0 and now () = tx.T.timestamp in
  let runtime = {runtime with preverify_admit = (fun _ -> incr calls; Ok ())} in
  let why = "wallet entry already occupied" in
  let unchanged () = !calls = 0 && C.Tx_staging.staging_size () = 0 && root store = head.state_root in
  with_head head (fun () ->
    require "first key offered after registration" (offer (Some graph) store 13 tx.from = `Null);
    Fun.protect ~finally:C.Tx_staging.clear (fun () ->
      let validate = N.Node_rest_facade.validate_and_submit_tx ~now runtime ledger in
      let result = run (N.Submit_rpc.submit ~validate (`List [T.to_yojson tx])) in
      require "occupied wallet reached RPC queue" (result = Error (C.Rpc.malformed_tx why) && unchanged ());
      Opening_ingress.relay ~refused:why runtime ledger now tx;
      require "occupied wallet reached relay queue" (unchanged ())))

let commit dir graph store members parent cert tx wires =
  let addr = tx.T.from in
  let before = Option.get (run (S.get_account store addr)) in
  require "first wallet was not empty" (before.nonce = 0 && before.encrypted_balance = None
    && run (S.read store (S.pvac_hash_path addr)) = None);
  let charges items = require "first wallet fee differs" (items = [tx] && tx.ou = Z.of_int 5000); 5000, 1000 in
  let after, _, _ = Opening_cipher.commit_block ~charges dir graph store members 12 parent cert [tx] wires in
  let balance = Option.get (run (S.get_account store addr)) in
  let tip = if (V.leader_of members ~epoch_id:12L ~round:0).address = addr then 400 else 0 in
  let input = Yojson.Safe.from_string (Option.get tx.encrypted_data) in
  let pub = Yojson.Safe.Util.(input |> member "new_pubkey" |> to_string) |> Base64.decode_exn in
  require "first wallet receipt differs" (balance.nonce = 1 && balance.encrypted_balance = None
    && balance.balance = Z.sub before.balance (Z.of_int (5000 - tip))
    && run (S.get_pvac_hash store addr) = Some (C.Pvac_registry.full_key_hash pub)
    && run (S.get_pvac_pubkey ~registered:true store addr) = Some pub
    && run (S.get_meta store "total_supply") = Some "8999000"
    && run (S.get_meta store "emission_remaining") = Some (Z.to_string (Z.sub C.Denomination.max_supply (Z.of_int 8999000))));
  after

let deposit dir graph store members parent cert tx wires =
  let owner = Pay.wallet 'E' 'q' in
  let state () = Option.get (run (S.get_account store owner.address)) in
  let before = state () and fee = Z.of_int 5000 in
  require "deposit did not follow first key" (before.nonce = 1 && before.encrypted_balance = None
    && tx.T.from = owner.address && tx.op_type = T.EncryptOp && tx.amount = Z.of_int 10 && tx.ou = fee);
  let charges items = require "first deposit body differs" (items = [tx]); 5000, 1000 in
  let after, _, _ = Opening_cipher.commit_block ~charges dir graph store members 13 parent cert [tx] wires in
  let row = state () in
  let cipher = C.Crypto.FheBalance.decode_cipher ~strict:true (Option.get row.encrypted_balance) |> get in
  let tip = if (V.leader_of members ~epoch_id:13L ~round:0).address = owner.address then 400 else 0 in
  require "first deposit accounting differs" (row.nonce = 2 && row.balance = Z.sub before.balance (Z.of_int (5010 - tip))
    && Pvac_ffi.dec_value owner.pk owner.sk cipher = 10L && run (S.get_meta store "total_supply") = Some "8998000"
    && Z.add (run (S.sum_balances store)) (Z.of_int 600010) = Z.of_int 8998000);
  after

let body path name =
  let cert, items = Opening_chain.read (path name) in
  let tx = match items with [tx] -> tx | _ -> failwith "wallet body differs" in
  let wires = Yojson.Safe.from_file (path (name ^ "-receipts")) |> Yojson.Safe.Util.to_list |> List.map Yojson.Safe.Util.to_string in
  cert, tx, wires

let cold dir =
  let path = Filename.concat dir and graph, members = Output_spend.rules ~entry:true dir in
  Output_block.with_store (path "entry-cold") (fun store ->
    let parent, empty = Opening_chain.read (path "entry-opening") in
    let prior = root store in
    A.verify graph members None 11 prior parent empty;
    let first = A.applied [] (run (A.execute graph store members None 11 parent.certificate.header.ts prior store (L.create store) empty)) in
    require "wallet opening differs" (empty = [] && A.raw first = parent.certificate.header.proposed_state_root);
    run (S.tag_epoch store 11);
    let cert, tx, wires = body path "entry-block" in
    let key_path = Yojson.Safe.from_string (Option.get tx.encrypted_data) |> Yojson.Safe.Util.member "new_pubkey"
      |> Yojson.Safe.Util.to_string |> Base64.decode_exn |> S.pvac_hash |> S.pvac_blob_path store in
    require "cold wallet already had the new key" (not (Sys.file_exists key_path));
    ignore (commit dir graph store members parent cert tx wires);
    run (S.tag_epoch store 12);
    let next, paid, wires = body path "entry-deposit" in
    ignore (deposit dir graph store members cert next paid wires))

let due tx = Result.get_ok (C.Fee_state.due None tx)
let least tx = Result.get_ok (C.Fee_state.threshold None tx)

let check_compact_parent store head address =
  let height = Int64.of_int head.C.Head_manifest.epoch_id in
  let next = Int64.succ height in
  require "compact control retained the epoch branch" (match run (S.capture_read_snapshot_at store
    ~epoch_id:height ~state_root:head.state_root) with Error "store snapshot branch missing" -> true | _ -> false);
  let pin h = run (C.Wallet_entry.pin store ~head:(fun () -> Some h) ~epoch:next address) in
  let unavailable result = match result with Error "wallet entry parent unavailable" -> true | _ -> false in
  require "compact wallet accepted another parent" (unavailable (pin {head with irmin_commit = None}) &&
    unavailable (pin {head with irmin_commit = Some (String.make 64 'f')}) &&
    unavailable (pin {head with state_root = String.make 64 'e'}));
  pin head

let controls dir graph store owner tx expected =
  let ledger = L.create store and address = owner.Pay.address in
  let apply book item = run (C.Wallet_entry.apply ~rules:graph ~epoch:12 ~ledger:book ~expected ~least:(least item) ~due:(due item) item) in
  let reason why = Error ("wallet_entry_refused", why) in
  let before = root store in
  let head = Opening_ingress.point store 11 in
  Opening_ingress.other dir store "plain-import" (fun compact ->
    let stable = get (check_compact_parent compact head address) in
    require "compact wallet did not pin current height" (stable 12L && not (stable 13L)));
  let deny ?(after_import = false) label change =
    Opening_ingress.other dir store label (fun view ->
      let book = L.create view in
      change view book;
      run (L.flush_dirty_lwt book);
      let row = L.find book address and existing = root view in
      let key () = run (S.read view (S.pvac_hash_path address)) in
      let original = key () in
      let head = Opening_ingress.point view 11 in
      require ("wallet parent accepted occupied record: " ^ label) (match run (C.Wallet_entry.pin view ~head:(fun () -> Some head)
        ~epoch:12L address) with Error "wallet entry already occupied" -> true | _ -> false);
      require ("wallet state not refused: " ^ label) (apply book tx = reason "wallet entry already occupied"
        && key () = original && L.find book address = row && root view = existing);
      if after_import then Opening_ingress.other dir view "occupied-import" (fun compact ->
        let ledger = L.create compact in
        require "imported occupied wallet reached registration" (match check_compact_parent compact head address with
          | Error "wallet entry already occupied" -> true | _ -> false);
        require "signed registration changed imported wallet" (apply ledger tx = reason "wallet entry already occupied"
          && L.find ledger address = row && run (S.get_pvac_hash compact address) = None && root compact = existing)));
    require "wallet control changed parent" (root store = before) in
  deny "removed" (fun view _ -> run (S.delete_pvac_pubkey view address));
  deny "missing blob" (fun view _ -> run (S.write view (S.pvac_hash_path address) (String.make 64 'a')));
  deny ~after_import:true "encrypted" (fun _ book ->
    let cipher = Pvac_ffi.enc_value_seeded owner.pk owner.sk 7L (Pay.seed 'g') in
    get (L.update_enc_balance book address (C.Crypto.FheBalance.encode_cipher cipher)));
  deny "allowance" (fun _ book -> L.update_decrypt_allowance book address Z.one);
  let row = L.find ledger address in
  let rejected why input = require ("wallet entry refusal differs: " ^ why)
    (apply ledger input = reason why && L.find ledger address = row && root store = before) in
  rejected "transaction network signature is invalid" (T.sign_with_privkey tx (Base64.encode_exn (String.make 32 'D')));
  let resign item = C.Tx_signature.sign (Network A.chain) item owner.signing in
  rejected "wallet entry not assigned or invalid" (resign {tx with amount = Z.one});
  let module Sign = Mirage_crypto_ec.Ed25519 in
  let secret = Sign.priv_of_octets (String.make 32 'D') |> Result.get_ok in
  let peer = Sign.pub_of_priv secret |> Sign.pub_to_octets |> Base64.encode_exn |> C.Crypto.Address.address_from_pubkey in
  let other = entry {owner with address = peer} in
  let wrong = resign {tx with encrypted_data = other.encrypted_data} in
  get (C.Tx_signature.check (Network A.chain) wrong);
  require "wallet accepted proof for another owner" (match apply ledger wrong with
    | Error ("key_switch_rejected", why) -> String.starts_with ~prefix:"key ownership proof failed" why
      && L.find ledger address = row && root store = before
    | _ -> false);
  let fields = Yojson.Safe.from_string (Option.get tx.encrypted_data) |> Yojson.Safe.Util.to_assoc in
  let data = Yojson.Safe.to_string (`Assoc (("new_cipher", `String "0") :: fields)) in
  rejected "wallet entry fields differ" (resign {tx with encrypted_data = Some data});
  require "wallet accepted another receipt" (run (C.Wallet_entry.apply ~rules:graph ~epoch:12 ~ledger
    ~expected:(String.make 64 '0') ~least:(least tx) ~due:(due tx) tx) = reason "verified wallet entry differs" && L.find ledger address = row && root store = before)

let other_terms (key, secret) graph store members parent owner =
  let read path = In_channel.with_open_bin path In_channel.input_all |> Bytes.of_string in
  let raw = read key in
  let pk = Pvac_ffi.deserialize_pubkey raw and sk = Pvac_ffi.deserialize_seckey (read secret) in
  require "expected distinct wallet terms" (Pvac_ffi.balance_key owner.Pay.pk && not (Pvac_ffi.balance_key pk));
  let tx = entry {owner with pk; sk} and ledger = L.create store in
  let address = tx.from and before = root store and head = Opening_ingress.point store 11 in
  let account = L.find ledger address and hash = C.Pvac_registry.full_key_hash (Bytes.to_string raw) in
  let parent_state current clock = A.authority graph store members (Some parent) 12 current.C.Head_manifest.state_root clock in
  let runtime, _ = Opening_ingress.pool graph ledger 11 (Opening_ingress.profile graph store head parent_state) in
  let queued = ref 0 and now () = tx.timestamp in
  let runtime = {runtime with preverify_admit = (fun _ -> incr queued; Ok ())} in
  let unchanged () = !queued = 0 && C.Tx_staging.staging_size () = 0 && root store = before
    && L.find ledger address = account && run (S.read store (S.pvac_hash_path address)) = None
    && not (Sys.file_exists (S.pvac_blob_path store hash)) && not (Sys.file_exists (S.kat_path store address)) in
  let why = "wallet public key profile differs" in
  require "other wallet signature differs" (C.Tx_signature.verify (Network A.chain) tx owner.public);
  with_head head (fun () -> Fun.protect ~finally:C.Tx_staging.clear (fun () ->
    let validate = N.Node_rest_facade.validate_and_submit_tx ~now runtime ledger in
    let result = run (N.Submit_rpc.submit ~validate (`List [T.to_yojson tx])) in
    require "other wallet profile reached RPC queue" (result = Error (C.Rpc.malformed_tx why) && unchanged ());
    Opening_ingress.relay ~refused:why runtime ledger now tx;
    require "other wallet profile reached relay queue" (unchanged ())));
  let result = run (C.Wallet_entry.apply ~rules:graph ~epoch:12 ~ledger ~expected:(String.make 64 '0') ~least:(least tx) ~due:(due tx) tx) in
  require "other wallet profile passed execution check" (result = Error ("wallet_entry_refused", why) && unchanged ())

let check keys dir opening certify =
  let path = Filename.concat dir and graph, members = Output_spend.rules ~entry:true dir in
  let closed, _ = Output_spend.rules dir and owner = Pay.wallet 'E' 'q' in
  require "first wallet belongs to validator set"
    (not (List.exists (fun (v : V.validator_info) -> v.address = owner.address) members.validators));
  let tx = entry owner and prior = root opening in
  let status rules epoch = run (N.Account_read_rpc.pvac_status ~rules ~chain_id:A.chain ~epoch opening ~params:(`List [`String owner.address]))
    |> Result.get_ok |> Yojson.Safe.Util.member "payment_rules" |> Yojson.Safe.Util.member "wallet_entry" in
  require "wallet entry status differs" (status graph 10 = `Bool false && status graph 11 = `Bool true && status closed 11 = `Bool false);
  let permits rules height item = C.Tx_envelope.permits_tx ~rules ~chain_id:A.chain ~epoch:height item in
  require "wallet permission widened" (permits graph 11L tx && not (permits graph 10L tx) && not (permits closed 12L tx)
    && not (permits graph 12L {tx with message = None}) && G.table_hash closed <> G.table_hash graph);
  let expected_commit = Option.get (run (S.get_commit_hash opening)) in
  List.iter (fun name -> ignore (get (run (S.create_compact_store opening ~expected_commit ~target:(path name))));
    Opening_cipher.copy opening (path name)) ["entry-live"; "entry-cold"];
  Output_block.with_store (path "entry-live") (fun store ->
    let ledger = L.create store in
    let parent = Opening_pending.first_block graph store ledger members prior certify in
    Opening_chain.save (path "entry-opening") parent [];
    let before = root store in
    let hash = C.Pvac_registry.full_key_hash (Bytes.to_string (Pvac_ffi.serialize_pubkey owner.pk)) in
    let not_installed () = not (Sys.file_exists (S.pvac_blob_path store hash))
      && not (Sys.file_exists (S.kat_path store owner.address)) in
    require "wallet files existed before registration" (not_installed ());
    other_terms keys graph store members parent owner;
    let wires = prepare graph store members parent 12 tx in
    let receipts = C.Preverify_commit.receipts_of_strings wires |> get in
    let expected = match receipts with
      | [r] -> Option.get (Option.bind r.state (fun s -> s.transition_hash))
      | _ -> failwith "first wallet receipt missing" in
    controls dir graph store owner tx expected;
    let preview () = A.applied [tx] (run (A.proposed ~receipts graph store (L.create store) members
      (Some parent) 12 tx.timestamp before [tx])) in
    let after = preview () in
    let cert = certify wires (fun (p : V.propose) -> A.raw (preview ()) = p.header.proposed_state_root)
      tx.timestamp (Some parent) 12 before after [tx] in
    require "wallet preview changed parent" (before = root store);
    require "wallet preview wrote key files" (not_installed ());
    Opening_chain.save (path "entry-block") cert [tx];
    let save name wires = Yojson.Safe.to_file (path (name ^ "-receipts")) (`List (List.map (fun wire -> `String wire) wires)) in
    save "entry-block" wires;
    require "wallet live root differs" (commit dir graph store members parent cert tx wires = after);
    let other, _ = Opening_cipher.owners () in
    let next = entry {owner with pk = other.pk; sk = other.sk} in
    let next = C.Tx_signature.sign (Network A.chain) {next with nonce = 2; timestamp = 0.5} owner.signing in
    require "first wallet replaced another key" (run (C.Wallet_entry.apply ~rules:graph ~epoch:12 ~ledger:(L.create store)
      ~expected ~least:(least next) ~due:(due next) next) = Error ("wallet_entry_refused", "wallet entry already occupied") && root store = after);
    run (S.tag_epoch store 12);
    occupied graph store members cert next;
    let fields = C.Private_ledger.fields_at graph ~epoch:13 |> Result.map_error G.fault_message |> get in
    let batch = run (C.Preverify_worker.run_many ~ledger:(L.create store) ~registered:true ~keyed:true ~math:true
      ~strict:true ~field_policy:fields ~cipher_mode:G.Active [next]) in
    let repeat = C.Preverify_worker.receipts_for_hashes batch.ready [T.hash next] in
    require "repeat key proof missing" (List.length repeat = 1 && batch.skipped = []);
    let result = run (A.proposed ~receipts:repeat graph store (L.create store) members
      (Some cert) 13 next.timestamp after [next]) |> get in
    require "repeat registration charged the wallet" (result.artifacts.confirmed = [] && result.artifacts.confirmed_fees = Z.zero
      && root store = after && match result.artifacts.rejected with
      | [row] -> row.tx = next && not row.charged && row.error_type = "wallet_entry_refused" && row.reason = "wallet entry already occupied"
      | _ -> false);
    let paid = Pay.deposit ~fee:5000 ~timestamp:0.5 owner (Pay.seed 'p') (Pay.seed 't') in
    let paid = C.Tx_signature.sign (Network A.chain) {paid with nonce = 2} owner.signing in
    let _, wires = Output_spend.prepare graph store members cert 13 paid in
    let receipts = get (C.Preverify_commit.receipts_of_strings wires) in
    let preview () = A.applied [paid] (run (A.proposed ~receipts graph store (L.create store) members
      (Some cert) 13 paid.timestamp after [paid])) in
    let last = preview () in
    let next = certify wires (fun (p : V.propose) -> A.raw (preview ()) = p.header.proposed_state_root)
      paid.timestamp (Some cert) 13 after last [paid] in
    Opening_chain.save (path "entry-deposit") next [paid];
    save "entry-deposit" wires;
    require "first deposit root differs" (deposit dir graph store members cert next paid wires = last));
  let exe = Unix.realpath Sys.executable_name in
  require "first wallet cold replay failed" (run (Lwt_process.exec (exe, [|exe; "--read-first-wallet"; dir|])) = Unix.WEXITED 0
    && root opening = prior);
  Printf.printf "event = first_wallet confirmed = 2 fees = 10000 burned = 2000 encrypted_delta = 10 status = passed\n%!"