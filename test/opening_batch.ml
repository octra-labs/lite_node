(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module A = Opening_payment
module C = Octra_consensus.C_types
module B = Octra_consensus.C_engine
module H = Octra_consensus.C_hash
module E = Mirage_crypto_ec.Ed25519
module S = Octra_core.Store_irmin
module L = Octra_core.Ledger
module Tx = Octra_core.Transaction
module W = Octra_core.Preverify_worker
module R = Octra_core.Preverify_receipt
module G = Octra_core.Rule_graph
module Pay = Cipher_payment

let run = Lwt_main.run
let ok = A.ok
let require = A.require

let timed name action =
  let clock = Mtime_clock.counter () in
  let result = action () in
  let ms = Mtime.Span.to_float_ns (Mtime_clock.count clock) /. 1e6 in
  Printf.printf "event = payment_phase phase = %s ms = %.1f\n%!" name ms;
  result

let wallets () = List.init 65 Pay.batch_wallet

let without_parent runtime ledger tx =
  let module H = Octra_core.Head_manifest in
  let module N = Octra_node_runtime in
  let prior = H.get_cached () in
  let result = Fun.protect ~finally:(fun () -> H.cached := prior) (fun () ->
    H.cached := None;
    let validate = N.Node_rest_facade.validate_and_submit_tx ~now:(fun () -> 0.2) runtime ledger in
    run (N.Submit_rpc.submit ~validate (`List [Tx.to_yojson tx]))) in
  match result with
  | Error {code = 110; data = Some (`String "pre_verify_unavailable: wallet key"); _} -> ()
  | _ -> failwith "payment without parent did not return unavailable"

let fund store ledger = List.iter (fun (w : Pay.wallet) ->
  L.add_account_with_pubkey ledger w.address (Z.of_int 10000) w.public |> ok;
  run (S.set_pvac_pubkey store w.address (Bytes.to_string (Pvac_ffi.serialize_pubkey w.pk))))

let refused ~key ~address members (parent : C.parent_commit) next rows preview =
  let chain_id = A.chain and epoch_id = 12L in
  let inputs = List.map fst rows and receipts = W.json_of_receipts (List.map snd rows) in
  let hashes = List.map (fun tx -> A.raw (Tx.hash tx)) inputs in
  let nodes = List.init 4 (fun i -> i, B.create ~chain_id ~my_addr:(address i) ~validator_set:members
    ~start_height:epoch_id ~can_vote:(fun () -> true)) in
  let lead, driver = List.find (fun (_, node) -> B.am_i_leader node) nodes in
  let prior = parent.certificate.header in
  let header = C.{proto_version = Octra_consensus.C_protocol.version_for_epoch epoch_id; chain_id; epoch_id;
    creator_addr = address lead; prev_state_root = prior.proposed_state_root; proposed_state_root = A.raw next;
    tx_list_hash = B.tx_list_hash_for_header hashes; parent_commit_hash = H.parent_commit_hash_opt (Some parent);
    receipt_root = H.receipt_root receipts; txid_hi = Int64.add prior.txid_hi (Int64.of_int (List.length rows)); ts = 0.25} in
  let sign i = E.sign ~key:(key i) in
  B.do_propose ~parent_commit:parent driver header hashes ~sign_fn:(sign lead);
  let proposal = B.drain_outputs driver |> List.find_map (function B.SendPropose p -> Some p | _ -> None) |> Option.get in
  let verify who bytes signature = C.pubkey_of_addr members who |> Option.fold ~none:false ~some:(fun pk ->
    E.verify ~key:(E.pub_of_octets pk |> Result.get_ok) signature ~msg:bytes) in
  require "proposal signer differs" (H.verify_propose ~pubkey_raw:(E.pub_to_octets (E.pub_of_priv (key lead))) proposal);
  List.iter (fun (i, node) -> if i <> lead then begin
    let observed = ref None in
    B.on_propose node proposal ~verify_fn:verify ~sign_fn:(sign i) ~execute_fn:(fun p ->
      require "payment proposal differs" (p.header = header && p.tx_hashes = hashes && p.parent_commit = Some parent);
      let result = preview rows in
      observed := Some (Result.map (fun _ -> ()) result);
      Result.is_ok result);
    let outputs = B.drain_outputs node in
    require "payment capacity refusal differs" (!observed = Some (Error "preverify_commit_gate:lane_budget:pvac:tx_count"));
    require "voted for refused payments" (not (List.exists (function
      | B.SendVote (v, _) -> v.proposal_id = H.proposal_id header
      | B.Finalized _ -> true
      | _ -> false) outputs))
  end) nodes

let charges txs =
  require "batch input charges differ" (List.length txs = 64 && List.for_all (fun (tx : Tx.t) ->
    tx.op_type = Tx.EncryptOp && tx.ou = Z.of_int 5001 && tx.amount = Z.of_int 10) txs);
  320064, 64064

let graph bytes =
  let trust = Octra_node_runtime.Opening_release.read bytes |> ok in
  Option.get trust.rules

let final_charges = function
  | [tx] when tx.Tx.op_type = Tx.EncryptOp && tx.amount = Z.of_int 10 && tx.ou = Z.of_int 5001 -> 5001, 1001
  | _ -> failwith "remaining deposit differs"

let cold ~next dir origin =
  let path = Filename.concat dir in
  let opened = In_channel.with_open_bin (path "batch-opening") In_channel.input_all |> graph in
  let target = path "batch-cold" in
  let store = run (S.open_store (Filename.concat target "irmin_store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    run (Octra_bootstrap.State_sync_verify.verify_keys store target) |> ok;
    let bytes = run (S.get_meta store Octra_core.Reward_profile.key) |> Option.get in
    let profile = Octra_core.Reward_profile.decode ~chain_id:A.chain bytes |> ok in
    let members = profile.context.validators in
    let parent, first = Opening_chain.read (path "cipher-parent") in
    A.verify opened members None 11 origin parent first;
    let root = run (S.state_hash store) in
    require "batch checkpoint differs" (first = [] && A.raw root = parent.certificate.header.proposed_state_root
      && run (S.get_meta store "last_epoch") = Some "11");
    Octra_node_runtime.Startup_store_shell.run_epoch_tags {
      list_epoch_tags = (fun () -> run (S.list_epoch_tags store));
      last_epoch = (fun () -> run (S.get_meta store "last_epoch"));
      tag_epoch = (fun height -> run (S.tag_epoch store height))};
    ignore (Opening_cipher.commit ~charges dir opened store members origin);
    if next then begin
      let parent, _ = Opening_chain.read (path "cipher-block") in
      let cert, txs = Opening_chain.read (path "batch-next") in
      let wire = Yojson.Safe.from_file (path "batch-receipts") |> Yojson.Safe.Util.to_list
        |> List.map Yojson.Safe.Util.to_string in
      run (S.tag_epoch store 12);
      ignore (Opening_cipher.commit_block ~charges:final_charges dir opened store members 13 parent cert txs wire)
    end)

let amounts ~supply ~encrypted wallets included store =
  let prior = Pay.wallet 'B' 'k' in
  let cipher = run (S.get_encrypted_balance store prior.address)
    |> Octra_core.Crypto.FheBalance.decode_cipher ~strict:true |> ok in
  let opening = Pvac_ffi.dec_value prior.pk prior.sk cipher in
  require "opening deposit changed" (opening = 600000L);
  let hidden = List.fold_left (fun total (w : Pay.wallet) ->
    let row = run (S.get_account store w.address) |> Option.get in
    if List.exists (fun (tx : Tx.t) -> tx.from = w.address) included then begin
      let cipher = Octra_core.Crypto.FheBalance.decode_cipher ~strict:true (Option.get row.encrypted_balance) |> ok in
      let amount = Pvac_ffi.dec_value w.pk w.sk cipher in
      require "confirmed balance differs" (row.nonce = 1 && row.balance = Z.of_int 4989 && amount = 10L);
      Int64.add total amount
    end else begin
      require "deferred balance differs" (row.nonce = 0 && row.balance = Z.of_int 10000 && row.encrypted_balance = None);
      total
    end) opening wallets in
  let supply = Z.of_int supply in
  require "batch principal differs" (hidden = encrypted && Z.add (run (S.sum_balances store)) (Z.of_int64 hidden) = supply
    && run (S.get_meta store "total_supply") = Some (Z.to_string supply)
    && run (S.get_meta store "emission_remaining") = Some (Z.to_string (Z.sub Octra_core.Denomination.max_supply supply)))

let check ~key ~address ~inputs wallets dir old profile store members certify =
  let snapshot = Opening_pair.snapshot ~payments:true old ~ready:Opening_pair.ready ~profile ~config:(String.make 64 'c')
    ~validators:members ~exporters:members in
  let path = Filename.concat dir in
  Out_channel.with_open_bin (path "batch-opening") (fun out -> output_string out snapshot);
  let graph = graph snapshot in
  let ledger = L.create store and origin = run (S.state_hash store) in
  let empty view book = A.execute graph store members None 11 0.001 origin view book [] in
  let first = run (Octra_core.State_preview.with_state ~base_store:store ~base_ledger:ledger ~expected_prev_root:origin
    ~epoch_id:11 ~proposal_id:"payment-parent" empty) |> A.applied [] in
  let parent = certify [] (fun (p : C.propose) -> p.header.proposed_state_root = A.raw first) 0.001 None 11 origin first [] in
  A.verify graph members None 11 origin parent [];
  require "payment parent root differs" (A.applied [] (run (empty store ledger)) = first);
  run (S.tag_epoch store 11);
  let read () =
    let accounts = List.map (fun (w : Pay.wallet) ->
      let account = Option.get (run (S.get_account store w.address)) in
      require "payment cache differs" (L.find ledger w.address = account); account) wallets in
    accounts, run (S.state_hash store), run (S.sum_balances store), run (S.get_meta store "total_supply"),
      run (S.get_meta store "emission_remaining") in
  let before = read () in
  let accounts, root, visible, supply, reserve = before in
  require "payment funds differ" (root = first && List.for_all (fun (a : L.account) ->
    a.balance = Z.of_int 10000 && a.nonce = 0 && a.encrypted_balance = None) accounts && visible = Z.of_int 8400000
    && supply = Some "9000000" && reserve = Some (Z.to_string (Z.sub Octra_core.Denomination.max_supply (Z.of_int 9000000))));
  let rows = Yojson.Safe.from_file inputs |> Yojson.Safe.Util.to_list |> List.map (fun value -> Tx.of_yojson value |> ok) in
  require "payment input wallet differs" (List.length rows = 65 && List.for_all2 (fun (tx : Tx.t) (w : Pay.wallet) ->
    tx.from = w.address && tx.to_ = w.address && tx.public_key = Some w.public && tx.nonce = 1
    && tx.op_type = Tx.EncryptOp && tx.amount = Z.of_int 10 && tx.ou = Z.of_int 5001) rows wallets);
  let inputs = Tx.consensus_order rows in
  let module Queue = Octra_core.Tx_staging in
  let module Pool = Opening_ingress in
  let head = Pool.point store 11 in
  let authority current clock = A.authority graph store members (Some parent) 12 current.Octra_core.Head_manifest.state_root clock in
  let runtime, worker = Pool.pool graph ledger 11 (Pool.profile graph store head authority) in
  require "batch pool not empty" (Queue.staging_size () = 0);
  let module Startup = Octra_node_runtime.Startup_runtime_limits in
  let module Cache = Octra_node_runtime.Consensus_bundle_cache in
  let module Private = Octra_node_runtime.Consensus_private_preverify in
  let env = Startup.{int_value = (fun _ d -> d); opt = (fun _ -> None)} in
  let cache = Cache.create ~cap:(Startup.consensus_limits env).bundle_cache_cap in
  let check_many ?prepared epoch ledger state_root txs =
    let policy = Octra_node_runtime.Set_rule.policy graph epoch |> ok in
    let rule get = get graph ~epoch |> Result.map_error G.fault_message |> ok in
    Cache.run_preverify_once ~epoch cache ~purpose:Cache.Build_proposal
    ~state_root ~tx_hashes:(List.map Tx.hash txs) ~txs (fun _ batch ->
    W.run_many ~ledger ~registered:policy.registered ~keyed:(policy.proof_key = G.Active)
      ~math:policy.math ~cipher_mode:(rule G.cipher_migration)
      ~field_policy:(Octra_core.Private_ledger.field_policy_of_mode (rule G.private_payload))
      ?prepared ~strict:(policy.standard_mode = G.Active) batch) in
  let run_many = check_many ~prepared:(Private.observe worker) 12 ledger root in
  let verify tx =
    Octra_core.Tx_signature.check (Octra_core.Tx_signature.at ~chain_id:A.chain ~epoch:12L) tx |> ok;
    Pool.submit runtime ledger (fun () -> 0.2) tx;
    require "staged proof missing" (List.map fst (run (Private.collect worker [tx])) = [Tx.hash tx]);
    let batch = run (run_many [tx]) in
    match batch.ready, batch.skipped with
    | [{tx = kept; receipt = Some r}], [] when kept = tx && r.R.tx_hash = Tx.hash tx -> tx, r
    | _ -> failwith "individual payment proof missing" in
  let staged epoch =
    let current = L.create store in
    Queue.ready_epoch_txs ~capacity:Queue.max_ou ~accept:(fun tx ->
      Octra_core.Tx_envelope.permits_tx ~rules:graph ~chain_id:A.chain ~epoch tx)
      ~confirmed_nonce:(fun who -> Option.map (fun (a : L.account) -> a.nonce) (L.find_opt current who))
    |> Tx.consensus_order in
  without_parent runtime ledger (List.hd inputs);
  require "payment without parent changed state" (Queue.staging_size () = 0 && read () = before);
  let rows = timed "pool and proofs" (fun () -> Pool.with_head head (fun () -> List.map verify inputs)) in
  let offered = staged 12L in
  require "pool omitted independent payments" (offered = inputs && read () = before);
  let prepared action =
    let name = "OCTRA_PVAC_VERIFY_WORKER" in
    let actual = Sys.getenv name and absent = path "no-worker" in
    require "unexpected worker in test directory" (not (Sys.file_exists absent));
    Fun.protect ~finally:(fun () -> Unix.putenv name actual) (fun () -> Unix.putenv name absent; action ()) in
  let preview rows = run (A.proposed ~private_artifacts:(Private.artifacts worker) ~receipts:(List.map snd rows) graph store ledger members
    (Some parent) 12 0.25 root (List.map fst rows)) in
  let regular, last = match List.rev rows with last :: rest -> List.rev rest, last | [] -> failwith "no payments" in
  let bytes = List.fold_left (fun n tx -> n + String.length (Yojson.Safe.to_string (Tx.to_yojson tx))) 0 inputs in
  require "payment sample exceeds another budget" (List.length regular = 64 && bytes <= 16 * 1024 * 1024
    && List.length (List.sort_uniq String.compare (List.map (fun (tx : Tx.t) -> tx.from) inputs)) = 65);
  let module Proposal = Octra_node_runtime.Consensus_proposal in
  let private_slots = Proposal.payment_slots ~rules:graph ~chain_id:A.chain ~epoch:12L None |> ok in
  let limits = Startup.proposal_limits env ~default_max_ou:Queue.max_ou_per_epoch in
  let selected = run (Proposal.build_preverify ?private_slots ~limits
    ~run_many:(Proposal.precheck ~rate:Octra_core.Resource_lanes.Declared ~ordered:true ~run_many) offered) in
  require "producer retained extra payment" (selected.txs = List.map fst regular
    && selected.tx_hashes = List.map (fun (tx, _) -> Tx.hash tx) regular
    && selected.receipts = List.map snd regular && selected.skipped_count = 1 && selected.capped.skipped = 0
    && String.ends_with ~suffix:"lane_budget:pvac:tx_count" selected.skipped_sample);
  ignore (prepared (fun () -> A.applied [fst last] (preview [last])));
  let approved = List.map fst regular and receipts = W.json_of_receipts (List.map snd regular) in
  let cached = Private.artifacts worker approved in
  require "selected payment plans missing" (List.map fst cached = selected.tx_hashes);
  let result = timed "preview" (fun () -> prepared (fun () -> preview regular |> ok)) in
  require "full payment fees differ" (result.artifacts.confirmed_fees = Z.of_int 320064);
  let next = A.applied approved (Ok result) in
  let cert = certify receipts (fun (p : C.propose) -> p.header.receipt_root = H.receipt_root receipts
    && p.header.proposed_state_root = A.raw next) 0.25 (Some parent) 12 root next approved in
  A.verify ~receipts graph members (Some parent) 12 root cert approved;
  refused ~key ~address members parent next rows preview;
  require "payment refusal changed parent" (read () = before);
  Opening_chain.save (path "cipher-parent") parent [];
  Opening_chain.save (path "cipher-block") cert approved;
  Yojson.Safe.to_file (path "cipher-receipts") (`List (List.map (fun r -> `String r) receipts));
  Unix.mkdir (path "batch-cold") 0o700;
  let target = path "batch-cold/irmin_store" in
  let expected_commit = run (S.get_commit_hash store) |> Option.get in
  ignore (run (S.create_compact_store store ~expected_commit ~target) |> ok);
  Opening_cipher.copy_keys wallets store target;
  let applied, _, _ = timed "live" (fun () -> prepared (fun () -> Opening_cipher.commit ~worker ~charges dir graph store members origin)) in
  require "batch live root differs" (applied = next);
  Queue.remove_processed selected.tx_hashes;
  require "deferred payment missing after commit" (Queue.staging_size () = 1 && staged 13L = [fst last]);
  amounts ~supply:8935936 ~encrypted:600640L wallets approved store;
  run (S.tag_epoch store 12);
  let book = L.create store in
  let private_slots = Proposal.payment_slots ~rules:graph ~chain_id:A.chain ~epoch:13L None |> ok in
  let rest = run (Proposal.build_preverify ?private_slots ~limits
    ~run_many:(Proposal.precheck ~rate:Octra_core.Resource_lanes.Declared ~ordered:true ~run_many:(check_many 13 book next)) (staged 13L)) in
  require "next proposal lost the remaining deposit" (rest.txs = [fst last] && rest.tx_hashes = [Tx.hash (fst last)]
    && rest.skipped_count = 0 && List.map (fun r -> r.R.tx_hash) rest.receipts = rest.tx_hashes);
  let offer receipts = run (A.proposed ~receipts graph store book members (Some cert) 13 0.5 next rest.txs) in
  (match offer [snd last] with
   | Error why when String.starts_with ~prefix:"preverify_commit_gate:receipt_state_mismatch:" why -> ()
   | _ -> failwith "next proposal accepted earlier payment receipt");
  let final = A.applied rest.txs (offer rest.receipts) in
  let wire = W.json_of_receipts rest.receipts in
  let signed = certify wire (fun (p : C.propose) -> p.header.receipt_root = H.receipt_root wire
    && p.header.proposed_state_root = A.raw final) 0.5 (Some cert) 13 next final rest.txs in
  (match A.verify graph members (Some cert) 13 next signed rest.txs with
   | exception Failure why when why = "opening payment body differs" -> ()
   | _ -> failwith "next certificate accepted missing receipt");
  require "next preview changed parent" (run (S.state_hash store) = next);
  Opening_chain.save (path "batch-next") signed rest.txs;
  Yojson.Safe.to_file (path "batch-receipts") (`List (List.map (fun r -> `String r) wire));
  let applied, _, _ = Opening_cipher.commit_block ~charges:final_charges dir graph store members 13 cert signed rest.txs wire in
  require "next live root differs" (applied = final);
  Queue.remove_processed rest.tx_hashes;
  require "confirmed payment still pending" (Queue.staging_size () = 0 && staged 14L = []);
  amounts ~supply:8934935 ~encrypted:600650L wallets inputs store;
  let image = Unix.realpath Sys.executable_name in
  let status = timed "cold" (fun () -> run (Lwt_process.exec (image, [|image; "--read-batch-next"; dir; origin|]))) in
  require "batch replay refused" (status = Unix.WEXITED 0);
  let restored = run (S.open_store ~readonly:true target) in
  Fun.protect ~finally:(fun () -> run (S.close restored)) (fun () ->
    require "batch reopened root differs" (run (S.state_hash restored) = final
      && run (S.get_meta restored "last_epoch") = Some "13");
    amounts ~supply:8934935 ~encrypted:600650L wallets inputs restored);
  Printf.printf "case = next_deposit epoch = 13 hash = %s root = %s\n%!" (Tx.hash (fst last)) final;
  Printf.printf "case = payment_capacity receipts = %d confirmed = %d bytes = %d fees = %s parent = %s root = %s\n%!"
    (List.length rows) (List.length approved) bytes (Z.to_string result.artifacts.confirmed_fees) root next