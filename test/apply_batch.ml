(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module A = Opening_payment
module C = Octra_consensus.C_types
module H = Octra_consensus.C_hash
module K = Octra_core
module S = K.Store_irmin
module L = K.Ledger
module T = K.Transaction
module G = K.Rule_graph
module PL = K.Private_ledger
module FB = K.Crypto.FheBalance
module N = Octra_node_runtime
module P = N.Consensus_private_preverify
module KP = N.Consensus_key_switch_preverify
module I = Opening_ingress
module W = K.Preverify_worker

let run = Lwt_main.run
let ok = A.ok
let need = A.require
let digest = Opening_chain.digest

let elapsed action =
  let clock = Mtime_clock.counter () in
  let value = action () in
  value, Mtime.Span.to_float_ns (Mtime_clock.count clock) /. 1e6

let phase case name count action =
  let value, ms = elapsed action in
  Printf.printf "event = apply_phase case = %s phase = %s count = %d ms = %.3f each_ms = %.3f\n%!"
    case name count ms (ms /. float_of_int count);
  value

let clock case name count action =
  let value, ms = elapsed action in
  Printf.printf "event = apply_clock case = %s pass = %s count = %d ms = %.1f each_ms = %.1f\n%!"
    case name count ms (ms /. float_of_int count);
  value

let pinned name make =
  let shown source txs =
    let bytes = Yojson.Safe.to_string (`List (List.map T.to_yojson txs)) in
    Printf.printf "event = apply_inputs name = %s source = %s count = %d sha256 = %s\n%!"
      name source (List.length txs) (digest bytes);
    txs in
  match Sys.getenv_opt "OCTRA_APPLY_INPUTS" with
  | None -> shown "made" (make ())
  | Some dir ->
    let path = Filename.concat dir (name ^ ".json") in
    if Sys.file_exists path then
      shown "read" (Yojson.Safe.from_file path |> Yojson.Safe.Util.to_list |> List.map (fun row -> T.of_yojson row |> ok))
    else begin
      let txs = make () in
      Yojson.Safe.to_file path (`List (List.map T.to_yojson txs));
      shown "written" txs
    end

let rows rejected =
  List.map (fun (row : K.Epoch_exec.tx_reject) ->
    String.concat "|" [T.hash row.tx; row.error_type; row.reason; string_of_bool row.charged]) rejected
  |> String.concat "\n" |> digest

let line case height txs root wire rejected fees =
  Printf.printf "event = apply_block case = %s height = %d txs = %d root = %s receipts = %s rejected = %s fees = %s\n%!"
    case height (List.length txs) root (digest (String.concat "\n" wire)) rejected (Z.to_string fees)

let terms graph height =
  let term = N.Set_rule.policy graph height |> ok in
  let mode read = read graph ~epoch:height |> Result.map_error G.fault_message |> ok in
  term.registered, term.proof_key = G.Active, term.math, term.standard_mode = G.Active, mode PL.fields_at, mode G.cipher_migration

let groups size items =
  let rec split taken = function
    | [] -> List.rev taken
    | items -> split (List.filteri (fun i _ -> i < size) items :: taken) (List.filteri (fun i _ -> i >= size) items) in
  split [] items

let prepare case graph store members parent height txs =
  let ledger = L.create store and count = List.length txs in
  let head = I.point store (height - 1) in
  let resolve current clock = A.authority graph store members (Some parent) height current.K.Head_manifest.state_root clock in
  let runtime, worker = I.pool graph ledger (height - 1) (I.profile graph store head resolve) in
  let registered, keyed, math, strict, field_policy, cipher_mode = terms graph height in
  let keys = KP.create ~registered:(fun () -> registered) ~keyed:(fun () -> keyed) ~field_policy:(fun () -> field_policy)
    ~math:(fun () -> math) ~strict:(fun () -> strict) ~cipher_mode:(fun () -> cipher_mode) ledger in
  let switch (tx : T.t) = tx.op_type = T.KeySwitch in
  let runtime = {runtime with preverify_admit = (fun tx ->
    if switch tx then ignore (KP.admit keys tx) else ignore (P.admit worker tx); Ok ())} in
  need "apply staging not empty" (K.Tx_staging.staging_size () = 0);
  let hashes = List.map T.hash txs in
  clock case "ingress" count (fun () ->
    Fun.protect ~finally:K.Tx_staging.clear (fun () ->
      List.iter (fun group ->
        I.with_head head (fun () -> List.iter (fun tx -> I.submit runtime ledger (fun () -> tx.T.timestamp) tx) group);
        let payments = List.filter (fun tx -> not (switch tx)) group in
        need "apply plan missing" (List.sort String.compare (List.map fst (run (P.collect worker payments)))
          = List.sort String.compare (List.map T.hash payments));
        need "apply key plan missing" (List.length (run (KP.collect keys (List.filter switch group)))
          = List.length (List.filter switch group))) (groups 4 txs)));
  let prepared tx = if switch tx then KP.await keys tx else P.await worker tx in
  let run_many items = W.run_many ~at:(graph, height) ~ledger ~registered ~keyed ~math ~strict ~field_policy ~cipher_mode
    ~prepared items in
  let module Cache = N.Consensus_bundle_cache in
  let module Limits = N.Startup_runtime_limits in
  let cache = Cache.create ~cap:(Limits.consensus_limits {int_value = (fun _ value -> value); opt = (fun _ -> None)}).bundle_cache_cap in
  let checked items = Cache.run_preverify_once ~epoch:height cache ~purpose:Cache.Build_proposal ~state_root:head.state_root
    ~tx_hashes:(List.map T.hash items) ~txs:items (fun _ batch -> run_many batch) in
  let rec author passes ready =
    let bundle = run (N.Consensus_proposal.local_preverify_bundle ~rules:graph ~chain_id:A.chain ~epoch:(Int64.of_int height)
      ~run_many:checked ~tx_hashes:hashes txs) in
    let found = List.length bundle.ready_txs in
    if found < count && found > ready && List.for_all (fun item -> item.W.kind = W.Unavailable) bundle.batch.skipped
    then author (passes + 1) found else passes, bundle in
  let passes, bundle = clock case "author" count (fun () -> author 1 0) in
  Printf.printf "event = apply_author case = %s passes = %d\n%!" case passes;
  need ("apply bundle refused: " ^ bundle.skipped_sample) (bundle.ready_txs = txs && bundle.skipped_count = 0);
  (worker, keys), bundle.receipts_json

let no_worker dir action =
  let name = "OCTRA_PVAC_VERIFY_WORKER" in
  let actual = Sys.getenv name and absent = Filename.concat dir "no-worker" in
  need "unexpected worker in test directory" (not (Sys.file_exists absent));
  Fun.protect ~finally:(fun () -> Unix.putenv name actual) (fun () -> Unix.putenv name absent; action ())

let fees txs = List.fold_left (fun sum (tx : T.t) -> sum + Z.to_int tx.ou) 0 txs
let burn txs = List.fold_left (fun sum (tx : T.t) -> sum + (Z.to_int tx.ou + 4) / 5) 0 txs

let block ?(inspect = ignore) case dir graph store members certify parent height stamp txs =
  let count = List.length txs and root = run (S.state_hash store) in
  let (worker, keys), wire = prepare case graph store members parent height txs in
  let receipts = K.Preverify_commit.receipts_of_strings wire |> ok in
  let preview () = run (A.proposed ~private_artifacts:(P.artifacts worker) ~key_artifacts:(KP.artifacts keys) ~receipts graph store (L.create store) members
    (Some parent) height stamp root txs) |> ok in
  let result = clock case "preview" count (fun () -> no_worker dir preview) in
  need "apply preview refused a payment" (result.artifacts.rejected = [] && List.map fst result.artifacts.confirmed = txs);
  let next = result.post_state_root in
  need "apply preview changed parent" (run (S.state_hash store) = root && next <> root);
  inspect ((worker, keys), wire);
  let cert = certify wire (fun (p : C.propose) -> p.header.receipt_root = H.receipt_root wire
    && p.header.proposed_state_root = A.raw next) stamp (Some parent) height root next txs in
  A.verify ~receipts:wire graph members (Some parent) height root cert txs;
  Opening_chain.save (Filename.concat dir (Printf.sprintf "%s-%d" case height)) cert txs;
  Yojson.Safe.to_file (Filename.concat dir (Printf.sprintf "%s-%d-receipts" case height)) (`List (List.map (fun r -> `String r) wire));
  let charges rows = need "apply body differs" (rows = txs); fees txs, burn txs in
  let applied, total, _ = clock case "apply" count (fun () -> no_worker dir (fun () ->
    Opening_cipher.commit_block ~worker ~keys ~charges dir graph store members height parent cert txs wire)) in
  need "apply live result differs from preview" (applied = next && Z.of_int total = result.artifacts.confirmed_fees);
  run (S.tag_epoch store height);
  line case height txs applied wire (rows result.artifacts.rejected) result.artifacts.confirmed_fees;
  cert

let replay case dir graph store members parent height =
  let path = Filename.concat dir in
  let cert, txs = Opening_chain.read (path (Printf.sprintf "%s-%d" case height)) in
  let wire = Yojson.Safe.from_file (path (Printf.sprintf "%s-%d-receipts" case height)) |> Yojson.Safe.Util.to_list
    |> List.map Yojson.Safe.Util.to_string in
  let charges rows = need "replayed body differs" (rows = txs); fees txs, burn txs in
  let applied, total, _ = clock case "replay" (List.length txs) (fun () ->
    Opening_cipher.commit_block ~charges dir graph store members height parent cert txs wire) in
  run (S.tag_epoch store height);
  line case height txs applied wire (rows []) (Z.of_int total);
  cert

let phases case graph store worker height ~unseen txs =
  let count = List.length txs and ledger = L.create store in
  let registered, keyed, math, strict, field_policy, _ = terms graph height in
  let reader () = Option.get (K.Wallet_material.reader (Some graph) ~epoch:height store) in
  let checked reader address = need "apply key check refused" (run (K.Wallet_material.check reader address) = Ok ()) in
  let each name addresses = phase case name (List.length addresses) (fun () ->
    List.iter (fun address -> checked (reader ()) address) addresses) in
  each "key_check_first" unseen;
  each "key_check_new_reader" unseen;
  let same = reader () in
  List.iter (checked same) unseen;
  phase case "key_check_same_reader" (List.length unseen) (fun () -> List.iter (checked same) unseen);
  phase case "plan_key" count (fun () -> List.iter (fun (tx : T.t) ->
    need "apply plan key missing" (Option.is_some (run (L.pvac_plan_key ~registered ledger tx.from)))) txs);
  let blobs = phase case "key_read" count (fun () -> List.map (fun (tx : T.t) ->
    Option.get (run (L.get_pvac_pubkey ~registered ledger tx.from))) txs) in
  phase case "key_sha256" count (fun () -> List.iter (fun blob -> ignore (K.Pvac_registry.full_key_hash blob)) blobs);
  phase case "key_parse" count (fun () -> List.iter (fun blob -> ignore (FB.load_pubkey_result blob |> ok)) blobs);
  let plans = List.map snd (P.artifacts worker txs) in
  need "apply plans differ" (List.length plans = count);
  let bind tx plan = match run (PL.bind_private_artifact ~registered ~keyed ~math ~field_policy ~strict
    ~result_policy:K.Private_result_policy.Recoverable ledger tx plan) with
    | PL.Private_prepared prepared -> prepared
    | _ -> failwith "apply plan not reused" in
  let prepared = phase case "bind" count (fun () -> List.map2 bind txs plans) in
  phase case "prepared_hash" count (fun () -> List.iter (fun plan -> ignore (PL.hash_prepared plan)) prepared);
  phase case "tx_hash" count (fun () -> List.iter (fun tx -> ignore (T.hash tx)) txs);
  let ciphers = List.map (fun (tx : T.t) ->
    Yojson.Safe.(from_string (Option.get tx.encrypted_data) |> Util.member "cipher" |> Util.to_string)) txs in
  let decoded = phase case "cipher_decode" count (fun () -> List.map (fun raw -> FB.decode_cipher ~cap:true raw |> ok) ciphers) in
  phase case "cipher_encode" count (fun () -> List.iter (fun cipher -> ignore (FB.encode_cipher cipher)) decoded);
  phase case "kat" count (fun () -> List.iter (fun (tx : T.t) -> ignore (PL.kat_state ledger tx.from)) txs);
  phase case "tree_write" count (fun () ->
    let book = L.create store in
    run (S.begin_epoch_batch store);
    Fun.protect ~finally:(fun () -> S.abort_epoch_batch store) (fun () ->
      List.iter2 (fun (tx : T.t) raw ->
        L.debit book tx.from (Z.add tx.amount tx.ou) tx.nonce |> ok;
        L.update_enc_balance book tx.from raw |> ok) txs ciphers;
      run (L.flush_dirty_lwt book);
      need "apply batch root missing" (Option.is_some (run (S.get_batch_tree_hash store)))))

let split txs =
  List.filteri (fun i _ -> i < 8) txs, List.filteri (fun i _ -> i >= 8 && i < 40) txs

let cold dir origin =
  let path = Filename.concat dir in
  let graph = In_channel.with_open_bin (path "apply-opening") In_channel.input_all |> Opening_batch.graph in
  let target = path "apply-cold" in
  let store = run (S.open_store (Filename.concat target "irmin_store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    run (Octra_bootstrap.State_sync_verify.verify_keys store target) |> ok;
    let bytes = run (S.get_meta store K.Reward_profile.key) |> Option.get in
    let members = (K.Reward_profile.decode ~chain_id:A.chain bytes |> ok).context.validators in
    let parent, first = Opening_chain.read (path "apply-parent") in
    A.verify graph members None 11 origin parent first;
    need "apply checkpoint differs" (first = [] && A.raw (run (S.state_hash store)) = parent.certificate.header.proposed_state_root
      && run (S.get_meta store "last_epoch") = Some "11");
    run (S.tag_epoch store 11);
    let small = replay "encrypt8" dir graph store members parent 12 in
    ignore (replay "encrypt32" dir graph store members small 13))

let check wallets dir old profile store members certify =
  let snapshot = Opening_pair.snapshot ~payments:true old ~ready:Opening_pair.ready ~profile ~config:(String.make 64 'c')
    ~validators:members ~exporters:members in
  let path = Filename.concat dir in
  Out_channel.with_open_bin (path "apply-opening") (fun out -> output_string out snapshot);
  let graph = Opening_batch.graph snapshot in
  let ledger = L.create store and origin = run (S.state_hash store) in
  let empty view book = A.execute graph store members None 11 0.001 origin view book [] in
  let first = run (K.State_preview.with_state ~base_store:store ~base_ledger:ledger ~expected_prev_root:origin
    ~epoch_id:11 ~proposal_id:"apply-parent" empty) |> A.applied [] in
  let parent = certify [] (fun (p : C.propose) -> p.header.proposed_state_root = A.raw first) 0.001 None 11 origin first [] in
  A.verify graph members None 11 origin parent [];
  need "apply parent root differs" (A.applied [] (run (empty store ledger)) = first);
  run (S.tag_epoch store 11);
  Opening_chain.save (path "apply-parent") parent [];
  Unix.mkdir (path "apply-cold") 0o700;
  let target = path "apply-cold/irmin_store" in
  ignore (run (S.create_compact_store store ~expected_commit:(run (S.get_commit_hash store) |> Option.get) ~target) |> ok);
  Opening_cipher.copy_keys wallets store target;
  let senders = List.mapi (fun i wallet -> i, wallet) wallets
    |> List.sort (fun (_, (a : Cipher_payment.wallet)) (_, (b : Cipher_payment.wallet)) -> String.compare a.address b.address)
    |> List.filteri (fun i _ -> i < 40) in
  let make () = List.map (fun (i, wallet) -> Cipher_payment.deposit ~fee:5001 ~timestamp:0.001 wallet
    (Cipher_payment.seed (Char.chr (32 + i))) (Cipher_payment.seed (Char.chr (128 + i)))
    |> Cipher_payment.signed_for (Network A.chain) wallet) senders in
  let small, large = split (T.consensus_order (pinned "deposits" make)) in
  need "apply deposits differ" (List.length small = 8 && List.length large = 32 && List.for_all (fun (tx : T.t) ->
    tx.op_type = T.EncryptOp && tx.nonce = 1) (small @ large));
  let sends address = List.exists (fun (tx : T.t) -> tx.from = address) (small @ large) in
  let unseen = List.filter_map (fun (w : Cipher_payment.wallet) -> if sends w.address then None else Some w.address) wallets
    |> List.filteri (fun i _ -> i < 8) in
  need "apply unseen keys differ" (List.length unseen = 8);
  let inspect ((worker, _), _) = phases "encrypt8" graph store worker 12 ~unseen small in
  let cert = block ~inspect "encrypt8" dir graph store members certify parent 12 0.25 small in
  ignore (block "encrypt32" dir graph store members certify cert 13 0.5 large);
  let image = Unix.realpath Sys.executable_name in
  need "apply batch replay refused" (run (Lwt_process.exec (image, [|image; "--read-apply-batch"; dir; origin|])) = Unix.WEXITED 0);
  print_endline "event = apply_batch status = passed"