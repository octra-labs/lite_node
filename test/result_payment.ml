(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_core
module N = Octra_node_runtime
module V = Octra_vm
module A = Opening_payment
module S = C.Store_irmin
module L = C.Ledger
module T = C.Transaction
module O = C.Tx_outcome

let run = Lwt_main.run
let ok = A.ok
let need = A.require
let chain = A.chain
let reason = "execution reverted [order closed]"
let initial = Z.of_int 9000000

type calls = {accepted_args : string; refused_args : string; refusal : string; fee : int}
let orders = {accepted_args = "[true]"; refused_args = "[false]"; refusal = reason; fee = 1000}

let parent_root ledger_state_root = C.Epoch_index_commitment.folded_state_root ~ledger_state_root
  ~epoch_index_root:C.Epoch_index_commitment.genesis_root

let block_root confirmed ledger_state_root =
  let _, epoch_index_root = C.Epoch_index_commitment.next_root_from_hashes ~prev:C.Epoch_index_commitment.genesis_root
    ~epoch_id:8 ~start_txid:1L (List.map T.hash confirmed) in
  C.Epoch_index_commitment.folded_state_root ~ledger_state_root ~epoch_index_root

let call_rows = ["program_source"; "tx_envelope"; "circle"; "wasm_compute"; "vm_bytes"; "scalar_work"; "proof_exec"]

let opening ?terms ?(indexed = false) members store root enabled =
  let index = if indexed then Some C.Epoch_index_commitment.genesis_root else None in
  let head = C.Head_manifest.{schema_version = 3; generation = 7; epoch_id = 7; state_root = parent_root root;
    ledger_state_root = Some root; irmin_commit = run (S.get_commit_hash store); txid_hi = 0L;
    txlog_seg = None; txlog_off = None; epochlog_off = None; commit_id = "order opening"; ts = 7.;
    quorum_cert_hash = None; epoch_index_hash = index; epoch_index_root = index} in
  let payments = Option.is_some terms in
  let profile = C.Reward_profile.encode (Option.value terms ~default:(Snapshot_votes.terms members)) in
  fun extra tags ->
    let wire parent = Opening_pair.table ~timed:payments ~extra:(if enabled then "program_result" :: extra else extra) parent
      ^ Octra_net.Oce1.(encode (fun buf -> List.iter (put_string buf) tags)) in
    Opening_pair.snapshot ~payments ~wire head ~ready:Opening_pair.ready ~profile ~config:Opening_pair.ready
      ~validators:members ~exporters:members

let rules raw = Option.get (N.Opening_release.read raw |> ok).rules

let order_source = "program Orders { state { n: int } constructor() { self.n = 7 } public fn place(opened: bool) { self.n += 1 require(opened, \"order closed\") } }"

let seed ?(body = order_source) ?(keys = []) ?(nonce = fun _ -> 1) store key owner =
  let package = V.Program_package.compile_sources_at ~compiler:V.Program_package.Preview ~point_ops:true
    ~metered:false ~loops:false ~main:"main.aml" ~sources:[V.Program_package.{path = "main.aml"; body}]
    |> Result.map_error V.Program_package.error_message |> ok in
  let admitted = V.Program_package.admit_base64 ~compiler:V.Program_package.Preview ~point_ops:true
    (Base64.encode_exn package.package) |> Result.map_error V.Program_package.error_message |> ok in
  let ledger = L.create store and journal = V.Program_journal.create () in
  let public = Mirage_crypto_ec.Ed25519.(pub_to_octets (pub_of_priv key)) |> Base64.encode_exn in
  L.add_account_with_pubkey ledger owner initial public |> ok;
  let birth = nonce package.envelope in
  let target, receipt = V.Program.deploy ~journal ~admitted:admitted.program store owner "CUSTOM" [||] package.envelope birth in
  need "order setup refused" receipt.success;
  let raw = (V.Program_envelope.decode package.envelope |> Result.map_error V.Program_envelope.error_message |> ok).code in
  let prior, receipt = V.Program.deploy ~journal store owner "CUSTOM" [||] raw (birth + 1) in
  need "old order setup refused" (receipt.success && target <> prior);
  run (S.begin_epoch_batch store);
  List.iter (fun (address, bytes) -> run (S.set_pvac_pubkey store address bytes)) keys;
  V.Program_store.stage store journal;
  run (L.flush_dirty_lwt ledger);
  List.iter (fun (name, value) -> run (S.set_meta store name value))
    ["total_supply", Z.to_string initial; "emission_remaining", Z.to_string (Z.sub C.Denomination.max_supply initial);
     "last_epoch", "7"; "current_epoch", "8"];
  run (S.commit_epoch_batch store "order opening");
  let tx = T.{from = owner; to_ = target; amount = Z.zero; nonce = 1; ou = Z.of_int 1000; timestamp = 8.;
    signature = ""; public_key = Some public; op_type = ProgramExec; message = Some "[false]"; encrypted_data = Some "place"} in
  C.Tx_signature.sign (Network chain) tx (Mirage_crypto_ec.Ed25519.priv_to_octets key |> Base64.encode_exn), prior

let opened dir work =
  let store = run (S.open_store dir) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () -> work store)

let from_cache graph parent (cert : Octra_consensus.C_types.parent_commit) confirmed receipts =
  let module B = Octra_consensus.C_types in
  let module Cache = N.Consensus_bundle_cache in
  let module Source = N.Consensus_epoch_apply_source in
  let c = cert.certificate in
  let final = B.{chain_id = c.chain_id; epoch_id = c.epoch_id; commit_round = c.commit_round; header = c.header;
    proposal_id = c.proposal_id; precommits = c.precommits; parent_commit = Some parent} in
  let cache = Cache.node_runtime ~rules:graph (Cache.create ~cap:2) in
  let select () = Source.choose {rules = graph; find_finalized = (fun h -> if h = 8 then Some final else None);
    cached_bundle = cache.cached_bundle; receipt_root_matches = cache.receipt_root_matches;
    header_has_empty_bundle = cache.header_has_empty_bundle; staging_txs = (fun () -> failwith "unexpected staging lookup")}
    {epoch_id = 8; override_ordered_txs = None; override_receipts_json = None; consensus_mode = true} in
  let store receipts_json = cache.store_bundle ~proposal_id:c.proposal_id ~tx_hashes:(List.map T.hash confirmed)
    ~txs:confirmed ~receipts_json in
  need "missing order bundle accepted" (Result.is_error (select ()));
  store [];
  need "incomplete order bundle accepted" (cache.cached_bundle c.header = None && Result.is_error (select ()));
  store receipts;
  need "complete order bundle missing from cache" (Option.is_some (cache.cached_bundle c.header));
  select () |> Result.map_error (fun why -> String.concat " " (Source.fatal_lines ~epoch_id:8 why)) |> ok

let apply ?(calls = orders) ?(supply = initial) members dir location enabled mixed =
  let path = Filename.concat dir in
  let parent, _ = Opening_chain.read (path "parent") and cert, confirmed = Opening_chain.read (path "block") in
  let wire = Yojson.Safe.from_file (path "receipt") |> Yojson.Safe.Util.to_string in
  let receipts = [wire] in
  let stored = opened (path location) (fun store ->
    let root = run (S.state_hash store) and ledger = L.create store in
    let anchor = parent_root root in
    let graph = rules (In_channel.with_open_bin (path "opening") In_channel.input_all) in
    A.verify graph members None 7 anchor parent [];
    A.verify ~receipts graph members (Some parent) 8 anchor cert confirmed;
    need "order parent differs" (parent.certificate.header.proposed_state_root = A.raw anchor);
    let selected = from_cache graph parent cert confirmed receipts in
    need "order bundle contents differ" (selected.txs = confirmed && selected.receipts_json = receipts);
    let row = match selected.rejections with [r] -> r | _ -> failwith "order receipt missing" in
    let tx = row.tx in
    C.Tx_signature.check (Network chain) tx |> ok;
    let before = Bool.to_int mixed in
    need "order receipt differs" (row.charged = enabled && row.reason = calls.refusal && row.error_type = "program_exec_failed"
      && row.position = before && tx.nonce = before + 1 && tx.ou = Z.of_int calls.fee && tx.message = Some calls.refused_args);
    need "order confirmations differ" (match confirmed with
      | [good] -> mixed && C.Tx_signature.check (Network chain) good = Ok () && good.from = tx.from && good.to_ = tx.to_
        && good.nonce = 1 && good.ou = Z.of_int calls.fee && good.message = Some calls.accepted_args
      | [] -> not mixed | _ -> false);
    let inputs = O.merge ~confirmed ~rejections:[row] |> ok in
    let index_root = C.Epoch_index_commitment.genesis_root in
    let repeated = run (A.proposed ~index_root ~parent_root:anchor graph store ledger members (Some parent) 8 8. root inputs) |> ok in
    N.Consensus_proposal.verify_preview_partition ~inputs ~confirmed ~rejections:[row] (Ok repeated) |> ok;
    let txs = O.executed ~confirmed selected.rejections in
    let backend, env = A.context ~index_root graph store members (Some parent) 8 8. anchor store ledger in
    let env = {env with ready_state_root_at = Some (fun _ -> Lwt.return_none)} in
    let reward = N.Consensus_reward_attribution.resolve_for_epoch ~rules:graph ~chain_id:chain ~epoch_id:8L
      ~proposer_addr:env.proposer_addr ~validator_pubkeys:env.validator_pubkeys (Some parent) |> ok in
    let nonce = before + Bool.to_int enabled in
    let cost = Z.mul (Z.of_int calls.fee) (Z.of_int nonce) in
    let journal () = C.Store_chaindata.open_chaindata ~rules:graph (path (location ^ "-journal")) in
    let data = journal () in
    Fun.protect ~finally:(fun () -> C.Store_chaindata.close data) (fun () ->
      let refused = if enabled then [tx, calls.refusal] else [] in
      let accepted, fees, _ = run (Reward_journal.apply_body ~refused ~rules:graph ~store ~ledger ~data ~reward
        ~parent:(Some parent) ~closing_source:(Option.get backend.closing_source) ~gate:(C.Preverify_commit.create [])
        ~max_fhe:0 ~ledger_root:root ~parent_root:anchor ~env ~set:members txs) in
      need "order fee differs" (accepted = confirmed && fees = cost);
      run (L.flush_dirty_lwt ledger);
      run (S.commit_epoch_batch store "order result");
      L.commit_journal ledger |> ok;
      C.Store_chaindata.commit_batch data);
    let owner = L.find ledger tx.from in
    need "order debit differs" (owner.balance = Z.sub initial cost && owner.nonce = nonce);
    need "order balance sum differs" (run (S.sum_balances store) = supply);
    need "order storage differs" (List.assoc "n" (run (S.load_program_storage store tx.to_)
      |> S.sorted_storage_pairs) = if mixed then "8" else "7");
    need "order supply differs" (run (S.get_meta store "total_supply") = Some (Z.to_string supply)
      && run (S.get_meta store "emission_remaining") = Some (Z.to_string (Z.sub C.Denomination.max_supply supply)));
    let result = run (S.state_hash store) in
    need "applied order root differs" (A.raw (block_root confirmed result) = cert.certificate.header.proposed_state_root);
    result) in
  opened (path location) (fun store -> need "reopened order root differs" (run (S.state_hash store) = stored));
  stored

let check_saved dir =
  let path = Filename.concat dir in
  let graph = rules (In_channel.with_open_bin (path "opening") In_channel.input_all) in
  let _, confirmed = Opening_chain.read (path "block") in
  let read name =
    let data = C.Store_chaindata.open_chaindata ~rules:graph (path name) in
    Fun.protect ~finally:(fun () -> C.Store_chaindata.close data) (fun () ->
      List.map (fun good ->
        let raw = C.Store_chaindata.get_program_receipt_raw data ~tx_hash:(T.hash good)
          |> Option.to_result ~none:"accepted order receipt missing" |> ok in
        let field = Fun.flip Yojson.Safe.Util.member (Yojson.Safe.from_string raw) in
        need "stored order receipt differs" (field "program" = `String good.to_ && field "method" = `String "place"
          && field "success" = `Bool true && field "ts" = `Float 8. && field "epoch" = `Int 8
          && field "error" = `Null && Yojson.Safe.Util.to_int (field "effort") > 0);
        raw) confirmed) in
  need "replayed order receipt bytes differ" (read "live-journal" = read "cold-journal")

let cold members dir enabled mixed = ignore (apply members dir "cold" enabled mixed)

let circle_reply graph store ledger env key enabled (order : T.t) =
  let tx = C.Tx_signature.sign (Network chain) {order with op_type = CircleCall; signature = ""; message = Some "[]"}
    (Mirage_crypto_ec.Ed25519.priv_to_octets key |> Base64.encode_exn) in
  C.Tx_signature.check (Network chain) tx |> ok;
  let root = run (S.state_hash store) in
  let runtime = N.Consensus_circle_preverify.{store; ledger; rules = graph; program_trust = V.Program_trust.empty;
    env = (fun ~pre_state_root -> {env with C.Epoch_exec.prev_state_root = pre_state_root})} in
  let state = run (N.Consensus_circle_preverify.run runtime ~pre_state_hash:(C.Preverify_worker.state_hash root)
    ~pre_state_root:root tx) |> Result.map_error (function `Invalid why | `Unavailable why -> why) |> ok in
  need "circle refusal ignored rule table" (state.circle_id = if enabled then tx.to_ else "");
  need "circle check modified ledger" (run (S.state_hash store) = root)

let call_routes graph off tx =
  let block ?rules epoch = Result.is_ok (C.Tx_envelope.check_epoch ?rules ~chain_id:chain ~epoch [tx])
    && Result.is_ok (C.Tx_envelope.check_outcome ?rules ~chain_id:chain ~epoch ~receipts:[] [tx]) in
  let ingress graph epoch bft_mode = Result.is_ok (N.Tx_view.bft_op_check ~at:(graph, epoch) ~bft_mode tx) in
  let proposal graph epoch = N.Consensus_proposal.first_disabled_bft_tx ~rules:graph ~chain_id:chain ~epoch [tx] = None in
  need "historical call no longer replays" (block 7L && block ~rules:graph 7L && block ~rules:off 7L);
  need "historical call route changed" (ingress graph 7L false && not (ingress graph 7L true) && not (proposal graph 7L));
  need "missing table granted call" (not (C.Tx_envelope.permits_tx ~chain_id:chain ~epoch:8L tx));
  List.iter (fun epoch ->
    need "assigned call routes differ" (block ~rules:graph epoch && ingress graph epoch true && proposal graph epoch);
    need "unassigned call passed" (not (ingress off epoch true || proposal off epoch)
      && Result.is_error (C.Tx_envelope.check_epoch ~rules:off ~chain_id:chain ~epoch [tx])
      && Result.is_error (C.Tx_envelope.check_outcome ~rules:off ~chain_id:chain ~epoch ~receipts:[] [tx]));
    need "call accepted outside consensus" (not (ingress graph epoch false || ingress off epoch false))) [8L; 9L]

let later_image graph store (tx : T.t) legacy secret =
  let bytes = run (S.load_bytecode store legacy) |> Option.get |> Base64.decode_exn in
  let execute table =
    let journal = V.Program_journal.create () in
    let target, created = V.Program.deploy ~journal store tx.from "CUSTOM" [||] bytes 37 in
    need "later order was not created" (created.success && target <> legacy && target <> tx.to_);
    let current = C.Tx_signature.sign (Network chain) {tx with to_ = target; signature = ""} secret in
    C.Tx_signature.check (Network chain) current |> ok;
    if tx.op_type = T.LegacyCall then begin
      need "later address passed call check" (Result.is_error (N.Tx_view.bft_op_check ~at:(graph, 8L) ~bft_mode:true current));
      need "later address passed call selection" (N.Consensus_proposal.first_disabled_bft_tx ~rules:graph ~chain_id:chain
        ~epoch:8L [current] <> None);
      need "later address passed call envelope" (C.Tx_envelope.check_epoch ~rules:graph ~chain_id:chain ~epoch:8L [current]
        = Error "call target absent from opening");
      let row = O.{position = 0; tx = current; reason; error_type = "program_exec_failed"; charged = true} in
      need "later address received a charge" (C.Tx_envelope.check_charged ~at:(graph, 8) ~program:Active Prior [row]
        = Error "charged outcome not active")
    end;
    run (N.Program_spawn.call ~table ~trust:V.Program_trust.empty ~journal store current
      ~method_name:"place" ~ctx:{V.Program_vm.default_ctx with current_epoch = 8} ~limit:1000000 ~params:[`Bool true]) in
  need "later order bytes do not execute" (execute None).success;
  let refused = execute (Some graph) in
  let why = if tx.op_type = T.LegacyCall then "call target absent from opening" else "target has no checked Program profile" in
  need "later order inherited stored program rights" (not refused.success && refused.error = Some why)

let check ~validators ~address ~key ~certify =
  let one ?copy ?(stored = false) ?(operation = T.ProgramExec) ?(pair = false) mixed enabled = Test_workspace.with_dir "order-result" (fun dir ->
    let path = Filename.concat dir in
    let seeded = Option.map (fun copy -> copy (path "live")) copy in
    let signed, expected, pair_addresses = opened (path "live") (fun store ->
      let tx, legacy = match seeded with Some pair -> pair | None ->
        seed ~body:(if pair then Stored_pair.child_source else order_source) store (key 8) (address 8) in
      let relay = if pair then Some (Stored_pair.install store tx.from legacy) else None in
      let tx = C.Tx_signature.sign (Network chain) {tx with op_type = operation; signature = ""}
        (Mirage_crypto_ec.Ed25519.priv_to_octets (key 8) |> Base64.encode_exn) in
      C.Tx_signature.check (Network chain) tx |> ok;
      let root = run (S.state_hash store) and ledger = L.create store in
      let anchor = parent_root root in
      let packet = opening ~indexed:stored validators store root enabled in
      let raw = if not stored then packet call_rows ["program_calls"] else
        let commit = Option.get (run (S.get_commit_hash store)) in
        let proof, rows = run (C.Program_origin.produce store ~epoch:7 ~commit ~root
          ~limit:Octra_bootstrap.State_sync_manifest.manifest_limit) |> ok in
        need "order directory differs" (rows = List.sort String.compare (tx.to_ :: legacy :: Option.to_list relay));
        let packet_for digest = packet call_rows ["program_calls"; "stored_programs"; digest] in
        let include_proof raw =
          let fields = Yojson.Safe.from_string raw |> Yojson.Safe.Util.to_assoc in
          Yojson.Safe.to_string (`Assoc (("programs", `String proof) :: fields)) in
        let raw = packet_for (C.Rule_graph.program_directory rows) in
        List.iter (fun changed -> need "different order directory accepted" (Result.is_error (N.Opening_release.read changed)))
          [raw; include_proof (packet call_rows ["program_calls"]); include_proof (packet_for (C.Rule_graph.program_directory [legacy]))];
        include_proof raw in
      Out_channel.with_open_bin (path "opening") (fun channel -> output_string channel raw);
      let graph = rules raw and parent = certify [] 7. (fun _ -> true) None 7 validators anchor anchor [] in
      let prior = packet call_rows [] in
      let off = rules prior in
      Option.iter (fun parent ->
        run (S.begin_epoch_batch store);
        Fun.protect ~finally:(fun () -> S.abort_epoch_batch store) (fun () ->
          Stored_pair.hosts graph (rules (packet call_rows ["program_calls"])) off store ledger tx.from parent legacy tx.to_)) relay;
      call_routes graph off tx;
      need "call assignment kept opening identity" (C.Rule_graph.table_hash graph <> C.Rule_graph.table_hash off
        && C.Rule_graph.balance_record graph <> C.Rule_graph.balance_record off);
      let fields = Yojson.Safe.from_string raw |> Yojson.Safe.Util.to_assoc in
      let record = Yojson.Safe.from_string prior |> Yojson.Safe.Util.member "record" in
      let changed = `Assoc (("record", record) :: List.remove_assoc "record" fields) in
      need "record for another call table accepted"
        (N.Opening_release.read (Yojson.Safe.to_string changed) = Error "balance continuation hash differs");
      need "duplicate call assignment accepted"
        (Result.is_error (N.Opening_release.read (packet call_rows ["program_calls"; "program_calls"])));
      need "reordered call assignment accepted"
        (Result.is_error (N.Opening_release.read (packet call_rows ["program_calls"; "circle_calls"])));
      List.iter (fun name -> need ("call opened without " ^ name)
        (Result.is_error (N.Opening_release.read (packet (List.filter ((<>) name) call_rows) ["program_calls"])))) call_rows;
      let previous = Some parent in
      let propose inputs = run (A.proposed ~parent_root:anchor graph store ledger validators previous 8 8. root inputs) |> ok in
      let place target =
        let signed = C.Tx_signature.sign (Network chain) {tx with to_ = target; message = Some "[true]"; signature = ""}
          (Mirage_crypto_ec.Ed25519.priv_to_octets (key 8) |> Base64.encode_exn) in
        C.Tx_signature.check (Network chain) signed |> ok;
        signed, (propose [signed]).artifacts in
      let good, accepted = place tx.to_ in
      need "checked order not executed" (List.map fst accepted.confirmed = [good] && accepted.rejected = []
        && Z.equal accepted.confirmed_fees good.ou);
      let old, old_result = place legacy in
      if stored then later_image graph store tx legacy (Mirage_crypto_ec.Ed25519.priv_to_octets (key 8) |> Base64.encode_exn);
      let historical table = run (N.Program_spawn.call ~table ~trust:V.Program_trust.empty ~journal:(V.Program_journal.create ())
        store old ~method_name:"place" ~ctx:{V.Program_vm.default_ctx with current_epoch = 7} ~limit:1000000 ~params:[`Bool true]) in
      let original = historical None in
      need "historical image no longer executes" (original.success && historical (Some graph) = original);
      if stored then need "proven order was not executed" (List.map fst old_result.confirmed = [old] && old_result.rejected = [])
      else need "old image executed as Program" (old_result.confirmed = [] && match old_result.rejected with
        | [row] -> row.tx = old && row.reason = "target has no checked Program profile"
          && row.error_type = "program_exec_failed" && row.charged = enabled | _ -> false);
      let good, tx = if not stored then good, tx else old, C.Tx_signature.sign (Network chain) {tx with to_ = legacy; signature = ""}
        (Mirage_crypto_ec.Ed25519.priv_to_octets (key 8) |> Base64.encode_exn) in
      let good, tx = match relay with None -> good, tx | Some addr ->
        let sign tx = C.Tx_signature.sign (Network chain) {tx with T.to_ = addr; signature = ""}
          (Mirage_crypto_ec.Ed25519.priv_to_octets (key 8) |> Base64.encode_exn) in
        sign good, sign tx in
      need "order preview changed stored balances" (run (S.state_hash store) = root);
      let confirmed, tx = if mixed then [good], C.Tx_signature.sign (Network chain) {tx with nonce = 2; signature = ""}
        (Mirage_crypto_ec.Ed25519.priv_to_octets (key 8) |> Base64.encode_exn) else [], tx in
      let submitted = confirmed @ [tx] in
      let first = propose submitted in
      let failed = match first.artifacts.rejected with [r] -> r | _ -> failwith "order call did not refuse" in
      need ("order refusal differs: " ^ failed.error_type ^ ": " ^ failed.reason)
        (failed.tx = tx && failed.reason = reason && failed.error_type = "program_exec_failed");
      need "order charge ignored rule table" (failed.charged = enabled);
      let row = O.{position = List.length confirmed; tx; reason; error_type = failed.error_type; charged = failed.charged} in
      let verify rows = N.Consensus_proposal.verify_preview_partition ~inputs:submitted ~confirmed
        ~rejections:rows (Ok first) in
      need "order partition differs" (verify [row] = Ok () && Result.is_error (verify [{row with charged = not enabled}]));
      let wire = O.encode_rejection row in
      let inputs = O.executed ~confirmed [row] in
      let prepared = propose inputs in
      need "final order fee differs" (prepared.artifacts.confirmed_fees = Z.of_int (1000 * (Bool.to_int mixed + Bool.to_int enabled)));
      need "order preview changed parent" (run (S.state_hash store) = root);
      let expected = prepared.post_state_root in
      let execute (p : Octra_consensus.C_types.propose) =
        let reply = propose inputs in
        p.header.proposed_state_root = A.raw (block_root confirmed reply.post_state_root)
        && p.header.receipt_root = Octra_consensus.C_hash.receipt_root [wire] && verify [row] = Ok () in
      let cert = certify [wire] 8. execute previous 8 validators anchor (block_root confirmed expected) confirmed in
      Opening_chain.save (path "parent") parent [];
      Opening_chain.save (path "block") cert confirmed;
      Yojson.Safe.to_file (path "receipt") (`String wire);
      let expected_commit = run (S.get_commit_hash store) |> Option.get in
      ignore (run (S.create_compact_store store ~expected_commit ~target:(path "cold")) |> ok);
      let _, env = A.context graph store validators previous 8 8. anchor store ledger in
      circle_reply graph store ledger env (key 8) enabled good;
      T.hash tx, expected, Option.map (fun addr -> addr, legacy) relay) in
    need "live order differs from preview" (apply validators dir "live" enabled mixed = expected);
    let image = Unix.realpath Sys.executable_name in
    need "order replay process failed" (run (Lwt_process.exec
      (image, [|image; "--read-result"; dir; string_of_bool enabled; string_of_bool mixed|])) = Unix.WEXITED 0);
    check_saved dir;
    Option.iter (fun (parent, child) ->
      let _, txs = Opening_chain.read (path "block") in
      need "relay confirmation differs" (match txs with [tx] -> tx.T.to_ = parent | _ -> false);
      List.iter (fun name -> opened (path name) (fun store -> Stored_pair.installed store parent child)) ["live"; "cold"]) pair_addresses;
    signed, expected) in
  List.iter (fun mixed ->
    let paid, after = one mixed true and unpaid, before = one mixed false in
    need "order input or outcomes differ" (paid = unpaid && after <> before)) [false; true];
  Test_workspace.with_dir "wire-parent" (fun dir -> opened (Filename.concat dir "source") (fun store ->
    let pair = seed store (key 8) (address 8) in
    let expected_commit = Option.get (run (S.get_commit_hash store)) in
    let copy target = ignore (run (S.create_compact_store store ~expected_commit ~target) |> ok); pair in
    let checked, state = one ~copy ~stored:true true true in
    let original, repeated = one ~copy ~stored:true ~operation:T.LegacyCall true true in
    need "wire call accounting differs" (original <> checked && repeated = state);
    let same, unpaid = one ~copy ~stored:true ~operation:T.LegacyCall true false in
    need "wire call refusal ignored payment table" (same = original && unpaid <> repeated)));
  ignore (one ~stored:true ~operation:T.LegacyCall ~pair:true true true);
  print_endline "event = result_payment status = passed"

let local_profile ~validators ~key ~address =
  need "comparison profile does not permit calls" (T.bft_consensus_admits_op ProgramExec && T.bft_consensus_admits_op LegacyCall);
  Test_workspace.with_dir "order-routes" (fun dir -> opened (Filename.concat dir "store") (fun store ->
    let tx, prior = seed store (key 8) (address 8) in
    let packet = opening validators store (run (S.state_hash store)) false in
    let graph = rules (packet call_rows ["program_calls"]) and off = rules (packet call_rows []) in
    let active graph = N.Tx_view.bft_op_check ~at:(graph, 8L) ~bft_mode:true tx in
    need "local profile granted an unassigned call" (Result.is_error (active off));
    need "local profile blocked an assigned call" (active graph = Ok ());
    let old = C.Tx_signature.sign (Network chain) {tx with to_ = prior; op_type = T.LegacyCall; signature = ""}
      (Mirage_crypto_ec.Ed25519.priv_to_octets (key 8) |> Base64.encode_exn) in
    C.Tx_signature.check (Network chain) old |> ok;
    need "local profile supplied stored program rights" (List.for_all (fun rules ->
      not (C.Tx_envelope.permits_tx ?rules ~chain_id:chain ~epoch:8L old)) [None; Some off; Some graph]);
    need "local profile granted a call without a table" (not (C.Tx_envelope.permits_tx ~chain_id:chain ~epoch:8L tx))))