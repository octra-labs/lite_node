(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module N = Octra_node_runtime
module C = Octra_consensus.C_types
module H = Octra_consensus.C_hash
module G = K.Rule_graph
module S = K.Store_irmin
module L = K.Ledger
module Head = K.Head_manifest
module I = K.Epoch_index_commitment
module Tx = K.Transaction
module X = K.Epoch_exec
module V = N.Consensus_proposal_preview_shell
module P = Circle_proposal

let run = Lwt_main.run
let ok = P.unwrap
let require = P.expect
let chain = Opening_pair.chain
let signing = K.Tx_signature.Network chain
let circle = "oct" ^ String.make 44 '3'
let call_name = "fhe_verify_range"
let raw = N.Consensus_epoch_apply_guard.raw32_of_pre_root

let range_request path =
  let inputs = P.range_inputs path in
  let get name = List.assoc name inputs |> Base64.encode_exn in
  K.Circle_wasm_codec.encode_request ~method_name:call_name
    [`String (get "key"); `String (K.Crypto.FheBalance.prefix ^ get "cipher");
      `String (K.Crypto.FheBalance.range_proof_prefix ^ get "proof"); `String (get "point")] |> ok

let read_request path =
  In_channel.with_open_bin path (fun input ->
    let n = in_channel_length input in
    require "range request size differs" (n > 0 && n <= 8 * 1024 * 1024);
    really_input_string input n)

let request_id raw = Digestif.SHA256.(to_hex (digest_string ("octra:circle_hfhe_request:proof_key\000" ^ raw)))

let install ?later store owner path =
  let request = range_request path in
  Option.iter (fun other -> require "range requests repeat" (request_id request <> request_id other)) later;
  ignore (P.install store owner circle K.Circles.Wasm (P.host_code ~request ?later ~checked:true ~stored:true ()));
  let storage = run (S.load_circle_stable_storage store circle) |> ok in
  List.iter (fun name -> Hashtbl.replace storage name "any_registered")
    K.Circle_hfhe_policy.[verify_range_mode_key; cipher_serde_mode_key; pubkey_serde_mode_key];
  List.iter (fun (name, value) -> Hashtbl.replace storage name value) (P.host_inputs request);
  Option.iter (fun other -> List.iter (fun (name, value) -> Hashtbl.replace storage name value)
    (P.host_inputs ~prefix:"next_" other)) later;
  K.Circles.validate_stable_storage K.Circles.default_limits storage |> ok |> ignore;
  run (S.save_circle_stable_storage store circle storage) |> ignore;
  run (K.Circle_deploy.allow_calls store (run (S.get_circle_info store circle) |> Option.get))

let extra allowed =
  let names = ["circle"; "wasm_compute"; "proof_exec"] in
  if allowed then "vm_bytes" :: names else names
let funding = Z.of_int 40_000_000
let wire ?(batch = false) ~allowed head =
  let rows = extra allowed in
  let bytes = Opening_pair.table ~extra:(if batch then "circle_batch" :: rows else rows) head in
  let module W = Octra_net.Oce1 in
  if allowed then bytes ^ W.encode (fun buf -> W.put_string buf "circle_calls") else bytes

let rules ~allowed dir =
  let old = Head.load (Filename.concat dir "old") |> Option.get in
  let root_at at = if at = old.epoch_id then G.Root old.state_root else G.Missing in
  let digest = Octra_net.Hash_domain.hash_hex "octra:continuation_rules" in
  require "proof table reference differs"
    (digest (wire ~allowed:false old) = "94e1083d6a2104e1fe5f54f4a214134e6d9966b79ab505789cb240bc4b964950");
  let wire = wire ~allowed old in
  Reward_journal.journal_rules ~circle_calls:allowed ~height:10 ~anchor:old.state_root ~root_at ~timed:true
    ~extra:(extra allowed) ~digest:(digest wire) false

let payment ?(nonce = 1) ?(stamp = 0.) key address index op_type amount ou to_ =
  let pub = Mirage_crypto_ec.Ed25519.pub_of_priv (key index) |> Mirage_crypto_ec.Ed25519.pub_to_octets in
  let call = op_type = Tx.CircleCall in
  let tx = Tx.{from = address index; to_; nonce; op_type; amount = Z.of_int amount;
    ou = Z.of_int ou; timestamp = stamp; signature = ""; public_key = Some (Base64.encode_exn pub);
    message = Some (if call then "[]" else ""); encrypted_data = if call then Some call_name else None} in
  K.Tx_signature.sign signing tx (Mirage_crypto_ec.Ed25519.priv_to_octets (key index) |> Base64.encode_exn)

let receipt (prepared : V.prepared) =
  List.map (fun item -> K.Preverify_receipt.to_yojson item |> Yojson.Safe.to_string) prepared.preverify.receipts

let request ~dir graph store ledger members prior (head : Head.t) stamp txs =
  let height = head.epoch_id + 1 in
  let _, env = Opening_payment.context graph store members prior height stamp head.state_root store ledger in
  let data = K.Store_chaindata.open_chaindata ~readonly:true ~rules:graph (Filename.concat dir "chaindata") in
  let floor = Fun.protect ~finally:(fun () -> K.Store_chaindata.close data) (fun () -> K.Store_chaindata.history_floor data) in
  let policy () = G.table_quorum graph in
  let read = N.Reward_pool.closing_reader ~rules:(Some graph) ~store ~policy ~chain_id:chain ~data_dir:dir ~read_floor:(fun () -> floor) in
  let closing_parent = N.Reward_pool.block_parent ~policy read ~head:(fun () -> Head.load dir) in
  let engine = V.node_backend ~rules:graph ~closing_parent ~voting_set:(fun ~epoch ->
    require "proof voting height differs" (epoch = height); Ok (Some members))
    ~program_trust:Octra_vm.Program_trust.empty ~legacy_replay:(fun ~epoch:_ ~address:_ ~cipher:_ ->
      failwith "unexpected old cipher") ~private_result_policy:(fun _ -> K.Private_result_policy.Recoverable)
    ~max_fhe:0 ~max_stealth:0 store ledger in
  let shell = V.{chain_id = chain; rules = graph; backend = engine; ready_state_root_at = (fun _ -> Lwt.return_none);
    ready_max_lag = 0; warn = ignore} in
  let proposal = N.Consensus_proposal.{epoch_id = Int64.of_int height; epoch_ts = stamp; proposer = env.proposer_addr;
    validator_pubkeys = env.validator_pubkeys; expected_prev_root = Head.ledger_state_root head; prev_state_root = head.state_root;
    proposal_id = "proof-payment"; parent_commit = prior; preverify = K.Preverify_commit.create []; txs} in
  shell, proposal

let checked ?request hash = function
  | [{K.Preverify_receipt.tx_hash; ok = true; circle = Some binding; _}] ->
    require "funded circle receipt differs" (tx_hash = hash && binding.circle_id = circle
      && match binding.transcript with
      | [{method_name; request_hash; result = Some true; _}] ->
        method_name = call_name && Option.fold ~none:true ~some:(String.equal request_hash) request
      | _ -> false)
  | _ -> failwith "funded circle receipt missing"

let page ~key ~address ~dir ~rules ~store ~ledger ~head ~parent set stamp =
  let tx = payment key address 12 Tx.CircleCall 7 20_000_000 circle in
  K.Tx_signature.check signing tx |> ok;
  let shell, input = request ~dir rules store ledger set (Some parent) head stamp [tx] in
  let planned = run (V.prepare shell ~catch_exn:true input) |> ok in
  require "funded circle not confirmed" (List.map fst planned.execution.artifacts.confirmed = [tx]);
  checked (Tx.hash tx) planned.preverify.receipts;
  [tx], receipt planned

let inspect ~key ~address dir epoch root proposer =
  let caller = address 12 in
  let paid = match epoch with 12 -> false | 13 -> true | _ -> failwith "unexpected payment height" in
  let head = Option.get (Head.load dir) in
  let store = run (S.open_store ~readonly:true (Filename.concat dir "irmin_store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let ledger = L.create_from_store store in
    require "stored circle head differs" (head.epoch_id = epoch && Head.ledger_state_root head = root && run (S.state_hash store) = root);
    let meta name = run (S.get_meta store name) |> Option.get |> Z.of_string in
    let supply = Z.add funding (Z.of_int (9_073_800 - if paid then 4_000_000 else 0)) in
    require "stored circle supply differs" (meta "total_supply" = supply && meta "emission_remaining" = Z.sub K.Denomination.max_supply supply
      && Z.add (run (S.sum_balances store)) (Z.of_int 600_000) = supply);
    let saved = K.Preverify_receipt_store.read dir ~epoch_id:13 in
    if paid then begin
      let tx = payment key address 12 Tx.CircleCall 7 20_000_000 circle in
      checked (Tx.hash tx) (Option.get saved |> K.Preverify_commit.receipts_of_strings |> ok);
      Proof_record.payment store ledger circle caller proposer funding 0
    end else begin
      require "pending circle saved receipt" (saved = None);
      let account = L.find ledger caller in
      let cells = run (S.load_circle_stable_storage store circle) |> ok in
      require "pending circle charged sender" (account.balance = funding && account.nonce = 0);
      require "pending circle changed destination" (L.find_opt ledger circle = None && not (Hashtbl.mem cells "paid"))
    end)

let next (head : Head.t) height stamp ledger_root txs =
  let hash, index = I.next_root_from_hashes ~prev:(Option.get head.epoch_index_root) ~epoch_id:height
    ~start_txid:(Int64.succ head.txid_hi) (List.map Tx.hash txs) in
  {head with epoch_id = height; generation = head.generation + 1; ts = stamp;
    ledger_state_root = Some ledger_root; state_root = I.folded_state_root ~ledger_state_root:ledger_root ~epoch_index_root:index;
    txid_hi = Int64.add head.txid_hi (Int64.of_int (List.length txs)); epoch_index_hash = Some hash; epoch_index_root = Some index}

let check ~queued ~allowed ~key ~address ~members ~dir ~store ~origin ~certify =
  let graph = rules ~allowed dir in
  let head = Head.load (Filename.concat dir "old") |> Option.get in
  let ledger = L.create store in
  require "proof funding differs" (run (S.state_hash store) = origin);
  let stamp = 0.001 in
  let open_block view book = Opening_payment.execute graph store members None 11 stamp head.state_root view book [] in
  let preview () = run (K.State_preview.with_state ~base_store:store ~base_ledger:ledger
    ~expected_prev_root:origin ~epoch_id:11 ~proposal_id:"proof-opening" open_block) |> Opening_payment.applied [] in
  let opening () = next head 11 stamp (preview ()) [] in
  let first = opening () in
  let parent = certify (fun (p : C.propose) -> raw (opening ()).state_root = p.header.proposed_state_root)
    [] stamp None 11 head.state_root first.state_root [] in
  require "proof opening live root differs" (run (open_block store ledger) |> Opening_payment.applied [] = Head.ledger_state_root first);
  run (S.tag_epoch store 11);
  let first = Proof_record.floor dir graph chain members {first with irmin_commit = run (S.get_commit_hash store)} parent in
  let pay = payment key address 2 Tx.Standard 13 1000 (address 3) in
  let call = payment key address 0 Tx.CircleCall 7 20_000_000 circle in
  let caller () = L.find ledger (address 0) in
  let paid () = let cells = run (S.load_circle_stable_storage store circle) |> ok in Hashtbl.find_opt cells "paid" in
  let step (head : Head.t) parent stamp txs =
    let before = caller () in
    let balance = before.balance and nonce = before.nonce in
    let height = head.Head.epoch_id + 1 in
    let module Time = Octra_consensus.Epoch_time in
    let rule = G.proposal_clock (Some graph) ~chain_id:chain |> ok in
    let previous = Some (Time.of_seconds head.ts |> ok) in
    let check rule = Time.check_proposal ~rule ~kind:Fresh ~now:stamp ~previous ~entry:stamp in
    let selected = rule ~epoch_id:(Int64.of_int height) in
    require "payment did not use assigned clock" (Result.is_ok (check selected) && Result.is_error (check Uniform));
    List.iter (fun tx -> K.Tx_signature.check signing tx |> ok) txs;
    let shell, proposal = request ~dir graph store ledger members (Some parent) head stamp txs in
    let make () = run (V.prepare shell ~catch_exn:true proposal) |> ok in
    let planned = make () in
    List.iter (fun (row : X.tx_reject) -> failwith row.reason) planned.execution.artifacts.rejected;
    require "proof payment inputs differ" (List.map fst planned.execution.artifacts.confirmed = txs);
    let body = receipt planned in
    let proof = List.mem call txs in
    if proof then begin
      match planned.preverify.receipts with
      | [{tx_hash; ok = true; circle = Some binding; _}] ->
        require "proof receipt input differs" (tx_hash = Tx.hash call && binding.circle_id = circle);
        require "proof verifier result differs" (match binding.transcript with
          | [{method_name; result = Some true; _}] -> method_name = call_name
          | _ -> false)
      | _ -> failwith "positive proof receipt missing"
    end;
    let after = next head height stamp planned.execution.post_state_root txs in
    require "proof preview wrote to parent" (run (S.state_hash store) = Head.ledger_state_root head);
    let check (p : C.propose) =
      let preverify = K.Preverify_commit.receipts_of_strings body |> ok |> K.Preverify_commit.create in
      let checked = run (V.run shell ~catch_exn:true {proposal with preverify}) |> ok in
      checked.artifacts.rejected = [] && List.map fst checked.artifacts.confirmed = txs
      && p.header.proposed_state_root = raw (next head height stamp checked.post_state_root txs).state_root
      && H.receipt_root body = p.header.receipt_root in
    let cert : C.parent_commit = certify check body stamp (Some parent) height head.state_root after.state_root txs in
    Opening_payment.verify ~receipts:body graph members (Some parent) height head.state_root cert txs;
    let vote = cert.certificate in
    let final = C.{chain_id = chain; epoch_id = vote.epoch_id; commit_round = vote.commit_round; header = vote.header;
      proposal_id = vote.proposal_id; precommits = vote.precommits; parent_commit = Some parent} in
    Epoch_archive_case.stage ~receipts:body ~rules:graph dir members final txs;
    let _, env = Opening_payment.context graph store members (Some parent) height stamp head.state_root store ledger in
    let env = {env with X.ready_state_root_at = Some (fun _ -> Lwt.return_none)} in
    let reward = N.Consensus_reward_attribution.resolve_for_epoch ~rules:graph ~chain_id:chain ~epoch_id:(Int64.of_int height)
      ~proposer_addr:env.proposer_addr ~validator_pubkeys:env.validator_pubkeys (Some parent) |> ok in
    let written, plan = run (Reward_journal.apply_close ~certified:vote.header.proposed_state_root ~receipts:body ~dir ~head ~rules:graph ~store
      ~ledger ~reward ~parent:(Some parent) ~env ~set:members ~proposer:{creator_addr = env.proposer_addr; commit_round = 0} txs) in
    require "proof live root differs" (written.state_root = after.state_root && raw written.state_root = cert.certificate.header.proposed_state_root);
    if proof then begin
      Proof_record.payment store ledger circle call.from env.proposer_addr balance nonce;
      require "proof burn differs" (plan.base_reward = Z.zero && plan.reward_burned = Z.of_int 4_000_000)
    end else require "ordinary block charged proof caller" ((caller ()).nonce = nonce && paid () = None && body = []);
    run (S.tag_epoch store height);
    N.Consensus_finality_journal.promote_applied ~rules:graph dir ~epoch:vote.epoch_id ~state_root:vote.header.proposed_state_root;
    written, cert in
  let choose head parent stamp =
    let shell, input = request ~dir graph store ledger members (Some parent) head stamp [] in
    Proof_offer.choose graph ledger head shell input in
  let apply head parent stamp (header, txs, body) =
    let written, (cert : C.parent_commit) = step head parent stamp txs in
    require "offered block was not finalized" (header = cert.certificate.header && H.receipt_root body = header.receipt_root);
    K.Tx_staging.remove_processed (List.map Tx.hash txs);
    written, cert in
  let head, parent = if not queued then step first parent 0.251 [pay] else begin
    K.Pvac_verify_worker.ready_sync () |> ok;
    Proof_offer.insert ledger first.epoch_id [call; pay];
    require "queue funding differs" (K.Tx_staging.staging_size () = 2);
    let balance = (caller ()).balance and payer = (L.find ledger pay.from).balance and recipient = (L.find ledger pay.to_).balance in
    let pair = Proof_offer.busy (fun () ->
      let proposal = choose first parent 0.251 in
      let header, txs, _ = proposal in
      require "occupied worker withheld ordinary transfer" (txs = [pay]);
      let result = apply first parent 0.251 proposal in
      let delta who = if who = header.creator_addr then Z.of_int 80 else Z.zero in
      require "independent payment debit differs" ((L.find ledger pay.from).balance = Z.(payer - of_int 1013 + delta pay.from));
      require "independent payment credit differs" ((L.find ledger pay.to_).balance = Z.(recipient + of_int 13 + delta pay.to_));
      result) in
    require "pending proof changed sender" ((caller ()).balance = balance && (caller ()).nonce = 0);
    require "pending proof left staging" (K.Tx_staging.find_by_hash (Tx.hash call) = Some call && K.Tx_staging.staging_size () = 1);
    pair
  end in
  let next_pay = payment key address 1 Tx.Standard 9 1000 (address 3) in
  List.iter (fun tx -> K.Tx_signature.check signing tx |> ok) [next_pay; call];
  if allowed then begin
    let checkpoint (head : Head.t) parent =
      let cold = Filename.concat dir "proof-parent" in
      Unix.mkdir cold 0o700;
      let expected_commit = run (S.get_commit_hash store) |> Option.get in
      let copied = run (S.create_compact_store store ~expected_commit ~target:(Filename.concat cold "irmin_store")) |> ok in
      require "proof copy commitment differs" (copied.tree_hash = Head.ledger_state_root head && Some copied.commit_hash = head.irmin_commit);
      ignore (Proof_record.floor cold graph chain members head parent) in
    let worker () = match Option.bind (K.Pvac_verify_worker.worker_path ()) K.Proof_keeper.current with
      | None -> "absent"
      | Some owner ->
        let phase = match K.Proof_keeper.phase owner with
          | K.Proof_warm.Absent -> "absent" | Warming _ -> "warming" | Ready _ -> "ready"
          | Lent _ -> "lent" | Rechecking _ -> "checking" | Paused _ -> "paused"
          | Dormant _ -> "dormant" | Closed -> "closed" in
        let counts = K.Proof_keeper.stats owner in
        Printf.sprintf "%s:%d:%d:%d" phase counts.prepared counts.reused counts.rechecked in
    let rec advance (head : Head.t) parent =
      require "released proof not selected within eight blocks" (head.epoch_id < 20);
      let stamp = head.ts +. 0.25 in
      let before = worker () in
      let started = Mtime_clock.now () in
      let proposal = choose head parent stamp in
      let elapsed = Mtime.Span.to_uint64_ns (Mtime.span started (Mtime_clock.now ())) in
      let _, txs, _ = proposal in
      Printf.printf "event = circle_offer height = %d elapsed_ns = %Ld before = %s after = %s included = %b\n%!"
        (head.epoch_id + 1) elapsed before (worker ()) (List.mem call txs);
      match txs with
      | [] ->
        let nonce = (caller ()).nonce and balance = (caller ()).balance in
        let head, parent = apply head parent stamp proposal in
        require "omitted proof lost funds or position" ((caller ()).nonce = nonce && (caller ()).balance = balance
          && K.Tx_staging.find_by_hash (Tx.hash call) = Some call);
        advance head parent
      | [tx] when tx = call ->
        checkpoint head parent;
        let result = apply head parent stamp proposal in
        require "confirmed proof remained queued" (K.Tx_staging.staging_size () = 0);
        result
      | _ -> failwith "released queue differs" in
    let last, _ = if queued then advance head parent else begin
      checkpoint head parent; step head parent 0.501 [call]
    end in
    require "proof head not committed" (Head.load dir = Some last);
    let image = Unix.realpath Sys.executable_name in
    require "cold proof payment differs" (run (Lwt_process.exec (image, [|image; "--proof-record"; dir|])) = Unix.WEXITED 0);
    Printf.printf "event = proof_payment status = passed height = %d\n%!" last.epoch_id
  end else
  let reason = Tx.bft_reject_reason call.op_type in
  let balance = (caller ()).balance and nonce = (caller ()).nonce in
  let root = run (S.state_hash store) and calls = ref 0 in
  require "unpaid circle already funded" (L.find_opt ledger circle = None);
  let denied txs =
    let filtered = run (N.Consensus_proposal.local_preverify_bundle ~rules:graph ~chain_id:chain ~epoch:13L
      ~run_many:(fun _ -> failwith "disabled request reached worker") ~tx_hashes:(List.map Tx.hash txs) txs) in
    require "proof request already admitted" (filtered.ready_txs = [] && filtered.skipped_sample = reason);
    let shell, proposal = request ~dir graph store ledger members (Some parent) head 0.501 txs in
    let count runner ~epoch_id = incr calls; runner ~epoch_id in
    let shell = {shell with V.backend = {
      prepare = count shell.backend.prepare; run = count shell.backend.run;
      inputs = (fun ~capture -> count (shell.backend.inputs ~capture))}} in
    let receipt = run (V.prepare shell ~catch_exn:true proposal) in
    require "receipt prepared for disabled operation" (receipt = Error reason);
    let result = run (V.run shell ~catch_exn:true proposal) in
    require "disabled operation reached preview" (result = Error reason && !calls = 0);
    require "disabled operation changed parent" (run (S.state_hash store) = root && root = Head.ledger_state_root head);
    require "disabled operation charged wallet" ((caller ()).balance = balance && (caller ()).nonce = nonce);
    require "disabled operation funded circle" (L.find_opt ledger circle = None && paid () = None) in
  List.iter denied [[call]; [next_pay; call]; [call; next_pay]];
  let shell, proposal = request ~dir graph store ledger members (Some parent) head 0.501 [next_pay] in
  let checked = run (V.prepare shell ~catch_exn:true proposal) |> ok in
  require "ordinary request lost after refusal" (List.map fst checked.execution.artifacts.confirmed = [next_pay]
    && checked.preverify.receipts = [] && run (S.state_hash store) = root);
  Printf.printf "event = proof_request status = passed height = %d backend_calls = %d\n%!" head.epoch_id !calls