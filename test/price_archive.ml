(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module D = K.Store_chaindata
module T = K.Transaction
module V = Octra_vm
module J = Yojson.Safe.Util
module N = Octra_node_runtime
module Bundle = N.Consensus_bundle_validation
module Notes = K.Tx_outcome.Signed
module Author = N.Consensus_proposal
module Cache = N.Consensus_bundle_cache

let need why ok = if not ok then failwith why
let ok = function Ok v -> v | Error why -> failwith why

let author_queue ~rules ~fees ~capacity ~account ~payer ~public ?read (tip : K.Head_record.t) =
  let module Dr = N.Consensus_driver_wiring in
  Dr.node_standard_adapters ~rules ?fees Dr.{chain_id = K.Rule_graph.chain_id rules;
    duty_state = (fun _ -> failwith "unexpected duty read"); getenv = (fun _ -> None); get_meta = (fun _ -> None);
    wallet_addr = payer; wallet_pub = public; find_account = (fun sender -> if sender = payer then Some account else None);
    cached_head = Option.value read ~default:(fun () -> Some tip); read_prev_ledger_root = (fun () -> Lwt.return_some tip.state_root);
    next_txid = (fun () -> Int64.succ tip.txid_hi); proposal_state = N.Consensus_proposal_state.create ();
    catchup_active = ref false; staging_epoch_capacity = capacity; save_drops = (fun _ -> failwith "selection changed pool");
    write_pending = (fun _ -> failwith "selection wrote vote"); validator_pubkeys_for_epoch = (fun ~wallet_addr:_ ~wallet_pub:_ ~epoch:_ -> [])}

let historical_outcomes () =
  let tx = T.{from = "sender"; to_ = "receiver"; amount = Z.of_int 42; nonce = 3; ou = Z.of_int 1000;
    timestamp = 1.5; signature = "sig"; op_type = Standard; public_key = None; message = None; encrypted_data = None} in
  List.iter (fun (charged, expected) ->
    let row = K.Tx_outcome.{position = 0; tx; error_type = "old"; reason = "prior"; charged} in
    let bytes = K.Tx_outcome.encode_rejection row in
    let typed = {row with tx = T.Exact tx} in
    need "historical receipt digest differs" (Digestif.SHA256.(to_hex (digest_string bytes)) = expected);
    need "typed receipt changed historical bytes" (Notes.encode [] [typed] = [bytes]
      && (ok (Notes.split [bytes])).rejections = [typed]))
    [false, "34093d4791020e0d27f272b7c10c617bce1bf5aab07395f20b27bc447fc7275c";
     true, "e2011bbde802e380418c9ae5665265b9d019b8988f703852ceef5a1222505a27"]

let transfer_room (order : T.fee_order) (send : T.t) =
  let bytes wire = String.length (Yojson.Safe.to_string wire) in
  N.Proposal_budget.{max_txs = 2; max_bytes = bytes (T.wire T.limit_fields order) + bytes (T.to_yojson send);
    max_ou = Z.add order.ou.vm_budget (Z.of_int 1000)}

let receiver store ~rules ~(parent : K.Head_record.t) ~(header : Octra_consensus.C_types.epoch_header)
    ~call ~transfer ~other ~repeat ~deploy ~sign =
  let module Room = N.Proposal_budget in
  let frame requests receipts =
    let inputs = T.request_order requests in
    let ids = List.map T.request_id inputs in
    let header = {header with tx_list_hash = Author.tx_list_hash ids;
      receipt_root = Octra_consensus.C_hash.receipt_root receipts} in
    inputs, ids, header in
  let inspect requests receipts =
    let inputs, ids, header = frame requests receipts in
    let raw = ids, List.map T.request_bytes inputs, receipts in
    let used = Room.totals ~member:Fun.id inputs in
    let limits = Room.{max_txs = used.count; max_bytes = used.bytes; max_ou = used.ou} in
    let received = Lwt_main.run (Bundle.priced_inputs store ~rules ~limits ~head:(fun () -> Some parent) ~header raw)
      |> Result.map (fun _ -> ()) in
    received, (fun () -> Bundle.body ~rules ~header raw |> Result.map (fun _ -> ())) in
  let adjacent tx rows expected =
    let single, historical = inspect [T.Exact tx] rows in
    let mixed, _ = inspect [T.Budgeted call; T.Exact tx] rows in
    need ("adjacent operation should report: " ^ expected)
      (historical () = Error expected && single = Error expected && mixed = Error expected) in
  need "receiver lost valid adjacent transfer" (fst (inspect [T.Budgeted call; T.Exact transfer] []) = Ok ());
  let minimum = T.ou_cost transfer in
  let with_fee fee = T.Exact (sign {transfer with ou = fee}) in
  let offered fee = fst (inspect [T.Budgeted call; with_fee fee] []) in
  need "mixed receiver lost ordinary fee floor" (offered minimum = Ok ());
  need "mixed receiver did not enforce ordinary fee floor"
    (offered (Z.pred minimum) = Error "verification fee is insufficient");
  let book = K.Fee_opening.read rules |> ok |> Option.get in
  let fees = Lwt_main.run (K.Fee_state.input_block store book parent) |> ok in
  let author fee =
    let inputs, ids, header = frame [T.Budgeted call; with_fee fee] [] in
    let cache = Cache.create ~cap:1 in
    let result = Author.publish_priced ~rules ~fees ~member:Fun.id ~current:(fun () -> true)
      ~publish:(Cache.publish_block cache ~member:Fun.id)
      Cache.{header; txs = inputs; tx_hashes = ids; receipts_json = []} in
    let raw = Cache.peek_raw cache (Octra_consensus.C_hash.proposal_id header) in
    need "author changed mixed fee bytes" (raw = if Z.equal fee minimum then
      Some (ids, List.map T.request_bytes inputs, []) else None);
    result in
  need "mixed author and receiver priced the next nonce differently"
    (author minimum = Ok () && author (Z.pred minimum) = Error "verification fee is insufficient");
  Printf.printf "event = mixed_fee exact_raw = %s below_raw = %s accepted = 1 refused = 1\n%!"
    (Z.to_string minimum) (Z.to_string (Z.pred minimum));
  adjacent other [] "transaction network signature is invalid";
  adjacent transfer ["{}"] "bundle preverify: receipt_parse:schema_missing";
  need "formats did not share sender nonce" (fst (inspect [T.Budgeted call; T.Exact repeat] []) = Error "duplicate sender nonce");
  let limit = (K.Resource_lanes.default_budget Program_deploy).max_txs in
  let orders n = List.init n (fun i -> T.Budgeted (deploy (i + 1))) in
  need "assigned deployment lane refused its exact fit" (fst (inspect (orders limit) []) = Ok ());
  need "priced deployments exceeded the assigned lane"
    (fst (inspect (orders (limit + 1)) []) = Error "program deployment lane full");
  let next = deploy (limit + 1) in
  let extra = T.Exact (sign {next with ou = transfer.ou}) in
  need "deployment formats received separate lanes"
    (fst (inspect (extra :: orders limit) []) = Error "program deployment lane full")

let refused_write ~rules ~height request (send : T.t) fee reason =
  let module S = N.Consensus_epoch_apply_sender in
  let order = match request with T.Budgeted tx -> tx | Exact _ -> failwith "missing signed limits" in
  let hash = T.request_id request in
  let pending = ref [] and count = ref 0 and total = ref Z.zero and paid = ref [] and hashes = ref [] in
  let untouched () = !pending = [] && !count = 0 && !total = Z.zero && !paid = [] && !hashes = [] in
  let refused = ref false in
  let fail_sink = S.make_tx_sink {pending_tx_saves = pending; total_tx_count = count; confirmed_fees = total;
    paid_fees = paid; processed_hashes = hashes} {now = (fun () -> 0.); epoch = (fun () -> height);
    save_rejected = (fun row -> need "writer changed refused id" (row.hash = hash);
      refused := true; raise Exit); save_tx = (fun _ ~epoch_id:_ -> failwith "refusal entered tx log");
    warn_rejected = (fun _ -> failwith "reported an unwritten refusal");
    record_tx = (fun _ -> failwith "counted an unwritten refusal")} in
  need "rejected write counted a fee" ((try fail_sink.reject_member request ~fee:(Some fee) "program" reason; false
    with Exit -> true) && !refused && untouched ());
  Test_workspace.with_dir "paid-refusal" (fun path ->
    let open_db readonly f =
      let db = D.open_chaindata ~rules ~readonly path in
      Fun.protect ~finally:(fun () -> D.close db) (fun () -> f db) in
    open_db false (fun db ->
      let sink = S.live_tx_sink {chaindata = db; current_epoch = (fun () -> height); pending_tx_saves = pending;
        total_tx_count = count; confirmed_fees = total; paid_fees = paid; processed_hashes = hashes} in
      D.begin_batch db;
      let cursor = D.next_txid db in
      List.iter (fun n ->
        need "invalid refusal charge recorded" ((try sink.reject_member request ~fee:(Some n) "program" reason; false
          with Invalid_argument _ -> true) && untouched ())) [Z.minus_one; Z.succ order.ou.max_fee];
      sink.reject_member request ~fee:(Some fee) "program_exec_failed" reason;
      need "refusal used a confirmed position" (D.next_txid db = cursor && !pending = [] && !count = 0
        && !total = fee && !paid = [fee] && !hashes = [hash]);
      sink.confirm send;
      D.commit_batch db; D.fsync db;
      need "mixed paid outcome totals differ" (!total = Z.add fee send.ou && !count = 1
        && !paid = [send.ou; fee] && !pending = [T.Exact send] && !hashes = [T.hash send; hash]));
    let lookup db = Lwt_main.run (N.History_read_rpc.transaction
      ~find_drop:(fun _ -> failwith "persisted refusal fell through") db ~params:(`List [`String hash])) in
    open_db true (fun db ->
      let page = Result.get_ok (lookup db) in
      let number n = `String (Z.to_string n) in
      let terms row = J.member "op_type" row = `String (T.op_type_to_string order.op_type)
        && J.member "fee_charged_raw" row = number fee && J.member "max_fee" row = number order.ou.max_fee
        && J.member "vm_budget" row = number order.ou.vm_budget in
      List.iter (function
        | [row] -> need "indexed refusal lost signed terms" (J.member "hash" row = `String hash && terms row)
        | _ -> failwith "indexed refusal missing")
        [D.rejected_by_epoch_rows db height ~limit:2 ~offset:0; D.rejected_by_addr_rows db order.from ~limit:2 ~offset:0];
      need "cold refusal lost paid price" (J.member "tx_hash" page = `String hash && J.member "status" page = `String "rejected"
        && J.member "nonce" page = `Int order.nonce && J.member "amount" page = number order.amount
        && terms page && D.get_tx_by_hash db hash = None
        && D.get_tx_by_txid db 0L = Some (T.hash send, T.request_bytes (T.Exact send)) && D.next_txid db = 1L));
    open_db false (fun db ->
      let raw = Option.get (K.Chaindata_index.get_rejected db.index hash) in
      let fields = J.to_assoc (Yojson.Safe.from_string raw) in
      List.iter (fun changed ->
        D.begin_batch db;
        K.Chaindata_index.buffer_rejected db.index ~hash ~json:(Yojson.Safe.to_string (`Assoc changed)) ~epoch_id:height;
        D.commit_batch db;
        need "inconsistent price listed by epoch" (D.rejected_by_epoch_rows db height ~limit:2 ~offset:0 = []);
        need "inconsistent price returned to wallet" (match lookup db with
          | Error e -> e.K.Rpc.code = K.Rpc.service_unavailable.code | Ok _ -> false))
        [List.remove_assoc "vm_budget" fields; ("fee_charged_raw", `String "0") :: fields;
         ("hash", `String (T.hash send)) :: List.remove_assoc "hash" fields;
         ("op_type", `String "standard") :: List.remove_assoc "op_type" fields;
         ("fee_charged_raw", `String (Z.to_string (Z.succ order.ou.max_fee))) :: List.remove_assoc "fee_charged_raw" fields]))

let mixed store ~scope ~profile ~rules ~book ~non_method ~(parent : K.Head_record.t) ~order ~transfer ~success reference =
  let module B = Fee_store_case in
  let module S = K.Store_irmin in
  let module X = K.Epoch_exec in
  let run = Lwt_main.run in
  let height = parent.epoch_id + 1 and get () = Some parent in
  let block, inputs, proposed = match reference with
    | None ->
      let module Pool = K.Tx_staging in
      let block = run (K.Fee_state.input_block store book parent) |> ok in
      let room = transfer_room order transfer in
      let a = Option.get (run (S.get_account store order.from)) in
      let account = {K.Ledger.empty_account with balance = a.balance; nonce = a.nonce; public_key = a.public_key} in
      let view = author_queue ~rules ~fees:(Some block) ~capacity:room.max_ou ~account ~payer:order.from
        ~public:(Option.get order.public_key) parent in
      let lookup sender = if sender = order.from then Some (a.balance, a.nonce) else None in
      let stage head = Option.get (N.Node_rest_facade.program_intake ~now:(fun () -> order.timestamp)
        ~mode:(fun () -> N.Consensus_mode.of_inputs ~cli_observer:false ~env_mode:(Some "bft"))
        ~window:(fun () -> 1) ~opening:(fun () -> None) ~head ~rules ~fees:(Some book) ~saved:ignore store) in
      let request = T.Budgeted order in
      let hash = T.request_id request and bytes = Yojson.Safe.to_string (T.request_wire request) in
      (match N.P2p_tx_plan.check_tx ~metered:true ~hash ~tx_json:bytes with
      | Decode_error reason -> failwith ("paid Program peer decode: " ^ reason)
      | Order parsed when parsed = order -> ()
      | Order _ | Decoded _ | Hash_mismatch _ -> failwith "paid Program peer bytes differ");
      need "author inherited pending inputs" (Pool.staging_size () = 0);
      let items = Fun.protect ~finally:Pool.clear (fun () ->
        Price_relay.check ~scope ~stage:(stage get) ~headless:(stage (fun () -> None)) order;
        ignore (ok (Pool.add_smart ~lookup transfer));
        let items, skipped, _ = N.Proposal_budget.select ~limits:room ~member:Fun.id (view.proposal_members ()) in
        need "author changed signed order or successor" (skipped = 0 && items = [T.Budgeted order; T.Exact transfer]);
        items) in
      block, items, None
    | Some (header, raw) ->
      let limits = transfer_room order transfer in
      let priced ?(limits = limits) header raw = run (Bundle.priced_inputs store ~rules ~limits ~head:get ~header raw) in
      let wire, block = ok (priced header raw) in
      List.iter (fun limits -> need "refused input missing from proposal limits"
        (priced ~limits header raw = Error "bundle proposal limit"))
        [{limits with max_bytes = limits.max_bytes - 1}; {limits with max_txs = 1};
         {limits with max_ou = Z.pred limits.max_ou}];
      need "refused order lost its fee parent" (Result.is_error (priced {header with prev_state_root = String.make 32 'x'} raw));
      block, wire.inputs, Some wire in
  match inputs with
  | [(T.Budgeted order as request); (T.Exact send as confirmed)] ->
    need "confirmed neighbor signature differs" (K.Tx_signature.check scope send = Ok ());
    B.batch store (fun () ->
      let ledger = K.Ledger.create store in
      let chain_id = K.Rule_graph.chain_id rules in
      let policy = (K.Reward_profile.decode ~chain_id profile |> ok).policy in
      let backend = X.make_live_backend ~rules ~reward_policy:policy store ledger in
      let env = X.{chain_id; epoch_id = height; epoch_ts = parent.ts; prev_state_root = parent.state_root;
        proposer_addr = send.from; validator_addrs = []; validator_pubkeys = []; ready_state_root_at = None; ready_max_lag = 0} in
      let billed = ref None in
      let methods env = N.Consensus_vm_transition.paid_methods ~backend ~env ~block
        ~parent_commit:None ~program_trust:V.Program_trust.empty in
      let method_call = ok (methods env) in
      let funds address = Option.map (fun (a : K.Ledger.account) -> a.balance, a.nonce) (K.Ledger.find_opt ledger address) in
      let snapshot () = funds order.from, funds order.to_, S.Store.Tree.hash (ok (S.save_batch store)).tree in
      let before = snapshot () in
      need "paid method accepted different parent" (methods {env with prev_state_root = String.make 32 'x'}
        = Error "Program method parent differs");
      need "method mistook an object for empty arguments"
        (run (method_call non_method) = Error (if order.op_type = T.ProgramExec then
          N.Program_payment.Routing "Program factory execution required"
          else N.Program_payment.Input "Program method arguments must be a list"));
      Fee_pay_case.priced block backend env ~metered:order.op_type send;
      need "unexecuted method changed nonce, funds or state" (before = snapshot ());
      let process_tx ~backend ~env input =
        let open Lwt.Syntax in
        match input with
        | T.Exact tx -> let+ result = X.process_standard_tx ~backend ~env tx in
          Result.map (fun fee -> X.Confirmed fee) result
        | T.Budgeted _ ->
          let+ result = method_call (T.request_wire input) in
          match result with
          | Error reason -> Error ("program_input", N.Program_payment.reason reason)
          | Ok (receipt, bill) ->
            billed := Some (receipt, bill);
            Ok (if receipt.success then X.Confirmed bill.charged else X.Rejected_after_fee
              {fee = bill.charged; error_type = "program_exec_failed"; reason = Option.get receipt.error}) in
      let mode read = read rules ~epoch:height |> Result.map_error K.Rule_graph.fault_message |> ok in
      let entries, verified_fees, paid = run (X.apply_ordered ~member:Fun.id
        ~compute:(mode K.Rule_graph.vm_bytes) ~program:(mode K.Rule_graph.program_result)
        ~priced:true ~checkpoint:None ~backend ~env ~process_tx (T.request_order (List.rev inputs))) in
      let receipt, bill = Option.get !billed in
      Printf.printf "event = method_receipt op = %s success = %b work = %d charged_raw = %s refunded_raw = %s\n%!"
        (T.op_type_to_string order.op_type) receipt.success receipt.effort_used (Z.to_string bill.charged) (Z.to_string bill.refund);
      need "signed fee total differs" (Z.equal entries.confirmed_fees (Z.add bill.charged send.ou)
        && paid = [bill.charged; send.ou] && verified_fees = [send, send.ou]);
      need "mixed epoch positions differ" (entries.tx_count = 2 && List.map snd entries.confirmed = (if success then [0; 1] else [1]));
      need "mixed Program outcome differs" (receipt.success = success);
      if not success then begin
        need "refused Program did not spend its minimum" (receipt.effort_used = 1
          && bill.charged = Z.of_int 17 && order.amount = Z.of_int 91);
        refused_write ~rules ~height request send bill.charged (Option.get receipt.error)
      end;
      let observed = List.map fst entries.confirmed in
      let rejected = List.map (fun row -> row.X.tx, row.error_type, row.reason) entries.rejected in
      let charged = List.filter_map (fun row -> if row.X.charged then Some row.tx else None) entries.rejected in
      need "mixed epoch paid outcomes differ" (observed = (if success then [request; confirmed] else [confirmed])
        && charged = (if success then [] else [request]));
      let notes = ok (Notes.build ~charged ~inputs rejected) in
      let receipts = Notes.encode [] notes in
      let verified = match proposed with None -> Ok () | Some wire ->
        Notes.verify_replay ~inputs ~confirmed:wire.confirmed ~rejections:wire.notes.rejections
          ~observed ~charged rejected in
      Result.map (fun () ->
        need "close accepted another debit" (run (K.Fee_state.close store block ~rules ~epoch_ts:parent.ts
          ~paid:[send, Z.succ send.ou] []) = Error "verification fee debit differs");
        run (K.Fee_state.close store block ~rules ~epoch_ts:parent.ts ~paid:verified_fees []) |> ok;
        run (K.Ledger.flush_dirty_lwt ledger);
        let tip = B.finish store height parent.ts in
        let hashes = List.map T.request_id observed in
        let start_txid = Int64.succ parent.txid_hi in
        let fold ids =
          let _, index = K.Epoch_index_commitment.next_root_from_hashes ~prev:(Option.get parent.epoch_index_root)
            ~epoch_id:height ~start_txid ids in
          K.Epoch_index_commitment.folded_state_root ~ledger_state_root:(Option.get tip.ledger_state_root)
            ~epoch_index_root:index in
        let raw root = N.Consensus_epoch_apply_guard.raw32_of_pre_root root in
        let proposed_state_root = raw (fold hashes) in
        let other = if success then [T.request_id confirmed] else T.request_id request :: hashes in
        need "Program outcome missing from index root" (raw (fold other) <> proposed_state_root);
        let prev = match K.Rule_graph.first_parent (Some rules) ~epoch:(Int64.of_int height) with
          | Some stop -> stop.previous | None -> raw parent.state_root in
        let envelope = Author.build_proposal_envelope ~chain_id:(K.Rule_graph.chain_id rules)
          ~epoch_id:(Int64.of_int height) ~prev_state_root:prev ~members:(Author.confirmed_members observed)
          ~receipts_json:receipts ~proposed_state_root ~creator_addr:send.from ~next_txid:start_txid
          ~head_txid_hi:(Some parent.txid_hi) ~parent_commit:None ~ts:parent.ts in
        let cache = Cache.create ~cap:1 in
        ok (Cache.publish_block cache ~member:Fun.id envelope.frozen_bundle);
        let raw = Option.get (Cache.lookup_raw cache envelope.proposal_id) in
        let cursor = if success then Int64.succ start_txid else start_txid in
        need "authored block changed confirmed cursor" (envelope.txid_hi = cursor && envelope.tx_hashes = hashes);
        need "authored body lost signed input" ((ok (Bundle.read_requests ~header:envelope.header raw)).inputs = inputs);
        if success then begin
          let stats = Cache.stats cache and saved = envelope.frozen_bundle in
          let changed ou = T.Budgeted {order with ou} in
          List.iter (fun altered ->
            need "altered authored body entered cache" (Cache.publish_block cache ~member:Fun.id altered
              = Error "proposal body differs from header");
            need "refused body changed cache" (Cache.stats cache = stats && Cache.peek_raw cache envelope.proposal_id = Some raw))
            [{saved with txs = List.rev observed}; {saved with tx_hashes = List.rev hashes};
             {saved with txs = [changed {order.ou with max_fee = Z.succ order.ou.max_fee}; confirmed]};
             {saved with txs = [changed {order.ou with vm_budget = Z.succ order.ou.vm_budget}; confirmed]};
             {saved with receipts_json = ["different"]}]
        end;
        envelope.header, raw) verified)
  | _ -> failwith "mixed refusal input order differs"

let check ~rules ~prior_rules ~scope ~price ~minimum ~sign (head : K.Head_record.t) wire receipt (payment : K.Fee_policy.payment) =
  let order = ok (K.Tx_signature.read_order scope wire) in
  let member = T.Budgeted order in
  let hash = T.request_id member and bytes = Yojson.Safe.to_string wire in
  let height = head.epoch_id in
  let verify mode id raw = K.Tx_archive.index_request ~scope:(fun _ -> Ok (Some mode))
    ~public_key_of:(fun _ -> None) ~hash:id ~json:raw in
  let other = K.Tx_signature.Scoped ("octra-mainnet", "rehearsal.other") in
  let modified = T.Budgeted {order with ou = {order.ou with max_fee = Z.succ order.ou.max_fee}} in
  need "other domain indexed" (verify other hash bytes = Error "fee order signature differs");
  need "changed ceiling indexed" (verify scope (T.request_id modified) (Yojson.Safe.to_string (T.request_wire modified))
    = Error "fee order signature differs");
  need "wrong hash indexed" (verify scope (String.make 64 '0') bytes = Error "transaction hash mismatch");
  need "alternate archive encoding indexed" (verify scope hash (bytes ^ " ") = Error "transaction encoding mismatch");
  let exact = T.Exact (sign {order with ou = Z.of_int 23; message = Some "{\"max_fee\":\"999\"}"}) in
  let exact_bytes = Yojson.Safe.to_string (T.request_wire exact) in
  need "assigned archive indexed exact Program fee"
    (verify scope (T.request_id exact) exact_bytes = Error "signed Program fee order required");
  let prior = K.Tx_archive.index_request ~scope:(fun _ -> Ok None) ~public_key_of:(fun _ -> None)
    ~hash:(T.request_id exact) ~json:exact_bytes in
  need "historical archive terms changed" (prior = Ok exact && D.prefix_price exact_bytes = ["ou", `String "23"]);
  let bill = V.Receipt_view.direct_receipt_json ~program:true ~epoch:height ~now:head.ts ~target:order.to_
    ~method_name:(Option.get order.encrypted_data) receipt in
  let write db epoch extra =
    let pending = ref [] and count = ref 0 and fees = ref Z.zero and paid = ref [] and processed = ref [] in
    let sink = N.Consensus_epoch_apply_sender.live_tx_sink {chaindata = db; current_epoch = (fun () -> epoch);
      pending_tx_saves = pending; total_tx_count = count; confirmed_fees = fees; paid_fees = paid; processed_hashes = processed} in
    let cursor = D.next_txid db and offset = D.txlog_position db and observed = K.Metrics.global_stats.total_txs in
    List.iter (fun (fee, why) ->
      need "invalid charge reached the writer" (try sink.confirm_member member ~fee; false with Invalid_argument message -> message = why);
      need "invalid charge changed the archive" (D.next_txid db = cursor && D.txlog_position db = offset
        && !pending = [] && !count = 0 && !fees = Z.zero && !paid = [] && !processed = [] && K.Metrics.global_stats.total_txs = observed))
      [Z.minus_one, "negative paid fee"; Z.succ order.ou.max_fee, "paid fee exceeds signed ceiling"];
    sink.confirm_member member ~fee:payment.charged;
    Option.iter sink.confirm extra;
    let expected = (hash, bytes) :: Option.to_list (Option.map (fun tx ->
      T.hash tx, Yojson.Safe.to_string (T.to_yojson tx)) extra) in
    let charges = payment.charged :: Option.to_list (Option.map (fun (tx : T.t) -> tx.ou) extra) in
    let confirmed = List.rev !pending in
    let material = N.Consensus_epoch_apply_tree.member_material confirmed in
    need "confirmed member order or bytes differ" (material.tx_hashes_pairs = expected && material.txs_serialized = List.map snd expected
      && List.rev !processed = List.map fst expected && !count = List.length expected
      && List.rev !paid = charges && !fees = List.fold_left Z.add Z.zero charges);
    let index = N.Consensus_epoch_commit.index_plan ~next_txid:(D.next_txid db) ~confirmed_count:!count
      ~confirmed_txs:confirmed ~epoch_id:epoch None in
    let digest, root = K.Epoch_index_commitment.next_root_from_hashes ~prev:K.Epoch_index_commitment.genesis_root
      ~epoch_id:epoch ~start_txid:cursor (List.map fst expected) in
    need "confirmed member index commitment differs" (index.start_txid = cursor && index.epoch_index_hash = digest && index.epoch_index_root = root);
    !fees in
  let exercise ~before with_receipt = Test_workspace.with_dir "program-archive" (fun path ->
    let height = if before then height - 1 else height in
    let open_db ?(readonly = false) graph f =
      let db = D.open_chaindata ~rules:graph ~readonly path in
      Fun.protect ~finally:(fun () -> D.close db) (fun () -> f db) in
    open_db rules (fun db ->
      let prev = ref "" in
      for epoch = 0 to height do
        D.begin_batch db;
        let last = epoch = height and start_txid = D.next_txid db in
        let charged = if last then write db epoch None else Z.zero in
        if last && with_receipt then D.save_receipt_raw db ~tx_hash:hash ~json:bill;
        let state_root = Digestif.SHA256.(to_hex (digest_string (string_of_int epoch))) in
        D.set_epoch db {K.Epochlog.empty_epoch_header with id = epoch; prev_state_root = !prev; state_root;
          start_txid; tx_count = Bool.to_int last; fees_total = Z.to_string charged};
        D.commit_batch db;
        prev := state_root
      done;
      D.fsync db);
    let checked db =
      need "signed archive bytes differ" (D.get_tx_by_hash db hash = Some (height, bytes) && D.next_txid db = 1L);
      let reply = Lwt_main.run (V.Program_rpc.receipt ~chaindata:db ~tx_hash:hash) in
      (match reply with
       | Ok page when with_receipt ->
         need "paid archive receipt differs" (page = Yojson.Safe.from_string bill && J.member "success" page = `Bool true);
         need "receipt work differs from charge" (payment.charged = Z.of_int (max minimum (price * J.to_int (J.member "effort" page))))
       | Error _ when not with_receipt -> need "archived receipt appeared" (D.get_program_receipt_raw db ~tx_hash:hash = None)
       | _ -> failwith "archive receipt availability differs");
      let field n = `String (Z.to_string n) in
      let summary row = need "signed archive limits missing" (J.member "max_fee" row = field order.ou.max_fee
        && J.member "vm_budget" row = field order.ou.vm_budget && not (List.mem_assoc "ou" (J.to_assoc row))) in
      let module H = Octra_node_runtime.History_read_rpc in
      let rpc = Lwt_main.run (H.transaction ~find_drop:(fun _ -> failwith "confirmed order fell through")
        db ~params:(`List [`String hash])) |> Result.get_ok in
      need "transaction RPC lost signed Program fields" (J.member "status" rpc = `String "confirmed"
        && J.member "tx_hash" rpc = `String hash && J.member "epoch" rpc = `Int height
        && J.member "from" rpc = `String order.from && J.member "to" rpc = `String order.to_
        && J.member "amount_raw" rpc = field order.amount && J.member "nonce" rpc = `Int order.nonce);
      summary rpc;
      let module View = Octra_node_runtime.Tx_view in
      let lookup id raw = View.transaction_lookup_response ~decode_message:Fun.id ~hash:id
        (View.Lookup_confirmed (height, raw)) in
      let unavailable = function Error e -> e.K.Rpc.code = K.Rpc.service_unavailable.code | Ok _ -> false in
      let mixed = Yojson.Safe.to_string (`Assoc (("ou", `String "0") :: J.to_assoc wire)) in
      need "inconsistent archive returned a confirmed quote" (unavailable (lookup (T.request_id modified) bytes)
        && unavailable (lookup hash mixed) && unavailable (lookup hash (bytes ^ " ")));
      let historical = Result.get_ok (lookup (T.request_id exact) exact_bytes) in
      need "historical transaction RPC fee differs" (J.member "ou" historical = `String "23"
        && not (List.mem_assoc "max_fee" (J.to_assoc historical)));
      summary (Option.get (D.tx_json_to_summary_row hash height bytes));
      summary (Option.get (D.read_tx_summary_at_txid db 0L));
      let extended = T.Budgeted {order with message = Some (String.make 20_000 'a')} in
      let prefix = String.sub (Yojson.Safe.to_string (T.request_wire extended)) 0 16_384 in
      summary (Option.get (D.tx_prefix_to_summary_row hash height (hash ^ prefix)));
      let header = Option.get (K.Epochlog.get db.epochlog height) in
      need "archive ceiling became a charge" (payment.charged < order.ou.max_fee
        && header.fees_total = Z.to_string payment.charged) in
    open_db ~readonly:true rules checked;
    if with_receipt then begin
      need "index rebuild cleared existing receipts" (open_db rules D.rebuild_index = Error "index rebuild would discard receipts")
    end else begin
      open_db rules (fun db -> K.Chaindata_index.clear_rebuild_tables db.index);
      open_db ~readonly:true rules (fun db ->
        need "empty destination still indexed" (D.get_tx_by_hash db hash = None && D.read_tx_at_txid db 0L = None));
      let refuse graph = open_db graph (fun db -> match D.rebuild_index db with
        | Error why when String.ends_with ~suffix:"fee order not assigned at record epoch" why -> ()
        | Error why -> failwith why | Ok _ -> failwith "unassigned archive rebuilt a fee order") in
      refuse prior_rules;
      if before then refuse rules else begin
        let rebuilt = open_db rules (fun db -> ok (D.rebuild_index db)) in
        need "rebuilt count differs" (rebuilt.transactions = 1L && rebuilt.last_epoch = height)
      end
    end;
    if before then open_db ~readonly:true rules (fun db ->
      need "unassigned order became visible" (D.get_tx_by_hash db hash = None && D.read_tx_at_txid db 0L = None))
    else open_db ~readonly:true rules checked) in
  exercise ~before:false true;
  exercise ~before:false false;
  exercise ~before:true false;
  Test_workspace.with_dir "mixed-paid-journal" (fun path ->
    let transfer = sign {order with op_type = T.Standard; nonce = order.nonce + 1; ou = Z.of_int 1001;
      encrypted_data = None; message = None} in
    let db = D.open_chaindata ~rules path in
    Fun.protect ~finally:(fun () -> D.close db) (fun () ->
      D.begin_batch db;
      ignore (write db height (Some transfer));
      D.commit_batch db);
    let db = D.open_chaindata ~rules ~readonly:true path in
    Fun.protect ~finally:(fun () -> D.close db) (fun () ->
      need "cold mixed journal order differs" (D.get_tx_by_txid db 0L = Some (hash, bytes)
        && D.get_tx_by_txid db 1L = Some (T.hash transfer, Yojson.Safe.to_string (T.to_yojson transfer)))));
  Printf.printf "event = order_archive height = %d cap_raw = %s work_limit = %s charged_raw = %s cold = passed\n%!"
    height (Z.to_string order.ou.max_fee) (Z.to_string order.ou.vm_budget) (Z.to_string payment.charged)