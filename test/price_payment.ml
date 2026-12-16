(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module N = Octra_node_runtime
module A = Opening_payment
module S = K.Store_irmin
module L = K.Ledger
module D = K.Store_chaindata
module H = K.Head_record
module C = Octra_consensus.C_types
module Pay = Cipher_payment

let run = Lwt_main.run
let ok = A.ok
let need = A.require
let z = Z.of_int

let graph ?(public_debit = false) first profile =
  let circle, pvac, fhe, raw = Price_opening.terms "1" in
  let wire = Price_opening.wire ~public_debit (raw [circle; pvac "17"; fhe]) in
  Price_opening.assigned ~ready:Opening_pair.ready ~profile wire first

let checks rules store height =
  let ledger = L.create store in
  let term = N.Set_rule.policy rules height |> ok in
  let field_policy = K.Private_ledger.fields_at rules ~epoch:height |> Result.map_error K.Rule_graph.fault_message |> ok in
  let cipher_mode = K.Rule_graph.cipher_migration rules ~epoch:height |> Result.map_error K.Rule_graph.fault_message |> ok in
  fun items -> K.Preverify_worker.run_many ~ledger ~registered:term.registered ~keyed:(term.proof_key = K.Rule_graph.Active)
    ~math:term.math ~cipher_mode ~field_policy ~strict:(term.standard_mode = K.Rule_graph.Active) items

let prepare rules store height txs =
  let epoch = Int64.of_int height and run_many = checks rules store height in
  let bundle = run (N.Consensus_proposal.local_preverify_bundle ~rules ~chain_id:A.chain ~epoch ~run_many
    ~tx_hashes:(List.map K.Transaction.hash txs) txs) in
  need ("price receipt missing: " ^ bundle.skipped_sample) (bundle.ready_txs = txs);
  bundle.receipts_json

let apply ?(rejections = []) ?(refused = []) ?fees dir ~commit rules store members parent cert txs wire inspect =
  let header = cert.C.certificate.header in
  let height = Int64.to_int header.epoch_id and stamp = header.ts in
  let root = run (S.state_hash store) and ledger = L.create store in
  A.verify ~receipts:wire rules members (Some parent) height root cert txs;
  let backend, env = A.context rules store members (Some parent) height stamp root store ledger in
  let env = {env with ready_state_root_at = Some (fun _ -> Lwt.fail_with "unexpected mark")} in
  let gate = K.Preverify_commit.create (K.Preverify_commit.receipts_of_strings wire |> ok) in
  let reward = N.Consensus_reward_attribution.resolve_for_epoch ~rules ~chain_id:A.chain ~epoch_id:header.epoch_id
    ~proposer_addr:env.proposer_addr ~validator_pubkeys:env.validator_pubkeys (Some parent) |> ok in
  let data = D.open_chaindata ~rules (Filename.concat dir "price-journal") in
  Fun.protect ~finally:(fun () ->
    if S.batch_open store then (S.abort_epoch_batch store; ignore (L.abort_journal ledger); D.abort_batch data);
    D.close data) (fun () ->
    let listed tx = List.exists (fun (row : K.Tx_outcome.rejection) -> row.tx = tx) rejections in
    let kept = if rejections = [] then txs else K.Tx_outcome.executed ~confirmed:(List.filter (fun tx -> not (listed tx)) txs) rejections in
    let confirmed, paid, _ = run (Reward_journal.apply_body ~refused ~rules ~store ~ledger ~data ~reward
      ~parent:(Some parent) ~closing_source:(Option.get backend.closing_source) ~gate ~max_fhe:8 ~ledger_root:root
      ~parent_root:root ~env ~set:members kept) in
    let owed = Option.value fees ~default:(List.fold_left (fun sum tx -> Z.add sum tx.K.Transaction.ou) Z.zero kept) in
    need "priced payments differ" (confirmed = List.filter (fun tx -> not (List.mem_assoc tx refused)) kept && paid = owed);
    run (L.flush_dirty_lwt ledger);
    let next = run (S.get_batch_tree_hash store) |> Option.get in
    need "priced live root differs from signed preview" (A.raw next = header.proposed_state_root);
    let result = inspect env in
    if commit then begin
      run (S.commit_epoch_batch store "priced payment");
      L.commit_journal ledger |> ok;
      D.commit_batch data
    end;
    result)

let deposit w =
  let tx = Pay.deposit ~fee:1300 ~timestamp:0.25 w (Pay.seed 'e') (Pay.seed 'i') in
  K.Tx_signature.sign (Network A.chain) tx w.signing

let sample rules store env =
  let a, b = Opening_cipher.owners () in
  let hidden wallet =
    let raw = run (S.get_encrypted_balance store wallet.Pay.address) in
    let cipher = K.Crypto.FheBalance.decode_cipher ~strict:true raw |> ok in
    Z.of_int64 (Pvac_ffi.dec_value wallet.pk wallet.sk cipher) in
  let supply = run (S.get_meta store "total_supply") |> Option.get |> Z.of_string in
  need "priced block lost encrypted supply" (supply = Z.add (run (S.sum_balances store)) (Z.add (hidden a) (hidden b)));
  let balance addr = run (S.get_balance store addr) in
  let work = run (S.get_meta store "work_price:pvac") |> Option.get in
  let book = K.Fee_opening.read rules |> ok |> Option.get in
  let lane = (List.find (fun (t : K.Fee_policy.tariff) -> t.priced.lane = Pvac) book.tariffs).priced in
  let slot ts = K.Reward_time.fee_slot lane.clock ~epoch_ts:ts |> ok in
  let height = Int64.of_int env.K.Epoch_exec.epoch_id in
  let closed = K.Fee_policy.restore lane ~height ~at:(slot env.epoch_ts) work |> ok in
  let next = K.Fee_policy.observe closed ~height:(Int64.succ height) ~at:(slot 120.) ~work:Z.zero |> ok in
  supply, balance env.proposer_addr, balance K.Reward_payout.escrow, (closed.work, next.next_price)

let point store height ts = {(Opening_ingress.point store height) with H.ts}

let cold ~public_debit dir first =
  let path = Filename.concat dir in
  let store = run (S.open_store (path "price-copy")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let profile = run (S.get_meta store K.Reward_profile.key) |> Option.get in
    let members = (K.Reward_profile.decode ~chain_id:A.chain profile |> ok).context.validators in
    let rules = graph ~public_debit (H.of_json first) profile in
    let parent, _ = Opening_chain.read (path "price-parent") and cert, txs = Opening_chain.read (path "price-block") in
    let wire = Yojson.Safe.from_file (path "price-receipts") |> Yojson.Safe.Util.to_list |> List.map Yojson.Safe.Util.to_string in
    let head = point store 13 parent.certificate.header.ts in
    First_wallet.with_head head (fun () -> apply dir ~commit:true rules store members parent cert txs wire (fun _ -> ()));
    need "reopened price root differs" (A.raw (run (S.state_hash store)) = cert.certificate.header.proposed_state_root))

let anchor store =
  let start = point store 10 0. in
  let index = Fee_store_case.index in
  let folded = K.Epoch_index_commitment.folded_state_root ~ledger_state_root:start.state_root ~epoch_index_root:index in
  {start with H.state_root = folded; epoch_index_hash = Some index; epoch_index_root = Some index}

let apply_first store rules members first cert =
  let header = cert.C.certificate.header in
  A.verify rules members None 11 first.H.state_root cert [];
  let result = A.execute rules store members None 11 header.ts first.state_root store (L.create store) [] in
  need "priced opening changed after preview" (A.raw (A.applied [] (run result)) = header.proposed_state_root)

let first_block store rules members first stamp certify =
  First_wallet.with_head first (fun () ->
    let execute view ledger = A.execute rules store members None 11 stamp first.H.state_root view ledger [] in
    let preview () = A.applied [] (run (K.State_preview.with_state ~base_store:store ~epoch_id:11 ~proposal_id:"price-open" execute)) in
    let next = preview () in
    let cert = certify [] (fun (p : C.propose) -> p.header.proposed_state_root = A.raw (preview ())) stamp None 11 first.state_root next [] in
    apply_first store rules members first cert;
    need "priced opening ledger differs" (run (S.state_hash store) = next);
    cert)

let build rules store members certify parent height stamp txs =
  let root = run (S.state_hash store) in
  let wire = prepare rules store height txs in
  let receipts = K.Preverify_commit.receipts_of_strings wire |> ok in
  let next = A.applied txs (run (A.proposed ~receipts ~max_fhe:8 rules store (L.create store) members
    (Some parent) height stamp root txs)) in
  let cert = certify wire (fun (p : C.propose) -> p.header.proposed_state_root = A.raw next)
    stamp (Some parent) height root next txs in
  cert, wire

let advance dir rules store members certify parent height stamp txs =
  First_wallet.with_head (point store (height - 1) parent.C.certificate.header.ts) (fun () ->
    let cert, wire = build rules store members certify parent height stamp txs in
    apply dir ~commit:true rules store members parent cert txs wire (fun _ -> ()); cert)

let check ~owners ~certify_members ~public_debit dir profile store members certify =
  if not public_debit then Price_method.check ~owners ~checks ~certify:certify_members ~anchor ~start:(fun db rules first ->
    first_block db rules members first 0.001 certify) dir profile store members;
  let path = Filename.concat dir in
  let first = anchor store in
  let rules = graph ~public_debit first profile in
  let parent = first_block store rules members first 0.001 certify in
  let a, b = Opening_cipher.owners () in
  let build = build rules store members certify and advance = advance dir rules store members certify in
  let first_tx = deposit a in
  let second = deposit b in
  let parent = advance parent 12 0.25 (K.Transaction.consensus_order [first_tx; second]) in
  Fee_index.absent dir [first_tx; second];
  let parent = advance parent 13 60. [] in
  let head = point store 13 60. in
  let replay cert txs wire =
    let copy = path "price-copy" in
    let expected_commit = run (S.get_commit_hash store) |> Option.get in
    ignore (run (S.create_compact_store store ~expected_commit ~target:copy) |> ok);
    Opening_cipher.copy store copy;
    Opening_chain.save (path "price-parent") parent [];
    Opening_chain.save (path "price-block") cert txs;
    Yojson.Safe.to_file (path "price-receipts") (`List (List.map (fun s -> `String s) wire));
    let exe = Unix.realpath Sys.executable_name in
    let mode = if public_debit then "--read-priced-debit" else "--read-price-payment" in
    need "priced payment cold replay failed"
      (run (Lwt_process.exec (exe, [|exe; mode; dir; H.to_json first|])) = Unix.WEXITED 0) in
  let cipher () = run (S.get_encrypted_balance store b.address) |> K.Crypto.FheBalance.decode_cipher ~strict:true |> ok in
  let funds () =
    let account = run (S.get_account store b.address) |> Option.get in
    account.balance, account.nonce, Pvac_ffi.dec_value b.pk b.sk (cipher ()) in
  First_wallet.with_head head (fun () ->
    let tx fee = K.Tx_signature.sign (Network A.chain) {first_tx with nonce = 2; timestamp = 60.25; ou = z fee} a.signing in
    let transfer = K.Tx_signature.sign (Network A.chain) {first_tx with op_type = Standard; to_ = b.address;
      amount = z 37; nonce = 2; timestamp = 60.25; ou = z 1000; message = None; encrypted_data = None} a.signing in
    let module X = K.Epoch_exec in
    let typed items = run (K.State_preview.with_state ~rules ~base_store:store ~epoch_id:14
      ~proposal_id:"payment" ~expected_prev_root:head.state_root (fun view ledger ->
        let backend, env = A.context rules store members (Some parent) 14 60.25 head.state_root view ledger in
        let reward = N.Consensus_reward_attribution.resolve_for_epoch ~rules ~chain_id:A.chain ~epoch_id:14L
          ~proposer_addr:env.proposer_addr ~validator_pubkeys:env.validator_pubkeys (Some parent) |> ok in
        let process_tx ~prices ~backend ~env = function
          | K.Transaction.Budgeted _ -> failwith "unassigned price reached execution"
          | Exact body ->
            need "payment parent not passed to execution" (Option.is_some prices);
            Lwt_result.map (fun fee -> X.Confirmed fee) (X.process_standard_tx ~backend ~env body) in
        X.run_input_receipts X.Requests ~captured:(fun () -> []) ~capture:false ~checkpoint:None
          ~reward:(Some reward) ~preverify:(Some (K.Preverify_commit.create [])) ~backend ~env ~txs:items ~process_tx)) in
    let book = K.Fee_opening.read rules |> ok |> Option.get in
    let block = run (K.Fee_state.block store book ~parent:head) |> ok in
    let switch = K.Tx_signature.sign (Network A.chain) {transfer with op_type = KeySwitch; to_ = a.address; amount = Z.zero; ou = z 95}
      a.signing in
    need "three row table charged by the full table rule" (not (K.Fee_opening.full book)
      && K.Fee_state.threshold (Some block) switch = Ok (K.Transaction.ou_cost switch)
      && K.Fee_state.due (Some block) switch = Ok {K.Fee_policy.required = z 19; charge = z 95}
      && K.Fee_state.required block transfer = Ok (K.Transaction.ou_cost transfer)
      && K.Fee_state.due (Some block) transfer = Ok {K.Fee_policy.required = z 1000; charge = z 1000});
    Fee_quote.line rules store head a;
    need "three row table writes fee records" (List.for_all (fun op -> not (K.Fee_state.listed (Some block) op))
      K.Transaction.[Standard; EncryptOp; KeySwitch] && not (K.Fee_state.listed None Standard));
    let expected, _ = build parent 14 60.25 [transfer] in
    let member = K.Transaction.Exact transfer in
    let applied = typed [member] |> ok in
    need "typed epoch differs from certified payment" (A.raw applied.post_state_root = expected.certificate.header.proposed_state_root
      && applied.artifacts.confirmed = [member, 0] && applied.artifacts.rejected = []
      && Z.equal applied.artifacts.confirmed_fees transfer.ou);
    if not public_debit then begin
      let later = K.Tx_signature.sign (Network A.chain) {second with nonce = 2; timestamp = 60.25; ou = z 1310} b.signing in
      let receipts = prepare rules store 14 [later] |> K.Preverify_commit.receipts_of_strings |> ok in
      let hash = K.Transaction.hash later in
      need "deferred payment receipt missing" (List.map (fun r -> r.K.Preverify_receipt.tx_hash) receipts = [hash]);
      let checked, partial = run (K.Exec_resource.preview ~allow:((<>) hash) ~accept:(fun () -> true)
        ~defer:(fun _ _ -> failwith "unexpected resource failure") (fun () ->
          A.proposed ~receipts ~max_fhe:8 rules store (L.create store) members (Some parent)
            14 60.25 head.state_root [transfer; later])) in
      let result = ok checked in
      need "deferred verification affected payment settlement"
        (partial && result.post_state_root = applied.post_state_root && result.artifacts.confirmed = [transfer, 0]
          && result.artifacts.rejected = [] && result.artifacts.confirmed_fees = transfer.ou
          && run (S.state_hash store) = head.state_root)
    end;
    let order = {transfer with op_type = ProgramExec; ou = {K.Transaction.max_fee = transfer.ou; vm_budget = Z.one}} in
    let _, stock, _, _ = Price_method.preview rules store members (Some parent) head 60.25 in
    List.iter (fun capture -> need "stock preview accepted an unassigned Program price"
      (stock capture (K.Preverify_commit.create []) [Budgeted order] = Error "Program price is not assigned")) [true; false];
    need "unassigned price changed payment epoch" (typed [Budgeted order] = Error "Program price is not assigned"
      && run (S.state_hash store) = head.state_root);
    let reject low =
      let wire = prepare rules store 14 low in
      let receipts = K.Preverify_commit.receipts_of_strings wire |> ok in
      let refused = run (A.proposed ~receipts ~max_fhe:8 rules store (L.create store) members (Some parent) 14 60.25 head.state_root low) in
      need "priced preview accepted fee below minimum" (refused = Error "verification fee is insufficient");
      let rejected = certify wire (fun _ -> true) 60.25 (Some parent) 14 head.state_root head.state_root low in
      (match apply dir ~commit:false rules store members parent rejected low wire (fun _ -> ()) with
      | () -> failwith "priced apply accepted fee below minimum"
      | exception Failure why -> need "priced apply refusal differs" (why = "verification fee is insufficient"));
      need "refused payment changed parent" (run (S.state_hash store) = head.state_root) in
    let branch txs inspect =
      let cert, wire = build parent 14 60.25 txs in
      let result = apply dir ~commit:false rules store members parent cert txs wire inspect in
      need "cancelled payment changed parent" (run (S.state_hash store) = head.state_root);
      cert, wire, result in
    let inspect env = sample rules store env, funds () in
    let _, _, ((base, leader, escrow, idle), (visible, nonce, hidden)) = branch [] inspect in
    if not public_debit then begin
      reject [tx 1300];
      let test fee burn tip held =
        let txs = [tx fee] in
        let cert, wire, (total, cash, pool, work) = branch txs (sample rules store) in
        let payer = if (C.leader_of members ~epoch_id:14L ~round:0).address = a.address then fee + 10 else 0 in
        need "priced fee distribution differs" (Z.sub base total = z burn && Z.sub cash leader = z (tip - payer)
          && Z.sub pool escrow = z held && work <> idle);
        cert, wire, txs, work in
      let _, _, _, exact = test 1301 261 104 936 in
      let cert, wire, txs, extra = test 1310 262 104 944 in
      need "signed fee changed verified demand" (exact = extra && exact = (Z.one, z 8) && idle = (Z.zero, z 7));
      replay cert txs wire;
      print_endline "event = price_payment first_signed = 1301 second_signed = 1310 first_burn = 261 second_burn = 262 first_proposer = 104 second_proposer = 104 first_pool = 936 second_pool = 944 cold = passed"
    end else begin
      let read = Price_parent.reader rules store (fun () -> Some head) in
      ignore (Price_parent.quoted read head (`List [`String "encrypt"]) 1300 1);
      ignore (Price_parent.quoted read head (`List [`String "decrypt"]) 1100 1);
      let withdrawal = Pay.withdraw ~public:true ~fee:1101 ~timestamp:60.25 ~nonce:2 b ~opening:(cipher ()) ~balance:hidden 5L 'd' 'j' 'r' in
      let withdrawal = K.Tx_signature.sign (Network A.chain) withdrawal b.signing in
      reject [K.Tx_signature.sign (Network A.chain) {withdrawal with ou = z 1100} b.signing];
      let cert, wire, ((total, cash, pool, work), (balance, count, private_sum)) = branch [withdrawal] inspect in
      let leads = (C.leader_of members ~epoch_id:14L ~round:0).address = b.address in
      need "priced withdrawal balance differs" (count = nonce + 1 && private_sum = Int64.sub hidden 5L
        && Z.sub visible balance = z (1096 - if leads then 88 else 0));
      need "priced withdrawal distribution differs" (Z.sub base total = z 221 && Z.sub pool escrow = z 792
        && Z.sub cash leader = z (88 - if leads then 1096 else 0) && work = (Z.one, z 8) && idle = (Z.zero, z 7));
      replay cert [withdrawal] wire;
      print_endline "event = price_debit minimum = 1100 surcharge = 1 burn = 221 proposer = 88 pool = 792 cold = passed"
    end)