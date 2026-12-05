(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_core
module N = Octra_node_runtime
module A = Opening_payment
module L = C.Ledger
module S = C.Store_irmin
module D = C.Store_chaindata
module T = C.Transaction
module Role = N.Consensus_preverify_role
module Pool = N.Consensus_private_preverify
module G = C.Rule_graph

let run = Lwt_main.run
let ok = A.ok
let require = A.require
let root store = run (S.state_hash store)

let first_block graph store ledger members origin certify =
  let height = 11 and stamp = 0.001 in
  let execute book_store book = A.execute graph store members None height stamp origin book_store book [] in
  let preview () = run (C.State_preview.with_state ~base_store:store ~base_ledger:ledger
    ~epoch_id:height ~proposal_id:"work-opening" ~expected_prev_root:origin execute) |> A.applied [] in
  let cert = certify [] (fun (p : Octra_consensus.C_types.propose) ->
    p.header.proposed_state_root = A.raw (preview ())) stamp None height origin (preview ()) [] in
  A.verify graph members None height origin cert [];
  require "work opening differs" (A.raw (A.applied [] (run (execute store ledger))) = cert.certificate.header.proposed_state_root);
  run (S.tag_epoch store height);
  cert

let commit ?(artifacts = []) graph store ledger data members parent cert txs wires =
  let h = cert.Octra_consensus.C_types.certificate.header in
  let height = Int64.to_int h.epoch_id and before = root store in
  A.verify ~receipts:wires graph members parent height before cert txs;
  List.iter (fun tx -> C.Tx_signature.check Historical tx |> ok) txs;
  C.Tx_envelope.check_outcome ~rules:graph ~chain_id:A.chain ~epoch:h.epoch_id ~receipts:wires txs |> ok;
  let receipts = C.Preverify_commit.receipts_of_strings wires |> ok in
  let gate = C.Preverify_commit.create receipts |> C.Preverify_commit.with_artifacts artifacts in
  let backend, env = A.context graph store members parent height h.ts before store ledger in
  let ready_state_root_at epoch = Lwt.return (Option.map (fun h -> h.C.Epochlog.state_root) (D.get_epoch_header data epoch)) in
  let env = {env with ready_state_root_at = Some ready_state_root_at} in
  let reward = N.Consensus_reward_attribution.resolve_for_epoch ~rules:graph ~chain_id:A.chain ~epoch_id:h.epoch_id
    ~proposer_addr:env.proposer_addr ~validator_pubkeys:env.validator_pubkeys parent |> ok in
  let confirmed, fees, footer = run (Reward_journal.apply_body ~rules:graph ~store ~ledger ~data ~reward
    ~parent ~closing_source:(Option.get backend.closing_source) ~gate
    ~max_fhe:(Opening_cipher.limits ()).max_fhe_per_epoch ~ledger_root:before ~parent_root:before ~env ~set:members txs) in
  let cost = if height = 12 then 1000 else 5000 in
  require "independent block accounting differs" (confirmed = txs && fees = Z.of_int cost
    && footer.plan.base_reward = Z.zero && footer.plan.reward_burned = Z.of_int (cost / 5));
  run (L.flush_dirty_lwt ledger);
  run (S.commit_epoch_batch store "checked work");
  L.commit_journal ledger |> ok;
  D.commit_batch data;
  require "independent block root differs" (A.raw (root store) = h.proposed_state_root);
  run (S.tag_epoch store height)

let account store wallet =
  let row = run (S.get_account store wallet.Cipher_payment.address) |> Option.get in
  let cipher = C.Crypto.FheBalance.decode_cipher ~strict:true (Option.get row.encrypted_balance) |> ok in
  row, Pvac_ffi.dec_value wallet.pk wallet.sk cipher

let inspect ~owner store data members ordinary private_tx height =
  let second = height = 13 in
  let tip who h fee =
    if who = (Octra_consensus.C_types.leader_of members ~epoch_id:(Int64.of_int h) ~round:0).address
    then fee * 8 / 100 else 0 in
  let balance who amount nonce =
    let row = run (S.get_account store who) |> Option.get in
    require "work payment account differs" (row.nonce = nonce &&
      row.balance = Z.of_int (2000000 + amount + tip who 12 1000 + (if second then tip who 13 5000 else 0))) in
  balance ordinary.T.from (-1007) 1;
  balance ordinary.to_ 7 0;
  balance private_tx.T.from (if second then 5 - 5000 else 0) (if second then 1 else 0);
  require "work owner differs" (owner.Cipher_payment.address = private_tx.from);
  let _, hidden = account store owner in
  let total = if second then 8998800 else 8999800 in
  require "pending payment changed supply" (hidden = (if second then 599995L else 600000L)
    && Z.add (run (S.sum_balances store)) (Z.of_int64 hidden) = Z.of_int total
    && run (S.get_meta store "total_supply") = Some (string_of_int total)
    && run (S.get_meta store "emission_remaining") = Some (Z.to_string (Z.sub C.Denomination.max_supply (Z.of_int total))));
  let entry tx = Option.map fst (D.get_tx_by_hash data (T.hash tx)) in
  require "pending journal entries differ" (entry ordinary = Some 12 && entry private_tx = (if second then Some 13 else None))

let check_credit ?renewal ?debit owner members store data credit =
  let row, hidden = account store owner in
  let tip height fee =
    if (Octra_consensus.C_types.leader_of members ~epoch_id:height ~round:0).address = owner.Cipher_payment.address
    then fee * 8 / 100 else 0 in
  let balance = 2000000 + 5 - 5000 - 10 - 5000 + tip 12L 1000 + tip 13L 5000 + tip 14L 5000 in
  let height tx = Option.map fst (D.get_tx_by_hash data (T.hash tx)) in
  let balance, nonce, supply = match renewal with
    | None -> balance, 2, 8997800
    | Some tx ->
      require "renewal not in journal" (height tx = Some 15);
      balance - 5000 + tip 15L 5000, 3, 8996800 in
  let balance, amount, nonce, supply = match debit with
    | None -> balance, 600005L, nonce, Z.of_int supply
    | Some tx ->
      require "next debit not in journal" (height tx = Some 16 && nonce = 3);
      balance + 5 - 5000 + tip 16L 5000, 600000L, 4, Z.of_int (supply - 1000) in
  require "credit owner differs" (row.nonce = nonce && row.balance = Z.of_int balance && hidden = amount);
  require "credit supply differs" (Z.add (run (S.sum_balances store)) (Z.of_int64 hidden) = supply
    && run (S.get_meta store "total_supply") = Some (Z.to_string supply)
    && run (S.get_meta store "emission_remaining") = Some (Z.to_string (Z.sub C.Denomination.max_supply supply)));
  require "credit not in journal" (Option.map fst (D.get_tx_by_hash data (T.hash credit)) = Some 14)

let cold dir origin =
  let path = Filename.concat dir in
  let graph = Opening_cipher.rules ~renew:true dir in
  let store = run (S.open_store (path "independent/irmin_store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    run (Octra_bootstrap.State_sync_verify.verify_keys store (path "independent")) |> ok;
    require "independent opening root differs" (root store = origin);
    let owner = Cipher_payment.wallet 'B' 'k' in
    let terms = run (S.get_meta store C.Reward_profile.key) |> Option.get |> C.Reward_profile.decode ~chain_id:A.chain |> ok in
    let members = terms.context.validators and ledger = L.create store in
    let opening, body = Opening_chain.read (path "work-opening") in
    require "work opening body differs" (body = []);
    A.verify graph members None 11 origin opening body;
    let applied = A.execute graph store members None 11 opening.certificate.header.ts origin store ledger body |> run |> A.applied body in
    require "work opening replay differs" (A.raw applied = opening.certificate.header.proposed_state_root);
    run (S.tag_epoch store 11);
    let first, txs = Opening_chain.read (path "regular-block") and last, late = Opening_chain.read (path "work-block") in
    let ordinary, debit = match txs, late with
      | [a], [b] when a.op_type = T.Standard && b.op_type = T.DecryptOp -> a, b
      | _ -> failwith "independent block bodies differ" in
    let wires = Yojson.Safe.from_file (path "work-receipt") |> Yojson.Safe.Util.to_list |> List.map Yojson.Safe.Util.to_string in
    let data = D.open_chaindata ~rules:graph (path "cold-journal") in
    Fun.protect ~finally:(fun () -> D.close data) (fun () ->
      commit graph store ledger data members (Some opening) first txs [];
      inspect ~owner store data members ordinary debit 12;
      let height = ref 13 in
      let jobs = Opening_reply.for_height graph height ledger in
      let policy = N.Set_rule.policy graph !height |> ok in
      let fields = G.private_payload graph ~epoch:13 |> Result.map_error G.fault_message |> ok |> C.Private_ledger.field_policy_of_mode in
      let cipher = G.cipher_migration graph ~epoch:13 |> Result.map_error G.fault_message |> ok in
      let batch = run (C.Preverify_worker.run_many ~registered:policy.registered ~keyed:(policy.proof_key = G.Active)
        ~math:policy.math ~cipher_mode:cipher ~field_policy:fields ~strict:(policy.standard_mode = G.Active)
        ~prepared:(Pool.await jobs) ~ledger late) in
      require "cold receipt differs from signed receipt" (batch.skipped = [] && C.Preverify_worker.txs batch = late
        && C.Preverify_worker.receipt_json_for_hashes batch.ready (List.map T.hash late) = wires);
      let credit = T.of_yojson (Yojson.Safe.from_file (path "pending-credit")) |> ok in
      let artifacts = run (Pool.collect jobs late) in
      require "cold payment artifact missing" (List.map fst artifacts = [T.hash debit]);
      Opening_reply.changed ~dir:(path "changed") ~helper:(path "relay") ~graph ~store ~ledger ~jobs ~height ~owner credit
        ~commit:(fun () -> commit ~artifacts graph store ledger data members (Some first) last late wires);
      inspect ~owner store data members ordinary debit 13;
      let paid, txs = Opening_chain.read (path "credit-block") in
      let wires = Yojson.Safe.from_file (path "credit-receipt") |> Yojson.Safe.Util.to_list |> List.map Yojson.Safe.Util.to_string in
      require "cold credit differs" (txs = [credit] && paid.certificate.header.epoch_id = 14L);
      let ending, txs_next = Opening_chain.read (path "next-block") in
      let next = match txs_next with [tx] -> tx | _ -> failwith "next block body differs" in
      let credit_rows = run (Pool.collect jobs [credit]) in
      require "replayed credit not ready" (List.map fst credit_rows = [T.hash credit]);
      let post_credit () =
        commit ~artifacts:credit_rows graph store ledger data members (Some last) paid txs wires;
        check_credit owner members store data credit in
      let renew () =
        let renewal_cert, txs = Opening_chain.read (path "renewal-block") in
        let wires = Yojson.Safe.from_file (path "renewal-receipt") |> Yojson.Safe.Util.to_list |> List.map Yojson.Safe.Util.to_string in
        let renewal = match txs with [tx] when tx.op_type = T.KeySwitch -> tx | _ -> failwith "renewal body differs" in
        commit graph store ledger data members (Some paid) renewal_cert txs wires;
        check_credit ~renewal owner members store data credit;
        renewal_cert, renewal in
      let artifacts, (parent, renewal) = Opening_debit.across_renewal ~dir:(path "debit-check") ~helper:(path "relay") ~graph
        ~store ~ledger ~height ~owner next ~credit:post_credit ~renew in
      let wires = Yojson.Safe.from_file (path "next-receipt") |> Yojson.Safe.Util.to_list |> List.map Yojson.Safe.Util.to_string in
      commit ~artifacts graph store ledger data members (Some parent) ending txs_next wires;
      check_credit ~renewal ~debit:next owner members store data credit))

let check ~helper ~keys ~ordinary dir store members certify =
  let path = Filename.concat dir and graph = Opening_cipher.rules ~renew:true dir and ledger = L.create store in
  let origin = root store and height = ref 12 in
  Unix.mkdir (path "independent") 0o700;
  let target = path "independent/irmin_store" in
  ignore (run (S.create_compact_store store ~expected_commit:(Option.get (run (S.get_commit_hash store))) ~target) |> ok);
  Opening_cipher.copy store target;
  let opening_cert = first_block graph store ledger members origin certify in
  Opening_chain.save (path "work-opening") opening_cert [];
  let _, b = Opening_cipher.owners () in
  Opening_debit.stored_terms dir graph store b keys;
  let row, amount = account store b in
  let opening = C.Crypto.FheBalance.decode_cipher ~strict:true (Option.get row.encrypted_balance) |> ok in
  let inputs = Cipher_payment.pair ~fee:5000 b b ~opening ~amount ~timestamp:0.001 in
  let debit = List.find (fun tx -> tx.T.op_type = T.DecryptOp) inputs in
  let credit = List.find (fun tx -> tx.T.op_type = T.EncryptOp) inputs in
  let credit = T.sign_with_privkey {credit with nonce = 2; timestamp = 0.125} b.signing in
  Yojson.Safe.to_file (path "pending-credit") (T.to_yojson credit);
  List.iter (fun tx -> C.Tx_signature.check Historical tx |> ok) [ordinary; debit];
  let policy () = N.Set_rule.policy graph !height |> ok in
  let registered () = (policy ()).registered and keyed () = (policy ()).proof_key = G.Active in
  let field_policy () = G.private_payload graph ~epoch:!height |> Result.map_error G.fault_message |> ok
    |> C.Private_ledger.field_policy_of_mode in
  let strict () = (policy ()).standard_mode = G.Active and math () = (policy ()).math in
  let cipher_mode () = G.cipher_migration graph ~epoch:!height |> Result.map_error G.fault_message |> ok in
  let private_pool = Opening_reply.pool ~registered ~keyed ~field_policy ~strict ~math ledger in
  let key_pool = N.Consensus_key_switch_preverify.create ~registered ~keyed ~field_policy ~strict ~math ~cipher_mode ledger in
  let runner prepared before txs =
    let open Lwt.Syntax in
    let* result = C.State_preview.with_state ~base_store:store ~base_ledger:ledger ~epoch_id:!height
      ~proposal_id:"independent" ~expected_prev_root:before (fun _ book ->
        let+ batch = C.Preverify_worker.run_many ~registered:(registered ()) ~keyed:(keyed ()) ~math:(math ())
          ~cipher_mode:(cipher_mode ()) ~field_policy:(field_policy ()) ~strict:(strict ()) ~prepared ~ledger:book txs in
        Ok batch) in
    Lwt.return (ok result) in
  let build, validate = Role.for_pools ~private_pool ~key_pool runner in
  let within start = try run (Lwt_unix.with_timeout 12. start)
    with Lwt_unix.Timeout -> failwith "proposal waited for withheld work" in
  let select txs =
    let module P = N.Consensus_proposal in
    let limits = N.Startup_runtime_limits.proposal_limits {int_value = (fun _ value -> value); opt = (fun _ -> None)}
      ~default_max_ou:C.Tx_staging.max_ou_per_epoch in
    let run_many = P.precheck ~rate:Octra_core.Resource_lanes.Declared ~ordered:true ~run_many:(Role.run_build build (root store)) in
    within (fun () -> P.build_preverify ~run_many ~limits txs) in
  let original = Sys.getenv "OCTRA_PVAC_VERIFY_WORKER" in
  Unix.symlink (Unix.realpath original) (path "native");
  Unix.symlink (Unix.realpath helper) (path "relay");
  let release () = Out_channel.with_open_bin (path "release") (fun _ -> ()) in
  let data = D.open_chaindata ~rules:graph (path "live-journal") in
  Fun.protect ~finally:(fun () -> release (); Unix.putenv "OCTRA_PVAC_VERIFY_WORKER" original; D.close data) (fun () ->
    Unix.putenv "OCTRA_PVAC_VERIFY_WORKER" (path "relay");
    ignore (Pool.admit private_pool debit);
    Opening_reply.wait (path "waiting") (policy ()) ledger debit;
    let certify_body ?(apply = fun save -> save []) parent stamp txs wires =
      let before = root store in
      let receipts = C.Preverify_commit.receipts_of_strings wires |> ok in
      let preview () = run (A.proposed ~receipts ~max_fhe:(Opening_cipher.limits ()).max_fhe_per_epoch
        graph store ledger members parent !height stamp before txs) |> A.applied txs in
      let after = preview () in
      let cert = certify wires (fun (p : Octra_consensus.C_types.propose) ->
        let checked = within (fun () -> N.Consensus_proposal.local_preverify_bundle ~rules:graph ~chain_id:A.chain
          ~epoch:(Int64.of_int !height) ~run_many:(Role.run_validate validate (root store)) ~tx_hashes:(List.map T.hash txs) txs) in
        checked.ready_txs = txs && checked.receipts_json = wires && p.header.proposed_state_root = A.raw (preview ()))
        stamp parent !height before after txs in
      require "proposal changed committed parent" (before = root store);
      apply (fun artifacts -> commit ~artifacts graph store ledger data members parent cert txs wires);
      cert in
    let first = select (T.consensus_order [debit; ordinary]) in
    require "independent proposal selection differs" (first.txs = [ordinary] && first.receipts = []
      && (match first.batch.skipped with
        | [skip] -> skip.tx = debit && skip.kind = C.Preverify_worker.Unavailable && skip.reason = "private_preverify_pending"
        | _ -> false));
    let parent = certify_body (Some opening_cert) 0.125 first.txs (C.Preverify_worker.json_of_receipts first.receipts) in
    require "first certificate waited for work" ((Pool.stats private_pool).running = 1 && Pool.artifacts private_pool [debit] = []);
    inspect ~owner:b store data members ordinary debit 12;
    Opening_chain.save (path "regular-block") parent first.txs;
    height := 13;
    release ();
    let ready = run (Pool.collect private_pool [debit]) in
    require "released worker lost signed payment" (List.map fst ready = [T.hash debit]);
    let last = select [debit] in
    let receipts = last.receipts and wires = C.Preverify_worker.json_of_receipts last.receipts in
    require "released receipt has another source state" (last.txs = [debit] && last.skipped_count = 0
      && (match receipts with
        | [receipt] -> receipt.tx_hash = T.hash debit && (Option.get receipt.state).pre_state_hash = C.Preverify_worker.state_hash (root store)
        | _ -> false));
    Unix.putenv "OCTRA_PVAC_VERIFY_WORKER" original;
    let cached = Opening_reply.completed graph height ledger b credit in
    let cert = certify_body (Some parent) 0.25 last.txs wires in
    inspect ~owner:b store data members ordinary debit 13;
    let after = root store in
    let repeated = run (A.proposed ~receipts ~max_fhe:(Opening_cipher.limits ()).max_fhe_per_epoch
      graph store ledger members (Some cert) 14 0.5 after [debit]) in
    (match repeated with
     | Error reason when reason = "preverify_commit_gate:receipt_state_mismatch:" ^ T.hash debit -> ()
     | Error reason -> failwith ("repeat refusal differs: " ^ reason)
     | Ok _ -> failwith "completed work was admitted twice");
    require "repeat preview changed the committed root" (after = root store);
    inspect ~owner:b store data members ordinary debit 13;
    Opening_chain.save (path "work-block") cert last.txs;
    Yojson.Safe.to_file (path "work-receipt") (`List (List.map (fun raw -> `String raw) wires));
    height := 14;
    (match run (Pool.await private_pool credit) with
     | C.Preverify_availability.Ready (C.Private_ledger.Prepared_encrypt _) -> ()
     | _ -> failwith "new credit not ready");
    let paid = select [credit] in
    let wires = C.Preverify_worker.json_of_receipts paid.receipts in
    require "new credit selection differs" (paid.txs = [credit] && paid.skipped_count = 0 && List.length wires = 1);
    let apply save =
      let artifacts = cached () in
      let hash = Opening_reply.request_hash (policy ()) ledger credit in
      Opening_reply.observe ~dir:(path "credit-check") ~helper hash (fun () -> save artifacts) in
    let closing = certify_body ~apply (Some cert) 0.375 paid.txs wires in
    check_credit b members store data credit;
    Opening_chain.save (path "credit-block") closing paid.txs;
    Yojson.Safe.to_file (path "credit-receipt") (`List (List.map (fun wire -> `String wire) wires));
    height := 15;
    let renewal = Opening_debit.renew ledger b in
    (match run (N.Consensus_key_switch_preverify.await key_pool renewal) with
     | C.Preverify_availability.Ready (C.Private_ledger.Prepared_key_switch _) -> ()
     | _ -> failwith "balance renewal not ready");
    Opening_debit.check_scope dir graph store ledger b renewal;
    let registered = run (L.get_pvac_key_hash ledger b.address) in
    let selected = select [renewal] in
    let wires = C.Preverify_worker.json_of_receipts selected.receipts in
    Printf.printf "event = renewal_selection bytes = %d skipped = %d capped = %d receipts = %d reason = %s\n%!"
      (String.length (Yojson.Safe.to_string (T.to_yojson renewal))) selected.skipped_count selected.capped.skipped
      (List.length wires) selected.skipped_sample;
    require "renewal selection differs" (selected.txs = [renewal] && selected.skipped_count = 0 && List.length wires = 1);
    let renewed = certify_body (Some closing) 0.5 selected.txs wires in
    check_credit ~renewal b members store data credit;
    require "wallet key registration changed" (registered = Some (C.Pvac_registry.full_key_hash (Bytes.to_string (Pvac_ffi.serialize_pubkey b.pk)))
      && run (L.get_pvac_key_hash ledger b.address) = registered);
    Opening_chain.save (path "renewal-block") renewed selected.txs;
    Yojson.Safe.to_file (path "renewal-receipt") (`List (List.map (fun wire -> `String wire) wires));
    height := 16;
    let next = Opening_debit.payment ledger b in
    (match run (Pool.await private_pool next) with
     | C.Preverify_availability.Ready (C.Private_ledger.Prepared_decrypt _) -> ()
     | _ -> failwith "next debit not ready");
    let selected = select [next] in
    let wires = C.Preverify_worker.json_of_receipts selected.receipts in
    require "next debit selection differs" (selected.txs = [next] && selected.skipped_count = 0 && List.length wires = 1);
    let ending = certify_body (Some renewed) 0.625 selected.txs wires in
    check_credit ~renewal ~debit:next b members store data credit;
    Opening_chain.save (path "next-block") ending selected.txs;
    Yojson.Safe.to_file (path "next-receipt") (`List (List.map (fun wire -> `String wire) wires));
    let exe = Unix.realpath Sys.executable_name in
    require "independent replay failed" (run (Lwt_process.exec (exe, [|exe; "--read-pending"; dir; origin|])) = Unix.WEXITED 0);
    let cold = run (S.open_store ~readonly:true target) in
    Fun.protect ~finally:(fun () -> run (S.close cold)) (fun () ->
      require "independent replay root differs" (root cold = root store);
      Printf.printf "event = work_replay regular = 12 debit = 13 credit = 14 renewal = 15 next = 16 fees = 21000 burn = 4200 issued = 0 root = %s\n%!" (root store)))