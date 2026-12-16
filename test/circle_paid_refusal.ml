(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module S = K.Store_irmin
module T = K.Transaction
module X = K.Epoch_exec
module N = Octra_node_runtime
module G = Table_program
module P = Circle_check_prices
module B = Fee_store_case
module Guest = Circle_check_guest

let run = Lwt_main.run
let need = B.need
let sha raw = Digestif.SHA256.(to_hex (digest_string raw))
let expected_checks = 1
let reason = Octra_vm.Check_meter.reason
let kind = "circle_call_failed"
let circle_root store = run (S.get_tree_hash_at_path store ["circles"]) |> Option.get

let proofs () =
  List.fold_left (fun (live, reused) worker ->
    let row = K.Proof_keeper.stats worker in
    live + row.prepared, reused + row.reused) (0, 0)
    (K.Proof_keeper.members (Sys.getenv "OCTRA_PVAC_VERIFY_WORKER"))

let state_root store ledger =
  run (K.Ledger.flush_dirty_lwt ledger);
  run (S.get_batch_tree_hash store) |> Option.get

let fee_only store (tx : T.t) = B.batch store (fun () ->
  let ledger = K.Ledger.create store in
  K.Ledger.debit ledger tx.from tx.ou tx.nonce |> B.ok;
  run (K.Fee_state.note_checks store 1) |> B.ok;
  state_root store ledger)

let exercise graph store parent head owner tx prices first =
  let expected_root = fee_only store tx in
  let env = G.circle_env head owner and active = K.Rule_graph.Active in
  let attempt captured = B.batch store (fun () ->
    let ledger = K.Ledger.create store in
    let backend = G.circle_backend graph store parent head (Option.map (fun _ -> prices) captured) ledger in
    let account () = K.Ledger.find ledger tx.from in
    let before = account () and prior = circle_root store in
    let lanes = ref [] and receipt = ref None in
    let slot lane = lanes := lane :: !lanes; true in
    let save_receipt_raw ~tx_hash ~json =
      need "unexpected receipt" (tx_hash = T.hash tx && !receipt = None);
      receipt := Some json in
    let object_cost = G.circle_cost graph head and program_trust = Octra_vm.Program_trust.empty in
    let live, reused = proofs () in
    let result, state = match captured with
      | None ->
        let result, binding = run (N.Consensus_vm_transition.capture_circle ~slot ~save_receipt_raw ~backend ~env
          ~circle_mode:active ~wasm_compute_mode:active ~program_trust ~object_cost tx) in
        result, N.Consensus_circle_preverify.circle_state
          (K.Preverify_worker.state_hash head.state_root) (Option.get binding)
      | Some state ->
        let preverify = K.Preverify_commit.create [G.circle_receipt tx state] in
        run (N.Consensus_vm_transition.process_tx ~preverify ~slot ~save_receipt_raw ~backend ~env
          ~circle_mode:active ~wasm_compute_mode:active ~program_trust ~object_cost tx), state in
    let paid = match result with
      | Ok (X.Rejected_after_fee row) when row.error_type = kind && row.reason = reason -> row.fee
      | other -> failwith ("unexpected Circle outcome: " ^ fst (G.kind other)) in
    let raw = Option.get !receipt and after = account () in
    need "refusal did not charge the signed fee and nonce once"
      (Z.equal paid tx.ou && Z.equal (Z.sub before.balance after.balance) paid && after.nonce = before.nonce + 1);
    need "completed check differs" (state.transcript = [Guest.expected first] && !lanes = [K.Resource_lanes.Pvac]);
    need "refusal receipt differs" (P.field "success" raw = `Bool false && P.field "error" raw = `String reason
      && P.field "events" raw = `List [] && P.field "contract" raw = `String tx.to_);
    need "refusal kept contract or other state effects"
      (circle_root store = prior && state_root store ledger = expected_root);
    let live_after, reused_after = proofs () in
    Printf.printf "event = paid_refusal phase = %s fee = %s checks = %d slots = %d transcript = %d proof_live = %d proof_reused = %d receipt_sha256 = %s state = %s\n%!"
      (if Option.is_none captured then "capture" else "consume") (Z.to_string paid) (P.count raw)
      (List.length !lanes) (List.length state.transcript) (live_after-live) (reused_after-reused) (sha raw) expected_root;
    state, raw) in
  let state, raw = attempt None in
  let _, written = attempt (Some state) in
  need "Capture and Consume receipt bytes differ" (raw = written);
  raw

let check dir profile original members certify =
  B.ok (K.Pvac_verify_worker.ready_sync ());
  let dir = Filename.concat dir "paid-refusal" in
  Unix.mkdir dir 0o700;
  let owner, _ = Opening_cipher.owners () in
  let proof = Filename.concat (Filename.dirname (Unix.realpath Sys.executable_name)) "proof_key.bin" in
  let first, second = Guest.requests proof in
  let target = Filename.concat dir "irmin_store" and expected_commit = run (S.get_commit_hash original) |> Option.get in
  ignore (run (S.create_compact_store original ~expected_commit ~target) |> B.ok);
  Opening_cipher.copy original target;
  B.open_store dir (fun store ->
    ignore (G.record store owner);
    Guest.install store owner.address Guest.pair_id first [snd second];
    let start = Price_payment.anchor store in
    let graph = Price_lock.rules (G.packet ~rules:["fhe_work"; "circle_batch"] ~circle:true ~deploy:true store start profile) in
    let parent = Price_payment.first_block store graph members start 0.001 certify in
    let head = Price_payment.point store 11 parent.certificate.header.ts in
    let book = K.Fee_opening.read graph |> B.ok |> Option.get in
    let prices = run (K.Fee_state.block store book ~parent:head) |> B.ok in
    let price = K.Fee_state.check_price (Some prices) |> Option.get |> Z.to_int in
    let nonce = (K.Ledger.find (K.Ledger.create store) owner.address).nonce + 1 in
    let call ou = G.body owner T.CircleCall ~target:Guest.pair_id nonce ou (Some "[]") (fst first) in
    First_wallet.with_head head (fun () ->
      let (outcome, _), _, work, raw, _ = P.compare_modes graph store parent head prices owner (call P.reference) in
      need ("two-check reference = " ^ outcome) (outcome = "confirmed" && P.count raw = 2);
      let tx = call ((work + 999) / 1000) in
      Printf.printf "event = paid_refusal phase = reference work = %d ou = %s price = %d\n%!" work (Z.to_string tx.ou) price;
      need "Circle request signature differs" (tx.public_key = Some owner.public
        && K.Tx_signature.check (K.Tx_signature.of_graph graph) tx = Ok ());
      let prior = circle_root store in
      let raw = exercise graph store parent head owner tx prices first in
      let height = head.epoch_id + 1 in
      let cert, refused = G.block dir graph store members certify parent height owner [tx] [tx, kind] in
      need "committed refusal or Circle tree differs" (refused = [tx, reason] && circle_root store = prior
        && G.receipts dir graph [tx] = [Some raw]
        && G.rejected dir graph [tx] = [Some (tx.from, tx.to_, Z.to_string tx.amount, tx.nonce, kind, reason, height)]);
      let observed = P.count raw in
      Printf.printf "event = paid_refusal phase = committed height = %d votes = %d tx = %s certificate_sha256 = %s receipt_sha256 = %s checks = %d\n%!"
        height (List.length cert.certificate.precommits) (T.hash tx)
        (sha (Octra_consensus.C_parent_commit.encode cert)) (sha raw) observed;
      need (Printf.sprintf "refusal receipt checks: expected %d, observed %d" expected_checks observed)
        (observed = expected_checks)))