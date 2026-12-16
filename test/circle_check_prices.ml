(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module S = K.Store_irmin
module T = K.Transaction
module H = K.Head_record
module A = Opening_payment
module P = Price_payment
module G = Table_program
module Guest = Circle_check_guest
module J = Yojson.Safe
module N = Octra_node_runtime

let run = Lwt_main.run
let need = A.require

let field name raw = J.Util.member name (J.from_string raw)

let count raw = match field "checks" raw with
  | `Int value -> value
  | _ -> failwith "signed Circle receipt lacks integer checks"

let compare_modes graph store parent (head : H.t) prices owner tx =
  let captured, state, raw, lanes = Fee_store_case.batch store (fun () ->
    let backend = G.circle_backend graph store parent head None (K.Ledger.create store) in
    let saved = ref None and lanes = ref [] in
    let slot lane = lanes := lane :: !lanes; true in
    let save_receipt_raw ~tx_hash ~json =
      need "unexpected Circle receipt write" (tx_hash = T.hash tx && Option.is_none !saved);
      saved := Some json in
    let result, binding = run (N.Consensus_vm_transition.capture_circle ~slot ~save_receipt_raw
      ~backend ~env:(G.circle_env head owner) ~circle_mode:K.Rule_graph.Active
      ~wasm_compute_mode:K.Rule_graph.Active ~program_trust:Octra_vm.Program_trust.empty
      ~object_cost:(G.circle_cost graph head) tx) in
    let state = N.Consensus_circle_preverify.circle_state
      (K.Preverify_worker.state_hash head.state_root) (Option.get binding) in
    G.kind result, state, Option.get !saved, List.rev !lanes) in
  let gate = K.Preverify_commit.create [G.circle_receipt tx state] in
  let found, debit, work, written = G.circle_run ~preverify:gate graph store parent head (Some prices) owner tx in
  need ("Circle capture = " ^ fst captured ^ " consume = " ^ fst found)
    (captured = found && raw = written);
  need "Circle capture slot count differs" (count raw = List.length lanes
    && List.for_all (( = ) K.Resource_lanes.Pvac) lanes);
  found, debit, work, raw, state

let retry graph store parent head prices owner tx state raw =
  let module Shared = N.Consensus_epoch_apply_shared in
  Fee_store_case.batch store (fun () ->
    let ledger = K.Ledger.create store and env = G.circle_env head owner in
    let backend = G.circle_backend graph store parent head (Some prices) ledger in
    let rule read = read graph ~epoch:env.epoch_id |> Result.map_error K.Rule_graph.fault_message |> A.ok in
    let attempts = ref 0 and written = ref [] in
    let save_receipt_raw ~tx_hash ~json =
      need "retry changed the Circle receipt" (tx_hash = T.hash tx && raw = json);
      incr attempts;
      if !attempts = 1 then raise (K.Exec_resource.Unavailable Memory);
      written := json :: !written in
    let preverify = K.Preverify_commit.create [G.circle_receipt tx state] in
    let active = K.Rule_graph.Active in
    let runtime = Shared.{consensus_mode = true; current_epoch = (fun () -> env.epoch_id);
      backend = (fun () -> backend); env = (fun () -> env); log_shared = (fun ~tx_count:_ -> ());
      short = Fun.id; fatal = failwith; exit = (fun () -> failwith "unexpected exit");
      max_fhe_per_epoch = K.Private_slots.pvac_units; max_stealth_per_epoch = K.Private_slots.pvac_units;
      process_sender = (fun _ -> failwith "unexpected sender path");
      confirm_tx = (fun _ ~fee:_ -> ()); reject_tx = (fun _ ~fee:_ _ _ -> ());
      notify_confirmed = (fun _ _ -> ()); notify_rejected = (fun _ _ -> ());
      program_trust = Octra_vm.Program_trust.empty; circle_mode = active; wasm_compute_mode = active;
      object_cost = G.circle_cost graph head; owner_migration_mode = rule K.Rule_graph.owner_migration;
      cipher_mode = rule K.Rule_graph.cipher_migration; proof_mode = backend.proof_mode; math = backend.math;
      private_field_policy = rule K.Private_ledger.fields_at;
      legacy_replay = (fun ~epoch:_ ~address:_ ~cipher:_ -> failwith "unexpected legacy read");
      private_result_policy = (fun _ -> K.Private_result_policy.Recoverable);
      advance_validator_set = (fun () -> Lwt.return_unit)} in
    let shared = (Shared.runtime_deps ~preverify ~save_receipt_raw runtime).shared in
    let account () = K.Ledger.find ledger tx.from in
    let checks () = run (K.Fee_state.block_checks store) |> A.ok in
    let before = account () and prior = checks () in
    let result = try run (shared.process tx) with K.Private_slots.Full ->
      failwith "retried Circle found its own slots occupied" in
    need "retried Circle did not confirm once" (result = Ok (K.Epoch_exec.Confirmed tx.ou)
      && !attempts = 2 && !written = [raw] && checks () - prior = 2);
    let after = account () in
    need "retried Circle paid twice" (after.nonce = before.nonce + 1
      && Z.equal (Z.sub before.balance after.balance) tx.ou))

let reference = 100_000

let costs graph store parent head owner call expected =
  let book = K.Fee_opening.read graph |> A.ok |> Option.get in
  let prices = run (K.Fee_state.block store book ~parent:head) |> A.ok in
  let price = K.Fee_state.check_price (Some prices) |> Option.get |> Z.to_int in
  need "parent PVAC price differs" (price = 3000);
  let compare = compare_modes graph store parent head prices owner in
  let wrong = {head with H.state_root = String.make 64 'f'; epoch_index_root = None; ledger_state_root = None} in
  First_wallet.with_head wrong (fun () ->
    match G.circle_capture graph store parent head owner (call Guest.pair_id reference) with
    | exception N.Consensus_vm_transition.Policy_unavailable "Circle check price parent differs" -> ()
    | _ -> failwith "Circle captured with a different price parent");
  let (kind, paid), debit, work, raw, state = compare (call Guest.pair_id reference) in
  need ("two-check reference = " ^ kind) (kind = "confirmed" && paid = reference
    && debit = paid && work > 1_000_000 && count raw = 2 && state.transcript = expected);
  let offer = (work + 999) / 1000 + 2 * price in
  let exact = call Guest.pair_id offer and short = call Guest.pair_id (offer - 1) in
  let (kind, paid), debit, used, raw, state = compare exact in
  need "two-check Circle transcript differs" (state.transcript = expected);
  need ("exact Circle charge = " ^ kind) (kind = "confirmed" && paid = offer
    && debit = offer && work = used && count raw = 2);
  retry graph store parent head prices owner exact state raw;
  let (kind, paid), debit, _, raw, state = compare short in
  let started = List.length state.transcript in
  let prefix = List.filteri (fun index _ -> index < started) expected in
  need ("one raw below = " ^ kind) (String.starts_with ~prefix:"circle_call_failed:" kind
    && paid = offer - 1 && debit = paid && field "success" raw = `Bool false
    && count raw = started && state.transcript = prefix);
  let (kind, _), _, single, raw, _ = compare (call Guest.single_id reference) in
  need ("one-check reference = " ^ kind) (kind = "confirmed" && count raw = 1);
  let unpaid = (single + 999) / 1000 in
  let (kind, paid), debit, _, raw, state = compare (call Guest.single_id unpaid) in
  need ("unpaid first check = " ^ kind)
    (kind = "circle_call_failed:" ^ Octra_vm.Check_meter.reason && paid = unpaid
      && debit = paid && count raw = 0 && state.transcript = [] && field "success" raw = `Bool false);
  Printf.printf "event = circle_price work = %d single = %d price = %d exact = %d short = %d short_checks = %d unpaid = %d\n%!"
    work single price offer (offer - 1) started unpaid;
  exact

let committed ~window dir graph store members certify parent head owner exact =
  let pvac at = window graph store at K.Resource_lanes.Pvac in
  let before = pvac head and height = head.H.epoch_id + 1 in
  let cert, _ = G.block dir graph store members certify parent height owner [exact] [] in
  let next = P.point store height cert.certificate.header.ts in
  need "PVAC window did not record two checks" (Z.equal (pvac next) (Z.add before (Z.of_int 2)));
  match G.receipts dir graph [exact] with
  | [Some raw] -> need "stored Circle receipt differs"
      (count raw = 2 && field "success" raw = `Bool true)
  | _ -> failwith "stored Circle receipt missing"

let check ~deposit ~window dir profile original members certify =
  let proof = Filename.concat (Filename.dirname (Unix.realpath Sys.executable_name)) "proof_key.bin" in
  let dir = Filename.concat dir "circle-checks" in
  Unix.mkdir dir 0o700;
  let a, b = Opening_cipher.owners () in
  let payer, owner = if String.compare a.address b.address < 0 then a, b else b, a in
  let first, second = Guest.requests proof in
  let expected = List.map Guest.expected [first; second] in
  let target = Filename.concat dir "irmin_store" in
  let expected_commit = run (S.get_commit_hash original) |> Option.get in
  ignore (run (S.create_compact_store original ~expected_commit ~target) |> A.ok);
  Opening_cipher.copy original target;
  Fee_store_case.open_store dir (fun store ->
    ignore (G.record store owner);
    Guest.install store owner.address Guest.pair_id first [snd second];
    Guest.install store owner.address Guest.single_id first [];
    let start = P.anchor store in
    let rules = G.packet ~rules:["fhe_work"; "circle_batch"] ~circle:true ~deploy:true store start profile in
    let graph = Price_lock.rules rules in
    let parent = P.first_block store graph members start 0.001 certify in
    let head = P.point store 11 parent.certificate.header.ts in
    let nonce address = (K.Ledger.find (K.Ledger.create store) address).nonce + 1 in
    let call target fee = G.body owner T.CircleCall ~target (nonce owner.address) fee (Some "[]") (fst first) in
    First_wallet.with_head head (fun () ->
      let exact = costs graph store parent head owner call expected in
      let encrypt = deposit payer (nonce payer.address) 'e' in
      Circle_check_slots.check graph store members parent (head.epoch_id + 1) encrypt exact;
      committed ~window dir graph store members certify parent head owner exact))