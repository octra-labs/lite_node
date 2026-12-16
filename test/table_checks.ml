(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module S = K.Store_irmin
module H = K.Head_record
module T = K.Transaction
module C = Octra_consensus.C_types
module V = Octra_vm
module N = Octra_node_runtime
module P = Price_payment
module A = Opening_payment
module J = Yojson.Safe
module X = K.Epoch_exec
module G = Table_program
module Pay = Cipher_payment

let run = Lwt_main.run
let ok = A.ok
let need = A.require

let checks = "program Checks { state { n: int } constructor() { self.n = 0 } " ^
  "public fn one(owner: address, data: string, evidence: string, mark: string): bool { " ^
  "return fhe_verify_bound(fhe_load_pk(owner), fhe_deser(data), evidence, mark) } " ^
  "public fn two(owner: address, data: string, evidence: string, mark: string): bool { " ^
  "let pk = fhe_load_pk(owner) let ct = fhe_deser(data) let first = fhe_verify_bound(pk, ct, evidence, mark) " ^
  "let second = fhe_verify_bound(pk, ct, evidence, mark) return first && second } " ^
  "public fn undo(owner: address, data: string, evidence: string, mark: string): bool { " ^
  "let seen = fhe_verify_bound(fhe_load_pk(owner), fhe_deser(data), evidence, mark) require(false, \"after check\") return seen } " ^
  "public fn late(owner: address, data: string, evidence: string, mark: string): bool { " ^
  "let seen = fhe_verify_bound(fhe_load_pk(owner), fhe_deser(data), evidence, mark) " ^
  "let pk = fhe_load_pk(owner) let ct = fhe_deser(data) return seen } " ^
  "public fn idle(): int { return self.n } }"

let relay = "Program CheckRelay {\n  state { count: int }\n  constructor() { self.count = 0 }\n" ^
  "  fn relay(target: address, owner: address, data: string, evidence: string, mark: string): int {\n" ^
  "    let seen = call(target, \"one\", owner, data, evidence, mark)\n" ^
  "    require(to_string(seen) == \"true\", \"nested proof refused\")\n" ^
  "    self.count = 1\n    return 1\n  }\n}\n"

let relay_id = "oct" ^ String.make 44 '6'

let price = 3000

let evidence ~keyed (owner : Pay.wallet) =
  let blind = Pay.seed 'q' in
  let cipher = Pvac_ffi.enc_value_seeded owner.pk owner.sk 10L (Pay.seed 'p') in
  let proof = Pvac_ffi.make_zero_proof_amount ~keyed ~math:true owner.pk owner.sk cipher 10L blind in
  J.to_string (`List [`String owner.address; `String (Pay.b64 (Pvac_ffi.serialize_cipher cipher));
    `String (K.Crypto.FheBalance.encode_zero_proof proof); `String (Pay.b64 (Pvac_ffi.pedersen_commit_amount 10L blind))])

let field name raw = J.Util.member name (J.from_string raw)

let execute graph store (opening : C.parent_commit) (head : H.t) (owner : Cipher_payment.wallet) (tx : T.t) =
  let height = head.epoch_id + 1 in
  let book = K.Fee_opening.read graph |> ok |> Option.get in
  let prices = run (K.Fee_state.block store book ~parent:head) |> ok in
  let policy = N.Set_rule.policy graph height |> ok in
  let env = {X.chain_id = A.chain; epoch_id = height; proposer_addr = owner.address; validator_addrs = [];
    validator_pubkeys = []; prev_state_root = head.state_root; epoch_ts = 0.25; ready_state_root_at = None; ready_max_lag = -1} in
  let saved = ref None in
  Fee_store_case.batch store (fun () ->
    let fold = N.Set_rule.bind graph ~chain_id:A.chain ~parent:(Some opening) ~epoch:height |> ok in
    let backend = {(X.make_live_backend ~rules:graph store (K.Ledger.create store)) with X.prices = Some prices; fold;
      proof_mode = policy.standard_mode; math = policy.math} in
    let object_cost = K.Rule_graph.object_cost graph ~epoch:height = Ok K.Rule_graph.Active in
    let result = run (N.Consensus_vm_transition.process_tx ~save_receipt_raw:(fun ~tx_hash:_ ~json -> saved := Some json)
      ~backend ~env ~circle_mode:K.Rule_graph.Active ~wasm_compute_mode:K.Rule_graph.Active
      ~program_trust:V.Program_trust.empty ~object_cost tx) in
    need "reference check price differs" (K.Fee_state.check_price (Some prices) = Some (Z.of_int price));
    let effort, count = match !saved with
      | Some raw -> J.Util.to_int (field "effort" raw), (match field "checks" raw with `Int count -> count | _ -> -1)
      | None -> -1, -1 in
    fst (G.kind result), effort, count)

let measure graph store opening head owner tx =
  let found, effort, count = execute graph store opening head owner tx in
  need ("reference check call refused = " ^ found) (found = "confirmed");
  effort, count

let quoted ~count ~work = count * price + if work <= 1_000_000 then 0 else (work + 999) / 1000

let window graph store (head : H.t) lane =
  let book = K.Fee_opening.read graph |> ok |> Option.get in
  let tariff = List.find (fun (tariff : K.Fee_policy.tariff) -> tariff.priced.lane = lane) book.tariffs in
  (run (K.Fee_state.read store tariff.priced head) |> ok).work

let deposit (wallet : Cipher_payment.wallet) nonce seed =
  let tx = Pay.operation ~nonce ~fee:price ~timestamp:0.25 wallet T.EncryptOp 10L
    (Pvac_ffi.enc_value_seeded wallet.pk wallet.sk 10L (Pay.seed seed)) (Pay.seed 'i') [] in
  G.sign wallet tx price

let shown (result : X.exec_result) (tx : T.t) =
  let same (seen : T.t) = T.hash seen = T.hash tx in
  match List.find_opt (fun (seen, _) -> same seen) result.artifacts.confirmed,
        List.find_opt (fun (row : X.tx_reject) -> same row.tx) result.artifacts.rejected with
  | Some _, _ -> "confirmed"
  | None, Some row -> "rejected " ^ row.error_type ^ " " ^ row.reason
  | None, None -> "absent"

let slots graph store members (parent : C.parent_commit) height txs =
  let txs = T.consensus_order txs in
  let third = List.nth txs 2 and kept = List.filteri (fun index _ -> index < 2) txs in
  let stamp = 0.25 *. float_of_int (height - 11) and root = run (S.state_hash store) in
  let receipts = K.Preverify_commit.receipts_of_strings (P.prepare graph store height txs) |> ok in
  let propose txs () =
    let receipts = List.filter (fun (receipt : K.Preverify_receipt.t) ->
      List.exists (fun tx -> T.hash tx = receipt.tx_hash) txs) receipts in
    A.proposed ~receipts ~max_fhe:8 graph store (K.Ledger.create store) members (Some parent) height stamp root txs in
  let author txs =
    let deferred = ref [] in
    let authored, partial = run (K.Exec_resource.preview ~accept:(fun () -> true)
      ~defer:(fun hash _ -> deferred := hash :: !deferred) (propose txs)) in
    authored, partial, !deferred in
  let authored, partial, deferred = author txs in
  let seen = Result.fold ~ok:(fun result -> shown result third) ~error:Fun.id authored in
  need ("author slot deferral differs deferred = " ^ string_of_int (List.length deferred) ^ " third = " ^ seen ^ " hash = " ^ T.hash third)
    (partial && deferred = [T.hash third]);
  let retried, again, held = author kept in
  let confirmed = Result.fold ~ok:(fun (result : X.exec_result) -> List.map fst result.artifacts.confirmed) ~error:(fun _ -> []) retried in
  need ("author retry differs = " ^ Result.fold ~ok:(fun _ -> "accepted") ~error:Fun.id retried)
    (not again && held = [] && confirmed = kept);
  let checked = run (propose txs ()) in
  let reason = Result.fold ~ok:(fun _ -> "accepted") ~error:Fun.id checked in
  need ("checker slot refusal differs = " ^ reason) (G.holds reason "block private units exceed slots");
  third, seen, reason

let relayed dir profile original members certify =
  let dir = Filename.concat dir "relay" in
  Unix.mkdir dir 0o700;
  let owner, _ = Opening_cipher.owners () in
  let expected_commit = run (S.get_commit_hash original) |> Option.get in
  let target = Filename.concat dir "irmin_store" in
  ignore (run (S.create_compact_store original ~expected_commit ~target) |> ok);
  Opening_cipher.copy original target;
  Fee_store_case.open_store dir (fun store ->
    let program = G.record ~body:checks store owner in
    let compiled = V.Oct_compile.compile relay in
    Option.iter failwith compiled.error;
    ignore (Circle_proposal.install store owner.address relay_id K.Circles.Octb compiled.bytecode);
    run (K.Circle_deploy.allow_calls store (run (S.get_circle_info store relay_id) |> Option.get));
    let first = P.anchor store in
    let graph = Price_lock.rules (G.packet ~rules:["fhe_work"; "circle_batch"] ~circle:true ~deploy:true store first profile) in
    let parent = P.first_block store graph members first 0.001 certify in
    let head = P.point store 11 parent.C.certificate.header.ts in
    let keyed = K.Rule_graph.proof_key graph ~epoch:(head.epoch_id + 1) = Ok K.Rule_graph.Active in
    let params = match J.from_string (evidence ~keyed owner) with
      | `List items -> J.to_string (`List (`String program :: items))
      | _ -> failwith "relay evidence differs" in
    let nonce = (K.Ledger.find (K.Ledger.create store) owner.address).nonce in
    let call fee = G.body owner T.CircleCall ~target:relay_id (nonce + 1) fee (Some params) "relay" in
    First_wallet.with_head head (fun () ->
      let book = K.Fee_opening.read graph |> ok |> Option.get in
      let prices = run (K.Fee_state.block store book ~parent:head) |> ok in
      need "nested parent check price differs" (K.Fee_state.check_price (Some prices) = Some (Z.of_int price));
      let compare fee = Circle_check_prices.compare_modes graph store parent head prices owner (call fee) in
      let (reference, _), _, work, raw, _ = compare 20_000 in
      need ("nested reference = " ^ reference)
        (reference = "confirmed" && work > 0 && Circle_check_prices.count raw = 1);
      let offer = quoted ~count:1 ~work in
      let (found, charged), debit, used, raw, _ = compare offer in
      need ("nested check = " ^ found) (found = "confirmed" && charged = offer && debit = offer
        && used = work && Circle_check_prices.count raw = 1 && field "success" raw = `Bool true);
      if offer > price then begin
        let (short, charged), debit, _, raw, _ = compare (offer - 1) in
        need ("nested one raw below = " ^ short) (String.starts_with ~prefix:"circle_call_failed:" short
          && charged = offer - 1 && debit = charged && field "success" raw = `Bool false)
      end;
      let (denied, charged), debit, _, raw, _ = compare (price - 1) in
      need ("nested check below price = " ^ denied)
        (denied = "circle_call_failed:" ^ V.Check_meter.reason && charged = price - 1
          && debit = charged && Circle_check_prices.count raw = 0 && field "success" raw = `Bool false);
      let asked = G.work_params ~params relay_id "relay" owner.address in
      let quote = G.circle_read graph store head asked in
      need ("relay estimate differs: " ^ J.to_string quote) (Fee_quote.field "ou_needed" quote = `String (string_of_int offer)
        && Fee_quote.field "checks" quote = `Int 1 && Fee_quote.field "work" quote = `String (string_of_int work)
        && Fee_quote.field "check_price" quote = `String (string_of_int price));
      let moved = G.circle_read ~heads:(G.moving head {head with H.epoch_id = head.epoch_id + 1}) graph store head asked in
      need ("moved refusal differs: " ^ J.to_string moved) (Fee_quote.field "code" moved = `Int 110
        && Fee_quote.field "error" moved = `String "service unavailable");
      found))

let start_workers () =
  ok (K.Pvac_verify_worker.ready_sync ());
  let workers = K.Proof_keeper.members (Sys.getenv "OCTRA_PVAC_VERIFY_WORKER") in
  need "work estimate has no prepared worker pool" (List.length workers = K.Pvac_verify_worker.capacity);
  workers

let accepted workers = List.fold_left (fun n worker -> n + (K.Proof_keeper.stats worker).accepted) 0 workers

let circle_blocks dir profile original members certify =
  let workers = start_workers () in
  let found = relayed dir profile original members certify in
  let accepted = accepted workers in
  need "Circle relay did not use the prepared worker pool" (accepted > 0);
  Printf.printf "event = table_checks relay = %s workers = %d accepted = %d\n%!" found (List.length workers) accepted;
  Circle_check_prices.check ~deposit ~window dir profile original members certify

let check dir profile original members certify =
  let workers = start_workers () in
  let dir = Filename.concat dir "checks" in
  let copy = Filename.concat dir "replay" in
  List.iter (fun root -> Unix.mkdir root 0o700) [dir; copy];
  let owner, other = Opening_cipher.owners () in
  let expected_commit = run (S.get_commit_hash original) |> Option.get in
  let target = Filename.concat dir "irmin_store" in
  ignore (run (S.create_compact_store original ~expected_commit ~target) |> ok);
  Opening_cipher.copy original target;
  let first, kept, saved, refused, written = Fee_store_case.open_store dir (fun store ->
    let program = G.record ~body:checks store owner in
    let first = P.anchor store in
    let raw = G.packet ~rules:["fhe_work"] ~deploy:true store first profile in
    Out_channel.with_open_bin (Filename.concat dir "rules.json") (fun out -> output_string out raw);
    let graph = Price_lock.rules raw in
    let opening = P.first_block store graph members first 0.001 certify in
    Opening_chain.save (Filename.concat dir "11") opening [];
    let replay = Filename.concat copy "irmin_store" in
    ignore (run (S.create_compact_store store ~expected_commit:(run (S.get_commit_hash store) |> Option.get) ~target:replay) |> ok);
    Opening_cipher.copy store replay;
    let head = P.point store 11 opening.C.certificate.header.ts in
    let height = head.epoch_id + 1 in
    let keyed = K.Rule_graph.proof_key graph ~epoch:height = Ok K.Rule_graph.Active in
    let args = evidence ~keyed owner in
    let nonce = (K.Ledger.find (K.Ledger.create store) owner.address).nonce in
    let by wallet name at fee = G.body wallet T.ProgramExec ~target:program at fee (Some (if name = "idle" then "[]" else args)) name in
    let call = by owner in
    let one_work, one_count = First_wallet.with_head head (fun () -> measure graph store opening head owner (call "one" (nonce + 1) 10_000)) in
    let two_work, two_count = First_wallet.with_head head (fun () -> measure graph store opening head owner (call "two" (nonce + 1) 10_000)) in
    need ("reference counts differ one = " ^ string_of_int one_count ^ " two = " ^ string_of_int two_count)
      (one_count = 1 && two_count = 2);
    let one = quoted ~count:1 ~work:one_work and two = quoted ~count:2 ~work:two_work in
    let live = K.Ledger.create store in
    let before = G.observed store live owner in
    let asked ?validator (head : H.t) name = First_wallet.with_head head (fun () ->
      G.program_read ~ledger:live ?validator graph store head (G.work_params ~params:args program name owner.address)) in
    let folded = Table_batch.folded head in
    let held = asked ~validator:true head "one" in
    need ("validator estimate differs: " ^ J.to_string held) (Fee_quote.field "code" held = `Int 110
      && Fee_quote.field "data" held = `String "work estimate needs a node outside the validator set");
    let prior = accepted workers in
    let single_reply = asked folded "one" in
    let pair_reply = asked head "two" in
    let matches (head : H.t) json ~work ~count ~ou = G.text "work" json = string_of_int work
      && Fee_quote.field "checks" json = `Int count && G.text "ou_needed" json = string_of_int ou
      && G.text "check_price" json = string_of_int price && G.text "parent_root" json = head.state_root in
    need ("check estimate differs one = " ^ J.to_string single_reply ^ " two = " ^ J.to_string pair_reply)
      (matches folded single_reply ~work:one_work ~count:1 ~ou:one && matches head pair_reply ~work:two_work ~count:2 ~ou:two);
    let warm = accepted workers - prior in
    need "Program estimate did not use the prepared worker pool" (warm > 0);
    Printf.printf "event = estimate_proofs workers = %d accepted = %d\n%!" (List.length workers) warm;
    need "check estimate changed state" (G.observed store live owner = before);
    let late_work, late_count = First_wallet.with_head head (fun () -> measure graph store opening head owner (call "late" (nonce + 1) 10_000)) in
    let late = quoted ~count:1 ~work:late_work in
    let outcome name fee = First_wallet.with_head head (fun () ->
      let found, _, _ = execute graph store opening head owner (call name (nonce + 1) fee) in found) in
    let paid found = String.starts_with ~prefix:"program_exec_failed:" found in
    let pair_short = outcome "two" (two - 1) and late_exact = outcome "late" late and late_short = outcome "late" (late - 1) in
    need ("grant after a check differs two = " ^ pair_short ^ " late = " ^ late_exact ^ " short = " ^ late_short
      ^ " late_work = " ^ string_of_int late_work)
      (late_count = 1 && late_work - one_work >= 1_000_000 && paid pair_short && late_exact = "confirmed" && paid late_short
        && late_short <> "program_exec_failed:" ^ V.Check_meter.reason);
    let pair = call "two" (nonce + 1) two in
    let cert, _ = First_wallet.with_head head (fun () ->
      G.block dir graph store members certify opening height owner [pair] []) in
    let next = P.point store height cert.C.certificate.header.ts in
    need "pvac window differs after two checks" (Z.equal (window graph store next K.Resource_lanes.Pvac) (Z.of_int 2)
      && Z.equal (window graph store next K.Resource_lanes.Fhe) Z.zero);
    let single = call "one" (nonce + 2) one and undo = call "undo" (nonce + 3) 10_000 in
    let cert, why = First_wallet.with_head next (fun () ->
      G.block dir graph store members certify cert (height + 1) owner [single; undo] [undo, "program_exec_failed"]) in
    need ("undo refusal differs = " ^ List.assoc undo why) (List.assoc undo why = "execution reverted [after check]");
    let next = P.point store (height + 1) cert.C.certificate.header.ts in
    let short = call "one" (nonce + 4) (one - 1) and idle = call "idle" (nonce + 5) 1000 in
    let cert, why = First_wallet.with_head next (fun () ->
      G.block dir graph store members certify cert (height + 2) owner [short; idle] [short, "program_exec_failed"]) in
    need ("short check refusal differs = " ^ List.assoc short why) (List.assoc short why = V.Check_meter.reason);
    let next = P.point store (height + 2) cert.C.certificate.header.ts in
    let spare = (K.Ledger.find (K.Ledger.create store) other.address).nonce in
    let last = call "one" (nonce + 7) 10_000 in
    let third, _, reason = First_wallet.with_head next (fun () ->
      slots graph store members cert (height + 3) [deposit owner (nonce + 6) 'e'; deposit other (spare + 1) 'f'; last]) in
    need "slot case order differs" (T.hash third = T.hash last);
    let early = by other "one" (spare + 1) 10_000 and native = deposit owner (nonce + 6) 'h' in
    let waited, attempt, refused = First_wallet.with_head next (fun () ->
      slots graph store members cert (height + 3) [early; deposit other (spare + 2) 'g'; native]) in
    need ("native unit after a check differs = " ^ refused) (T.hash waited = T.hash native);
    Printf.printf "event = table_checks native_wait = %s first_attempt = %s\n" (T.hash native) attempt;
    let kept = [pair; single; undo; short; idle] in
    let saved = G.receipts dir graph kept in
    let counts = List.map (fun raw -> Option.map (fun raw -> field "checks" raw) raw) saved in
    need "receipt counts differ" (counts = List.map (fun count -> Some (`Int count)) [2; 1; 1; 0; 0]);
    need "estimated pair work differs" (Option.map (field "effort") (List.hd saved) = Some (`Int two_work));
    Printf.printf "event = table_checks estimate_one = %s estimate_two = %s ou_one = %s ou_two = %s\n"
      (G.text "work" single_reply) (G.text "work" pair_reply) (G.text "ou_needed" single_reply) (G.text "ou_needed" pair_reply);
    Printf.printf "event = table_checks one_work = %d two_work = %d one = %d two = %d price = %d slots = %s\n"
      one_work two_work one two price reason;
    Printf.printf "event = table_checks late_work = %d late = %d two_short = %s late_exact = %s late_short = %s\n"
      late_work late pair_short late_exact late_short;
    first, kept, saved, [undo; short], G.rejected dir graph [undo; short]) in
  let exe = Unix.realpath Sys.executable_name in
  need "check cold replay failed" (run (Lwt_process.exec (exe, [|exe; "--read-table-program"; dir; H.to_json first|]))
    = Unix.WEXITED 0);
  let graph = Price_lock.rules (In_channel.with_open_bin (Filename.concat dir "rules.json") In_channel.input_all) in
  need "replayed check rows differ" (G.receipts copy graph kept = saved && G.rejected copy graph refused = written
    && List.for_all Option.is_some saved && List.for_all Option.is_some written);
  print_endline "event = table_checks cold = passed";
  circle_blocks dir profile original members certify