(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module S = K.Store_irmin
module H = K.Head_record
module T = K.Transaction
module C = Octra_consensus.C_types
module V = Octra_vm
module N = Octra_node_runtime
module R = K.Rule_graph
module P = Price_payment
module A = Opening_payment
module X = K.Epoch_exec
module W = Octra_net.Oce1
module G = Table_program

let run = Lwt_main.run
let ok = A.ok
let need = A.require

let domain = "rule.reads"

let root = Digestif.SHA256.(to_hex (digest_string "rule reads"))

let other = Digestif.SHA256.(to_hex (digest_string "other compiler"))

let missing = "rule anchor missing epoch = 7"

let differs = "Program compiler stamp differs"

let unassigned = "program_exec_failed:paid reason = program calls not assigned"

let unlinked = "program_deploy_rejected:paid reason = linked input fields differ"

let required = ["validator_quorum"; "stake"; "seatless"; "standard"; "math"; "proof_key"; "cipher_migration"]

let checked = ["program_source"; "tx_envelope"; "vm_bytes"; "proof_exec"; "scalar_work"; "fhe_work"; "program_records";
  "program_result"; "source_create"; "circle"; "wasm_compute"; "tx_network"]

let tags = ["program_factory"; "archived_calls"; "program_bytes"; "program_xcalls"]

let table ?(stamp = V.Source_stamp.id) ?(names = checked) ?(tag = "") head =
  let tagged name = name = tag in
  let calls = List.exists tagged ["program_factory"; "archived_calls"; "program_xcalls"] in
  let stored = List.exists tagged ["program_factory"; "archived_calls"] in
  let slot_stamp = if List.exists tagged ["archived_calls"; "program_bytes"; "program_xcalls"] then Some stamp else None in
  let tx_domain = if List.mem "tx_network" names then Some domain else None in
  let plan = R.{anchor_epoch = 7; anchor_state_root = root; activation_epoch = 8} in
  let present = ref true in
  let root_at at = if at = 7 && !present then R.Root root else R.Missing in
  let rows = R.startup_checks (R.create ~chain_id:A.chain ~root_at) |> List.map (fun (row : R.check) ->
    row.name, if List.mem row.name (required @ names) then Some plan else None) |> List.sort compare in
  let digest = Octra_net.Hash_domain.hash_encoded_hex "octra:continuation_rules" (fun buf ->
    W.put_string buf A.chain;
    W.put_u64 buf 7L;
    W.put_string buf root;
    W.put_u64 buf 8L;
    W.put_option W.put_u64 buf (Some 8L);
    W.put_list (fun buf (name, rule) -> W.put_string buf name; W.put_bool buf (Option.is_some rule)) buf rows;
    Option.iter (fun value -> W.put_string buf "program_slots"; W.put_string buf value) slot_stamp;
    if calls then W.put_string buf "program_calls";
    if stored then (W.put_string buf "stored_programs"; W.put_string buf (R.program_directory []));
    List.iter (fun name -> if tagged name then W.put_string buf name) tags;
    Option.iter (fun value -> W.put_string buf "tx_domain"; W.put_string buf value) tx_domain) in
  let graph = R.open_table ?tx_domain ?slot_stamp ~program_calls:calls ~program_factory:(tagged "program_factory")
    ~archived_calls:(tagged "archived_calls") ~program_bytes:(tagged "program_bytes") ~program_xcalls:(tagged "program_xcalls")
    ?stored_programs:(if stored then Some ([], fun _ -> None) else None) ~chain_id:A.chain ~table_hash:digest ~root_at rows
    ~round_epoch:(Some 8L) |> ok in
  present := head;
  graph

let shown action = match action () with
  | Ok (X.Confirmed _) -> "confirmed"
  | Ok (X.Rejected_after_fee row) -> row.error_type ^ ":paid reason = " ^ row.reason
  | Error (kind, why) -> kind ^ " reason = " ^ why
  | exception N.Local_fault.Policy_unavailable why -> "local reason = " ^ why

let kind found = List.hd (String.split_on_char ':' (List.hd (String.split_on_char ' ' found)))

let executor graph store (opening : C.parent_commit) (head : H.t) prices =
  let height = head.epoch_id + 1 in
  let policy = N.Set_rule.policy graph height |> ok in
  let fold = N.Set_rule.bind graph ~chain_id:A.chain ~parent:(Some opening) ~epoch:height |> ok in
  let object_cost = R.object_cost graph ~epoch:height = Ok R.Active in
  fun ledger saved rules (tx : T.t) ->
    let env = {X.chain_id = A.chain; epoch_id = height; proposer_addr = tx.from; validator_addrs = []; validator_pubkeys = [];
      prev_state_root = head.state_root; epoch_ts = 0.25; ready_state_root_at = None; ready_max_lag = -1} in
    let backend = {(X.make_live_backend ~rules store ledger) with X.prices = Some prices; fold;
      proof_mode = policy.standard_mode; math = policy.math} in
    run (N.Consensus_vm_transition.process_tx ~save_receipt_raw:(fun ~tx_hash ~json:_ -> saved := tx_hash :: !saved)
      ~backend ~env ~circle_mode:R.Active ~wasm_compute_mode:R.Active ~program_trust:V.Program_trust.empty ~object_cost tx)

let observed store ledger (owner : Cipher_payment.wallet) () =
  run (K.Ledger.flush_dirty_lwt ledger);
  (K.Ledger.find ledger owner.address : K.Ledger_types.account), run (S.get_batch_tree_hash store)

let site execute store owner name tag tx readable =
  Fee_store_case.batch store (fun () ->
    let ledger = K.Ledger.create store and saved = ref [] in
    let state = observed store ledger owner in
    let before = state () in
    let found = shown (fun () -> execute ledger saved (table ~tag false) tx) in
    need (name ^ " read differs found = " ^ found) (found = "local reason = " ^ missing);
    need (name ^ " fault moved the state") (state () = before && !saved = []);
    let row = shown (fun () -> execute ledger saved (table ~tag true) tx) in
    need (name ^ " readable row differs found = " ^ row) (row = readable);
    kind row)

let charged execute store owner (tx : T.t) =
  Fee_store_case.batch store (fun () ->
    let ledger = K.Ledger.create store and saved = ref [] in
    let state = observed store ledger owner in
    let before, hash = state () in
    let found = shown (fun () -> execute ledger saved (table ~stamp:other ~tag:"program_xcalls" true) tx) in
    need ("stamp read differs found = " ^ found) (found = "local reason = " ^ differs);
    need "stamp fault moved the state" (state () = (before, hash) && !saved = []);
    let refused = shown (fun () -> execute ledger saved (table ~tag:"program_xcalls" true) tx) in
    let after, _ = state () in
    need ("stamp refusal differs found = " ^ refused)
      (refused = unlinked && Z.equal (Z.sub before.balance after.balance) tx.ou && after.nonce = before.nonce + 1);
    kind refused)

let linked store height (tx : T.t) =
  let check ?(epoch = height) rules = match N.Program_link_input.check_signed ~rules ~epoch ~store
      ~journal:(V.Program_journal.create ()) ~scalar:true ~limit:(Z.of_int 1_000_000) tx with
    | Ok _ -> "checked"
    | Error why -> "refused reason = " ^ why
    | exception N.Local_fault.Policy_unavailable why -> "local reason = " ^ why in
  let plain = check (table ~names:["tx_network"] true) in
  need ("linked refusal differs found = " ^ plain) (plain = "refused reason = checked source calls are not active");
  let stamped = check (table ~stamp:other ~tag:"program_xcalls" true) in
  need ("linked stamp differs found = " ^ stamped) (stamped = "local reason = " ^ differs);
  let absent = check (table ~tag:"program_xcalls" false) in
  need ("linked read differs found = " ^ absent) (absent = "local reason = " ^ missing);
  let fields = check (table ~tag:"program_xcalls" true) in
  need ("linked fields differ found = " ^ fields) (fields = "refused reason = linked input fields differ");
  let bare () = R.create ~chain_id:Source_case.chain ~root_at:(fun _ -> R.Missing) in
  need "bare graph differs" (Result.is_error (R.program_source (bare ()) ~epoch:Source_case.epoch)
    && K.Tx_signature.assigned (Some (bare ())) ~chain_id:Source_case.chain ~epoch:(Int64.of_int Source_case.epoch) = Ok (Network Source_case.chain));
  let unsigned = check ~epoch:Source_case.epoch (bare ()) in
  let fault = R.program_source (bare ()) ~epoch:Source_case.epoch |> Result.get_error |> R.fault_message in
  need ("bare refusal differs found = " ^ unsigned)
    (unsigned = "local reason = " ^ fault)

let estimate () =
  let unavailable error = match N.Work_estimate.failed error with
    | Some (N.Work_estimate.Unavailable reason) -> Some reason
    | _ -> None in
  need "estimate fault differs" (unavailable (N.Local_fault.Policy_unavailable missing) = Some missing
    && unavailable Out_of_memory = Some "work estimate resources unavailable"
    && Option.is_none (N.Work_estimate.failed Not_found));
  "unavailable"

let check dir profile original members certify =
  let estimate = estimate () in
  let dir = Filename.concat dir "rule_reads" in
  Unix.mkdir dir 0o700;
  let expected_commit = run (S.get_commit_hash original) |> Option.get in
  let target = Filename.concat dir "irmin_store" in
  ignore (run (S.create_compact_store original ~expected_commit ~target) |> ok);
  Opening_cipher.copy original target;
  let owner, _ = Opening_cipher.owners () in
  let factory, archived, bytes, xcalls, source, deploy, stamp = Fee_store_case.open_store dir (fun store ->
    let recorded = G.record store owner in
    let first = P.anchor store in
    let graph = Price_lock.rules (G.packet ~deploy:true store first profile) in
    let opening = P.first_block store graph members first 0.001 certify in
    let head = P.point store 11 opening.C.certificate.header.ts in
    let height = head.epoch_id + 1 in
    let book = K.Fee_opening.read graph |> ok |> Option.get in
    let prices = run (K.Fee_state.block store book ~parent:head) |> ok in
    need "rule read table pays no refusal" (K.Fee_state.pays_refusal (Some prices) T.ProgramExec
      && K.Fee_state.pays_refusal (Some prices) T.ProgramDeploy);
    let nonce = (K.Ledger.find (K.Ledger.create store) owner.address).nonce in
    let call = G.body owner T.ProgramExec ~target:recorded (nonce + 1) 5000 (Some "[true]") "place" in
    let raw = "{\"source\":\"x\"}" in
    let payload = Base64.encode_exn raw in
    let deploy = Table_link.signed (K.Tx_signature.Scoped (A.chain, domain)) owner T.ProgramDeploy
      ~target:(V.Program.addr_from_code raw owner.address (nonce + 1)) (nonce + 1) (G.least (String.length payload))
      (Some "[]") payload in
    let execute = executor graph store opening head prices in
    let rows = First_wallet.with_head head (fun () ->
      let site = site execute store owner in
      let factory = site "factory" "program_factory" call "confirmed" in
      let archived = site "archived" "archived_calls" call "confirmed" in
      let bytes = site "bytes" "program_bytes" call unassigned in
      let xcalls = site "xcalls" "program_xcalls" call "confirmed" in
      let source = site "source" "" call unassigned in
      let deployed = site "deploy" "program_xcalls" deploy unlinked in
      let stamp = charged execute store owner deploy in
      factory, archived, bytes, xcalls, source, deployed, stamp) in
    linked store height deploy;
    rows) in
  Printf.printf "event = rule_reads factory = %s archived = %s bytes = %s xcalls = %s source = %s deploy = %s stamp = %s estimate = %s linked = passed status = passed\n%!"
    factory archived bytes xcalls source deploy stamp estimate