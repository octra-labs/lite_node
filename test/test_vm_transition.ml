(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Program = Octra_vm.Program
module ProgramVM = Octra_vm.Program_vm
module Circles = Octra_core.Circles
module Circle_code =
  Octra_node_runtime.Consensus_circle_code_check
module Epoch_exec = Octra_core.Epoch_exec
module Program_package = Octra_vm.Program_package
module Program_trust = Octra_vm.Program_trust
module Store = Octra_core.Store_irmin
module Transaction = Octra_core.Transaction
module Transition = Octra_node_runtime.Consensus_vm_transition

let fail message =
  failwith ("test_vm_transition: " ^ message)

let expect label condition =
  if not condition then fail label

let rec remove_tree path =
  if Sys.file_exists path then
    if Sys.is_directory path then begin
      Sys.readdir path
      |> Array.iter (fun name -> remove_tree (Filename.concat path name));
      Unix.rmdir path
    end else
      Sys.remove path

let rec make_dir path =
  if not (Sys.file_exists path) then begin
    let parent = Filename.dirname path in
    if not (String.equal parent path) then make_dir parent;
    Unix.mkdir path 0o755
  end

let with_store label run =
  let root =
    Filename.concat
      (Sys.getcwd ())
      (Printf.sprintf
         "runtime_data/consensus_vm_transition/%s_%d"
         label
         (Unix.getpid ()))
  in
  remove_tree root;
  make_dir root;
  let store = Lwt_main.run (Store.open_store (Filename.concat root "irmin")) in
  let result = try Ok (run store) with error -> Error error in
  let closed = try
    Lwt_main.run (Store.close store);
    remove_tree root;
    Ok ()
  with error -> Error error in
  match result, closed with
  | Ok value, Ok () -> value
  | Error error, Ok () | Ok _, Error error -> raise error
  | Error error, Error closing ->
    fail (Printf.sprintf "run = %s close = %s"
      (Printexc.to_string error) (Printexc.to_string closing))

let source_first = {|
Program ConsensusCounter {
  state {
    counter: int
  }

  constructor() {
    self.counter = 0
  }

  fn inc(): int {
    self.counter = self.counter + 1
    return self.counter
  }

  view fn count(): int {
    return self.counter
  }
}
|}

let source_next = {|
Program ConsensusCounter {
  state {
    counter: int
  }

  constructor() {
    self.counter = 0
  }

  fn inc(): int {
    self.counter = self.counter + 2
    return self.counter
  }

  view fn count(): int {
    return self.counter
  }
}
|}

let release_private_key = String.make 32 '\042'

let release_key () =
  match Mirage_crypto_ec.Ed25519.priv_of_octets release_private_key with
  | Error _ -> fail "release private key invalid"
  | Ok private_key ->
    {
      Octra_vm.Program_attestation.id = "vm-transition-release";
      public_key =
        Mirage_crypto_ec.Ed25519.pub_to_octets
          (Mirage_crypto_ec.Ed25519.pub_of_priv private_key);
    }

let historical_trust () =
  let release_key = release_key () in
  match
    Program_trust.of_env (fun name ->
      if String.equal name "OCTRA_PROGRAM_RELEASE_KEYS" then
        Some
          (release_key.id ^ "=" ^ Base64.encode_exn release_key.public_key)
      else
        None)
  with
  | Ok trust -> trust
  | Error error -> fail (Program_trust.error_message error)

let compile ?xcalls source =
  let compiled = match xcalls with
    | None -> Octra_vm.Oct_compile.compile_program source
    | Some specs -> Octra_vm.Oct_compile.compile_program_with_xcalls source specs in
  let compiled =
    Octra_vm.Oct_compile.attest_program
      ~key_id:(release_key ()).id
      ~private_key:release_private_key
      compiled
  in
  match compiled.error with
  | Some error -> fail error
  | None ->
    let raw =
      match compiled.program_envelope with
      | Some value -> value
      | None -> fail "program envelope missing"
    in
    raw, Base64.encode_exn raw

let tamper raw =
  let bytes = Bytes.of_string raw in
  let index = Bytes.length bytes - 1 in
  Bytes.set bytes index
    (Char.chr (Char.code (Bytes.get bytes index) lxor 1));
  Bytes.unsafe_to_string bytes

let env =
  {
    Epoch_exec.chain_id = "vm-transition-test";
    epoch_id = 17;
    proposer_addr = "oct_proposer";
    validator_addrs = [];
    validator_pubkeys = [];
    prev_state_root = String.make 64 'b';
    epoch_ts = 170.;
    ready_state_root_at = None;
    ready_max_lag = -1;
  }

let tx ~owner ~target ~nonce ~op_type ~payload ~message =
  {
    Transaction.from = owner;
    to_ = target;
    amount = Z.zero;
    nonce;
    ou = Z.of_int 10;
    timestamp = 0.;
    signature = "";
    public_key = None;
    message;
    op_type;
    encrypted_data = payload;
  }

let process ?(env = env) ?(program_trust = Program_trust.empty) ?preverify ?save_receipt_raw backend transaction =
  Lwt_main.run
    (Transition.process_tx
       ?preverify
       ?save_receipt_raw
       ~backend
       ~env
       ~circle_mode:Octra_core.Rule_graph.Prior
       ~wasm_compute_mode:Octra_core.Rule_graph.Active
       ~program_trust
       ~object_cost:false
       transaction)

let vault_code () =
  let path = Filename.concat (Filename.dirname Sys.executable_name) "vault.wasm" in
  let channel = open_in_bin path in
  Fun.protect ~finally:(fun () -> close_in channel)
    (fun () -> really_input_string channel (in_channel_length channel))

let capture_call ?save_receipt_raw ~ledger ~store ~backend ~env transaction =
  let snapshot = Lwt_main.run (Octra_core.Ledger.hash ledger)
    |> Octra_core.Preverify_worker.state_hash in
  Octra_core.Ledger.begin_journal ledger |> Result.get_ok;
  let saved = Store.save_batch store |> Result.get_ok in
  let result, binding = Fun.protect
    ~finally:(fun () -> Octra_core.Tx_savepoint.restore ledger store saved)
    (fun () -> Lwt_main.run (Transition.capture_circle ?save_receipt_raw
      ~circle_mode:Octra_core.Rule_graph.Active ~wasm_compute_mode:Octra_core.Rule_graph.Active
      ~backend ~env ~program_trust:Program_trust.empty ~object_cost:false transaction)) in
  snapshot, result, binding

let expect_confirmed label = function
  | Ok (Epoch_exec.Confirmed fee) ->
    expect label (Z.equal fee (Z.of_int 10))
  | Ok (Epoch_exec.Rejected_after_fee rejected) ->
    fail (label ^ ": " ^ rejected.reason)
  | Error (_, reason) ->
    fail (label ^ ": " ^ reason)

let expect_rejected ?reason label = function
  | Ok (Epoch_exec.Rejected_after_fee rejected) ->
    Option.iter (fun expected -> expect (label ^ " reason") (rejected.reason = expected)) reason;
    expect (label ^ " fee") (Z.equal rejected.fee (Z.of_int 10));
    expect
      (label ^ " type")
      (String.equal rejected.error_type "program_upgrade_rejected")
  | Ok (Epoch_exec.Confirmed _) ->
    fail (label ^ " confirmed")
  | Error (_, reason) ->
    fail (label ^ " did not persist fee: " ^ reason)

let expect_circle_program_rejected label = function
  | Error (tag, _) ->
    expect label (String.equal tag "circle_program_invalid")
  | Ok _ ->
    fail (label ^ " accepted invalid Circle Program")

let view ?(trusted = []) store address owner method_name =
  Program.execute_view_call
    ~trusted
    store
    address
    method_name
    []
    owner

let view_int ?trusted store address owner method_name =
  match (view ?trusted store address owner method_name).return_value with
  | Some (ProgramVM.VInt value) -> value
  | _ -> fail (method_name ^ " did not return an integer")

type result = {
  root : string;
  balance : Z.t;
  nonce : int;
  program : string;
  receipts : (string * string) list;
}

let run_sequence label =
  with_store label (fun store ->
    let module L = Octra_core.Ledger in
    let module S = Octra_core.Tx_signature in
    let run = Lwt_main.run in
    let owner = Circle_proposal.identity 1 and stranger = Circle_proposal.identity 2 in
    let signing = S.for_domain ~chain_id:env.chain_id ~domain:env.chain_id in
    let package body = Program_package.compile ~main:"main.aml" ~sources:[{path = "main.aml"; body}]
      |> Result.map_error Program_package.error_message |> function Ok p -> p | Error why -> fail why in
    let first = package source_first and next = package source_next in
    let sha raw = Digestif.SHA256.(digest_string raw |> to_hex) in
    let program = Program.addr_from_code first.envelope owner.address 1 in
    let fee = Z.of_int 2_000_000 and ledger = L.create store in
    List.iter (fun (who, balance) -> L.add_account ledger who (Z.of_int balance) |> Result.get_ok)
      [owner.address, 20_000_000; stranger.address, 4_000_000];
    run (L.flush_dirty_lwt ledger);
    let fold epoch = Epoch_exec.prior_fold epoch |> Result.map (fun ctx ->
      {ctx with Epoch_exec.scalar_work = Some true; program_records = Active}) in
    let backend = Epoch_exec.make_live_backend ~fold store ledger in
    run (backend.begin_batch Octra_core.Rule_graph.Prior);
    let receipts = ref [] in
    let save ~tx_hash ~json = receipts := (tx_hash, json) :: !receipts in
    let apply ?(sink = save) signed =
      Transition.process_tx ~backend ~env ~circle_mode:Octra_core.Rule_graph.Prior
        ~wasm_compute_mode:Octra_core.Rule_graph.Active ~program_trust:Program_trust.empty
        ~object_cost:false ~save_receipt_raw:sink signed in
    let signed (who : Circle_proposal.identity) nonce op_type payload message =
      let unsigned = tx ~owner:who.address ~target:program ~nonce ~op_type
        ~payload:(Some payload) ~message:(Some message) in
      let key = Mirage_crypto_ec.Ed25519.priv_to_octets who.secret |> Base64.encode_exn in
      let wire = S.sign signing {unsigned with ou = fee; public_key = Some (Base64.encode_exn who.public)} key in
      S.check signing wire |> Result.get_ok;
      wire in
    let confirmed signed = match run (apply signed) with
      | Ok (Epoch_exec.Confirmed charged) -> expect "confirmed fee" (Z.equal charged fee)
      | Ok (Epoch_exec.Rejected_after_fee r) -> fail r.reason
      | Error (kind, why) -> fail (kind ^ ": " ^ why) in
    let account (who : Circle_proposal.identity) = let a = L.find ledger who.address in a.balance, a.nonce in
    let count () = let r = Program.execute_view_call ~trusted:[] store program "count" [] owner.address in
      match r.success, r.return_value with
      | true, Some (ProgramVM.VInt n) -> n
      | _ -> fail "count did not return an integer" in
    let installed (p : Program_package.compiled) source =
      let meta = Option.get (run (Store.get_program_meta store program)) in
      let record = run (Octra_vm.Program_record.read ~store ~address:program ~code_hash:(sha p.envelope) ())
        |> Result.get_ok |> Option.get in
      expect "installed owner, hash, source mode or image differs"
        (record.source = source && meta.owner = owner.address && meta.code_hash = sha p.envelope && meta.check = "source"
         && run (Store.load_bytecode store program) = Some (Base64.encode_exn p.envelope)) in
    let state () = Option.get (run (Store.get_tree_hash_at_path store ["contracts"; program])),
      L.find_opt ledger program, count () in
    let rejected signed kind why =
      let before = state () and funds = account owner and other = account stranger in
      (match run (apply signed) with
       | Ok (Epoch_exec.Rejected_after_fee r) ->
         expect ("refusal: " ^ r.reason) (r.error_type = kind && r.reason = why && Z.equal r.fee fee)
       | _ -> fail ("missing paid refusal: " ^ why));
      let after (who : Circle_proposal.identity) (balance, nonce) =
        if who.address = signed.Transaction.from then Z.sub balance fee, nonce + 1 else balance, nonce in
      expect "refusal changed Program" (state () = before);
      expect "refusal account delta differs"
        (account owner = after owner funds && account stranger = after stranger other) in
    let header (p : Program_package.compiled) =
      Yojson.Safe.to_string (`Assoc ["expected_code_hash", `String (sha p.envelope)]) in
    let upgrade who n payload pin = signed who n Transaction.ProgramUpgrade payload (header pin) in
    let call n name = signed owner n Transaction.ProgramExec name "[]" in
    confirmed (signed owner 1 Transaction.ProgramDeploy (Base64.encode_exn first.package) "[]");
    installed first source_first;
    expect "constructor state" (Z.equal (count ()) Z.zero);
    let sink_tx = call 2 "inc" in
    let before = state () in
    (match run (Octra_core.Tx_savepoint.run ~ledger ~store (fun () ->
       apply ~sink:(fun ~tx_hash:_ ~json:_ -> failwith "receipt sink failed") sink_tx)) with
     | exception Failure why when why = "receipt sink failed" -> ()
     | _ -> fail "receipt sink failure did not propagate");
    expect "receipt sink failure retained state" (state () = before);
    expect "receipt sink failure retained debit" (account owner = (Z.of_int 18_000_000, 1));
    confirmed sink_tx;
    expect "counter committed" (Z.equal (count ()) Z.one);
    let replacement = Base64.encode_exn next.package in
    rejected (upgrade stranger 1 replacement first) "program_upgrade_rejected" "only the program owner can upgrade";
    confirmed (upgrade owner 3 replacement first);
    installed next source_next;
    expect "upgrade did not preserve counter or change hash"
      (Z.equal (count ()) Z.one && sha first.envelope <> sha next.envelope);
    rejected (upgrade owner 4 replacement first) "program_upgrade_rejected" "program upgrade code hash mismatch";
    rejected (upgrade owner 5 (Base64.encode_exn next.envelope) next)
      "program_upgrade_rejected" "Program compilation work exceeds limit";
    confirmed (call 6 "inc");
    expect "upgraded code executes with preserved storage" (Z.equal (count ()) (Z.of_int 3));
    rejected (call 7 "missing") "program_exec_failed" "method not found";
    expect "non-owner fee or nonce differs" (account stranger = (Z.of_int 2_000_000, 1));
    run (L.flush_dirty_lwt ledger);
    let balance, nonce = account owner in
    let root = Option.get (run (Store.get_batch_tree_hash store)) in
    Store.abort_epoch_batch store;
    {root; balance; nonce; program; receipts = List.rev !receipts})

let test_deterministic_transition () =
  let left = run_sequence "left" in
  let right = run_sequence "right" in
  expect "program address parity" (String.equal left.program right.program);
  expect "state root parity" (String.equal left.root right.root);
  expect "balance parity" (Z.equal left.balance right.balance);
  expect "nonce parity" (left.nonce = right.nonce);
  expect "receipt parity" (left.receipts = right.receipts);
  expect "receipt count" (List.length left.receipts = 4);
  List.iter
    (fun (_, raw) ->
      let json = Yojson.Safe.from_string raw in
      expect "receipt epoch"
        (Yojson.Safe.Util.member "epoch" json = `Int env.epoch_id);
      expect "receipt timestamp"
        (Yojson.Safe.Util.member "ts" json = `Float env.epoch_ts))
    left.receipts;
  expect "fee persisted on execution failure"
    (Z.equal left.balance (Z.of_int 6_000_000));
  expect "nonce persisted on execution failure" (left.nonce = 7)

let compile_package ?(compiler = Program_package.Protocol) source =
  match
    Program_package.compile_with ~compiler ~point_ops:true
      ~main:"main.aml"
      ~sources:[Program_package.{ path = "main.aml"; body = source }]
  with
  | Ok package -> package
  | Error error -> fail (Program_package.error_message error)

let source_for_fold (backend : Epoch_exec.backend) epoch source =
  let fold = match backend.fold epoch with Ok f -> f | Error why -> fail why in
  let compiler = Program_package.compiler_mode ~preview:fold.fhe_work fold.program_mode in
  match Program_package.compile_source_fields ~compiler ~slots:fold.slots
    ~view:false ~metered:fold.registered ~loops:(fold.proof_exec = Active)
    ~point_ops:(backend.proof_mode = Active) ~main:"main.aml"
    ~sources:[Program_package.{path = "main.aml"; body = source}] with
  | Ok package -> package
  | Error why -> fail (Program_package.error_message why)

let run_source_deploy ?submitted ?(refused = false) ?(epoch = 17) label =
  with_store label (fun store ->
    let chain_id = "octra-devnet-9871-cluster" in
    let plan = Option.get
      (Octra_core.Rule_graph.program_source_activation_for_chain chain_id) in
    let rules = Octra_core.Rule_graph.create ~chain_id ~root_at:(fun epoch ->
      match Octra_core.Rule_graph.root_after_floor ~chain_id
        ~floor_epoch:plan.anchor_epoch ~epoch with
      | None -> Octra_core.Rule_graph.Missing
      | Some root -> Octra_core.Rule_graph.Root root) in
    let fold epoch =
      match Octra_core.Rule_graph.program_source rules ~epoch,
            Octra_core.Rule_graph.program_overlap rules ~epoch with
      | Error error, _ | _, Error error -> Error (Octra_core.Rule_graph.fault_message error)
      | Ok program_mode, Ok program_overlap -> Epoch_exec.prior_fold epoch
        |> Result.map (fun ctx -> {ctx with Epoch_exec.program_mode; program_overlap}) in
    let compiler = match fold epoch with
      | Error error -> fail error
      | Ok ctx -> Program_package.compiler_mode ctx.program_mode in
    let process = process ~env:{env with epoch_id = epoch; chain_id} in
    let owner = "oct11111111111111111111111111111111111111111111" in
    let package = compile_package ~compiler:(Option.value submitted ~default:compiler) source_first in
    let target = Program.addr_from_code package.envelope owner 1 in
    let ledger = Octra_core.Ledger.create store in
    begin
      match Octra_core.Ledger.add_account ledger owner (Z.of_int 1_000) with
      | Ok () -> ()
      | Error error -> fail error
    end;
    Lwt_main.run (Octra_core.Ledger.flush_dirty_lwt ledger);
    let backend = Epoch_exec.make_live_backend ~fold store ledger in
    Lwt_main.run (backend.begin_batch Octra_core.Rule_graph.Prior);
    let result = process backend
         (tx
            ~owner
            ~target
            ~nonce:1
            ~op_type:Transaction.ProgramDeploy
            ~payload:(Some (Base64.encode_exn package.package))
            ~message:(Some "[]")) in
    if refused then begin
      begin match result with
      | Ok (Epoch_exec.Rejected_after_fee rejected) ->
        expect "window refusal fee" (Z.equal rejected.fee (Z.of_int 10));
        expect "window refusal type" (rejected.error_type = "program_deploy_rejected");
        expect "window refusal reason"
          (rejected.reason = "Program source and envelope mismatch")
      | _ -> fail "deployment outside compiler window did not refuse"
      end;
      expect "refused window deployed program"
        (Lwt_main.run (Store.load_bytecode store target) = None)
    end else begin
    expect_confirmed "source Program deploy" result;
    expect "source Program constructor"
      (Z.equal (view_int store target owner "count") Z.zero);
    let meta = Lwt_main.run (Store.get_contract_meta store target) in
    begin match Octra_vm.Program_rpc.verify_compilation ~slots:false
      ~main:"main.aml" ~meta ~source:source_first ~files_json:None with
    | Error reason -> fail ("source verification failed: " ^ reason)
    | Ok results ->
      expect "stored source has no matching compiler"
        (List.exists (fun (raw, _) -> raw = package.envelope) results)
    end;
    let changed = Bytes.of_string package.package in
    let source_value = String.index package.package '0' in
    Bytes.set changed source_value '1';
    begin
      match
        process backend
          (tx
             ~owner
             ~target
             ~nonce:2
             ~op_type:Transaction.ProgramDeploy
             ~payload:(Some (Base64.encode_exn (Bytes.to_string changed)))
             ~message:(Some "[]"))
      with
      | Ok (Epoch_exec.Rejected_after_fee rejected) ->
        expect "source mismatch fee"
          (Z.equal rejected.fee (Z.of_int 10));
        expect "source mismatch type"
          (String.equal rejected.error_type "program_deploy_rejected")
      | Ok (Epoch_exec.Confirmed _) -> fail "source mismatch confirmed"
      | Error (_, reason) -> fail ("source mismatch fee lost: " ^ reason)
    end;
    end;
    Lwt_main.run (Octra_core.Ledger.flush_dirty_lwt ledger);
    let account = Option.get (Octra_core.Ledger.find_opt ledger owner) in
    let root = Option.get (Lwt_main.run (Store.get_batch_tree_hash store)) in
    Store.abort_epoch_batch store;
    root, account.balance, account.nonce)

let test_source_deploy_parity () =
  let results =
    List.init 5 (fun index ->
      run_source_deploy ("source_deploy_" ^ string_of_int index))
  in
  match results with
  | [] -> fail "source Program parity result missing"
  | expected :: validators ->
    List.iter
      (fun actual -> expect "source Program parity" (actual = expected))
      validators;
    let _, balance, nonce = expected in
    expect "source Program fee parity" (Z.equal balance (Z.of_int 980));
    expect "source Program nonce parity" (nonce = 2)

let test_resource_abort () =
  List.iteri (fun index error ->
    with_store ("resource_" ^ string_of_int index) (fun store ->
      let owner = "oct11111111111111111111111111111111111111111111" in
      let package = compile_package source_first in
      let target = Program.addr_from_code package.envelope owner 1 in
      let ledger = Octra_core.Ledger.create store in
      begin match Octra_core.Ledger.add_account ledger owner (Z.of_int 1_000) with
      | Ok () -> () | Error reason -> fail reason
      end;
      Lwt_main.run (Octra_core.Ledger.flush_dirty_lwt ledger);
      let backend = Epoch_exec.make_live_backend store ledger in
      Lwt_main.run (backend.begin_batch Octra_core.Rule_graph.Prior);
      let root = Lwt_main.run (Store.get_batch_tree_hash store) in
      let backend = {backend with Epoch_exec.fold = (fun _ -> raise error)} in
      let receipts = ref [] in
      let transaction = tx ~owner ~target ~nonce:1 ~op_type:Transaction.ProgramDeploy
        ~payload:(Some (Base64.encode_exn package.package)) ~message:(Some "[]") in
      let actual = try
        ignore (Lwt_main.run (Octra_core.Tx_savepoint.run ~ledger ~store (fun () ->
          Transition.process_tx ~backend ~env
            ~circle_mode:Octra_core.Rule_graph.Prior
            ~wasm_compute_mode:Octra_core.Rule_graph.Active ~program_trust:Program_trust.empty ~object_cost:false
            ~save_receipt_raw:(fun ~tx_hash ~json -> receipts := (tx_hash, json) :: !receipts)
            transaction)));
        None
        with error -> Some error in
      let expected = match error with
        | Out_of_memory -> Octra_core.Exec_resource.Unavailable Memory
        | Stack_overflow -> Octra_core.Exec_resource.Unavailable Stack
        | failure -> failure
      in
      expect "resource failure became transaction result" (actual = Some expected);
      let account = Option.get (Octra_core.Ledger.find_opt ledger owner) in
      expect "resource failure charged fee" (Z.equal account.balance (Z.of_int 1_000));
      expect "resource failure advanced nonce" (account.nonce = 0);
      expect "resource failure saved receipt" (!receipts = []);
      expect "resource failure changed state" (root = Lwt_main.run (Store.get_batch_tree_hash store));
      expect "resource failure deployed program" (Lwt_main.run (Store.load_bytecode store target) = None);
      Store.abort_epoch_batch store))
    [Stack_overflow; Out_of_memory; Lwt.Canceled; Octra_core.Exec_resource.Unavailable Host;
     Octra_core.Exec_resource.Exhausted ("request", Memory); Octra_core.Exec_resource.Exhausted ("request", Stack);
     Octra_core.Exec_resource.Window_expired "request";
     Octra_circle_runtime.Circle_exec.Execution_unavailable "test backend unavailable"]

let test_write_abort ?(phase = "") () =
  List.iteri (fun index error ->
    with_store ("receipt_" ^ string_of_int index) (fun store ->
      let owner = "oct11111111111111111111111111111111111111111111" in
      let package = compile_package source_first in
      let target = Program.addr_from_code package.envelope owner 1 in
      let ledger = Octra_core.Ledger.create store in
      begin match Octra_core.Ledger.add_account ledger owner (Z.of_int 1_000) with
      | Ok () -> ()
      | Error reason -> fail reason
      end;
      Lwt_main.run (Octra_core.Ledger.flush_dirty_lwt ledger);
      let backend = Epoch_exec.make_live_backend store ledger in
      Lwt_main.run (backend.begin_batch Octra_core.Rule_graph.Prior);
      let root = Lwt_main.run (Store.get_batch_tree_hash store) in
      let transaction = tx ~owner ~target ~nonce:1 ~op_type:Transaction.ProgramDeploy
        ~payload:(Some (Base64.encode_exn package.package)) ~message:(Some "[]") in
      let attempted = ref false in
      let receipts = ref [] in
      let execute save_receipt_raw =
        Octra_core.Tx_savepoint.run ~ledger ~store (fun () ->
          Transition.process_tx ~backend ~env
            ~circle_mode:Octra_core.Rule_graph.Prior
            ~wasm_compute_mode:Octra_core.Rule_graph.Active ~program_trust:Program_trust.empty ~object_cost:false
            ~save_receipt_raw transaction)
      in
      let previous = List.map (fun name -> name, Sys.getenv_opt name)
        ["OCTRA_CHAOS_FAIL_AT"; "OCTRA_CHAOS_FAIL_KIND"] in
      let actual = Fun.protect
        ~finally:(fun () -> List.iter (fun (name, value) ->
          Unix.putenv name (Option.value ~default:"" value)) previous)
        (fun () ->
          Unix.putenv "OCTRA_CHAOS_FAIL_AT" phase;
          Unix.putenv "OCTRA_CHAOS_FAIL_KIND" (match error with
            | Out_of_memory -> "memory"
            | Stack_overflow -> "stack"
            | Lwt.Canceled -> "cancel"
            | _ -> "host");
          try
            ignore (Lwt_main.run (execute (fun ~tx_hash ~json ->
              attempted := true;
              let account = Option.get (Octra_core.Ledger.find_opt ledger owner) in
              expect "receipt fault preceded execution" (account.nonce = 1);
              if phase = "" then raise error;
              receipts := (tx_hash, json) :: !receipts)));
            None
          with failure -> Some failure) in
      expect "write fault phase" (!attempted = (phase = ""));
      expect "write fault leaked receipt" (!receipts = []);
      let account = Option.get (Octra_core.Ledger.find_opt ledger owner) in
      expect "receipt fault skipped balance rollback" (Z.equal account.balance (Z.of_int 1_000));
      expect "receipt fault skipped nonce rollback" (account.nonce = 0);
      expect "receipt fault skipped state rollback"
        (root = Lwt_main.run (Store.get_batch_tree_hash store));
      expect "receipt fault retained deployment"
        (Lwt_main.run (Store.load_bytecode store target) = None);
      let expected = match error with
        | Out_of_memory -> Octra_core.Exec_resource.Unavailable Memory
        | Stack_overflow -> Octra_core.Exec_resource.Unavailable Stack
        | failure -> failure
      in
      expect "receipt fault changed refusal" (actual = Some expected);
      expect_confirmed "receipt fault repeat"
        (Lwt_main.run (execute (fun ~tx_hash ~json ->
          receipts := (tx_hash, json) :: !receipts)));
      expect "receipt fault repeat count" (List.length !receipts = 1);
      let account = Option.get (Octra_core.Ledger.find_opt ledger owner) in
      expect "receipt fault repeat balance" (Z.equal account.balance (Z.of_int 990));
      expect "receipt fault repeat nonce" (account.nonce = 1);
      expect "receipt fault repeat deployment"
        (Option.is_some (Lwt_main.run (Store.load_bytecode store target)));
      Store.abort_epoch_batch store))
    [Out_of_memory; Stack_overflow; Lwt.Canceled;
     Octra_core.Exec_resource.Unavailable Host]

let test_commit_abort () =
  List.iter (fun phase ->
    with_store ("commit_" ^ phase) (fun store ->
      let owner = "oct11111111111111111111111111111111111111111111" in
      let package = compile_package source_first in
      let target = Program.addr_from_code package.envelope owner 1 in
      let ledger = Octra_core.Ledger.create store in
      begin match Octra_core.Ledger.add_account ledger owner (Z.of_int 1_000) with
      | Ok () -> () | Error reason -> fail reason
      end;
      Lwt_main.run (Octra_core.Ledger.flush_dirty_lwt ledger);
      let backend = Epoch_exec.make_live_backend store ledger in
      Lwt_main.run (backend.begin_batch Octra_core.Rule_graph.Prior);
      let root = Lwt_main.run (Store.get_batch_tree_hash store) in
      let transaction = tx ~owner ~target ~nonce:1 ~op_type:Transaction.ProgramDeploy
        ~payload:(Some (Base64.encode_exn package.package)) ~message:(Some "[]") in
      let receipts = ref [] in
      let execute () = Octra_core.Tx_savepoint.run ~ledger ~store (fun () ->
        Transition.process_tx ~backend ~env ~circle_mode:Octra_core.Rule_graph.Prior
          ~wasm_compute_mode:Octra_core.Rule_graph.Active ~program_trust:Program_trust.empty ~object_cost:false
          ~save_receipt_raw:(fun ~tx_hash ~json -> receipts := (tx_hash, json) :: !receipts) transaction) in
      let previous = List.map (fun name -> name, Sys.getenv_opt name) ["OCTRA_CHAOS_FAIL_AT"; "OCTRA_CHAOS_FAIL_KIND"] in
      let found = Fun.protect
        ~finally:(fun () -> List.iter (fun (name, value) -> Unix.putenv name (Option.value ~default:"" value)) previous)
        (fun () ->
          Unix.putenv "OCTRA_CHAOS_FAIL_AT" phase;
          Unix.putenv "OCTRA_CHAOS_FAIL_KIND" "";
          match Lwt_main.run (execute ()) with
          | Ok _ -> "confirmed"
          | Error (kind, _) -> kind
          | exception Octra_vm.Tx_effects.Commit_failed _ -> "passed") in
      expect ("commit failure became transaction result phase = " ^ phase ^ " found = " ^ found) (found = "passed");
      let account = Option.get (Octra_core.Ledger.find_opt ledger owner) in
      expect "commit failure charged fee" (Z.equal account.balance (Z.of_int 1_000));
      expect "commit failure consumed nonce" (account.nonce = 0);
      expect "commit failure published receipt" (!receipts = []);
      expect "commit failure changed root" (root = Lwt_main.run (Store.get_batch_tree_hash store));
      expect "commit failure deployed program" (Lwt_main.run (Store.load_bytecode store target) = None);
      expect_confirmed "commit failure repeat" (Lwt_main.run (execute ()));
      let account = Option.get (Octra_core.Ledger.find_opt ledger owner) in
      expect "commit failure repeat differs" (account.nonce = 1 && List.length !receipts = 1
        && Option.is_some (Lwt_main.run (Store.load_bytecode store target)));
      Store.abort_epoch_batch store))
    ["vm_commit_after_program"; "vm_commit_after_value"]

let test_program_switch () =
  let epoch = (Option.get (Octra_core.Rule_graph.program_source_activation_for_chain
    "octra-devnet-9871-cluster")).activation_epoch in
  let old = compile_package ~compiler:Program_package.Protocol source_first in
  let next = compile_package ~compiler:Program_package.Source source_first in
  expect "window test images must differ" (old.envelope <> next.envelope);
  List.iter (fun (epoch, submitted) ->
    let first = run_source_deploy ~refused:true ~submitted ~epoch
      ("window_refuse_a_" ^ string_of_int epoch) in
    let second = run_source_deploy ~refused:true ~submitted ~epoch
      ("window_refuse_b_" ^ string_of_int epoch) in
    expect "window refusal replay differs" (first = second);
    let _, balance, nonce = first in
    expect "window refused fee differs" (Z.equal balance (Z.of_int 990));
    expect "window refused nonce differs" (nonce = 1))
    [epoch - 1, Program_package.Source; epoch + 64, Program_package.Protocol];
  List.iter (fun epoch ->
    let first = run_source_deploy ~epoch ("program_rule_a_" ^ string_of_int epoch) in
    let second = run_source_deploy ~epoch ("program_rule_b_" ^ string_of_int epoch) in
    expect "activated deployment replay differs" (first = second);
    let _, balance, nonce = first in
    expect "activated deployment fees differ" (Z.equal balance (Z.of_int 980));
    expect "activated deployment nonce differs" (nonce = 2))
    [1_566_999; 1_567_000; 1_571_999; 1_572_000; 1_572_001;
     1_572_063; 1_572_064];
  List.iter (fun epoch ->
    let result = run_source_deploy ~submitted:Program_package.Protocol ~epoch
      ("program_overlap_" ^ string_of_int epoch) in
    let repeated = run_source_deploy ~submitted:Program_package.Protocol ~epoch
      ("program_repeat_" ^ string_of_int epoch) in
    expect "cross-epoch replay differs" (result = repeated);
    let _, balance, nonce = result in
    expect "cross-epoch deployment fee differs" (Z.equal balance (Z.of_int 980));
    expect "cross-epoch deployment nonce differs" (nonce = 2))
    [1_572_000; 1_572_063]

type circle_result = {
  circle_root : string;
  circle_balance : Z.t;
  circle_nonce : int;
  circle_version : int64;
  circle_code_hash : string;
}

let run_circle_program_check label =
  with_store label (fun store ->
    let owner = "oct11111111111111111111111111111111111111111111" in
    let ledger = Octra_core.Ledger.create store in
    begin
      match Octra_core.Ledger.add_account ledger owner (Z.of_int 1_000) with
      | Ok () -> ()
      | Error error -> fail error
    end;
    Lwt_main.run (Octra_core.Ledger.flush_dirty_lwt ledger);
    let backend = Epoch_exec.make_live_backend store ledger in
    Lwt_main.run (backend.begin_batch Octra_core.Rule_graph.Prior);
    let first = source_for_fold backend env.epoch_id source_first in
    let next = source_for_fold backend env.epoch_id source_next in
    let deploy_payload code_b64 = {
      Circles.runtime = Circles.Octb;
      privacy_class = Circles.Public;
      browser_mode = Circles.Native_sealed;
      resource_mode = Circles.Public_resources;
      code_b64 = Some code_b64;
      policy_hash = None;
      members_root = None;
      export_policy = None;
      limits = Circles.default_limits;
    } in
    let deploy_tx nonce payload =
      let target =
        Circles.circle_id_of_deploy
          ~deployer:owner
          ~nonce
          payload
      in
      target,
      tx
        ~owner
        ~target
        ~nonce
        ~op_type:Transaction.CircleDeploy
        ~payload:None
        ~message:
          (Some
             (Yojson.Safe.to_string
                (Circles.yojson_of_deploy_payload payload)))
    in
    let invalid_target, invalid_deploy =
      deploy_tx 1 (deploy_payload (Base64.encode_exn (tamper first.package)))
    in
    let signed, encoded = compile source_first in
    expect "signed binary control is not valid for its own key"
      (Result.is_ok (Octra_vm.Code_check.decode_program ~trusted:[release_key ()] signed));
    let binaries = [Base64.encode_exn first.envelope; encoded] in
    let reject_binary transaction =
      expect "fresh Circle accepted a binary or returned a different refusal"
        (process backend transaction = Error ("circle_program_invalid", "Circle source package required"))
    in
    List.iter (fun code ->
      let address, order = deploy_tx 1 (deploy_payload code) in
      reject_binary order;
      expect "refused binary created a Circle" (not (Lwt_main.run (Store.circle_exists store address))))
      binaries;
    expect_circle_program_rejected
      "tampered Circle deploy"
      (process backend invalid_deploy);
    expect
      "tampered Circle deploy created state"
      (not (Lwt_main.run (Store.circle_exists store invalid_target)));
    let account_after_reject =
      Option.get (Octra_core.Ledger.find_opt ledger owner)
    in
    expect
      "tampered Circle deploy debited fee"
      (Z.equal account_after_reject.balance (Z.of_int 1_000));
    expect
      "tampered Circle deploy consumed nonce"
      (account_after_reject.nonce = 0);
    let circle_id, valid_deploy =
      deploy_tx 1 (deploy_payload (Base64.encode_exn first.package))
    in
    expect_confirmed "source Circle deploy" (process backend valid_deploy);
    expect
      "source Circle deploy missing"
      (Lwt_main.run (Store.circle_exists store circle_id));
    let update_message code_b64 =
      Some
        (Yojson.Safe.to_string
           (Circles.yojson_of_program_update_payload
              { Circles.code_b64 }))
    in
    let invalid_update =
      tx
        ~owner
        ~target:circle_id
        ~nonce:2
        ~op_type:Transaction.CircleProgramUpdate
        ~payload:None
        ~message:(update_message (Base64.encode_exn (tamper next.package)))
    in
    List.iter (fun code ->
      reject_binary {invalid_update with message = update_message code})
      binaries;
    expect_circle_program_rejected
      "tampered Circle update"
      (process backend invalid_update);
    let stored_after_reject =
      Lwt_main.run
        (Store.get_circle_program_code_b64 store circle_id)
    in
    expect
      "tampered Circle update changed code"
      (stored_after_reject = Some (Base64.encode_exn first.envelope));
    let account_after_update_reject =
      Option.get (Octra_core.Ledger.find_opt ledger owner)
    in
    expect
      "tampered Circle update debited fee"
      (Z.equal account_after_update_reject.balance (Z.of_int 990));
    expect
      "tampered Circle update consumed nonce"
      (account_after_update_reject.nonce = 1);
    let valid_update =
      tx
        ~owner
        ~target:circle_id
        ~nonce:2
        ~op_type:Transaction.CircleProgramUpdate
        ~payload:None
        ~message:(update_message (Base64.encode_exn next.package))
    in
    expect_confirmed "source Circle update" (process backend valid_update);
    let stored_after_update =
      Lwt_main.run
        (Store.get_circle_program_code_b64 store circle_id)
    in
    expect
      "source Circle update code mismatch"
      (first.envelope <> next.envelope && stored_after_update = Some (Base64.encode_exn next.envelope));
    let account =
      Option.get (Octra_core.Ledger.find_opt ledger owner)
    in
    let info =
      Option.get (Lwt_main.run (Store.get_circle_info store circle_id))
    in
    let root =
      Option.get (Lwt_main.run (Store.get_batch_tree_hash store))
    in
    Store.abort_epoch_batch store;
    {
      circle_root = root;
      circle_balance = account.balance;
      circle_nonce = account.nonce;
      circle_version = info.Circles.version;
      circle_code_hash = info.code_hash;
    })

let test_circle_check () =
  let results =
    List.init 5 (fun index ->
      run_circle_program_check
        ("circle_check_" ^ string_of_int index))
  in
  match results with
  | [] -> fail "Circle Program parity result missing"
  | expected :: validators ->
    List.iter
      (fun actual ->
        expect
          "Circle Program state root parity"
          (String.equal expected.circle_root actual.circle_root);
        expect
          "Circle Program balance parity"
          (Z.equal expected.circle_balance actual.circle_balance);
        expect
          "Circle Program nonce parity"
          (expected.circle_nonce = actual.circle_nonce);
        expect
          "Circle Program version parity"
          (Int64.equal expected.circle_version actual.circle_version);
        expect
          "Circle Program code hash parity"
          (String.equal
             expected.circle_code_hash
             actual.circle_code_hash))
      validators

type fhe_route = Direct | Nested | Batch

let fhe_source =
  let steps = List.init 10 (fun index ->
    Printf.sprintf "let c%d = fhe_add(pk, c%d, c%d)" (index + 1) index index) in
  {|
Program FheJournal {
  state { counter: int }
  constructor() { self.counter = 0 }
  fn inc(): int { self.counter = self.counter + 1 return self.counter }
  view fn count(): int { return self.counter }
  fn grow(key: address, data: bytes, destination: address): int {
    self.counter = 7
    require(transfer(destination, 1), "transfer refused")
    let pk = fhe_load_pk(key)
    let c0 = fhe_deser(data)
|} ^ String.concat "\n" steps ^ {|
    return 7
  }
}
|}

let fhe_caller = {|
Program FheRelay {
  state { counter: int }
  constructor() { self.counter = 0 }
  view fn count(): int { return self.counter }
  fn relay(child: address, key: address, data: bytes, destination: address): int {
    self.counter = 9
    require(transfer(destination, 1), "transfer refused")
    return to_int(call(child, "grow", key, data, destination))
  }
}
|}

let test_fhe_journal () =
  let module N = Octra_node_runtime in
  let module L = Octra_core.Ledger in
  let module R = Octra_core.Rule_graph in
  let pk, sk = Pvac_ffi.keygen_from_seed (Pvac_ffi.default_params ()) (Bytes.make 32 '\001') in
  let cipher = Pvac_ffi.enc_value_seeded pk sk 1L (Bytes.make 32 '\002') in
  let data = Pvac_ffi.serialize_cipher cipher |> Bytes.to_string |> Base64.encode_exn in
  let run ?(opening = false) label route epoch = with_store label (fun store ->
    let key, public, owner = Source_case.identity 151 in
    let destination = "oct7xCozDD9JEsbeVpo5C7HXp2BJbKqfmNUHmDDCCTtWcGb" in
    let plan = R.{anchor_epoch = 10; anchor_state_root = "root"; activation_epoch = 20} in
    let fhe_work = R.activation_mode ~root_at:(fun _ -> R.Root "root") (Some plan) ~epoch
      |> Result.get_ok in
    let chain_id = "octra-mainnet" in
    let get = function Ok v -> v | Error why -> fail why in
    let initial = 1_000_000 in
    let ledger = L.create store in
    List.iter (fun (address, balance) ->
      match L.add_account ledger address (Z.of_int balance) with
      | Ok () -> () | Error reason -> fail reason) [owner, initial; destination, 100];
    Lwt_main.run (L.set_pvac_pubkey ledger owner (Pvac_ffi.serialize_pubkey pk |> Bytes.to_string));
    Lwt_main.run (L.flush_dirty_lwt ledger);
    Lwt_main.run (Store.set_meta store "last_epoch" "10");
    let head = Price_payment.anchor store in
    let members = Octra_consensus.C_types.make_weighted_validator_set
      (List.map (fun (member, _) -> member, Z.one) Snapshot_votes.keys) |> get in
    let profile = Octra_core.Reward_profile.encode (Snapshot_votes.terms members) in
    let rules = Table_program.packet ~rules:["fhe_work"; "program_records"; "tx_network"]
      ~stamp:Octra_vm.Source_stamp.id ~tags:Table_link.tags ~domain:"test.journal" ~deploy:true store head profile
      |> Price_lock.rules in
    let epoch = head.epoch_id + 1 in
    let fold = N.Set_rule.execution rules ~chain_id ~epoch |> get in
    let policy = fold epoch |> get in
    expect "journal deployment requires the checked rule" (policy.fhe_work = R.Active);
    let book = Octra_core.Fee_opening.read rules |> get |> Option.get in
    let fees = Lwt_main.run (Octra_core.Fee_state.block store book ~parent:head) |> get in
    let env = {env with Epoch_exec.chain_id; epoch_id = epoch; prev_state_root = Opening_payment.raw head.state_root} in
    let signing = Octra_core.Tx_signature.assigned (Some rules) ~chain_id ~epoch:(Int64.of_int epoch) |> get in
    let sign (order : Transaction.t) fee = Octra_core.Tx_signature.sign signing
      {order with public_key = Some public; ou = Z.of_int fee} key in
    let backend = {(Epoch_exec.make_live_backend ~rules ~fold store ledger) with
      prices = Some fees; proof_mode = policy.standard_mode; math = policy.math} in
    Lwt_main.run (backend.begin_batch R.Prior);
    let receipts = ref [] in
    let apply = process ~env
      ~save_receipt_raw:(fun ~tx_hash ~json -> receipts := (tx_hash, json) :: !receipts) in
    let priced order fee =
      let verify amount = Source_case.bundle ~rules ~fees ledger env [sign order amount] in
      begin match verify (fee - 1) with
      | Error (N.Consensus_proposal.Underpriced_transaction {provided; required; _}) ->
        expect "journal price refusal differs" (provided = Z.of_int (fee - 1) && required = Z.of_int fee)
      | Error why -> N.Consensus_proposal.log_reject ~epoch_id:(Int64.of_int epoch) why;
        fail "journal short order did not reach pricing"
      | Ok _ -> fail "journal short order was admitted"
      end;
      let signed = sign order fee in
      begin match Source_case.bundle ~rules ~fees ledger env [signed] with
      | Ok _ -> ()
      | Error why -> N.Consensus_proposal.log_reject ~epoch_id:(Int64.of_int epoch) why;
        fail "journal priced order was not admitted"
      end;
      signed in
    let deploy nonce raw encoded =
      let address = Program.addr_from_code raw owner nonce in
      let fee = 200_000 + 1_000 * ((String.length encoded + 1_023) / 1_024) in
      let order = tx ~owner ~target:address ~nonce ~op_type:Transaction.ProgramDeploy
        ~payload:(Some encoded) ~message:(Some "[]") in
      begin match apply backend (priced order fee) with
      | Ok (Epoch_exec.Confirmed charged) -> expect "journal deploy fee differs" (Z.equal charged (Z.of_int fee))
      | Ok (Epoch_exec.Rejected_after_fee err) -> fail ("journal source deployment: " ^ err.reason)
      | Error (_, reason) -> fail ("journal source deployment: " ^ reason)
      end;
      begin match L.credit ledger address (Z.of_int 100) with
      | Ok () -> () | Error reason -> fail reason end;
      address, fee in
    let leaf = source_for_fold backend epoch fhe_source in
    let encoded = Base64.encode_exn leaf.package in
    let inner, first_fee = deploy 1 leaf.envelope encoded in
    let compiler = Program_package.compiler_mode ~preview:policy.fhe_work policy.program_mode in
    let lookup addr = match Program.load_encoded store addr with
      | Some ("source", image) -> Ok image | _ -> Error "source target absent" in
    let request = `Assoc ["address", `String inner; "method", `String "grow";
      "target_package", `String encoded; "source", `String fhe_caller] in
    let linked = N.Program_link_input.build ~sites:true ~compiler ~lookup ~limit:(Z.of_int 5_000_000)
      (Yojson.Safe.to_string request) |> get in
    let image = Yojson.Safe.Util.(member "caller_image" linked |> to_string) |> Base64.decode_exn in
    let outer, second_fee = deploy 2 image (Base64.encode_exn (Yojson.Safe.to_string linked)) in
    let args = [`String owner; `String data; `String destination] in
    let transaction = match route with
      | Direct -> tx ~owner ~target:inner ~nonce:3 ~op_type:Transaction.ProgramExec
          ~payload:(Some "grow") ~message:(Some (Yojson.Safe.to_string (`List args)))
      | Nested -> tx ~owner ~target:outer ~nonce:3 ~op_type:Transaction.ProgramExec
          ~payload:(Some "relay") ~message:(Some (Yojson.Safe.to_string (`List (`String inner :: args))))
      | Batch ->
        let call method_name params = `Assoc ["to", `String inner; "method", `String method_name;
          "params", `List params; "amount", `String "0"] in
        tx ~owner ~target:inner ~nonce:3 ~op_type:Transaction.MultiExec ~payload:None
          ~message:(Some (Yojson.Safe.to_string (`List [call "inc" []; call "grow" args]))) in
    let fee = if route = Batch then 3_000 else 1_000 in
    let execution = if opening then backend else
      let component = Compute_table_case.rules ~chain_id ~root:head.state_root ~call_stamp:Octra_vm.Source_stamp.id
        ~tx_domain:"test.journal" ~deploy_capacity:5_000_000
        ~extra:["program_source"; "tx_envelope"; "proof_exec"; "scalar_work"; "program_result";
          "program_records"; "fhe_work"; "circle"; "wasm_compute"] false in
      let selected = N.Set_rule.execution component ~chain_id ~epoch |> get in
      let fold height = selected height |> Result.map (fun row ->
        {row with Epoch_exec.fhe_work; proof_exec = R.Prior}) in
      {(Epoch_exec.make_live_backend ~rules:component ~fold store ledger) with
        proof_mode = policy.standard_mode; math = policy.math} in
    let signed = priced transaction fee in
    begin match apply execution signed with
    | Ok (Epoch_exec.Rejected_after_fee rejected) when fhe_work = R.Active ->
      expect "FHE refusal lost fee" (Z.equal rejected.fee (Z.of_int fee));
      let kind, reason = if route = Batch then "multi_exec_failed", "call 1 failed: execution reverted"
        else "program_exec_failed", "execution reverted" in
      expect "journal refusal was not a guest rollback" (rejected.error_type = kind && rejected.reason = reason)
    | Ok (Epoch_exec.Confirmed charged) when fhe_work = R.Prior ->
      expect "FHE success fee differs" (Z.equal charged (Z.of_int fee))
    | Ok (Epoch_exec.Rejected_after_fee err) -> fail ("FHE call refused: " ^ err.reason)
    | Error (_, reason) -> fail ("FHE transition error: " ^ reason)
    | _ -> fail "FHE journal outcome differs from selected rule"
    end;
    let hash = Transaction.hash signed in
    begin match List.filter_map (fun (id, raw) -> if id = hash then Some raw else None) !receipts with
    | [raw] ->
      let receipt = Yojson.Safe.from_string raw in
      let field name = Yojson.Safe.Util.member name receipt in
      let method_name = match route with Direct -> "grow" | Nested -> "relay" | Batch -> "multi_exec" in
      expect "journal receipt differs from execution" (field "success" = `Bool (fhe_work = R.Prior)
        && field "epoch" = `Int epoch && field "method" = `String method_name)
    | _ -> fail "journal expected one receipt for the signed call"
    end;
    let balance address = (Option.get (L.find_opt ledger address)).L.balance in
    expect "FHE failure fee or nonce changed"
      (Z.equal (balance owner) (Z.of_int (initial - first_fee - second_fee - fee))
       && (Option.get (L.find_opt ledger owner)).nonce = 3);
    let count address =
      let ctx = {ProgramVM.default_ctx with slots = policy.slots; program_xcalls = true} in
      let result = Program.execute_view_call ~ctx store address "count" [] owner in
      match result.return_value with
      | Some (ProgramVM.VInt value) when result.success -> value
      | _ -> fail ("journal counter unreadable: " ^ Option.value result.error ~default:"missing value") in
    if fhe_work = R.Active then begin
      expect "FHE failure kept transfer" (Z.equal (balance destination) (Z.of_int 100));
      List.iter (fun address ->
        expect "FHE failure kept program debit" (Z.equal (balance address) (Z.of_int 100));
        expect "FHE failure kept storage write" (Z.equal (count address) Z.zero))
        [inner; outer]
    end else begin
      let nested = route = Nested in
      expect "historical FHE call did not write" (count inner = Z.of_int 7 && count outer = Z.of_int (if nested then 9 else 0));
      expect "journal successful transfers differ" (balance inner = Z.of_int 99
        && balance outer = Z.of_int (if nested then 99 else 100)
        && balance destination = Z.of_int (if nested then 102 else 101))
    end;
    Lwt_main.run (L.flush_dirty_lwt ledger);
    let root = Option.get (Lwt_main.run (Store.get_batch_tree_hash store)) in
    let result = root, List.rev !receipts in
    Store.abort_epoch_batch store;
    result) in
  List.iteri (fun index route ->
    ignore (run ("fhe_prior_" ^ string_of_int index) route 19);
    let first = run ("fhe_active_a_" ^ string_of_int index) route 20 in
    let second = run ("fhe_active_b_" ^ string_of_int index) route 20 in
    expect "FHE failed replay root or receipt mismatch" (first = second);
    let current = run ~opening:true ("fhe_table_a_" ^ string_of_int index) route 20 in
    let repeat = run ~opening:true ("fhe_table_b_" ^ string_of_int index) route 20 in
    expect "FHE table replay root or receipt mismatch" (current = repeat)) [Direct; Nested; Batch]

let test_circle_work () =
  let module L = Octra_core.Ledger in
  let module R = Octra_core.Rule_graph in
  let module H = Octra_core.Circle_hfhe_policy in
  let steps = List.init 10 (fun index ->
    Printf.sprintf "let c%d = fhe_add(pk, c%d, c%d)" (index + 1) index index) in
  let source = {|
Program CircleWork {
  state { counter: int }
  fn grow(key: address, data: bytes): int {
    self.counter = 7
    let pk = fhe_load_pk(key)
    let c0 = fhe_deser(data)
|} ^ String.concat "\n" steps ^ {|
    return 7
  }
}
|} in
  let pk, sk = Pvac_ffi.keygen_from_seed (Pvac_ffi.default_params ()) (Bytes.make 32 '\003') in
  let cipher = Pvac_ffi.enc_value_seeded pk sk 1L (Bytes.make 32 '\004') in
  let data = Pvac_ffi.serialize_cipher cipher |> Bytes.to_string |> Base64.encode_exn in
  let run label fhe_work = with_store label (fun store ->
    let owner = "oct11111111111111111111111111111111111111111111" in
    let ledger = L.create store in
    begin match L.add_account ledger owner (Z.of_int 1000) with
    | Ok () -> () | Error error -> fail error end;
    Lwt_main.run (L.set_pvac_pubkey ledger owner (Pvac_ffi.serialize_pubkey pk |> Bytes.to_string));
    Lwt_main.run (L.flush_dirty_lwt ledger);
    let fold epoch = Epoch_exec.prior_fold epoch
      |> Result.map (fun ctx -> {ctx with Epoch_exec.fhe_work}) in
    let backend = Epoch_exec.make_live_backend ~fold store ledger in
    Lwt_main.run (backend.begin_batch R.Prior);
    let encoded = Base64.encode_exn (source_for_fold backend env.epoch_id source).package in
    let payload = Circles.{runtime = Octb; privacy_class = Public;
      browser_mode = Native_sealed; resource_mode = Public_resources;
      code_b64 = Some encoded; policy_hash = None; members_root = None;
      export_policy = None; limits = default_limits} in
    let target = Circles.circle_id_of_deploy ~deployer:owner ~nonce:1 payload in
    let receipts = ref [] in
    let apply transaction = Lwt_main.run
      (Transition.process_tx ~backend ~env ~circle_mode:R.Active
        ~wasm_compute_mode:R.Active ~program_trust:Program_trust.empty ~object_cost:false
        ~save_receipt_raw:(fun ~tx_hash ~json -> receipts := (tx_hash, json) :: !receipts)
        transaction) in
    expect_confirmed "Circle work deploy"
      (apply (tx ~owner ~target ~nonce:1 ~op_type:Transaction.CircleDeploy ~payload:None
        ~message:(Some (Yojson.Safe.to_string (Circles.yojson_of_deploy_payload payload)))));
    let storage = Lwt_main.run (Store.load_circle_stable_storage store target) |> Result.get_ok in
    Hashtbl.replace storage H.require_live_key_policy_key "false";
    ignore (Lwt_main.run (Store.save_circle_stable_storage store target storage));
    let snapshot () = Lwt_main.run (Store.load_circle_stable_storage store target)
      |> Result.get_ok |> Hashtbl.to_seq |> List.of_seq |> List.sort compare in
    let before = snapshot () in
    let transaction = tx ~owner ~target ~nonce:2 ~op_type:Transaction.CircleCall
      ~payload:(Some "grow")
      ~message:(Some (Yojson.Safe.to_string (`List [`String owner; `String data]))) in
    begin match apply transaction, fhe_work with
    | Ok (Epoch_exec.Confirmed _), R.Prior ->
      expect "Circle prior call did not write" (before <> snapshot ())
    | Ok (Epoch_exec.Rejected_after_fee rejected), R.Active ->
      expect "Circle FHE refusal reason"
        (rejected.reason = "execution reverted");
      expect "Circle FHE failure kept storage" (before = snapshot ())
    | Error (_, reason), _ -> fail ("Circle work transition: " ^ reason)
    | _ -> fail "Circle work rule was not applied"
    end;
    let account = Option.get (L.find_opt ledger owner) in
    expect "Circle work fee or nonce changed"
      (Z.equal account.balance (Z.of_int 980) && account.nonce = 2);
    Lwt_main.run (L.flush_dirty_lwt ledger);
    let result = Lwt_main.run (Store.get_batch_tree_hash store), List.rev !receipts in
    Store.abort_epoch_batch store;
    result) in
  ignore (run "circle_work_prior" R.Prior);
  let first = run "circle_work_active_a" R.Active in
  let second = run "circle_work_active_b" R.Active in
  expect "Circle work replay root or receipt changed" (first = second)

let test_policy_abort () =
  let package = compile_package source_first in
  List.iter (fun (label, op_type, payload) ->
  with_store label (fun store ->
    let module L = Octra_core.Ledger in
    let owner = "oct11111111111111111111111111111111111111111111" in
    let target = Program.addr_from_code package.envelope owner 1 in
    let ledger = L.create store in
    begin match L.add_account ledger owner (Z.of_int 1_000) with
    | Ok () -> () | Error reason -> fail reason end;
    Lwt_main.run (L.flush_dirty_lwt ledger);
    let backend = Epoch_exec.make_live_backend store ledger in
    Lwt_main.run (backend.begin_batch Octra_core.Rule_graph.Prior);
    let root = Lwt_main.run (Store.get_batch_tree_hash store) in
    let backend = {backend with Epoch_exec.fold = (fun _ -> Error "anchor read failed")} in
    let receipts = ref [] in
    let message = if op_type = Transaction.MultiExec then
      Yojson.Safe.to_string (`List [`Assoc ["to", `String target;
        "method", `String "inc"; "params", `List []; "amount", `String "0"]])
      else "[]" in
    let transaction = tx ~owner ~target ~nonce:1 ~op_type
      ~payload ~message:(Some message) in
    let aborted = try
      ignore (Lwt_main.run (Octra_core.Tx_savepoint.run ~ledger ~store (fun () ->
        Transition.process_tx ~backend ~env ~circle_mode:Octra_core.Rule_graph.Prior
          ~wasm_compute_mode:Octra_core.Rule_graph.Active ~program_trust:Program_trust.empty ~object_cost:false
          ~save_receipt_raw:(fun ~tx_hash ~json -> receipts := (tx_hash, json) :: !receipts)
          transaction)));
      false
      with Transition.Policy_unavailable reason -> reason = "anchor read failed" in
    expect "policy read failure became transaction result" aborted;
    let account = Option.get (L.find_opt ledger owner) in
    expect "policy failure charged fee" (Z.equal account.balance (Z.of_int 1_000));
    expect "policy failure consumed nonce" (account.nonce = 0);
    expect "policy failure published receipt" (!receipts = []);
    expect "policy failure changed root" (root = Lwt_main.run (Store.get_batch_tree_hash store));
    expect "policy failure deployed program" (Lwt_main.run (Store.load_bytecode store target) = None);
    Store.abort_epoch_batch store))
    ["policy_legacy", Transaction.LegacyDeploy, Some (Base64.encode_exn package.envelope);
     "policy_source", Transaction.ProgramDeploy, Some (Base64.encode_exn package.package);
     "policy_batch", Transaction.MultiExec, None]

let test_spawn_budget () =
  let program_trust = historical_trust () in
  let module VM = Octra_vm.Program_vm in
  let module R = Octra_core.Rule_graph in
  let module Journal = Octra_vm.Program_journal in
  let raw, _ = compile ~xcalls:[{
    Octra_vm.Oct_compile.method_name = "value";
    inputs = [];
    output = Octra_vm.Program_type_flow.Int;
    capabilities = [Octra_vm.Program_type_flow.View];
  }] {|Program Budget {
    constructor(target: address) { require(call(target, "value", []) == 1, "wrong value") }
  }|} in
  with_store "spawn_budget" (fun store ->
    List.iter (fun (mode, bytes, depth, limit, success) ->
      let observed = ref None in
      let byte_work = if not bytes then None
        else Some (Octra_vm.Byte_work.create (Option.get (Octra_vm.Byte_work.limits
          ~key_bytes:64 ~value_bytes:128 ~copy_bytes:256 ~write_bytes:1024
          ~alloc_bytes:1024 ~unit_bytes:32))) in
      let ctx = {VM.default_ctx with fhe_work = mode; byte_work;
        call_contract = (fun _ _ _ _ scope -> observed := Some scope;
          Ok VM.{return_value = VInt Z.one; effort_used = 1; events = []})} in
      let journal = Journal.create () in
      let result = Program.deploy_internal ~journal ~trusted:(Program_trust.keys program_trust)
        ~ctx ~depth ~limit
        ~params:[VM.VAddr "oct11111111111111111111111111111111111111111111"]
        store ~deployer:"oct11111111111111111111111111111111111111111111"
        ~bytecode_raw:raw ~nonce:1 in
      expect "constructor budget or depth ignored" (Result.is_ok result = success);
      if success then begin
        let scope = Option.get !observed in
        expect "constructor reset call depth"
          (scope.depth = if mode = R.Prior && not bytes then 1 else depth + 1);
        expect "constructor replaced byte owner" (Option.equal (==) scope.bytes byte_work);
        expect "constructor reset child budget"
          (match scope.limit with
          | None -> mode = R.Prior && not bytes
          | Some value -> (mode = R.Active || bytes) && value >= 0 && value < limit)
      end else begin
        expect "failed constructor staged program"
          (not (Journal.has_deploy journal (Program.addr_from_code raw
            "oct11111111111111111111111111111111111111111111" 1)));
        expect "failed constructor called child" (!observed = None)
      end)
      [R.Prior, false, 8, 10_000, true; R.Active, false, 7, 10_000, true;
       R.Active, false, 8, 10_000, false; R.Active, false, 0, 1, false;
       R.Prior, true, 7, 10_000, true; R.Prior, true, 8, 10_000, false;
       R.Prior, true, 0, 1, false])

let payment_methods = {|
Program CirclePayments {
  state { counter: int }
  event Paid(to: address, amount: int)

  constructor() { self.counter = 0 }

  fn init() { self.counter = 0 }

  payable fn pay(to: address, amount: int, refuse: bool): int {
    self.counter = self.counter + 1
    require(transfer(to, amount), "payout refused")
    emit Paid(to, amount)
    require(refuse == false, "pay refused")
    return self.counter
  }
|}

let test_source_payment () = with_store "source_payment" (fun store ->
  let module R = Octra_core.Rule_graph in
  let module L = Octra_core.Ledger in
  let owner = "oct11111111111111111111111111111111111111111111" in
  let receiver = "oct7xCozDD9JEsbeVpo5C7HXp2BJbKqfmNUHmDDCCTtWcGb" in
  let ledger = L.create store in
  List.iter (fun (address, balance) -> L.add_account ledger address (Z.of_int balance)
    |> Result.get_ok) [owner, 1_000; receiver, 100];
  Lwt_main.run (L.flush_dirty_lwt ledger);
  let fold epoch = Epoch_exec.prior_fold epoch
    |> Result.map (fun rules -> {rules with Epoch_exec.proof_exec = R.Active}) in
  let backend = Epoch_exec.make_live_backend ~fold store ledger in
  Lwt_main.run (backend.begin_batch R.Prior);
  let source = payment_methods ^ {|
  fn visit(parent: address): int {
    self.counter += 1
    return self.counter
  }
  view fn count(): int { return self.counter }
}
|} in
  let compiled = source_for_fold backend env.epoch_id source in
  let payload = Circles.{runtime = Octb; privacy_class = Public;
    browser_mode = Native_sealed; resource_mode = Public_resources;
    code_b64 = Some (Base64.encode_exn compiled.package); policy_hash = None;
    members_root = None; export_policy = None; limits = default_limits} in
  let target = Circles.circle_id_of_deploy ~deployer:owner ~nonce:1 payload in
  let message = Yojson.Safe.to_string (Circles.yojson_of_deploy_payload payload) in
  expect_confirmed "source payment deploy" (process backend (tx ~owner ~target ~nonce:1
    ~op_type:Transaction.CircleDeploy ~payload:None ~message:(Some message)));
  let call nonce name args amount =
    let transaction = tx ~owner ~target ~nonce ~op_type:Transaction.CircleCall
      ~payload:(Some name) ~message:(Some (Yojson.Safe.to_string (`List args))) in
    process backend {transaction with amount = Z.of_int amount} in
  expect_confirmed "source payment init" (call 2 "init" [] 0);
  let pay nonce amount refuse = call nonce "pay" [`String receiver; `Int amount; `Bool refuse] amount in
  let account address = Option.get (L.find_opt ledger address) in
  let check ~nonce ~received ~counter =
    let signer = account owner in
    expect "source payment signer differs" (signer.nonce = nonce
      && Z.equal signer.balance (Z.of_int (1_000 - nonce * 10 - received)));
    expect "source payment receiver differs" (Z.equal (account receiver).balance (Z.of_int (100 + received)));
    expect "source payment Circle kept funds" (Z.equal (account target).balance Z.zero);
    let result = Lwt_main.run (Octra_circle_runtime.Circle_exec.execute_view_call
      ~ctx:{ProgramVM.default_ctx with proof_exec = R.Active; current_epoch = env.epoch_id}
      store target "count" [] owner) in
    expect "source payment counter differs"
      (result.success && result.return_value = Some (ProgramVM.VInt (Z.of_int counter))) in
  expect_confirmed "source payment transfer" (pay 3 17 false);
  check ~nonce:3 ~received:17 ~counter:1;
  begin match pay 4 7 true with
  | Ok (Epoch_exec.Rejected_after_fee refusal) ->
    expect "source payment refusal differs" (refusal.error_type = "circle_call_failed"
      && refusal.reason = "execution reverted [pay refused]");
    expect "source payment refusal fee differs" (Z.equal refusal.fee (Z.of_int 10))
  | _ -> fail "source payment refusal was not settled"
  end;
  check ~nonce:4 ~received:17 ~counter:1;
  let parent_payload = {payload with runtime = Circles.Wasm;
    code_b64 = Some (Base64.encode_exn (vault_code ()))} in
  let parent = Circles.circle_id_of_deploy ~deployer:owner ~nonce:5 parent_payload in
  let parent_order nonce op_type payload message =
    process backend (tx ~owner ~target:parent ~nonce ~op_type ~payload ~message:(Some message)) in
  expect_confirmed "Wasm parent deploy" (parent_order 5 Transaction.CircleDeploy None
    (Yojson.Safe.to_string (Circles.yojson_of_deploy_payload parent_payload)));
  let visits () =
    let rows = Lwt_main.run (Store.load_circle_stable_storage store parent) |> Result.get_ok in
    Hashtbl.find_opt rows "visits" in
  let probe nonce refuse = parent_order nonce Transaction.CircleCall (Some "probe")
    (Yojson.Safe.to_string (`List [`String target; `Bool refuse])) in
  expect "Wasm parent already visited" (visits () = None);
  expect_confirmed "Wasm parent called source Circle" (probe 6 false);
  check ~nonce:6 ~received:17 ~counter:2;
  expect "Wasm parent writes differ" (visits () = Some "2");
  begin match probe 7 true with
  | Ok (Epoch_exec.Rejected_after_fee r) ->
    expect "Wasm parent refusal differs" (r.error_type = "circle_call_failed"
      && r.reason = "wasm export returned 82" && Z.equal r.fee (Z.of_int 10))
  | _ -> fail "Wasm parent refusal was not settled"
  end;
  check ~nonce:7 ~received:17 ~counter:2;
  expect "Wasm parent retained refused write" (visits () = Some "2");
  Store.abort_epoch_batch store)

let with_payment_cut epoch run =
  let module U = Yojson.Safe.Util in
  let commit, root = match epoch with
    | 1_662_999 -> "7e3bd7f32fef97ea600ceb58f12c951ef5442ff9144e9779dcf0398f9386f8f0b7300c5216bee9c16b8f7d72b8ab6066bbd63214fb0194300aed1fc84f8e8889", "556335965323f65be43002c44a399e50744d4b934223da5d107e516d12bdf66ed7241578cb957d2db796d90c60147b2ebaff2a4cfbcc3a1ff5c6c07db88ae9ab"
    | 1_663_000 -> "d66ef05afb16e15f7cdfa5a37f8140f23f2b86fad7d607abd5869d56dd8a05edecbd6eb81b59665d0839acb2dacd5f50d9ddf063daa70cd254307593e0373de5", "fbd97f718362b7f2433b66e4fa587dc5ac775bd0d41d064e7a467603da34647823e38aa70bfc0ac2b01e640ba163252d4ba51a4b8fe134f946aba002a78afe6d"
    | _ -> fail "unknown CirclePayments cut" in
  let vector = Filename.concat (Filename.dirname Sys.executable_name) "circle_payments_cut.json" in
  let input = open_in_bin vector in
  let raw = Fun.protect ~finally:(fun () -> close_in input)
    (fun () -> really_input_string input (in_channel_length input)) in
  expect "CirclePayments cut SHA differs" (Circles.sha256_hex raw = "7e7c9e4ce9d1b4babe426f09faf54314685bc169bc5ee5409f62772e33582055");
  let files = Yojson.Safe.from_string raw |> U.member "files" in
  let base = Filename.concat (Sys.getcwd ()) "runtime_data/consensus_vm_transition" in
  make_dir base;
  let rec reserve n =
    let cut = Filename.concat base (Printf.sprintf "circle_payments_%d_%d" (Unix.getpid ()) n) in
    try Unix.mkdir cut 0o700; cut with
    | Unix.Unix_error (Unix.EEXIST, _, _) when n < 64 -> reserve (n + 1) in
  let cut = reserve 0 in
  Fun.protect ~finally:(fun () -> remove_tree cut) (fun () ->
    Unix.mkdir (Filename.concat cut "index") 0o700;
    List.iter (fun path ->
      let name = Printf.sprintf "%d/irmin_store/%s" epoch path in
      let row = U.member name files in
      let data = Octra_node_runtime.Text.hex_to_string (U.to_string (U.member "hex" row)) in
      expect "CirclePayments compact file differs"
        (Circles.sha256_hex data = U.to_string (U.member "sha256" row));
      let output = open_out_gen [Open_binary; Open_wronly; Open_excl; Open_creat] 0o600
        (Filename.concat cut path) in
      Fun.protect ~finally:(fun () -> close_out output) (fun () -> output_string output data))
      ["index/lock"; "index/log"; "store.0.suffix"; "store.branches"; "store.control"; "store.dict"];
    let with_open readonly use =
      let store = Lwt_main.run (Store.open_store ~readonly cut) in
      let result = try
        expect "CirclePayments commit differs" (Lwt_main.run (Store.get_commit_hash store) = Some commit);
        expect "CirclePayments tree differs" (Lwt_main.run (Store.state_hash store) = root);
        Ok (use store)
      with error -> Error (error, Printexc.get_raw_backtrace ()) in
      let closed = try Lwt_main.run (Store.close store); Ok () with error -> Error error in
      match result, closed with
      | Ok value, Ok () -> value
      | Error (error, trace), Ok () -> Printexc.raise_with_backtrace error trace
      | Ok _, Error error -> raise error
      | Error (error, _), Error closing -> fail (Printf.sprintf "cut run = %s close = %s"
          (Printexc.to_string error) (Printexc.to_string closing)) in
    with_open true (fun _ -> ());
    with_open false run)

let test_circle_calls () =
  let program_trust = historical_trust () in
  let view = view ~trusted:(Program_trust.keys program_trust) in
  let module R = Octra_core.Rule_graph in
  let module L = Octra_core.Ledger in
  let module D = Octra_core.Circle_deploy in
  let ctx = Octra_circle_runtime.Circle_exec.with_circle_spawn
    {ProgramVM.default_ctx with proof_exec = R.Prior; tx_hash = String.make 64 'a'}
    "parent" "caller" (ref []) in
  let scope = ProgramVM.{site = None; depth = 1; limit = None; memory = None; bytes = None} in
  let pending = ctx.deploy_async "parent" "{}" 0 scope [ProgramVM.VString "parent"] in
  expect "prior spawn parsed on the main stack" (Lwt.state pending = Lwt.Sleep);
  expect "prior spawn changed parser result"
    (Lwt_main.run pending = ctx.deploy_contract "parent" "{}" 0 scope [ProgramVM.VString "parent"]);
  let saved_env = List.map (fun name -> name, Sys.getenv_opt name)
    ["OCTRA_CHAOS_FAIL_AT"; "OCTRA_CHAOS_FAIL_KIND"] in
  let decoded = Fun.protect
    ~finally:(fun () -> List.iter (fun (name, value) ->
      Unix.putenv name (Option.value ~default:"" value)) saved_env)
    (fun () ->
      Unix.putenv "OCTRA_CHAOS_FAIL_AT" "circle_payload";
      Unix.putenv "OCTRA_CHAOS_FAIL_KIND" "stack";
      try Some (D.decode_spawn_payload_json "{}") with Stack_overflow -> None) in
  expect "prior circle payload changed rejection"
    (decoded = Some (Error ("malformed_transaction", "circle deploy payload is invalid")));
  let raw = String.make 500_000 '[' ^ "0" ^ String.make 500_000 ']' in
  expect "active circle payload reached recursive parser"
    (Result.is_error (D.decode_spawn_payload_json ~resource_errors:true raw));
  List.iter (fun raw ->
    expect "active payload accepted recursive containers"
      (D.decode_spawn_payload_json ~resource_errors:true raw
        = Error ("malformed_transaction", "circle deploy payload is invalid")))
    [String.make 500_000 '(' ^ "0" ^ String.make 500_000 ')';
     String.concat "" (List.init 80_000 (fun _ -> "<\"x\":")) ^ "0" ^ String.make 80_000 '>'];
  let module J = Octra_vm.Program_journal in
  let journal = J.create () in
  let cells = Hashtbl.create 2 in
  Hashtbl.add cells "a" "1";
  Hashtbl.add cells "b" "2";
  ignore (J.circle_storage journal "circle" cells);
  let small = J.snapshot_effort journal in
  Hashtbl.replace cells "a" (String.make 1_000_000 'x');
  expect "journal copy charged string bytes" (Z.equal small (J.snapshot_effort journal));
  Hashtbl.add cells "c" "3";
  expect "journal copy ignored entries" (Z.gt (J.snapshot_effort journal) small);
  let binary = Hashtbl.create 256 in
  expect "json size arithmetic exceeds host range" (Sys.max_string_length <= max_int / 12);
  for byte = 0 to 255 do
    Hashtbl.add binary (String.make 3 (Char.chr byte)) (String.make 17 (Char.chr byte))
  done;
  let extra = Hashtbl.fold (fun key value total ->
    let encoded = Circles.make_stable_entry key (Circles.Inline value)
      |> Circles.yojson_of_stable_entry |> Yojson.Safe.to_string in
    Z.add total (Z.of_int (String.length encoded - String.length key - String.length value)))
    binary Z.zero in
  expect "circle write omitted encoded bytes"
    (Z.equal (J.write_effort binary)
      (Z.add (J.storage_effort binary) (Z.cdiv extra (Z.of_int 16))));
  let fresh_source = payment_methods ^ {|
  view fn count(): int { return self.counter }
}
|} in
  let run epoch = with_payment_cut epoch (fun store ->
    let owner = "oct11111111111111111111111111111111111111111111" in
    let receiver = "oct7xCozDD9JEsbeVpo5C7HXp2BJbKqfmNUHmDDCCTtWcGb" in
    let mode = R.proof_exec_at ~chain_id:"octra-devnet-9871-cluster" ~epoch in
    let active = mode = R.Active in
    let selected = ref mode in
    let fold epoch = Epoch_exec.prior_fold epoch
      |> Result.map (fun ctx -> {ctx with Epoch_exec.proof_exec = !selected}) in
    let ledger = L.create store in
    let backend = Epoch_exec.make_live_backend ~fold store ledger in
    Lwt_main.run (backend.begin_batch R.Prior);
    let receipts = ref [] in
    let program = false, "octCAQ8BWLhacNFT1QoSq2CAAxkAMoT78kaSDsu3C2fdM7v" in
    let circle = true, "octALJqbZV3ETT4nsCod6vwqjiApTA8RjXTjYX2CFcgkpV9" in
    let second = true, "octCdRFyUCC7Qz4SgrUGmb7S1D4tA9hD3BsiU9uhojm47tf" in
    let apply ?trust transaction =
      let trust = match trust, transaction.Transaction.op_type with
        | Some trust, _ -> trust
        | None, (Transaction.ProgramExec | Transaction.CircleCall | Transaction.MultiExec)
          when List.mem transaction.to_ [snd program; snd circle; snd second] -> program_trust
        | None, _ -> Program_trust.empty in
      process ~program_trust:trust ~env:{env with epoch_id = epoch}
        ~save_receipt_raw:(fun ~tx_hash ~json -> receipts := (tx_hash, json) :: !receipts)
        backend transaction in
    let signer = Option.get (L.find_opt ledger owner) in
    expect "payer at historical cut" (signer.nonce = 5 && Z.equal signer.balance (Z.of_int 99_999_950));
    let nonce = ref signer.nonce in
    let next () = incr nonce; !nonce in
    let encoded () = Base64.encode_exn (source_for_fold backend epoch fresh_source).package in
    let deploy_fresh () =
      let nonce = next () in
      let payload = Circles.{runtime = Octb; privacy_class = Public; browser_mode = Native_sealed;
        resource_mode = Public_resources; code_b64 = Some (encoded ()); policy_hash = None;
        members_root = None; export_policy = None; limits = default_limits} in
      let address = Circles.circle_id_of_deploy ~deployer:owner ~nonce payload in
      let send = apply ~trust:Program_trust.empty in
      expect_confirmed "fresh Circle deploy" (send (tx ~owner ~target:address ~nonce
        ~op_type:Transaction.CircleDeploy ~payload:None
        ~message:(Some (Yojson.Safe.to_string (Circles.yojson_of_deploy_payload payload)))));
      expect_confirmed "fresh Circle init" (send (tx ~owner ~target:address ~nonce:(next ())
        ~op_type:Transaction.CircleCall ~payload:(Some "init") ~message:(Some "[]")));
      L.credit ledger address (Z.of_int 1000) |> Result.get_ok;
      true, address in
    let update_target = ref None in
    if active then begin
      let address = snd second in
      let info = Option.get (Lwt_main.run (Store.get_circle_info store address)) in
      Lwt_main.run (Store.deploy_circle store {info with runtime = Circles.Wasm});
      let effects = Octra_vm.Tx_effects.create ~ledger ~store in
      let transaction = tx ~owner ~target:(snd program) ~nonce:(!nonce + 1)
        ~op_type:Transaction.ProgramExec ~payload:(Some "relay") ~message:None in
      let module Shell = Octra_node_runtime.Consensus_epoch_vm_shell in
      let ctx = Shell.make_live_program_ctx ~rules:None Shell.{
        value_journal = Octra_vm.Tx_effects.value effects;
        program_journal = Octra_vm.Tx_effects.program effects;
        trusted_program_keys = program_trust; store;
        get_fhe_pubkey = (fun _ -> None);
        proof_mode = R.Active; fhe_work = R.Active; proof_exec = R.Active; proof_key = R.Prior;
        vm_bytes = R.Prior;
        wasm_float = R.Active; math = true; object_cost = false;
        current_epoch = epoch; epoch_time_ms = 0L; tree_hash = "root";
        node_id = snd program; tx_hash = Transaction.hash transaction;
      } in
      List.iter (fun caller ->
        let result = Lwt_main.run (ctx.ProgramVM.call_async caller address "pay"
          [ProgramVM.VString receiver; ProgramVM.VInt Z.one; ProgramVM.VBool false]
          {ProgramVM.site = None; depth = 1; limit = Some 1_000_000; memory = None; bytes = None}) in
        expect "invalid nested wasm accepted" (Result.is_error result))
        [snd program; snd circle];
      let journal = Octra_vm.Tx_effects.program effects in
      let measure nested entries =
        J.discard journal;
        let cells = Hashtbl.create entries in
        for i = 1 to entries do
          Hashtbl.add cells (string_of_int i) "1"
        done;
        ignore (J.circle_storage journal address cells);
        if nested then
          let result = Lwt_main.run (ctx.ProgramVM.call_async owner (snd program) "count" []
            {ProgramVM.site = None; depth = 1; limit = Some 1_000_000; memory = None; bytes = None})
            |> Result.get_ok in
          result.effort_used
        else
          let result = Lwt_main.run (Program.execute_call_async
            ~trusted:(Program_trust.keys program_trust) ~journal ~ctx ~limit:1_000_000
            store (snd program) "count" [] owner Z.zero) in
          expect "journal call control failed" result.success;
          result.effort_used in
      List.iter (fun nested ->
        let empty = measure nested 0 in
        List.iter (fun entries ->
          expect (if nested then "outer journal charge differs" else "program journal charge differs")
            (measure nested entries - empty = entries * (if nested then 64 else 32))) [1; 5_000])
        [false; true];
      Octra_vm.Tx_effects.discard effects;
      let rejected = apply (tx ~owner ~target:(snd program) ~nonce:(next ())
        ~op_type:Transaction.ProgramExec ~payload:(Some "relay")
        ~message:(Some (Yojson.Safe.to_string (`List
          [`String address; `String receiver; `Int 1; `Bool false])))) in
      begin match rejected with
      | Ok (Epoch_exec.Rejected_after_fee _) -> ()
      | _ -> fail "nested wasm did not reject"
      end;
      Lwt_main.run (Store.deploy_circle store info)
    end;
    let balance address = (Option.get (L.find_opt ledger address)).L.balance in
    let count (circle, address) =
      let receipt = if circle then Lwt_main.run
        (Octra_circle_runtime.Circle_exec.execute_view_call
          ~trusted:(Program_trust.keys program_trust)
          ~ctx:{ProgramVM.default_ctx with proof_exec = mode; current_epoch = epoch}
          store address "count" [] owner)
      else view store address owner "count" in
      match receipt.Program.return_value with
      | Some (ProgramVM.VInt value) -> value
      | Some (ProgramVM.VString value) when receipt.success && not active ->
        Z.of_string value
      | value -> fail (Printf.sprintf "circle count unreadable: address = %s success = %b value = %s error = %s"
          address receipt.success (Option.fold ~none:"none" ~some:ProgramVM.to_string value)
          (Option.value receipt.error ~default:"none")) in
    let call ?(value = 0) target method_name params success =
      let is_circle, address = target in
      let before = List.map count [program; circle; second] in
      let money = List.map balance [owner; receiver; snd program; snd circle; snd second] in
      let transaction = tx ~owner ~target:address ~nonce:(next ())
        ~op_type:(if is_circle then Transaction.CircleCall else Transaction.ProgramExec)
        ~payload:(Some method_name) ~message:(Some (Yojson.Safe.to_string (`List params))) in
      begin match apply {transaction with amount = Z.of_int value}, success with
      | Ok (Epoch_exec.Confirmed _), true -> ()
      | Ok (Epoch_exec.Rejected_after_fee _), false ->
        expect "circle refusal kept storage"
          (before = List.map count [program; circle; second]);
        let after = List.map balance [owner; receiver; snd program; snd circle; snd second] in
        expect "circle refusal kept money"
          (after = match money with
            | paid :: rest -> Z.sub paid (Z.of_int 10) :: rest
            | [] -> assert false)
      | Ok (Epoch_exec.Rejected_after_fee error), true ->
        fail (Printf.sprintf "circle call epoch = %d method = %s address = %s error = %s"
          epoch method_name address error.reason)
      | _ -> fail "circle call result differs"
      end in
    let pay amount refuse = [`String receiver; `Int amount; `Bool refuse] in
    let wasm_raw = vault_code () in
    let wasm_payload = Circles.{runtime = Wasm; privacy_class = Public;
      browser_mode = Native_sealed; resource_mode = Public_resources;
      code_b64 = Some (Base64.encode_exn wasm_raw); policy_hash = None; members_root = None;
      export_policy = None; limits = default_limits} in
    let wasm_nonce = next () in
    let wasm = Circles.circle_id_of_deploy ~deployer:owner ~nonce:wasm_nonce wasm_payload in
    expect_confirmed "wasm vault deploy" (apply (tx ~owner ~target:wasm ~nonce:wasm_nonce
      ~op_type:Transaction.CircleDeploy ~payload:None
      ~message:(Some (Yojson.Safe.to_string (Circles.yojson_of_deploy_payload wasm_payload)))));
    let credit () =
      let receipt = Lwt_main.run (Octra_circle_runtime.Circle_exec.execute_view_call
        ~ctx:{ProgramVM.default_ctx with proof_exec = mode; current_epoch = epoch}
        store wasm "credit_of" [`String owner] owner) in
      expect "wasm credit unreadable" receipt.success;
      match receipt.return_value with
      | Some (ProgramVM.VInt value) -> value
      | _ -> fail "wasm credit type differs" in
    let wasm_call ?(trust = Program_trust.empty) ?(fee = 10) method_name params value =
      let transaction = tx ~owner ~target:wasm ~nonce:(next ())
        ~op_type:Transaction.CircleCall ~payload:(Some method_name)
        ~message:(Some (Yojson.Safe.to_string (`List params))) in
      apply ~trust {transaction with amount = Z.of_int value; ou = Z.of_int fee} in
    let funded = balance owner in
    let deposit = wasm_call "deposit" [] 100 in
    if active then begin
      expect_confirmed "wasm deposit" deposit;
      expect "wasm deposit credit differs" (credit () = Z.of_int 100);
      expect "wasm deposit balance differs" (balance wasm = Z.of_int 100);
      expect "wasm deposit created money" (balance owner = Z.sub funded (Z.of_int 110));
      let paid = balance owner in
      expect_confirmed "wasm withdraw" (wasm_call "withdraw" [`Int 30] 0);
      expect "wasm withdraw credit differs" (credit () = Z.of_int 70);
      expect "wasm withdraw balance differs" (balance wasm = Z.of_int 70);
      expect "wasm payout created money" (balance owner = Z.add paid (Z.of_int 20));
      let outsider = tx ~owner:receiver ~target:wasm ~nonce:1
        ~op_type:Transaction.CircleCall ~payload:(Some "withdraw") ~message:(Some "[1]") in
      let funds = balance receiver in
      begin match apply outsider with
      | Ok (Epoch_exec.Rejected_after_fee _) -> ()
      | _ -> fail "wasm foreign withdrawal accepted"
      end;
      expect "wasm foreign withdrawal changed funds"
        (balance receiver = Z.sub funds (Z.of_int 10)
         && balance wasm = Z.of_int 70 && credit () = Z.of_int 70);
      expect_confirmed "wasm nested self read"
        (wasm_call "read" [`String wasm; `String owner] 0);
      expect_confirmed "wasm program read"
        (wasm_call ~trust:program_trust "read" [`String (snd program); `String owner] 0);
      call program "vault_read" [`String wasm; `String owner] true;
      let visits () =
        let storage = Lwt_main.run (Store.load_circle_stable_storage store wasm) |> Result.get_ok in
        Hashtbl.find_opt storage "visits" in
      List.iter (fun target ->
        expect_confirmed "wasm reentry" (wasm_call ~trust:program_trust "probe" [`String (snd target); `Bool false] 0);
        let saved = visits () in
        let count_before = count target in
        begin match wasm_call ~trust:program_trust "probe" [`String (snd target); `Bool true] 0 with
        | Ok (Epoch_exec.Rejected_after_fee _) -> ()
        | _ -> fail "wasm parent refusal accepted"
        end;
        expect "wasm parent refusal retained writes" (saved = visits () && count_before = count target))
        [program; circle];
      expect "wasm reentry lost writes" (visits () = Some "6");
      let root = Lwt_main.run (Store.get_batch_tree_hash store) in
      begin match wasm_call "policy" [] 0 with
      | Ok (Epoch_exec.Rejected_after_fee _) -> ()
      | _ -> fail "wasm transient policy accepted"
      end;
      expect "wasm transient policy reached child" (visits () = Some "6");
      expect "wasm transient policy changed root" (root = Lwt_main.run (Store.get_batch_tree_hash store));
      let saved = balance wasm in
      let paid = balance owner in
      begin match wasm_call "withdraw" [`Int 71] 0 with
      | Ok (Epoch_exec.Rejected_after_fee _) -> ()
      | _ -> fail "wasm overdraft accepted"
      end;
      expect "wasm overdraft changed state" (balance wasm = saved && credit () = Z.of_int 70);
      expect "wasm overdraft changed money" (balance owner = Z.sub paid (Z.of_int 10));
      let calls = [
        `Assoc ["to", `String wasm; "method", `String "withdraw";
          "params", `List [`Int 10]; "amount", `String "0"];
        `Assoc ["to", `String wasm; "method", `String "withdraw";
          "params", `List [`Int 1000]; "amount", `String "0"]] in
      let paid = balance owner in
      begin match apply (tx ~owner ~target:wasm ~nonce:(next ())
        ~op_type:Transaction.MultiExec ~payload:None
        ~message:(Some (Yojson.Safe.to_string (`List calls)))) with
      | Ok (Epoch_exec.Rejected_after_fee _) -> ()
      | _ -> fail "wasm failed batch accepted"
      end;
      expect "wasm failed batch changed state" (balance wasm = saved && credit () = Z.of_int 70);
      expect "wasm failed batch kept payout" (balance owner = Z.sub paid (Z.of_int 10));
      let module Circle = Octra_circle_runtime.Circle_exec in
      let root = Lwt_main.run (Store.get_batch_tree_hash store) in
      let interrupted callback =
        let ctx = {ProgramVM.default_ctx with proof_exec = R.Active; current_epoch = epoch;
          call_async = (fun _ _ _ _ _ -> callback ())} in
        Circle.execute_call ~ctx ~limit:1_000_000 ~update_policy:true
          store wasm "probe" [`String (snd program); `Bool false] owner Z.zero in
      List.iter (fun error ->
        let actual = try
          ignore (Lwt_main.run (interrupted (fun () -> Lwt.fail error)));
          None
        with error -> Some error in
        expect "wasm host fault became refusal" (actual = Some error))
        [Circle.Execution_unavailable "test host unavailable"; Lwt.Canceled];
      Lwt_main.run (let open Lwt.Syntax in
        let entered, notify = Lwt.wait () in
        let pending, _ = Lwt.task () in
        let work = interrupted (fun () -> Lwt.wakeup_later notify (); pending) in
        let* () = Lwt.pick [entered; (let* () = Lwt_unix.sleep 120. in
          Lwt.fail_with "wasm callback did not suspend")] in
        Lwt.cancel work;
        Lwt.catch (fun () -> let* _ = work in Lwt.fail_with "wasm cancellation lost")
          (function Lwt.Canceled -> Lwt.return_unit | error -> Lwt.fail error));
      expect "wasm interruption changed root" (root = Lwt_main.run (Store.get_batch_tree_hash store));
      expect "wasm interruption changed credit" (credit () = Z.of_int 70);
      expect_confirmed "wasm after cancellation" (wasm_call "read" [`String wasm; `String owner] 0);
      selected := R.Prior;
      let nonce = next () in
      let old = Circles.circle_id_of_deploy ~deployer:owner ~nonce wasm_payload in
      expect_confirmed "prior wasm deploy" (apply (tx ~owner ~target:old ~nonce
        ~op_type:Transaction.CircleDeploy ~payload:None
        ~message:(Some (Yojson.Safe.to_string (Circles.yojson_of_deploy_payload wasm_payload)))));
      selected := R.Active;
      let enabled () =
        let info = Option.get (Lwt_main.run (Store.get_circle_info store old)) in
        Lwt_main.run (D.calls_enabled store info) in
      expect "old wasm enabled by activation" (not (enabled ()));
      let update = tx ~owner ~target:old ~nonce:(next ())
        ~op_type:Transaction.CircleProgramUpdate ~payload:None
        ~message:(Some (Yojson.Safe.to_string
          (`Assoc ["code_b64", `String (Base64.encode_exn wasm_raw)]))) in
      expect_confirmed "wasm owner update" (apply update);
      expect "wasm owner update did not enable calls" (enabled ());
      let deposit = tx ~owner ~target:old ~nonce:(next ())
        ~op_type:Transaction.CircleCall ~payload:(Some "deposit") ~message:(Some "[]") in
      expect_confirmed "updated wasm deposit" (apply {deposit with amount = Z.of_int 9});
      expect "updated wasm deposit lost value" (balance old = Z.of_int 9);
      let paid = balance owner in
      let funds = balance wasm in
      let received = balance receiver in
      expect_confirmed "wasm nested number" (wasm_call "number" [`Int 32; `String receiver] 0);
      expect "wasm nested number lost writes" (visits () = Some "8");
      expect "wasm nested number lost transfers"
        (balance wasm = Z.sub funds (Z.of_int 2)
         && balance receiver = Z.add received (Z.of_int 2)
         && balance owner = Z.sub paid (Z.of_int 10));
      let saved = visits () in
      let root = Lwt_main.run (Store.get_batch_tree_hash store) in
      let accounts = List.map (fun address ->
        address, Option.get (L.find_opt ledger address)) [owner; receiver; wasm] in
      let fee = Z.of_int 20_000_000 in
      let rejected = try wasm_call ~fee:20_000_000 "number" [`Int 1_800_000; `String receiver] 7 with
        | Circle.Execution_unavailable reason ->
          fail ("wasm response became technical retry: " ^ reason)
        | Octra_core.Exec_resource.Unavailable _ ->
          fail "wasm response became resource retry" in
      begin match rejected with
      | Ok (Epoch_exec.Rejected_after_fee result) ->
        expect "wasm response refusal differs" (result.reason = "circle response exceeds limit");
        expect "wasm response fee differs" (Z.equal result.fee fee)
      | _ -> fail "wasm response did not persist refusal"
      end;
      expect "wasm response retained writes" (visits () = saved && credit () = Z.of_int 70);
      expect "wasm response changed store" (root = Lwt_main.run (Store.get_batch_tree_hash store));
      List.iter (fun (address, before) ->
        let after = Option.get (L.find_opt ledger address) in
        let sender = address = owner in
        expect "wasm response retained money"
          (Z.equal after.L.balance (if sender then Z.sub before.L.balance fee
            else before.balance));
        expect "wasm response nonce differs"
          (after.nonce = if sender then before.nonce + 1 else before.nonce)) accounts;
      expect_confirmed "wasm response next nonce" (wasm_call "read" [`String wasm; `String owner] 0);
      let prefix = "circle reserved key write: " in
      let key = "hfhe_policy:" in
      let key = key ^ String.make (255 - String.length prefix - String.length key) 'a' in
      List.iter (fun scalar ->
        let saved = visits () in
        let root = Lwt_main.run (Store.get_batch_tree_hash store) in
        let accounts = List.map (fun address ->
          address, Option.get (L.find_opt ledger address)) [owner; receiver; wasm] in
        let rejected = try wasm_call "error" [`String (key ^ scalar ^ "z"); `String receiver] 7 with
          | Circle.Execution_unavailable reason ->
            fail ("wasm text became technical retry: " ^ reason)
          | Octra_core.Exec_resource.Unavailable _ -> fail "wasm text became resource retry" in
        begin match rejected with
        | Ok (Epoch_exec.Rejected_after_fee result) ->
          expect "wasm text fee differs" (Z.equal result.fee (Z.of_int 10));
          expect "wasm text outcome differs" (result.error_type = "circle_call_failed"
            && result.reason = prefix ^ key)
        | _ -> fail "wasm text did not persist refusal"
        end;
        expect "wasm text retained writes" (visits () = saved && credit () = Z.of_int 70);
        expect "wasm text changed store" (root = Lwt_main.run (Store.get_batch_tree_hash store));
        List.iter (fun (address, before) ->
          let after = Option.get (L.find_opt ledger address) in
          let sender = address = owner in
          expect "wasm text retained money"
            (Z.equal after.L.balance (if sender then Z.sub before.L.balance (Z.of_int 10)
              else before.balance));
          expect "wasm text nonce differs"
            (after.nonce = if sender then before.nonce + 1 else before.nonce)) accounts;
        expect_confirmed "wasm text next nonce" (wasm_call "read" [`String wasm; `String owner] 0))
        ["\208\182"; "\226\130\172"; "\240\144\128\128"];
      let error = String.make 255 'a' ^ "\208\182" in
      let clipped = Program.trim_error error in
      expect "wasm text trigger is valid" (Circles.is_valid_utf8 error);
      expect "wasm text trigger was not split" (not (Circles.is_valid_utf8 clipped));
      let root = Lwt_main.run (Store.get_batch_tree_hash store) in
      List.iter (fun (error, expected) ->
        let result = try
          Lwt_main.run (interrupted (fun () -> Lwt.return (Error error)))
        with Circle.Execution_unavailable reason ->
          fail ("wasm text became technical retry: " ^ reason) in
        expect "wasm text refusal lost" (not result.receipt.success);
        expect "wasm text refusal differs" (result.receipt.error = Some expected);
        expect "wasm text changed store" (root = Lwt_main.run (Store.get_batch_tree_hash store)))
        [clipped, String.make 255 'a' ^ "?"; "\255\192\175", "???";
         "short error", "short error"; "valid \208\182", "valid \208\182"];
      let saved = int_of_string (Option.get (visits ())) in
      let funds = balance wasm in
      let received = balance receiver in
      let paid = balance owner in
      begin match wasm_call ~fee:10_000_000 "depth" [`Int 8; `String receiver] 0 with
      | Ok (Epoch_exec.Confirmed fee) ->
        expect "wasm depth fee differs" (Z.equal fee (Z.of_int 10_000_000))
      | _ -> fail "wasm depth eight refused"
      end;
      expect "wasm depth eight lost writes" (visits () = Some (string_of_int (saved + 9)));
      expect "wasm depth eight lost money"
        (balance wasm = Z.sub funds (Z.of_int 9)
         && balance receiver = Z.add received (Z.of_int 9)
         && balance owner = Z.sub paid (Z.of_int 10_000_000));
      List.iter (fun (method_name, steps, fee, reason) ->
        let saved = visits () in
        let root = Lwt_main.run (Store.get_batch_tree_hash store) in
        let accounts = List.map (fun address ->
          address, Option.get (L.find_opt ledger address)) [owner; receiver; wasm] in
        let rejected = try wasm_call ~fee method_name [`Int steps; `String receiver] 7 with
          | Circle.Execution_unavailable reason -> fail ("wasm work technical retry: " ^ reason)
          | Octra_core.Exec_resource.Unavailable _ -> fail "wasm work resource retry" in
        begin match rejected with
        | Ok (Epoch_exec.Rejected_after_fee result) ->
          expect "wasm work fee differs" (result.fee = Z.of_int fee);
          expect ("wasm work refusal differs: " ^ result.reason)
            (result.error_type = "circle_call_failed" && result.reason = reason)
        | _ -> fail "wasm work did not persist refusal"
        end;
        expect "wasm work retained writes" (visits () = saved);
        expect "wasm work changed store" (root = Lwt_main.run (Store.get_batch_tree_hash store));
        List.iter (fun (address, before) ->
          let after = Option.get (L.find_opt ledger address) in
          let sender = address = owner in
          expect "wasm work retained money"
            (after.L.balance = if sender then Z.sub before.L.balance (Z.of_int fee)
              else before.balance);
          expect "wasm work nonce differs"
            (after.nonce = if sender then before.nonce + 1 else before.nonce)) accounts;
        expect_confirmed "wasm work next nonce" (wasm_call "read" [`String wasm; `String owner] 0))
        ["depth", 9, 10_000_000, "circle call depth exceeded";
         "fuel", 100_000, 10, "all fuel consumed by WebAssembly"]
    end else begin
      expect "wasm calls enabled before activation" (match deposit with
        | Ok (Epoch_exec.Rejected_after_fee _) -> true
        | _ -> false);
      expect "historical wasm deposit retained credit" (Z.equal (credit ()) Z.zero);
      expect_confirmed "prior wasm control" (wasm_call "visit" [] 0);
      let saved = Lwt_main.run (Store.load_circle_stable_storage store wasm) |> Result.get_ok in
      let large = Hashtbl.copy saved in
      for index = 1 to 208 do
        Hashtbl.add large ("large" ^ string_of_int index) (String.make 65_536 'x')
      done;
      ignore (Lwt_main.run (Store.save_circle_stable_storage store wasm large));
      Hashtbl.reset Octra_core.Circle_wasm_host.code_seed_cache;
      Octra_core.Circle_wasm_host.clear_storage_payload_cache ();
      let root = Lwt_main.run (Store.get_batch_tree_hash store) in
      let before = Option.get (L.find_opt ledger owner) in
      let funds = L.find_opt ledger wasm in
      let transaction = tx ~owner ~target:wasm ~nonce:(next ())
        ~op_type:Transaction.CircleCall ~payload:(Some "visit") ~message:(Some "[]") in
      let error_type, reason, fee = match apply {transaction with amount = Z.of_int 7} with
        | Ok (Epoch_exec.Rejected_after_fee result) -> result.error_type, result.reason, result.fee
        | _ -> fail "prior wasm size refusal missing" in
      let legacy = try
        Scanf.sscanf reason "input too large: bytes=%d limit=%d%!" (fun bytes limit ->
          expect "prior wasm size limit differs" (bytes > limit && limit = 16_777_216);
          Printf.sprintf "input too large: bytes=%d limit=%d" bytes limit)
        with Scanf.Scan_failure _ | End_of_file -> fail "prior wasm refusal bytes changed" in
      let module Outcome = Octra_core.Tx_outcome in
      let transaction = {transaction with amount = Z.of_int 7} in
      let actual = Outcome.build ~inputs:[transaction]
        [transaction, error_type, reason] |> Result.get_ok in
      let expected = Outcome.{position = 0; tx = transaction;
        error_type = "circle_call_failed"; reason = legacy; charged = false} in
      expect "prior wasm encoded refusal differs"
        (List.map Outcome.encode_rejection actual = [Outcome.encode_rejection expected]
         && Outcome.equal actual [expected]);
      expect "changed wasm refusal accepted"
        (not (Outcome.equal actual [{expected with reason = legacy ^ " "}]));
      let after = Option.get (L.find_opt ledger owner) in
      expect "prior wasm refusal changed funds"
        (Z.equal fee transaction.ou && L.find_opt ledger wasm = funds
         && Z.equal after.balance (Z.sub before.balance transaction.ou)
         && after.nonce = before.nonce + 1);
      expect "prior wasm refusal retained writes"
        (root = Lwt_main.run (Store.get_batch_tree_hash store));
      ignore (Lwt_main.run (Store.save_circle_stable_storage store wasm saved));
      expect_confirmed "prior wasm size recovery" (wasm_call "visit" [] 0)
    end;
    let before = balance receiver in
    call ~value:17 circle "pay" (pay 17 false) active;
    expect "circle payout amount differs"
      (Z.equal (balance receiver) (Z.add before (Z.of_int (if active then 17 else 0))));
    List.iter (fun (parent, child) ->
      let params refuse = [`String (snd child); `String receiver; `Int 11; `Bool refuse] in
      let before = balance receiver in
      call parent "relay" (params false) active;
      expect "nested payout amount differs"
        (Z.equal (balance receiver) (Z.add before (Z.of_int (if active then 11 else 0))));
      call parent "relay" (params true) false)
      [program, circle; circle, program; circle, second];
    List.iter (fun target ->
      call target "pay" (pay 7 true) false;
      call target "pay" (pay 100_000 false) false;
      call target "pay" (pay (-1) false) false)
      [circle; second];
    if active then begin
      let accounts = [owner; receiver; snd program; snd circle; snd second] in
      let money = List.map balance accounts in
      let counters = List.map count [program; circle; second] in
      let item method_name params = `Assoc ["to", `String (snd program);
        "method", `String method_name; "params", `List params; "amount", `String "0"] in
      let calls = [
        item "relay" [`String (snd circle); `String receiver; `Int 7; `Bool false];
        item "pay" (pay 5 true)] in
      begin match apply (tx ~owner ~target:(snd program) ~nonce:(next ())
        ~op_type:Transaction.MultiExec ~payload:None
        ~message:(Some (Yojson.Safe.to_string (`List calls)))) with
      | Ok (Epoch_exec.Rejected_after_fee _) -> ()
      | _ -> fail "multi payout failure accepted"
      end;
      expect "multi payout retained state" (counters = List.map count [program; circle; second]);
      expect "multi payout retained funds"
        (List.map balance accounts = match money with
          | paid :: rest -> Z.sub paid (Z.of_int 10) :: rest
          | [] -> assert false)
    end;
    if active then begin
      selected := R.Prior;
      let legacy = deploy_fresh () in
      update_target := Some legacy;
      selected := R.Active;
      let address = snd legacy in
      let before = balance address in
      let enabled () =
        let info = Option.get (Lwt_main.run (Store.get_circle_info store address)) in
        Lwt_main.run (Octra_core.Circle_deploy.calls_enabled store info) in
      let spawn hash expected =
        let module C = Octra_circle_runtime.Circle_exec in
        let parent = Option.get (Lwt_main.run (Store.get_circle_info store address)) in
        expect "unexpected parent permission" (Lwt_main.run (D.calls_enabled store parent) = expected);
        let prepare (payload : Circles.deploy_payload) =
          let payload_json = Yojson.Safe.to_string (Circles.yojson_of_deploy_payload payload) in
          let source = D.Spawn {parent = address; caller = owner; tx_hash = hash;
            spawn_nonce = 0; owner_mode = Circles.Spawn_owner_caller; payload_json} in
          let child = D.circle_id_of_source source payload in
          let storage = Lwt_main.run (Store.load_circle_stable_storage store address) |> Result.get_ok in
          let result = C.failed_call_result "" in
          let result = {result with C.calls = true; caller = owner; tx_hash = hash;
            receipt = {result.receipt with success = true; error = None};
            storage_tbl = storage; baseline_storage_tbl = Hashtbl.copy storage;
            spawns = [Octra_core.Circle_wasm_host.{circle_id = child; spawn_nonce = 0;
              owner_mode = Circles.Spawn_owner_caller; payload_json}]} in
          expect "spawn child already exists" (not (Lwt_main.run (Store.circle_exists store child)));
          child, (fun () -> Lwt_main.run (C.commit_call_result ~at:None ~table_mode:!selected
            ~proof_mode:R.Active store address result)) in
        let ledger_state () = L.get_total_supply ledger, L.active_count ledger,
          (L.fold (fun a state all -> (a, state) :: all) ledger [] |> List.sort compare) in
        let reject code =
          let child, commit = prepare {wasm_payload with runtime = Circles.Octb; code_b64 = Some code} in
          let tree = Option.get (Lwt_main.run (Store.get_batch_tree_hash store)) in
          let accounts = ledger_state () in
          expect "nonempty OCTB spawn refusal differs"
            (commit () = Error "verified Circle source package required");
          expect "refused OCTB child exists" (not (Lwt_main.run (Store.circle_exists store child)));
          expect "refused OCTB spawn changed parent or tree"
            (Lwt_main.run (Store.get_batch_tree_hash store) = Some tree &&
             Lwt_main.run (Store.get_circle_info store address) = Some parent);
          expect "refused OCTB spawn changed accounts" (ledger_state () = accounts) in
        reject (Option.get (Lwt_main.run (Store.get_circle_program_code_b64 store (snd circle))));
        reject (encoded ());
        let child, commit = prepare wasm_payload in
        begin match commit () with Ok () -> () | Error why -> fail ("Wasm child commit: " ^ why) end;
        let info = Option.get (Lwt_main.run (Store.get_circle_info store child)) in
        expect "spawned Wasm image differs"
          (info.runtime = Circles.Wasm && info.owner = owner && info.code_hash = Circles.sha256_hex wasm_raw
           && info.code_hash <> parent.code_hash
           && Lwt_main.run (Store.get_circle_program_code_b64 store child) = wasm_payload.code_b64);
        expect "child permission did not follow parent"
          (Lwt_main.run (D.calls_enabled store info) = expected &&
           Lwt_main.run (Store.read store ["circles"; child; "call_code"]) =
             (if expected then Some info.code_hash else None));
        let credit () =
          let r = Lwt_main.run (C.execute_view_call
            ~ctx:{ProgramVM.default_ctx with proof_exec = mode; current_epoch = epoch}
            store child "credit_of" [`String owner] owner) in
          expect "child credit view failed" r.success;
          match r.return_value with Some (ProgramVM.VInt z) -> z | _ -> fail "child credit type" in
        expect "new child has credit" (Z.equal (credit ()) Z.zero);
        let funds () = Option.fold ~none:Z.zero ~some:(fun a -> a.L.balance) (L.find_opt ledger child) in
        let paid = balance owner and funded = funds () and before_parent = balance address in
        let tx = tx ~owner ~target:child ~nonce:(next ()) ~op_type:Transaction.CircleCall
          ~payload:(Some "deposit") ~message:(Some "[]") in
        let amount = Z.of_int 3 in
        let outcome = apply ~trust:Program_trust.empty {tx with amount} in
        begin match expected, outcome with
        | true, _ -> expect_confirmed "authorized Wasm child deposit" outcome
        | false, Ok (Epoch_exec.Rejected_after_fee r) ->
          expect ("child deposit refused: " ^ r.reason)
            (r.error_type = "circle_call_failed" && Z.equal r.fee tx.ou &&
             r.reason = "wasm export trapped: unsupported circle host method: call_value")
        | false, _ -> fail "unauthorized Wasm child deposit was not settled as a refusal"
        end;
        let credited = if expected then amount else Z.zero in
        expect "child deposit effects differ"
          (Z.equal (credit ()) credited && Z.equal (funds ()) (Z.add funded credited) &&
           (Option.get (L.find_opt ledger owner)).nonce = tx.nonce &&
           Z.equal (balance owner) (Z.sub (Z.sub paid tx.ou) credited) &&
           Z.equal (balance address) before_parent) in
      expect "old circle authorized by activation" (not (enabled ()));
      spawn "before" false;
      call program "repeat" [`String address; `Bool false] false;
      call legacy "pay" (pay 5 false) false;
      expect "old circle spent money" (balance address = before);
      let update sender = tx ~owner:sender ~target:address
        ~nonce:(if sender = owner then next () else 1)
        ~op_type:Transaction.CircleProgramUpdate ~payload:None
        ~message:(Some (Yojson.Safe.to_string (`Assoc ["code_b64", `String (encoded ())]))) in
      begin match apply ~trust:Program_trust.empty (update receiver) with
      | Ok (Epoch_exec.Confirmed _) -> fail "nonowner enabled circle payouts"
      | _ -> ()
      end;
      expect "failed update authorized code" (not (enabled ()));
      expect_confirmed "owner enabled circle payouts" (apply ~trust:Program_trust.empty (update owner));
      expect "owner update did not authorize code" (enabled ());
      spawn "after" true;
      call program "repeat" [`String address; `Bool false] true;
      call legacy "pay" (pay 5 false) true;
      expect "updated circle payout differs" (balance address = Z.sub before (Z.of_int 5));
      Lwt_main.run (Store.write store ["circles"; address; "call_code"] (String.make 64 '0'));
      expect "different code retained permission" (not (enabled ()));
      call legacy "pay" (pay 5 false) false
    end;
    List.iter (fun (parent, child) ->
      let a = count parent in
      let b = count child in
      call parent "bounce" [`String (snd child); `String (snd parent); `Int 2] active;
      if active then begin
        expect "reentry lost parent write" (Z.equal (count parent) (Z.add a (Z.of_int 2)));
        expect "reentry lost child write" (Z.equal (count child) (Z.succ b))
      end;
      call parent "bounce" [`String (snd child); `String (snd parent); `Int 9] false)
      [circle, program; program, circle; circle, second];
    if active then begin
      let address = snd second in
      let saved = Result.get_ok (Lwt_main.run (Store.load_circle_stable_storage store address)) in
      let ctx = {ProgramVM.default_ctx with proof_exec = R.Active; current_epoch = epoch} in
      let measured value =
        let cells = Hashtbl.copy saved in
        Hashtbl.replace cells "encoded" value;
        let journal = J.create () in
        ignore (J.circle_storage journal address cells);
        let result = Lwt_main.run (Octra_circle_runtime.Circle_exec.execute_call
          ~journal ~trusted:(Program_trust.keys program_trust) ~ctx ~limit:1_000_000
          store address "count" [] owner Z.zero) in
        expect "serialized work control failed" result.receipt.success;
        result.receipt.effort_used in
      expect "circle execution omitted escaped output"
        (measured (String.make 1024 '\000') - measured (String.make 1024 'x') = 320);
      let large = Hashtbl.copy saved in
      for i = 1 to 32 do
        Hashtbl.add large ("data" ^ string_of_int i) (String.make 32_768 'x')
      done;
      ignore (Lwt_main.run (Store.save_circle_stable_storage store address large));
      let reads = ref 0 in
      let denied = Store.load_circle_stable_storage
        ~charge:(fun _ -> incr reads; false) store address |> Lwt_main.run in
      expect "circle read ignored entry budget"
        (denied = Error "circle storage read effort exceeds limit" && !reads = 1);
      reads := 0;
      let denied = Store.load_circle_stable_storage
        ~charge:(fun _ -> incr reads; !reads = 1) store address |> Lwt_main.run in
      expect "circle read ignored byte budget"
        (denied = Error "circle storage read effort exceeds limit" && !reads = 2);
      let volume = ref Z.zero in
      let loaded = Store.load_circle_stable_storage
        ~charge:(fun cost -> volume := Z.add !volume cost; true) store address
        |> Lwt_main.run |> Result.get_ok in
      expect "circle streamed read differs"
        (Hashtbl.length loaded = Hashtbl.length large &&
         Hashtbl.fold (fun key value ok -> ok && Hashtbl.find_opt loaded key = Some value)
           large true && Z.geq !volume (Z.of_int 65_536));
      let denied = Lwt_main.run (Octra_circle_runtime.Circle_exec.execute_call
        ~trusted:(Program_trust.keys program_trust)
        ~ctx:{ProgramVM.default_ctx with proof_exec = R.Active; current_epoch = epoch}
        ~limit:1 store address "count" [] owner Z.zero) in
      expect "circle call skipped read budget"
        (denied.receipt.error = Some "circle storage read effort exceeds limit" &&
         denied.receipt.effort_used = 1);
      call program "repeat" [`String address; `Bool false] true;
      call program "repeat" [`String address; `Bool true] false;
      call program "chain" [`String address; `String (snd program); `Bool false] true;
      call program "chain" [`String address; `String (snd program); `Bool true] true;
      let multi count =
        let item method_name params = `Assoc ["to", `String (snd program);
          "method", `String method_name; "params", `List params; "amount", `String "0"] in
        let calls = item "repeat" [`String address; `Bool false] ::
          List.init count (fun _ -> item "count" []) in
        apply (tx ~owner ~target:(snd program) ~nonce:(next ())
          ~op_type:Transaction.MultiExec ~payload:None
          ~message:(Some (Yojson.Safe.to_string (`List calls)))) in
      expect_confirmed "multi circle control" (multi 1);
      expect_confirmed "multi shallow journal copy" (multi 6);
      ignore (Lwt_main.run (Store.save_circle_stable_storage store address saved))
    end;
    if not active then List.iter (fun phase ->
      let account () = Option.get (L.find_opt ledger owner) in
      let before = account () and saved = !receipts in
      let transaction = tx ~owner ~target:(snd circle) ~nonce:(before.nonce + 1)
        ~op_type:Transaction.CircleAssetPut ~payload:(Some (Base64.encode_exn "old"))
        ~message:(Some "{\"path\":\"asset.txt\",\"content_type\":\"text/plain\"}") in
      let vars = List.map (fun name -> name, Sys.getenv_opt name) ["OCTRA_CHAOS_FAIL_AT"; "OCTRA_CHAOS_FAIL_KIND"] in
      let result = Fun.protect ~finally:(fun () -> List.iter (fun (k, v) -> Unix.putenv k (Option.value ~default:"" v)) vars)
        (fun () -> Unix.putenv "OCTRA_CHAOS_FAIL_AT" phase; Unix.putenv "OCTRA_CHAOS_FAIL_KIND" "memory"; apply transaction) in
      expect "prior Circle read refusal changed" (result = Error ("malformed_transaction_exception", Printexc.to_string Out_of_memory));
      expect "prior Circle read charged sender" ((account ()).balance = before.balance && (account ()).nonce = before.nonce && !receipts = saved))
      ["circle_write_body"; "circle_write_payload"];
    if active then List.iter (fun (phase, kind, octb) ->
      let fresh = Option.get !update_target in
      let tracked = [program; circle; second; fresh; true, wasm] in
      let fresh_tree () = List.map (fun addr -> Option.get (Lwt_main.run
        (Store.get_tree_hash_at_path store ["circles"; addr]))) [snd fresh; wasm] in
      let saved_fresh = fresh_tree () in
      let saved = List.map count [program; circle; second] in
      let accounts = List.map (fun address -> address, Option.get (L.find_opt ledger address))
        (owner :: receiver :: List.map snd tracked) in
      let root = Lwt_main.run (Store.get_batch_tree_hash store) in
      let sequence = next () in
      let target, operation, payload, message =
        if phase = "circle_payload" || phase = "circle_prepare" then
          let data = if octb then {wasm_payload with Circles.runtime = Octb; code_b64 = Some (encoded ())}
            else wasm_payload in
          Circles.circle_id_of_deploy ~deployer:owner ~nonce:sequence data,
          Transaction.CircleDeploy, None, Circles.yojson_of_deploy_payload data
        else if phase = "circle_write_body" || phase = "circle_write_payload" then
          snd fresh, Transaction.CircleAssetPut, Some (Base64.encode_exn "circle"),
          `Assoc ["path", `String "asset.txt"; "content_type", `String "text/plain"]
        else if phase = "circle_update" then
          (if octb then snd fresh else wasm), Transaction.CircleProgramUpdate, None,
          `Assoc ["code_b64", `String (if octb then encoded () else Option.get wasm_payload.code_b64)]
        else snd circle, Transaction.CircleCall, Some "relay",
          `List [`String (snd second); `String receiver; `Int 5; `Bool false] in
      let transaction = tx ~owner ~target ~nonce:sequence
        ~op_type:operation ~payload ~message:(Some (Yojson.Safe.to_string message)) in
      let saved_env = List.map (fun name -> name, Sys.getenv_opt name)
        ["OCTRA_CHAOS_FAIL_AT"; "OCTRA_CHAOS_FAIL_KIND"] in
      let written = ref [] in
      let program_trust = if operation = Transaction.CircleCall then program_trust else Program_trust.empty in
      let execute () = Octra_core.Tx_savepoint.run ~ledger ~store (fun () ->
        Transition.process_tx ~backend ~env:{env with epoch_id = epoch}
          ~circle_mode:R.Prior ~wasm_compute_mode:R.Active ~program_trust ~object_cost:false
          ~save_receipt_raw:(fun ~tx_hash ~json -> written := (tx_hash, json) :: !written)
          transaction) in
      let refused = Fun.protect
        ~finally:(fun () -> List.iter (fun (name, value) ->
          Unix.putenv name (Option.value ~default:"" value)) saved_env)
        (fun () ->
          Unix.putenv "OCTRA_CHAOS_FAIL_AT" phase;
          Unix.putenv "OCTRA_CHAOS_FAIL_KIND" kind;
          try ignore (Lwt_main.run (execute ())); false with
          | Octra_core.Exec_resource.Unavailable Memory -> kind = "memory"
          | Octra_core.Exec_resource.Unavailable Stack -> kind = "stack"
          | Octra_core.Exec_resource.Unavailable Host -> kind = "host"
          | Lwt.Canceled -> kind = "cancel") in
      expect "circle commit fault did not escape" refused;
      expect "circle commit fault published receipt" (!written = []);
      expect "circle commit fault kept state" (saved = List.map count [program; circle; second]);
      expect "circle commit fault changed source Circle" (fresh_tree () = saved_fresh);
      expect "circle commit fault kept store" (root = Lwt_main.run (Store.get_batch_tree_hash store));
      List.iter (fun (address, before) ->
        let after = Option.get (L.find_opt ledger address) in
        expect "circle commit fault kept account"
          (Z.equal before.L.balance after.balance && before.nonce = after.nonce)) accounts;
      expect_confirmed "circle commit repeat" (Lwt_main.run (execute ()));
      expect "circle commit repeat receipt"
        (List.length !written = if operation = Transaction.CircleCall then 1 else 0))
      (List.concat_map (fun phase ->
         List.concat_map (fun kind ->
           (phase, kind, false) :: (if phase = "circle_prepare" || phase = "circle_update"
             then [phase, kind, true] else [])) ["host"; "memory"; "stack"; "cancel"])
         ["circle_payload"; "circle_prepare"; "circle_update"; "circle_write_body"; "circle_write_payload";
          "vm_commit_after_program"; "vm_commit_after_value"]);
    Lwt_main.run (L.flush_dirty_lwt ledger);
    let result = Lwt_main.run (Store.get_batch_tree_hash store), List.rev !receipts in
    Store.abort_epoch_batch store;
    result) in
  ignore (run 1_662_999);
  expect "circle execution differs across replay" (run 1_663_000 = run 1_663_000)

let test_wasm_pairs ?(keyed = false) () =
  let program_trust = Program_trust.empty in
  let module R = Octra_core.Rule_graph in
  let module L = Octra_core.Ledger in
  let module H = Octra_core.Circle_hfhe_policy in
  let module F = Pvac_ffi in
  let module B = Octra_core.Crypto.FheBalance in
  let seed = Bytes.make 32 '\012' in
  let pk, one, two = if keyed then
    F.deserialize_pubkey (Hfhe_case.key ()), Hfhe_case.cipher (), Hfhe_case.cipher ~index:2 ()
  else
    let pk, sk = F.keygen_from_seed (F.default_params ()) seed in
    pk, F.enc_values_seeded pk sk [|3L|] seed, F.enc_values_seeded pk sk [|5L; 7L|] seed in
  let reason = if keyed then "hfhe key shape mismatch" else "hfhe slot count mismatch" in
  let code = vault_code () in
  let env = {env with chain_id = "octra-devnet-9871-cluster"} in
  let run replay epoch = with_store ("wasm_pairs_" ^ string_of_int epoch) (fun store ->
    let owner = "oct6wMiXWiH5SKkfpXC9RvGEBTyPPMN9NgQxVWPDwjhmtcZ" in
    let receiver = "oct7xCozDD9JEsbeVpo5C7HXp2BJbKqfmNUHmDDCCTtWcGb" in
    let mode = R.proof_exec_at ~chain_id:env.chain_id ~epoch in
    let active = mode = R.Active in
    let ledger = L.create store in
    List.iter (fun (address, amount) ->
      match L.add_account ledger address (Z.of_int amount) with
      | Ok () -> ()
      | Error reason -> fail reason) [owner, 400_000_000; receiver, 100];
    Lwt_main.run (L.set_pvac_pubkey ledger owner (F.serialize_pubkey pk |> Bytes.to_string));
    Lwt_main.run (L.flush_dirty_lwt ledger);
    let fold epoch = Epoch_exec.prior_fold epoch
      |> Result.map (fun ctx -> {ctx with Epoch_exec.proof_exec = mode}) in
    let backend = Epoch_exec.make_live_backend ~fold store ledger in
    Lwt_main.run (backend.begin_batch R.Prior);
    let receipts = ref [] in
    let apply ?preverify transaction = Lwt_main.run (Octra_core.Tx_savepoint.run ~ledger ~store (fun () ->
      Transition.process_tx ?preverify ~backend ~env:{env with epoch_id = epoch}
        ~circle_mode:R.Prior ~wasm_compute_mode:R.Active ~program_trust ~object_cost:false
        ~save_receipt_raw:(fun ~tx_hash ~json -> receipts := (tx_hash, json) :: !receipts)
        transaction)) in
    let payload = Circles.{runtime = Wasm; privacy_class = Public;
      browser_mode = Native_sealed; resource_mode = Public_resources;
      code_b64 = Some (Base64.encode_exn code); policy_hash = None; members_root = None;
      export_policy = None; limits = default_limits} in
    let target = Circles.circle_id_of_deploy ~deployer:owner ~nonce:1 payload in
    expect_confirmed "pair circle deploy" (apply (tx ~owner ~target ~nonce:1
      ~op_type:Transaction.CircleDeploy ~payload:None
      ~message:(Some (Yojson.Safe.to_string (Circles.yojson_of_deploy_payload payload)))));
    let storage = Lwt_main.run (Store.load_circle_stable_storage store target) |> Result.get_ok in
    Hashtbl.replace storage H.require_live_key_policy_key "false";
    List.iter (fun key -> Hashtbl.replace storage key "any_registered")
      [H.load_pk_mode_key; H.cipher_arithmetic_mode_key;
       H.cipher_serde_mode_key; H.pubkey_serde_mode_key];
    ignore (Lwt_main.run (Store.save_circle_stable_storage store target storage));
    begin match L.credit ledger target (Z.of_int 100) with
    | Ok () -> () | Error reason -> fail reason end;
    let account address = Option.get (L.find_opt ledger address) in
    let cell key = Lwt_main.run (Store.load_circle_stable_storage store target)
      |> Result.get_ok |> fun storage -> Hashtbl.find_opt storage key in
    let call ~nested ~subtract ~valid =
      Lwt_main.run (L.flush_dirty_lwt ledger);
      let saved = cell "visits" in
      let root = Lwt_main.run (Store.get_batch_tree_hash store) in
      let before = List.map (fun address -> address, account address) [owner; receiver; target] in
      let written = List.length !receipts in
      let rhs = if valid then one
        else if keyed && subtract then Hfhe_case.cipher ~width:2 () else two in
      let params = [`String owner; `String (B.encode_cipher one); `String (B.encode_cipher rhs);
        `Bool subtract; `Bool active; `Bool nested; `String receiver] in
      let params = if not keyed then params
        else params @ [`String (Hfhe_case.key () |> Bytes.to_string |> Base64.encode_exn)] in
      let transaction = tx ~owner ~target ~nonce:((account owner).nonce + 1)
        ~op_type:Transaction.CircleCall ~payload:(Some "fhe_pair")
        ~message:(Some (Yojson.Safe.to_string (`List params))) in
      let fee = Z.of_int 20_000_000 in
      let transaction = {transaction with ou = fee} in
      let preverify = if not replay then None else begin
        let module P = Octra_core.Preverify_receipt in
        let module W = Octra_core.Preverify_worker in
        let module C = Octra_core.Preverify_commit in
        let snapshot = Lwt_main.run (L.hash ledger) |> W.state_hash in
        L.begin_journal ledger |> Result.get_ok;
        let saved = Store.save_batch store |> Result.get_ok in
        let result, binding = Fun.protect
          ~finally:(fun () -> Octra_core.Tx_savepoint.restore ledger store saved)
          (fun () -> Lwt_main.run (Transition.capture_circle ~circle_mode:R.Active
            ~wasm_compute_mode:R.Active ~backend ~env:{env with epoch_id = epoch}
            ~program_trust ~object_cost:false transaction)) in
        begin match result with
        | Ok (Epoch_exec.Confirmed actual) when valid ->
          expect "capture pair fee differs" (actual = fee)
        | Ok (Epoch_exec.Rejected_after_fee rejected) when not valid ->
          expect "capture pair refusal differs" (rejected.reason = reason)
        | _ -> fail "pair capture outcome differs"
        end;
        let circle = Octra_node_runtime.Consensus_circle_preverify.circle_state
          snapshot (Option.get binding) in
        let receipt = P.make_circle ~tx_hash:(Transaction.hash transaction)
          ~input_hash:(W.circle_input_hash transaction circle)
          ~output_hash:(W.circle_output_hash transaction circle "ok")
          ~circle ~ok:true ~reason:"" ~cost:(Octra_core.Resource_lanes.cost transaction)
          |> Result.get_ok in
        expect "pair preverify receipt invalid" (C.check_receipt transaction receipt = Ok ());
        expect "pair preverify state differs"
          (Lwt_main.run (C.check_state ledger transaction receipt) = Ok ());
        if not nested then begin
          let method_name = if subtract then "fhe_sub" else "fhe_add" in
          expect "pair refusal entry missing"
            (List.map (fun entry -> entry.Octra_core.Circle_hfhe_transcript.method_name)
              circle.transcript = if keyed then [method_name] else ["fhe_load_pk"; method_name]);
          let transcript = List.map (fun entry ->
            if entry.Octra_core.Circle_hfhe_transcript.method_name <> method_name then entry
            else
              let first = if entry.response_hash.[0] = '0' then "1" else "0" in
              {entry with response_hash = first ^ String.sub entry.response_hash 1 63})
            circle.transcript in
          let changed = {circle with transcript} in
          let altered = {receipt with P.circle = Some changed;
            input_hash = W.circle_input_hash transaction changed;
            output_hash = W.circle_output_hash transaction changed "ok"} in
          expect "altered pair receipt shape invalid" (C.check_receipt transaction altered = Ok ());
          let refused = try ignore (apply ~preverify:(C.create [altered]) transaction); false with
            | Octra_vm.Direct_exec.Receipt_mismatch _ -> true
            | Octra_circle_runtime.Circle_exec.Execution_unavailable reason ->
              reason = "hfhe receipt was not fully consumed" in
          expect "altered pair receipt was applied" refused;
          expect "altered pair receipt was published" (List.length !receipts = written);
          expect "altered pair receipt changed root"
            (root = Lwt_main.run (Store.get_batch_tree_hash store));
          List.iter (fun (address, before) ->
            let after = account address in
            expect "altered pair receipt changed account"
              (after.L.balance = before.L.balance && after.nonce = before.nonce)) before
        end;
        Some (C.create [receipt])
      end in
      let result = try Some (apply ?preverify transaction) with
        | Octra_circle_runtime.Circle_exec.Execution_unavailable reason ->
          expect "active pair became technical retry" (not active && not valid);
          expect "prior pair message differs" (reason = "hfhe backend exception");
          None in
      begin match result with
      | Some (Ok (Epoch_exec.Confirmed actual)) when valid ->
        expect "valid pair fee differs" (actual = fee);
        let expected = if subtract then F.ct_sub pk one one else F.ct_add pk one one in
        let expected = B.encode_cipher expected |> String.length |> string_of_int in
        expect "valid pair size differs" (cell "cipher" = Some expected);
        expect "valid pair did not write" (cell "visits" <> saved)
      | Some (Ok (Epoch_exec.Rejected_after_fee rejected)) when active && not valid ->
        expect ("pair refusal differs: " ^ rejected.reason)
          (rejected.reason = reason && rejected.fee = fee)
      | None when not active && not valid -> ()
      | Some (Ok (Epoch_exec.Rejected_after_fee rejected)) ->
        fail (Printf.sprintf "pair rejected: epoch = %d nested = %b subtract = %b valid = %b reason = %s"
          epoch nested subtract valid rejected.reason)
      | Some (Error (kind, reason)) -> fail ("pair refused: " ^ kind ^ ": " ^ reason)
      | _ -> fail "pair execution outcome differs"
      end;
      if not valid then begin
        expect "pair refusal retained writes" (cell "visits" = saved);
        expect "pair refusal changed root" (root = Lwt_main.run (Store.get_batch_tree_hash store))
      end;
      expect "pair receipt count differs"
        (List.length !receipts = written + if active || valid then 1 else 0);
      List.iter (fun (address, before) ->
        let after = account address in
        let paid = address = owner && (active || valid) in
        let payout = if active && valid then Z.of_int (if nested then 2 else 1) else Z.zero in
        let expected = if paid then Z.sub before.L.balance fee
          else if address = receiver then Z.add before.balance payout
          else if address = target then Z.sub before.balance payout
          else before.balance in
        expect "pair account balance differs" (after.L.balance = expected);
        expect "pair account nonce differs"
          (after.nonce = before.nonce + if paid then 1 else 0)) before in
    List.iter (fun nested ->
      List.iter (fun subtract ->
        call ~nested ~subtract ~valid:false;
        if not active || keyed then call ~nested ~subtract ~valid:true;
        if active then begin
          let transaction = tx ~owner ~target ~nonce:((account owner).nonce + 1)
            ~op_type:Transaction.CircleCall ~payload:(Some "visit") ~message:(Some "[]") in
          expect_confirmed "pair refusal next nonce" (apply transaction)
        end) [false; true])
      (if active then [false; true] else [false]);
    Lwt_main.run (L.flush_dirty_lwt ledger);
    let result = Lwt_main.run (Store.get_batch_tree_hash store), List.rev !receipts in
    Store.abort_epoch_batch store;
    result) in
  ignore (run false 1_662_999);
  expect "pair execution differs across replay" (run false 1_663_000 = run true 1_663_000)

let test_hfhe_refusal_receipts () =
  let program_trust = Program_trust.empty in
  let module K = Octra_core in
  let module L = K.Ledger in
  let module W = K.Preverify_worker in
  let module G = K.Rule_graph in
  let run = Lwt_main.run in
  let chain_id = "octra-devnet-9871-cluster" in
  let epoch = (Option.get (G.program_result_activation_for_chain chain_id)).activation_epoch in
  let env = {env with chain_id; epoch_id = epoch} in
  let blinding n = Base64.encode_exn (String.make n 'b') in
  List.iter (fun (value, blind, reason) -> with_store "hfhe_receipt" (fun store ->
    let reason = "wasm export trapped: " ^ reason in
    let owner = (Circle_proposal.identity 1).address and target = (Circle_proposal.identity 8).address in
    let wire = K.Circle_wasm_codec.encode_request ~method_name:"fhe_pedersen" [`Int value; `String blind]
      |> Result.get_ok in
    ignore (Circle_proposal.install store owner target Circles.Wasm (Circle_proposal.host_code ~request:wire ()));
    let ledger = L.create store in
    let balance = Z.of_int 40_000_000 and fee = Z.of_int 20_000_000 in
    L.add_account ledger owner balance |> Result.get_ok;
    run (L.flush_dirty_lwt ledger);
    let fold epoch = Epoch_exec.prior_fold epoch |> Result.map (fun f -> {f with Epoch_exec.proof_exec = G.Active}) in
    let backend = Epoch_exec.make_live_backend ~fold store ledger in
    run (backend.begin_batch G.Prior);
    let transaction = {(tx ~owner ~target ~nonce:1 ~op_type:Transaction.CircleCall
      ~payload:(Some "fhe_pedersen") ~message:(Some "[]")) with ou = fee} in
    let hash = Transaction.hash transaction in
    let state () = let account = L.find ledger owner in
      account.balance, account.nonce, run (Store.get_tree_hash_at_path store ["circles"; target]) in
    let before = state () in
    let check_result = function
      | Ok (Epoch_exec.Rejected_after_fee r) ->
        expect ("HFHE refusal: " ^ r.reason) (r.reason = reason && r.error_type = "circle_call_failed" && r.fee = fee)
      | Error (kind, why) -> fail (kind ^ ": " ^ why)
      | Ok _ -> fail "HFHE refusal confirmed" in
    let save dest ~tx_hash ~json =
      expect "HFHE receipt published twice or for another transaction" (!dest = None && tx_hash = hash);
      dest := Some json in
    let captured = ref None and applied = ref None in
    let snapshot, result, binding = capture_call ~save_receipt_raw:(save captured) ~ledger ~store ~backend ~env transaction in
    check_result result;
    let circle = Octra_node_runtime.Consensus_circle_preverify.circle_state snapshot (Option.get binding) in
    let entry = match circle.transcript with
      | [e] when e.method_name = "fhe_pedersen" && e.result = None -> e
      | _ -> fail "HFHE refusal transcript differs" in
    let consume circle =
      let receipt = K.Preverify_receipt.make_circle ~tx_hash:hash ~circle
        ~input_hash:(W.circle_input_hash transaction circle) ~output_hash:(W.circle_output_hash transaction circle "ok")
        ~ok:true ~reason:"" ~cost:(K.Resource_lanes.cost transaction) |> Result.get_ok in
      let preverify = K.Preverify_commit.create [receipt] in
      run (K.Tx_savepoint.run ~ledger ~store (fun () ->
        Transition.process_tx ~preverify ~backend ~env ~circle_mode:G.Active ~wasm_compute_mode:G.Active
          ~program_trust ~object_cost:false ~save_receipt_raw:(save applied) transaction)) in
    let bad = {entry with response_hash = String.make 64 '0'} in
    expect "HFHE capture escaped savepoint" (state () = before);
    (match consume {circle with transcript = [bad]} with
    | exception Octra_vm.Direct_exec.Receipt_mismatch id when id = hash -> ()
    | _ -> fail "changed HFHE refusal hash accepted");
    expect "changed transcript altered state or published a receipt" (state () = before && !applied = None);
    check_result (consume circle);
    let raw = Option.get !captured in
    expect "HFHE receipt bytes or persisted reason differ" (!applied = Some raw &&
      Yojson.Safe.Util.member "error" (Yojson.Safe.from_string raw) = `String reason);
    let _, _, prior_tree = before in
    expect "HFHE refusal account or Circle delta differs" (state () = (Z.sub balance fee, 1, prior_tree));
    Store.abort_epoch_batch store))
    [-1, blinding 32, "invalid amount"; 1, blinding 31, "blinding_b64 must decode to 32 bytes"]

let test_wasm_reply () =
  let program_trust = Program_trust.empty in
  let module R = Octra_core.Rule_graph in
  let module L = Octra_core.Ledger in
  let module H = Octra_core.Circle_hfhe_policy in
  let module F = Pvac_ffi in
  let module P = Octra_core.Preverify_receipt in
  let module W = Octra_core.Preverify_worker in
  let module C = Octra_core.Preverify_commit in
  let module E = Octra_circle_runtime.Circle_exec in
  let seed = Bytes.make 32 '\012' in
  let pk, _ = F.keygen_from_seed (F.default_params ()) seed in
  let code = vault_code () in
  let env = {env with chain_id = "octra-devnet-9871-cluster"} in
  let start = match R.program_result_activation_for_chain env.chain_id with
    | Some plan -> plan.activation_epoch
    | None -> fail "reply rule plan missing" in
  let zero = String.make 64 '0' in
  let run epoch = with_store ("wasm_reply_" ^ string_of_int epoch) (fun store ->
    let owner = "oct6wMiXWiH5SKkfpXC9RvGEBTyPPMN9NgQxVWPDwjhmtcZ" in
    let active = R.program_result_at ~chain_id:env.chain_id ~epoch = R.Active in
    let env = {env with epoch_id = epoch} in
    let ledger = L.create store in
    begin match L.add_account ledger owner (Z.of_int 400_000_000) with
    | Ok () -> ()
    | Error reason -> fail reason end;
    Lwt_main.run (L.set_pvac_pubkey ledger owner (F.serialize_pubkey pk |> Bytes.to_string));
    Lwt_main.run (L.flush_dirty_lwt ledger);
    let fold epoch = Epoch_exec.prior_fold epoch
      |> Result.map (fun ctx -> {ctx with Epoch_exec.proof_exec = R.Active}) in
    let backend = Epoch_exec.make_live_backend ~fold store ledger in
    Lwt_main.run (backend.begin_batch R.Prior);
    let receipts = ref [] in
    let apply ?preverify ?(env = env) transaction =
      Lwt_main.run (Octra_core.Tx_savepoint.run ~ledger ~store (fun () ->
      Transition.process_tx ?preverify ~backend ~env
        ~circle_mode:R.Prior ~wasm_compute_mode:R.Active ~program_trust ~object_cost:false
        ~save_receipt_raw:(fun ~tx_hash ~json -> receipts := (tx_hash, json) :: !receipts)
        transaction)) in
    let payload = Circles.{runtime = Wasm; privacy_class = Public;
      browser_mode = Native_sealed; resource_mode = Public_resources;
      code_b64 = Some (Base64.encode_exn code); policy_hash = None; members_root = None;
      export_policy = None; limits = default_limits} in
    let target = Circles.circle_id_of_deploy ~deployer:owner ~nonce:1 payload in
    expect_confirmed "reply circle deploy" (apply ~env:{env with epoch_id = start - 1}
      (tx ~owner ~target ~nonce:1 ~op_type:Transaction.CircleDeploy ~payload:None
      ~message:(Some (Yojson.Safe.to_string (Circles.yojson_of_deploy_payload payload)))));
    let storage = Lwt_main.run (Store.load_circle_stable_storage store target) |> Result.get_ok in
    Hashtbl.replace storage H.require_live_key_policy_key "false";
    List.iter (fun key -> Hashtbl.replace storage key "any_registered")
      [H.load_pk_mode_key; H.cipher_arithmetic_mode_key;
       H.cipher_serde_mode_key; H.pubkey_serde_mode_key];
    ignore (Lwt_main.run (Store.save_circle_stable_storage store target storage));
    let account () = Option.get (L.find_opt ledger owner) in
    let fee = Z.of_int 20_000_000 in
    let call ?(nested = false) number reason =
      Lwt_main.run (L.flush_dirty_lwt ledger);
      let before = account () in
      let written = List.length !receipts in
      let transaction = {(tx ~owner ~target ~nonce:(before.nonce + 1)
        ~op_type:Transaction.CircleCall ~payload:(Some "fhe_number")
        ~message:(Some (Yojson.Safe.to_string (`List [`String owner; `String number; `Bool nested]))))
        with ou = fee} in
      let snapshot, result, binding = capture_call ~ledger ~store ~backend ~env transaction in
      begin match result with
      | Ok (Epoch_exec.Rejected_after_fee rejected) ->
        expect ("reply capture reason differs: " ^ rejected.reason) (rejected.reason = reason)
      | Ok (Epoch_exec.Confirmed _) -> fail "reply capture confirmed"
      | Error (kind, reason) -> fail ("reply capture refused: " ^ kind ^ ": " ^ reason)
      end;
      let binding = Option.get binding in
      if not active then
        expect "reply binding differs before rule"
          (E.hfhe_binding_equal binding (E.failed_call_result "").hfhe_binding)
      else begin
        let circle = Octra_node_runtime.Consensus_circle_preverify.circle_state snapshot binding in
        let receipt = P.make_circle ~tx_hash:(Transaction.hash transaction)
          ~input_hash:(W.circle_input_hash transaction circle)
          ~output_hash:(W.circle_output_hash transaction circle "ok")
          ~circle ~ok:true ~reason:"" ~cost:(Octra_core.Resource_lanes.cost transaction)
          |> Result.get_ok in
        expect "reply receipt invalid" (C.check_receipt transaction receipt = Ok ());
        expect "reply receipt state differs"
          (Lwt_main.run (C.check_state ledger transaction receipt) = Ok ());
        let empty = {circle with context_hash = zero; transcript = []} in
        let altered = {receipt with P.circle = Some empty;
          input_hash = W.circle_input_hash transaction empty;
          output_hash = W.circle_output_hash transaction empty "ok"} in
        expect "empty reply receipt shape invalid" (C.check_receipt transaction altered = Ok ());
        let refused = try ignore (apply ~preverify:(C.create [altered]) transaction); false with
          | Octra_vm.Direct_exec.Receipt_mismatch _ -> true in
        expect "empty reply receipt was applied" refused;
        expect "empty reply receipt was published" (List.length !receipts = written);
        expect "empty reply receipt changed account"
          ((account ()).L.balance = before.L.balance && (account ()).nonce = before.nonce);
        let applied = try apply ~preverify:(C.create [receipt]) transaction with
          | Octra_vm.Direct_exec.Receipt_mismatch _ -> fail "reply receipt refused at apply" in
        begin match applied with
        | Ok (Epoch_exec.Rejected_after_fee rejected) ->
          expect ("reply apply reason differs: " ^ rejected.reason) (rejected.reason = reason);
          expect "reply apply fee differs" (rejected.fee = fee)
        | Ok (Epoch_exec.Confirmed _) -> fail "reply apply confirmed"
        | Error (kind, reason) -> fail ("reply apply refused: " ^ kind ^ ": " ^ reason)
        end;
        expect "reply receipt count differs" (List.length !receipts = written + 1);
        expect "reply fee differs" ((account ()).L.balance = Z.sub before.L.balance fee);
        expect "reply nonce differs" ((account ()).nonce = before.nonce + 1);
        expect "reply binding lost circle" (binding.circle_id = target);
        expect "reply binding lost context" (binding.context_hash <> zero);
        expect "reply binding lost entry"
          (List.map (fun entry -> entry.Octra_core.Circle_hfhe_transcript.method_name)
            binding.transcript = if nested then [] else ["fhe_load_pk"]);
        expect_confirmed "reply next nonce" (apply (tx ~owner ~target ~nonce:(before.nonce + 2)
          ~op_type:Transaction.CircleCall ~payload:(Some "visit") ~message:(Some "[]")))
      end in
    call "x" "wasm response integer is invalid";
    if active then begin
      call ("0x" ^ String.make 16_385 'f') "wasm response integer width exceeds limit";
      call "short" "wasm response too short";
      call "trap" "wasm `unreachable` instruction executed";
      call ~nested:true "x" "wasm response integer is invalid"
    end;
    Lwt_main.run (L.flush_dirty_lwt ledger);
    let result = Lwt_main.run (Store.get_batch_tree_hash store), List.rev !receipts in
    Store.abort_epoch_batch store;
    result) in
  ignore (run (start - 1));
  expect "reply execution differs across runs" (run start = run start)

let test_wasm_refusal () =
  let module W = Octra_core.Circle_wasm_host in
  let module T = Octra_core.Circle_hfhe_transcript in
  let entry = T.{method_name = "fhe_load_pk"; request_hash = String.make 64 'a';
    response_hash = String.make 64 'b'; result = None} in
  let decode entries response = Lwt_main.run (W.decode_execution ~storage_tbl:(Hashtbl.create 0)
    (Ok (`Assoc ["success", `Bool false; "status_code", `Int 0; "effort_used", `Int 7;
      "response_b64", `String (Base64.encode_exn response); "storage_pairs", `Null;
      "events", `List []; "hfhe_receipt_entries", entries]))) in
  let short = "wasm response too short" in
  begin match decode (T.entries_json [entry]) "abc" with
  | Error (W.Refused (reason, entries)) ->
    expect "refusal reason differs" (reason = short);
    expect "refusal entries differ" (entries = [entry])
  | _ -> fail "refusal lost entries"
  end;
  expect "refusal without entries differs"
    (decode (`List []) "abc" = Error (W.Refused (short, [])));
  expect "refusal with invalid entries differs"
    (decode (`String "") "abc" = Error (W.Rejected "circle_hfhe_entries_invalid"));
  expect "plain refusal differs"
    (W.plain (decode (T.entries_json [entry]) "abc") = Error (W.Rejected short));
  expect "refusal message differs" (W.error_message (W.Refused (short, [entry])) = short)

let no_target_lookup _ = fail "unexpected call target lookup"

let test_wasm_text () =
  let module W = Octra_circle_runtime.Wasm_call in
  let target = "oct11111111111111111111111111111111111111111111" in
  let check reason expected =
    let ctx = {ProgramVM.default_ctx with proof_exec = Octra_core.Rule_graph.Active;
      call_async = (fun _ _ _ _ _ -> Lwt.return (Error reason))} in
    let result = Lwt_main.run (W.dispatch ~enhanced_update:false ~wasm_target:no_target_lookup
      ~ctx ~depth:0 ~address:target ~value:Z.zero
      ~storage:(Hashtbl.create 0) ~events:(ref []) (`Assoc [
        "id", `Int 1; "fuel", `Int 20_000_000; "events", `Int 0;
        "method", `String "program_call"; "storage_pairs", `List [];
        "params", `List (List.map (fun value ->
          `Assoc ["tag", `String "string"; "value", `String value]) [target; "read"])])) in
    let raw = Yojson.Safe.to_string result in
    expect "wasm error json is not utf8" (Circles.is_valid_utf8 raw);
    expect "wasm error bytes differ" (W.field "error" result = `String expected);
    expect "wasm error id differs" (W.field "id" result = `Int 1);
    expect "wasm error returned success" (W.field "response_b64" result = `Null) in
  List.iter (fun scalar ->
    List.iter (fun length ->
      let prefix = String.make length 'a' in
      let reason = prefix ^ scalar ^ "z" in
      let expected = if String.length reason <= 256 then reason
        else if length + String.length scalar <= 256 then prefix ^ scalar
        else prefix in
      check reason expected) [252; 253; 254; 255; 256])
    ["\208\182"; "\226\130\172"; "\240\144\128\128"];
  List.iter (fun (reason, expected) -> check reason expected)
    ["", ""; "short error", "short error"; "\000\001\034\092", "\000\001\034\092";
     String.make 257 'a', String.make 256 'a';
     "\255", "?"; "\128", "?"; "\192\175", "??";
     "\237\160\128", "???"; "\244\144\128\128", "????";
     "\240\159", "??"; "\226\130x", "??x";
     String.make 255 'a' ^ "\208", String.make 255 'a' ^ "?";
     String.make 255 'a' ^ "\255\255", String.make 255 'a' ^ "?"];
  for byte = 128 to 255 do
    check (String.make 1 (Char.chr byte)) "?"
  done;
  for first = 0 to 255 do
    for second = 0 to 255 do
      let text = String.init 2 (function 0 -> Char.chr first | _ -> Char.chr second) in
      let output = W.error_text text in
      expect "wasm text produced invalid utf8" (Circles.is_valid_utf8 output);
      expect "wasm text expanded bytes" (String.length output <= String.length text);
      expect "wasm text changed valid bytes"
        (not (Circles.is_valid_utf8 text) || output = text);
      expect "wasm text is not idempotent" (W.error_text output = output)
    done
  done

let test_wasm_response () =
  let module W = Octra_circle_runtime.Wasm_call in
  let target = "oct11111111111111111111111111111111111111111111" in
  List.iter (fun length ->
    let ctx = {ProgramVM.default_ctx with proof_exec = Octra_core.Rule_graph.Active;
      call_async = (fun _ _ _ _ _ -> Lwt.return (Ok ProgramVM.{
        return_value = VString (String.make length 'f'); effort_used = 0; events = []}))} in
    let result = Lwt_main.run (W.dispatch ~enhanced_update:false ~wasm_target:no_target_lookup
      ~ctx ~depth:0 ~address:target ~value:Z.zero
      ~storage:(Hashtbl.create 0) ~events:(ref []) (`Assoc [
        "id", `Int 1; "fuel", `Int 20_000_000; "events", `Int 0;
        "method", `String "program_call"; "storage_pairs", `List [];
        "params", `List (List.map (fun value ->
          `Assoc ["tag", `String "string"; "value", `String value]) [target; "read"])])) in
    if length + 10 > 2_097_152 then begin
      expect "wasm response length not refused"
        (W.field "error" result = `String "circle response exceeds limit");
      expect "wasm response returned oversized frame" (W.field "response_b64" result = `Null)
    end else begin
      expect "wasm response valid length refused" (W.field "error" result = `Null);
      match W.field "response_b64" result with
      | `String encoded ->
        expect "wasm response frame length differs"
          (String.length (Base64.decode_exn encoded) = length + 10)
      | _ -> fail "wasm response missing"
    end) [2_097_141; 2_097_142; 2_097_143];
  let storage = Hashtbl.create 2 in
  Hashtbl.add storage "key" "\000\255\127";
  Hashtbl.add storage "\000\255" "value";
  let id = `Intlit "18446744073709551615" in
  let response = W.reply ~id ~bytes:"AA==" ~effort:20_000_000 storage |> Result.get_ok in
  expect "wasm reply changed storage" (W.field "storage_pairs" response
    = `List (Octra_core.Circle_wasm_host.make_storage_pairs_json storage));
  let limit = 64 * 1024 * 1024 in
  Hashtbl.clear storage;
  Hashtbl.add storage "k" (String.make (48 * 1024 * 1024 - 128) 'x');
  let response = W.reply ~id ~bytes:"" ~effort:0 storage |> Result.get_ok in
  let size = String.length (Yojson.Safe.to_string response) in
  List.iter (fun delta ->
    let bytes = String.make (limit - size + delta) 'A' in
    match W.reply ~id ~bytes ~effort:0 storage with
    | Ok payload ->
      expect "wasm reply limit accepted excess" (delta <= 0);
      expect "wasm reply size calculation differs"
        (String.length (Yojson.Safe.to_string payload) = limit + delta)
    | Error reason ->
      expect "wasm reply limit refused valid data"
        (delta > 0 && reason = "circle reply exceeds limit")) [-1; 0; 1];
  Hashtbl.clear storage;
  Gc.full_major ()

let test_vm_bytes () =
  let program_trust = historical_trust () in
  let process = process ~program_trust in
  let view_int = view_int ~trusted:(Program_trust.keys program_trust) in
  let module R = Octra_core.Rule_graph in
  let module B = Octra_vm.Byte_work in
  let module Shell = Octra_node_runtime.Consensus_epoch_vm_shell in
  let chain_id = "octra-devnet-9871-cluster" in
  let source = {|
program ByteWork {
  event Seen(text: string)
  state {
    counter: int
  }
  public fn grow(n: int): int {
    self.counter = n
    let text = "0123456789abcdef"
    let i = 0
    while i < n {
      text = concat(text, text)
      i += 1
    }
    return i
  }
  public view fn read(): int {
    return self.counter
  }
  public fn logs(n: int): int {
    self.counter = n
    let text = "0123456789abcdef"
    let i = 0
    while i < 14 {
      text = concat(text, text)
      i += 1
    }
    i = 0
    while i < n {
      emit Seen(text)
      i += 1
    }
    return i
  }
  public fn result(n: int): string {
    self.counter = n
    let text = "0123456789abcdef"
    let i = 0
    while i < n {
      text = concat(text, text)
      i += 1
    }
    return text
  }
  public fn relay(target: address, n: int): int {
    self.counter = 77
    return to_int(call(target, "grow", [n]))
  }
}
|} in
  let raw, encoded = compile ~xcalls:[{
    Octra_vm.Oct_compile.method_name = "grow";
    inputs = [Octra_vm.Program_type_flow.Int];
    output = Octra_vm.Program_type_flow.Int;
    capabilities = [Octra_vm.Program_type_flow.Storage_read;
      Octra_vm.Program_type_flow.Storage_write];
  }] source in
  let run epoch mode circle = with_store "vm_bytes" (fun store ->
    let fold epoch = Epoch_exec.prior_fold epoch |> Result.map (fun ctx ->
      {ctx with Epoch_exec.proof_exec = R.Active; standard_mode = R.Active;
        vm_bytes = mode}) in
    let owner = "oct11111111111111111111111111111111111111111111" in
    if circle then Lwt_main.run (Transition_parent.restore store "byte_work_parent.json"
      "467d96df61ad861c822096aceca72a97bc0adc37ce3012c5d98909a13c7db5a24dcc953b624612eb432aacf674c9bfd623afdec8e23033ef0ac4be1e8585a890");
    let ledger = Octra_core.Ledger.create store in
    if not circle then begin
      Octra_core.Ledger.add_account ledger owner (Z.of_int 100_000_000) |> Result.get_ok;
      Lwt_main.run (Octra_core.Ledger.flush_dirty_lwt ledger)
    end;
    let backend = Epoch_exec.make_live_backend ~fold store ledger in
    Lwt_main.run (backend.begin_batch R.Prior);
    let receipts = ref [] in
    let apply = process ~env:{env with chain_id; epoch_id = epoch}
      ~save_receipt_raw:(fun ~tx_hash ~json -> receipts := (tx_hash, json) :: !receipts)
      backend in
    let address, operation, payload, message = if circle then
      let deploy = Circles.{runtime = Octb; privacy_class = Public;
        browser_mode = Native_sealed; resource_mode = Public_resources;
        code_b64 = Some encoded; policy_hash = None; members_root = None;
        export_policy = None; limits = default_limits} in
      Circles.circle_id_of_deploy ~deployer:owner ~nonce:1 deploy,
      Transaction.CircleDeploy, None, Some (Yojson.Safe.to_string
        (Circles.yojson_of_deploy_payload deploy))
    else Program.addr_from_code raw owner 1, Transaction.LegacyDeploy,
      Some encoded, Some "[]" in
    let install = tx ~owner ~target:address ~nonce:1 ~op_type:operation ~payload ~message in
    if circle then begin
      let account = Option.get (Octra_core.Ledger.find_opt ledger owner) in
      expect "byte parent payment differs" (account.nonce = 1 && account.balance = Z.of_int 99_999_990);
      expect "byte parent deployment differs" (Transaction.hash install =
        "0246dc2f574ce49cae0dbc473c9bf430acde934a664a286148d8182647994ac3")
    end else expect_confirmed "byte deploy" (apply install);
    let op_type = if circle then Transaction.CircleCall else Transaction.ProgramExec in
    let call nonce n = apply (tx ~owner ~target:address ~nonce ~op_type
      ~payload:(Some "grow") ~message:(Some (Printf.sprintf "[%d]" n))) in
    expect_confirmed "byte small call" (call 2 4);
    let effects = Octra_vm.Tx_effects.create ~ledger ~store in
    let context tx_hash = Shell.make_live_program_ctx ~rules:None Shell.{
      value_journal = Octra_vm.Tx_effects.value effects;
      program_journal = Octra_vm.Tx_effects.program effects;
      trusted_program_keys = program_trust;
      store;
      get_fhe_pubkey = (fun _ -> None);
      proof_mode = R.Active;
      fhe_work = R.Active;
      proof_exec = R.Active; proof_key = Octra_core.Rule_graph.Prior;
      vm_bytes = mode;
      wasm_float = R.Active;
      math = true;
      object_cost = false;
      current_epoch = epoch;
      epoch_time_ms = 0L;
      tree_hash = "root";
      node_id = address;
      tx_hash;
    } in
    let ctx = context "bytes" in
    expect "byte context mode" (Option.is_some ctx.byte_work = (mode = R.Active));
    let second = context "other" in
    begin match ctx.byte_work, second.byte_work with
    | Some first, Some next ->
      expect "transaction reused byte owner" (first != next);
      expect "byte owner initial allocation" (B.available first = 134_217_728);
      expect "byte owner initial storage" (B.remaining first = 4_194_304)
    | None, None -> ()
    | _ -> fail "byte owner mode differs"
    end;
    let transaction = tx ~owner ~target:address ~nonce:3 ~op_type
      ~payload:(Some "grow") ~message:(Some "[21]") in
    let preverify = if not circle then None else begin
      let module P = Octra_core.Preverify_receipt in
      let module W = Octra_core.Preverify_worker in
      let module C = Octra_core.Preverify_commit in
      Lwt_main.run (Octra_core.Ledger.flush_dirty_lwt ledger);
      let root = Lwt_main.run (Store.get_batch_tree_hash store) in
      let snapshot = Lwt_main.run (Octra_core.Ledger.hash ledger) |> W.state_hash in
      Octra_core.Ledger.begin_journal ledger |> Result.get_ok;
      let saved = Store.save_batch store |> Result.get_ok in
      let result, binding = Fun.protect
        ~finally:(fun () -> Octra_core.Tx_savepoint.restore ledger store saved)
        (fun () -> Lwt_main.run (Transition.capture_circle ~circle_mode:R.Active
          ~wasm_compute_mode:R.Active ~backend ~env:{env with chain_id; epoch_id = epoch}
          ~program_trust ~object_cost:false transaction)) in
      expect "byte capture outcome" (match result with
        | Ok (Epoch_exec.Confirmed _) -> mode = R.Prior
        | Ok (Epoch_exec.Rejected_after_fee _) -> mode = R.Active
        | Error _ -> false);
      expect "byte capture changed state" (root = Lwt_main.run (Store.get_batch_tree_hash store));
      let state = Octra_node_runtime.Consensus_circle_preverify.circle_state
        snapshot (Option.get binding) in
      let receipt = P.make_circle ~tx_hash:(Transaction.hash transaction)
        ~input_hash:(W.circle_input_hash transaction state)
        ~output_hash:(W.circle_output_hash transaction state "ok")
        ~circle:state ~ok:true ~reason:"" ~cost:(Octra_core.Resource_lanes.cost transaction)
        |> Result.get_ok in
      expect "byte receipt invalid" (C.check_receipt transaction receipt = Ok ());
      expect "byte receipt state differs"
        (Lwt_main.run (C.check_state ledger transaction receipt) = Ok ());
      Some (C.create [receipt])
    end in
    let result = process ?preverify ~env:{env with chain_id; epoch_id = epoch}
      ~save_receipt_raw:(fun ~tx_hash ~json -> receipts := (tx_hash, json) :: !receipts)
      backend transaction in
    if mode = R.Active then begin
      match result with
      | Ok (Epoch_exec.Rejected_after_fee rejected) ->
        expect "byte failure reason" (rejected.reason = "execution reverted")
      | _ -> fail "consensus concat exceeded byte limit"
    end else expect_confirmed "prior byte call" result;
    if not circle then
      expect "byte rollback" (Z.equal (view_int store address owner "read")
        (Z.of_int (if mode = R.Active then 4 else 21)));
    let relay = apply (tx ~owner ~target:address ~nonce:4 ~op_type
      ~payload:(Some "relay") ~message:(Some (Yojson.Safe.to_string
        (`List [`String address; `Int 21])))) in
    if mode = R.Active then
      expect "nested byte call accepted" (match relay with
        | Ok (Epoch_exec.Rejected_after_fee _) -> true
        | _ -> false)
    else expect_confirmed "prior nested call" relay;
    if not circle then
      expect "nested byte rollback" (Z.equal (view_int store address owner "read")
        (Z.of_int (if mode = R.Active then 4 else 21)));
    if not circle then begin
      let item = `Assoc ["to", `String address; "method", `String "grow";
        "params", `List [`Int 20]; "amount", `String "0"] in
      let batch = { (tx ~owner ~target:address ~nonce:5 ~op_type:Transaction.MultiExec
        ~payload:None ~message:(Some (Yojson.Safe.to_string
          (`List (List.init 5 (fun _ -> item))))))
        with Transaction.ou = Z.of_int 10_000_000 } in
      begin match apply batch with
      | Ok (Epoch_exec.Rejected_after_fee rejected) ->
        expect "prior batch refused" (mode = R.Active);
        expect "batch refusal lost fee" (Z.equal rejected.fee batch.ou)
      | Ok (Epoch_exec.Confirmed fee) ->
        expect "batch reset byte owner" (mode = R.Prior && Z.equal fee batch.ou)
      | Error (_, reason) -> fail ("byte batch: " ^ reason)
      end;
      expect "batch byte rollback" (Z.equal (view_int store address owner "read")
        (Z.of_int (if mode = R.Active then 4 else 20)))
    end;
    let nonce = if circle then 5 else 6 in
    let logs nonce count = apply (tx ~owner ~target:address ~nonce ~op_type
      ~payload:(Some "logs") ~message:(Some (Printf.sprintf "[%d]" count))) in
    expect_confirmed "small event transaction" (logs nonce 1);
    let large = logs (nonce + 1) 18 in
    begin match large with
    | Ok (Epoch_exec.Rejected_after_fee _) when mode = R.Active -> ()
    | Ok (Epoch_exec.Confirmed _) when mode = R.Prior -> ()
    | _ -> fail "event transaction byte limit differs"
    end;
    if not circle then
      expect "event failure kept storage" (Z.equal (view_int store address owner "read")
        (Z.of_int (if mode = R.Active then 1 else 18)));
    let nonce = nonce + 2 in
    let nonce = if circle then nonce else begin
      let item = `Assoc ["to", `String address; "method", `String "result";
        "params", `List [`Int 15]; "amount", `String "0"] in
      let batch = { (tx ~owner ~target:address ~nonce ~op_type:Transaction.MultiExec
        ~payload:None ~message:(Some (Yojson.Safe.to_string
          (`List (List.init 8 (fun _ -> item))))))
        with Transaction.ou = Z.of_int 10_000_000 } in
      begin match apply batch with
      | Ok (Epoch_exec.Rejected_after_fee _) when mode = R.Active -> ()
      | Ok (Epoch_exec.Confirmed _) when mode = R.Prior -> ()
      | _ -> fail "multi output byte limit differs"
      end;
      expect "multi output failure kept storage" (Z.equal (view_int store address owner "read")
        (Z.of_int (if mode = R.Active then 1 else 15)));
      nonce + 1
    end in
    expect_confirmed "byte next transaction" (call nonce 4);
    let account = Octra_core.Ledger.find_opt ledger owner |> Option.get in
    expect "byte nonce" (account.nonce = nonce);
    Lwt_main.run (Octra_core.Ledger.flush_dirty_lwt ledger);
    let root = Lwt_main.run (Store.get_batch_tree_hash store) in
    let snapshot = !receipts, account.balance, root in
    Lwt_main.run (backend.commit_batch ());
    snapshot) in
  List.iter (fun epoch ->
    List.iter (fun mode ->
      List.iter (fun circle ->
        expect "byte replay differs" (run epoch mode circle = run epoch mode circle))
        [false; true]) [R.Prior; R.Active])
    (let plan = Option.get (Octra_core.Rule_graph.vm_bytes_activation_for_chain
       "octra-devnet-9871-cluster") in
     [plan.activation_epoch - 1; plan.activation_epoch; plan.activation_epoch + 1])

let test_scalar_epoch () =
  let chain_id = "octra-devnet-9871-cluster" in
  let at = Option.fold ~none:1_769_492
    ~some:(fun (plan : Octra_core.Rule_graph.activation) -> plan.activation_epoch)
    (Octra_core.Rule_graph.scalar_work_activation_for_chain chain_id) in
  let run label epoch fee = with_store label (fun store ->
    let owner = "oct11111111111111111111111111111111111111111" in
    let package = compile_package source_first in
    let target = Program.addr_from_code package.envelope owner 1 in
    let ledger = Octra_core.Ledger.create store in
    ignore (Octra_core.Ledger.add_account ledger owner (Z.of_int 10_000_000) |> Result.get_ok);
    Lwt_main.run (Octra_core.Ledger.flush_dirty_lwt ledger);
    let backend = Epoch_exec.make_live_backend store ledger in
    Lwt_main.run (backend.begin_batch Octra_core.Rule_graph.Prior);
    expect_confirmed "scalar setup" (process backend (tx ~owner ~target ~nonce:1
      ~op_type:Transaction.ProgramDeploy ~payload:(Some (Base64.encode_exn package.package))
      ~message:(Some "[]")));
    let receipts = ref [] in
    let transaction = { (tx ~owner ~target ~nonce:2 ~op_type:Transaction.ProgramExec
      ~payload:(Some "inc") ~message:(Some "[]")) with ou = Z.of_int fee } in
    let result = process ~env:{env with chain_id; epoch_id = epoch}
      ~save_receipt_raw:(fun ~tx_hash:_ ~json -> receipts := json :: !receipts) backend transaction in
    let value = view_int store target owner "count" in
    let account = Option.get (Octra_core.Ledger.find_opt ledger owner) in
    Lwt_main.run (Octra_core.Ledger.flush_dirty_lwt ledger);
    let root = Lwt_main.run (Store.get_batch_tree_hash store) in
    Store.abort_epoch_batch store;
    result, value, account.balance, account.nonce, root, !receipts) in
  let prior = run "scalar_before" (at - 1) 10 in
  let after = run "scalar_after" at 10 in
  let accepted, value, _, _, _, _ = prior in
  expect_confirmed "prior allowance" accepted;
  expect "prior call result" (Z.equal value Z.one);
  let accepted, value, balance, nonce, _, receipts = after in
  expect_confirmed "minimum call allowance" accepted;
  expect "minimum call result changed" (Z.equal value Z.one);
  expect "minimum call fee changed" (Z.equal balance (Z.of_int 9_999_980) && nonce = 2);
  expect "minimum call receipt missing" (receipts <> []);
  expect "minimum call replay changed"
    (after = run "scalar_after_repeat" at 10);
  let next, value, _, _, _, _ = run "scalar_next" (at + 1) 10 in
  expect_confirmed "next epoch allowance" next;
  expect "next epoch value changed" (Z.equal value Z.one);
  let paid = run "scalar_paid" at 200_000 in
  let repeated = run "scalar_repeat" at 200_000 in
  expect "scalar replay root or receipt differs" (paid = repeated);
  let result, value, _, _, _, _ = paid in
  expect "paid scalar call" (match result with
    | Ok (Epoch_exec.Confirmed fee) -> Z.equal fee (Z.of_int 200_000) | _ -> false);
  expect "paid scalar value changed" (Z.equal value Z.one)

let test_scalar_routes () =
  let program_trust = Program_trust.empty in
  let process = process ~program_trust in
  let broken name = Array.exists (String.equal name) Sys.argv in
  with_store "scalar_routes" (fun store ->
    let owner = "oct11111111111111111111111111111111111111111" in
    let package = compile_package source_first in
    let encoded = Base64.encode_exn package.package in
    let legacy = Octra_vm.Bytecode.encode
      [|ProgramVM.LDI (0, ProgramVM.VInt (Z.shift_left Z.one 230_000)); ProgramVM.STOP|]
      |> Base64.encode_exn in
    let circle ou code =
      let payload = Circles.{runtime = Octb; privacy_class = Public;
        browser_mode = Native_sealed; resource_mode = Public_resources;
        code_b64 = Some code; policy_hash = None; members_root = None;
        export_policy = None; limits = default_limits} in
      { (tx ~owner ~target:owner ~nonce:1 ~op_type:Transaction.CircleDeploy ~payload:None
        ~message:(Some (Yojson.Safe.to_string (Circles.yojson_of_deploy_payload payload))))
        with ou } in
    let admit active ou code = Lwt_main.run (Circle_code.admit ~scalar_work:active
      ~store ~program_trust ~point_ops:true (circle ou code)) in
    let cost = Z.add (Option.get (Program_package.scalar_cost encoded))
      (Option.get (Octra_vm.Code_check.scalar_cost package.envelope)) in
    expect "raw Circle deploy accepted" (Result.is_error (admit false cost legacy));
    expect "unmetered package refused" (Result.is_ok (admit false (Z.pred cost) encoded));
    expect "Circle scalar gate bypassed" (Result.is_error (admit (not (broken "circle")) (Z.pred cost) encoded));
    expect "priced Circle refused" (Result.is_ok (admit true cost encoded));
    let body = source_first ^ String.make 60_000 ' ' in
    let package = compile_package body in
    let sources = Octra_vm.Program_record.{main = "main.aml"; compiler = "package";
      loops = false; files = [Program_package.{path = "main.aml"; body}]} in
    let target = Program.addr_from_code package.envelope owner 1 in
    let ledger = Octra_core.Ledger.create store in
    ignore (Octra_core.Ledger.add_account ledger owner (Z.of_int 10_000_000) |> Result.get_ok);
    Lwt_main.run (Octra_core.Ledger.flush_dirty_lwt ledger);
    let setup = Epoch_exec.make_live_backend store ledger in
    Lwt_main.run (setup.begin_batch Octra_core.Rule_graph.Prior);
    expect_confirmed "source setup" (process setup (tx ~owner ~target ~nonce:1
      ~op_type:Transaction.ProgramDeploy ~payload:(Some (Base64.encode_exn package.package))
      ~message:(Some "[]")));
    let fold epoch = Epoch_exec.prior_fold epoch |> Result.map (fun fold ->
      {fold with Epoch_exec.program_records = Octra_core.Rule_graph.Active}) in
    let backend = Epoch_exec.make_live_backend ~fold store ledger in
    let message = Octra_vm.Program_upgrade.source_message
      ~expected_code_hash:Digestif.SHA256.(digest_string package.envelope |> to_hex) in
    let transaction = { (tx ~owner ~target ~nonce:2 ~op_type:Transaction.LegacyUpgrade
      ~payload:(Some (Base64.encode_exn (Octra_vm.Program_record.encode_sources sources)))
      ~message:(Some message)) with ou = Z.of_int 210_000 } in
    let chain_id = "octra-devnet-9871-cluster" in
    let plan = Octra_core.Rule_graph.scalar_work_activation_for_chain chain_id in
    let at = Option.fold ~none:1_769_492
      ~some:(fun (plan : Octra_core.Rule_graph.activation) -> plan.activation_epoch) plan in
    let epoch_id = at - if broken "source" then 1 else 0 in
    let result = process ~env:{env with chain_id; epoch_id} backend transaction in
    if broken "source" then
      expect "pre-activation source publication did not confirm" (match result with
        | Ok (Epoch_exec.Confirmed fee) -> Z.equal fee transaction.ou
        | _ -> false);
    (match plan with
    | None -> expect "inactive source work changed" (match result with
      | Ok (Epoch_exec.Confirmed fee) -> Z.equal fee transaction.ou
      | _ -> false)
    | Some _ -> expect "source compilation was not priced" (match result with
      | Ok (Epoch_exec.Rejected_after_fee rejected) -> rejected.reason = "program source work refused"
      | _ -> false));
    let account = Option.get (Octra_core.Ledger.find_opt ledger owner) in
    expect "source refusal fee differs" (account.nonce = 2
      && Z.equal account.balance (Z.of_int 9_789_990));
    Store.abort_epoch_batch store)

let test_early_binding () =
  let program_trust = Program_trust.empty in
  let module R = Octra_core.Rule_graph in
  let module L = Octra_core.Ledger in
  let module W = Octra_core.Preverify_worker in
  let module E = Octra_circle_runtime.Circle_exec in
  let code = vault_code () in
  let env = {env with chain_id = "octra-devnet-9871-cluster"} in
  let start = match R.program_result_activation_for_chain env.chain_id with
    | Some plan -> plan.activation_epoch
    | None -> fail "early rule plan missing" in
  let owner = "oct6wMiXWiH5SKkfpXC9RvGEBTyPPMN9NgQxVWPDwjhmtcZ" in
  let setup store =
    let ledger = L.create store in
    begin match L.add_account ledger owner (Z.of_int 400_000_000) with
    | Ok () -> ()
    | Error reason -> fail reason end;
    Lwt_main.run (L.flush_dirty_lwt ledger);
    let backend = Epoch_exec.make_live_backend store ledger in
    Lwt_main.run (backend.begin_batch R.Prior);
    let payload = Circles.{runtime = Wasm; privacy_class = Public;
      browser_mode = Native_sealed; resource_mode = Public_resources;
      code_b64 = Some (Base64.encode_exn code); policy_hash = None; members_root = None;
      export_policy = None; limits = default_limits} in
    let target = Circles.circle_id_of_deploy ~deployer:owner ~nonce:1 payload in
    expect_confirmed "early circle deploy"
      (Lwt_main.run (Octra_core.Tx_savepoint.run ~ledger ~store (fun () ->
        Transition.process_tx ~backend ~env:{env with epoch_id = start - 1}
          ~circle_mode:R.Prior ~wasm_compute_mode:R.Active ~program_trust ~object_cost:false
          (tx ~owner ~target ~nonce:1 ~op_type:Transaction.CircleDeploy ~payload:None
            ~message:(Some (Yojson.Safe.to_string (Circles.yojson_of_deploy_payload payload)))))));
    Lwt_main.run (Store.save_circle_program_code_b64 store target
      (Base64.encode_exn (code ^ "\000")));
    Lwt_main.run (L.flush_dirty_lwt ledger);
    let info = Option.get (Lwt_main.run (Store.get_circle_info store target)) in
    ledger, backend, target, info, Lwt_main.run (Store.get_batch_tree_hash store) in
  let run epoch = with_store ("early_binding_" ^ string_of_int epoch) (fun store ->
    let active = R.program_result_at ~chain_id:env.chain_id ~epoch = R.Active in
    expect "early rule side differs" (active = (epoch >= start));
    let ledger, backend, target, info, root = setup store in
    let transaction = {(tx ~owner ~target ~nonce:2 ~op_type:Transaction.CircleCall
      ~payload:(Some "visit") ~message:(Some "[]")) with ou = Z.of_int 20_000_000} in
    let snapshot, result, binding = capture_call ~ledger ~store ~backend
      ~env:{env with epoch_id = epoch} transaction in
    begin match result with
    | Ok (Epoch_exec.Rejected_after_fee rejected) ->
      expect ("early refusal reason differs: " ^ rejected.reason)
        (rejected.reason = "circle code hash mismatch")
    | Ok (Epoch_exec.Confirmed _) -> fail "early capture confirmed"
    | Error (kind, reason) -> fail ("early capture refused: " ^ kind ^ ": " ^ reason)
    end;
    expect "early capture changed state" (root = Lwt_main.run (Store.get_batch_tree_hash store));
    let binding = match binding with
      | Some binding -> binding
      | None -> fail "early capture missing" in
    let empty = (E.failed_call_result "").hfhe_binding in
    let ready = match W.circle_receipt transaction
      (Octra_node_runtime.Consensus_circle_preverify.circle_state snapshot binding) with
      | W.Ready _ -> true
      | W.Defer _ | W.Skip _ -> false in
    if active then begin
      expect "early binding lost circle" (binding.circle_id = target);
      expect "early binding lost code" (binding.code_hash = info.code_hash);
      expect "early binding lost storage root" (binding.stable_root = info.stable_root);
      expect "early binding lost reads" (binding.public_reads_hash = E.public_reads_hash []);
      expect "early binding gained context"
        (binding.context_hash = empty.context_hash && binding.transcript = []);
      expect "early receipt missing" ready
    end else begin
      expect "early binding filled before rule" (E.hfhe_binding_equal binding empty);
      expect "early receipt built before rule" (not ready)
    end;
    Store.abort_epoch_batch store) in
  run (start - 1);
  run start

let () =
  if Array.length Sys.argv = 2 && Sys.argv.(1) = "--fhe-journal" then begin
    test_fhe_journal ();
    print_endline "status = pass test = fhe_journal";
    exit 0
  end;
  if Array.length Sys.argv = 2 && Sys.argv.(1) = "--source-replay" then begin
    test_source_payment ();
    test_source_deploy_parity ();
    test_program_switch ();
    test_circle_check ();
    test_resource_abort ();
    test_write_abort ();
    test_commit_abort ();
    test_circle_work ();
    print_endline "status = pass test = source_replay";
    exit 0
  end;
  if Array.length Sys.argv = 2 && Sys.argv.(1) = "--policy-read" then begin
    test_policy_abort ();
    print_endline "status = pass test = policy_read";
    exit 0
  end;
  if Array.length Sys.argv = 2 && Sys.argv.(1) = "--upgrade-owners" then begin
    test_deterministic_transition ();
    print_endline "status = pass test = upgrade_owners";
    exit 0
  end;
  if Array.length Sys.argv = 2 && List.mem Sys.argv.(1) ["--scalar"; "circle"; "source"] then begin
    test_scalar_epoch ();
    test_scalar_routes ();
    print_endline "status = pass test = scalar_epoch";
    exit 0
  end;
  if Array.length Sys.argv = 2 && Sys.argv.(1) = "--bytes" then begin
    test_spawn_budget ();
    test_resource_abort ();
    test_vm_bytes ();
    print_endline "status = pass test = vm_bytes";
    exit 0
  end;
  if Array.length Sys.argv = 2 && Sys.argv.(1) = "--hfhe-refusals" then begin
    test_hfhe_refusal_receipts ();
    print_endline "status = pass test = hfhe_refusal_receipts";
    exit 0
  end;
  if Array.length Sys.argv = 2 && Sys.argv.(1) = "--keys" then begin
    test_wasm_pairs ~keyed:true ();
    print_endline "status = pass test = wasm_keys";
    exit 0
  end;
  if Array.length Sys.argv = 2 && Sys.argv.(1) = "--reply" then begin
    test_wasm_refusal ();
    test_early_binding ();
    test_wasm_reply ();
    print_endline "status = pass test = wasm_reply";
    exit 0
  end;
  if Array.length Sys.argv = 2 && Sys.argv.(1) = "--pairs" then begin
    test_wasm_pairs ();
    print_endline "status = pass test = wasm_pairs"
  end else if Array.length Sys.argv = 2 && Sys.argv.(1) = "--text" then begin
    test_wasm_text ();
    print_endline "status = pass test = wasm_text"
  end else if Array.length Sys.argv = 2 && Sys.argv.(1) = "--response" then begin
    test_wasm_text ();
    test_wasm_response ();
    print_endline "status = pass test = wasm_response"
  end else begin
  test_source_payment ();
  test_circle_calls ();
  if Array.length Sys.argv = 2 && Sys.argv.(1) = "--circle" then
    print_endline "status = pass test = circle_calls"
  else begin
  test_vm_bytes ();
  test_wasm_pairs ();
  test_wasm_pairs ~keyed:true ();
  test_wasm_refusal ();
  test_hfhe_refusal_receipts ();
  test_early_binding ();
  test_wasm_reply ();
  test_wasm_text ();
  test_wasm_response ();
  test_write_abort ~phase:"vm_commit_after_program" ();
  test_write_abort ~phase:"vm_commit_after_value" ();
  test_commit_abort ();
  test_policy_abort ();
  test_circle_work ();
  test_spawn_budget ();
  test_fhe_journal ();
  test_resource_abort ();
  test_write_abort ();
  test_deterministic_transition ();
  test_source_deploy_parity ();
  test_program_switch ();
  test_circle_check ();
  print_endline "status = pass test = vm_transition"
  end
  end