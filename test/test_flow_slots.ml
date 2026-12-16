(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Source_case
module F = V.Program_type_flow
module P = V.Program_package
module Vm = V.Program_vm

let source ctor args statement =
  "program Count { state { n: u128 } " ^ ctor ^ " public fn count(" ^ args
  ^ "): u128 { let k: u128 = 0 " ^ statement ^ " return k } }"

let flow body =
  let read path = if path = "main.aml" then Some body else None in
  let code = V.Aml_source.compile_multi ~metered:true ~loops:true ~program_only:true
    ~syntax:V.Oct_gen.Source read "main.aml" |> Result.get_ok in
  let facts = V.Oct_compile.facts_of_ast ~syntax:V.Oct_gen.Source code.ast code.code in
  let check slots steps = F.check ~slots ~facts ~max_steps:steps code.code in
  need "method slot analysis did not settle" (Result.is_ok (check true 512));
  need "analysis ignored step budget" (match check true 1 with
    | Error error -> F.error_message error = "Program type flow exceeds 1 steps" | _ -> false)

let compile slots body =
  let file = `Assoc ["path", `String "main.aml"; "source", `String body] in
  let json = Some (`Assoc ["program", `Bool true; "files", `List [file]]) in
  match run (V.Program_rpc.compile_aml_files ~slots ~compiler:P.Preview ~point_ops:true ~loops:true ~json) with
  | Error error -> failwith error.C.Rpc.message
  | Ok value -> Yojson.Safe.Util.(member "deploy_payload" value |> to_string),
    Base64.decode_exn Yojson.Safe.Util.(member "program_envelope" value |> to_string)

let signed ledger signer owner public body args arity =
  flow body;
  let encoded, raw = compile true body in
  let target = V.Program.addr_from_code raw owner 1 in
  let env = environment 1800000000. owner in
  let tx = transaction ~timestamp:env.epoch_ts ~public ~sender:owner ~target ~nonce:1
    ~fee:2_000_000 ~operation:T.ProgramDeploy ~payload:encoded ~params:(`List args) |> sign signer in
  need "source signature differs" (Result.is_ok (bundle ledger env [tx]));
  let pkg = match run (Consensus_epoch_vm_shell.prepare_program_package ~slots:true ~scalar_work:true
    ~metered:true ~preview:R.Active ~proof_exec:R.Active ~records:R.Active
    ~overlap:false ~program_mode:R.Active ~point_ops:true tx) with
    | Ok value -> value | Error reason -> failwith reason in
  let code = V.Code_check.code pkg.program in
  List.iter (fun (a, b, expected) ->
    let v n = Vm.VU128 (Z.of_int n) in
    let args = if arity = 1 then [v a] else [v a; v b] in
    let cfg = V.Local_vm.config ~method_name:"count" ~args () in
    let outcome = V.Local_vm.run ~trace:false cfg code |> Result.get_ok in
    need "loop count differs" (outcome.stop = V.Local_vm.Returned && match outcome.result with
      | Vm.VU128 n | Vm.VInt n -> Z.equal n (Z.of_int expected) | _ -> false))
    [0, 4, 0; 1, 0, 1; 7, 99, 1]

let cache () =
  let ordinary = source "" "a: u128" "if 0 < a { k = k + 1 }" in
  let before = compile false ordinary in
  need "ordinary packet changed" (compile true ordinary = before);
  let prior, _ = before in
  let admitted = P.admit_base64 ~metered:true ~loops:true ~compiler:P.Preview ~point_ops:true prior
    |> Result.get_ok in
  let read slots = V.Code_check.decode_program_source ~slots ~point_ops:true admitted.envelope
    |> Result.get_ok in
  let old = read false and fresh = read true in
  need "source check shared across rules" (old != fresh);
  need "source cache lost its rule" (old == read false && fresh == read true);
  need "unchanged image differs" (V.Code_check.code old = V.Code_check.code fresh)

let chain_id = "octra-mainnet"

let circle_meter_module key value_size =
  let byte n = String.make 1 (Char.chr n) in
  let rec size n =
    if n < 128 then byte n else byte ((n land 127) lor 128) ^ size (n lsr 7) in
  let text value = size (String.length value) ^ value in
  let vector values = size (List.length values) ^ String.concat "" values in
  let section tag value = byte tag ^ text value in
  let const n = "\065" ^ size n in
  let export name kind index = text name ^ byte kind ^ size index in
  let body instructions = text ("\000" ^ instructions ^ "\011") in
  let manifest = "{\"methods\":[{\"name\":\"read\",\"view\":false}]}" in
  let response = "OCWS1\000\000\000\000\000" in
  let data = manifest ^ response ^ key in
  let respond offset length = const offset ^ const length ^ "\016\000\026" ^ const 0 in
  let read = const (String.length manifest + String.length response)
    ^ const (String.length key) ^ const 4096 ^ const value_size ^ "\016\001\026" in
  String.concat "" [
    "\000asm\001\000\000\000";
    section 1 (vector ["\096\002\127\127\001\127";
      "\096\004\127\127\127\127\001\127"; "\096\001\127\001\127"]);
    section 2 (vector [text "octra" ^ text "host_response_write" ^ "\000\000";
      text "octra" ^ text "host_kv_get" ^ "\000\001"]);
    section 3 (vector [size 2; size 0; size 0]);
    section 5 (vector ["\000\001"]);
    section 7 (vector [export "memory" 2 0; export "octra_alloc" 0 2;
      export "octra_query" 0 3; export "octra_update" 0 3;
      export "octra_manifest" 0 4]);
    section 10 (vector [body (const (String.length data));
      body (read ^ respond (String.length manifest) (String.length response));
      body (respond 0 (String.length manifest))]);
    section 11 (vector ["\000" ^ const 0 ^ "\011" ^ text data]);
  ]

let circle_meter_call launch no_batch =
  Test_workspace.with_dir "circle-meter-call" (fun dir ->
    let module S = C.Store_irmin in
    let module Circles = C.Circles in
    let circle = "octCIRCLEMETER" and owner = "octMETEROWNER" in
    let value = String.make 37 'v' and key = "meter" in
    let code = circle_meter_module key (String.length value) in
    let store = run (S.open_store (Filename.concat dir "ledger")) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      let info = Circles.{circle_id = circle; runtime = Wasm; version = 1L; owner;
        code_hash = sha256_hex code; stable_root = zero_hash_hex;
        assets_root = zero_hash_hex; privacy_class = Public;
        browser_mode = Native_sealed; resource_mode = Public_resources;
        policy_hash = None; members_root = None; export_policy = None;
        limits = default_limits} in
      run (S.deploy_circle store info);
      run (S.save_circle_program_code_b64 store circle (Base64.encode_exn code));
      run (S.set_circle_asset_usage_bytes store circle 0L);
      let ctx = {Vm.default_ctx with current_epoch = 43; proof_exec = R.Active;
        scalar_work = true; tx_hash = "circle-meter-call"} in
      let cost ctx rules stored_key =
        let storage = Hashtbl.create 1 in
        Hashtbl.add storage stored_key value;
        ignore (run (S.save_circle_stable_storage store circle storage));
        let result = run (Octra_circle_runtime.Circle_exec.execute_call ~rules ~ctx
          ~limit:2_000_000 store circle "read" [] owner Z.zero) in
        need "Circle meter call refused" result.receipt.success;
        result.receipt.effort_used in
      List.iter (fun mode ->
        let ctx = {ctx with proof_key = mode} in
        let copied rules =
          let hit = cost ctx rules key in
          hit - cost ctx rules "other" in
        need "prior Circle guest write was charged" (copied no_batch = 0);
        need "Circle guest write work was not charged"
          (copied launch = String.length value + 64))
        [R.Prior; R.Active]))

let assigned ?(circle_code = false) ?(circle_calls = false) ?(shared_calls = false)
    ?(circle_batch = true)
    ?(program_calls = false) ?tx_domain ?capacity () =
  let stamp = V.Source_stamp.id in
  let plan = R.{anchor_epoch = 42; anchor_state_root = String.make 64 'a'; activation_epoch = 43} in
  let root_at epoch = if epoch = 42 then R.Root plan.anchor_state_root else R.Missing in
  let old = R.create ~chain_id ~root_at in
  let rows = R.startup_checks old |> List.map (fun (row : R.check) ->
    row.name, if row.name = "set_fold" || row.name = "circle_batch" && not circle_batch
      || row.name = "tx_network" && Option.is_none tx_domain
      || Option.is_some capacity && List.mem row.name ["epoch_time"; "settle"] then None else Some plan) in
  let wire ?(code = circle_code) ?(shared = shared_calls) ?(entries = rows) ?(cap = capacity) stamp =
    let module W = Octra_net.Oce1 in
    let rows = List.sort compare entries in
    W.encode (fun buf ->
      W.put_string buf chain_id;
      W.put_u64 buf 42L;
      W.put_string buf plan.anchor_state_root;
      W.put_u64 buf 43L;
      W.put_u8 buf 1;
      W.put_u64 buf 43L;
      W.put_u32_int buf (List.length rows);
      List.iter (fun (name, mode) -> W.put_string buf name; W.put_bool buf (mode <> None)) rows;
      Option.iter (fun value -> W.put_string buf "program_slots"; W.put_string buf value) stamp;
      if circle_calls then W.put_string buf "circle_calls";
      if code then W.put_string buf "circle_code";
      Option.iter (fun value -> W.put_string buf "deploy_capacity"; W.put_u64 buf (Int64.of_int value)) cap;
      if shared then W.put_string buf "shared_calls";
      if program_calls then W.put_string buf "program_calls";
      Option.iter (fun domain -> W.put_string buf "tx_domain"; W.put_string buf domain) tx_domain) in
  let digest stamp = Octra_net.Hash_domain.hash_hex "octra:continuation_rules" (wire stamp) in
  let open_at slot_stamp table_hash =
    R.open_table ?slot_stamp ~circle_calls ~circle_code ~shared_calls ~program_calls ?tx_domain ?deploy_capacity:capacity ~table_hash ~chain_id ~root_at rows
      ~round_epoch:(Some 43L) in
  Option.iter (fun value -> need "price table hash not checked"
    (Result.is_error (R.open_table ~slot_stamp:stamp ~deploy_capacity:(value - 1) ~table_hash:(digest (Some stamp))
      ~chain_id ~root_at rows ~round_epoch:(Some 43L)))) capacity;
  let before = digest None and after = digest (Some stamp) in
  if circle_code then need "Circle code right missing from digest"
    (R.open_table ~slot_stamp:stamp ~circle_calls ?deploy_capacity:capacity ~table_hash:after ~chain_id ~root_at rows
      ~round_epoch:(Some 43L) = Error "rule table hash differs");
  if circle_code then List.iter (fun omitted ->
    let rest = List.map (fun (name, value) -> name, if name = omitted then None else value) rows in
    let table_hash = Octra_net.Hash_domain.hash_hex "octra:continuation_rules" (wire ~entries:rest ~cap:None None) in
    let reason = if circle_calls && omitted = "circle" then "circle calls require circle execution"
      else "circle code requires execution and work rules" in
    need "incomplete Circle code plan accepted" (R.open_table ~circle_calls ~circle_code ~table_hash
      ~chain_id ~root_at rest ~round_epoch:(Some 43L) = Error reason))
    ["circle"; "wasm_compute"; "scalar_work"];
  need "opening reduced historical capacity" (R.open_table ?tx_domain ~deploy_capacity:(C.Resource_lanes.vm_floor - 1)
    ~table_hash:before ~chain_id ~root_at rows ~round_epoch:(Some 43L) = Error "program deployment capacity differs");
  need "compiler assignment not in table hash" (before <> after
    && Result.is_error (open_at (Some stamp) before) && Result.is_error (open_at None after));
  let rules = open_at (Some stamp) after |> Result.get_ok in
  let absent = open_at None before |> Result.get_ok in
  let other = String.make 64 '0' in
  let mode rules epoch stamp = R.program_slots rules ~epoch ~stamp in
  need "historical slots changed" (mode old 100 stamp = Ok R.Prior && mode absent 43 stamp = Ok R.Prior
    && mode rules 42 other = Ok R.Prior);
  need "compiler stamp not checked" (mode rules 43 other = Error R.Program_stamp_differs);
  need "designated compiler not selected" (mode rules 43 stamp = Ok R.Active);
  let wrong = open_at (Some other) (digest (Some other)) |> Result.get_ok in
  let unused ~compiler:_ ~point_ops:_ ~loops:_ ~slots:_ _ = failwith "unexpected compiler invocation" in
  let refuses chain_id rules reason =
    match run (Program_read_rpc.compile_at ~rules ~chain_id ~epoch:43 unused (`List [])) with
    | Ok _ -> false | Error error -> error.C.Rpc.message = reason in
  need "RPC used another compiler" (refuses chain_id wrong (R.fault_message R.Program_stamp_differs));
  need "RPC used another network" (refuses "octra-devnet-9871-cluster" rules "Program rule network differs");
  need "stored reader accepted another compiler"
    (V.Program_rpc.view_profile wrong ~epoch:43 = Error R.Program_stamp_differs);
  need "execution accepted another compiler" (Set_rule.resolve wrong ~chain_id ~parent:None 43
    = Error (R.fault_message R.Program_stamp_differs));
  let invalid stamp = open_at (Some stamp) (digest (Some stamp)) in
  need "invalid Program stamp accepted" (invalid "" = Error "invalid Program compiler assignment");
  let opened () =
    let module W = Octra_net.Oce1 in
    let head = C.Head_manifest.(to_json {schema_version = 3; generation = 1; epoch_id = 42;
      state_root = plan.anchor_state_root; ledger_state_root = None; irmin_commit = None;
      txid_hi = 0L; txlog_seg = None; txlog_off = None; epochlog_off = None; commit_id = "origin";
      ts = 0.; quorum_cert_hash = None; epoch_index_hash = None; epoch_index_root = None}) in
    let sum raw = Digestif.SHA256.(to_hex (digest_string raw)) in
    let ready = sum "ready" and profile = "priced deployment" in
    let continuation_hash = Octra_net.Hash_domain.hash_encoded_hex "octra:balance_continuation" (fun buf ->
      W.put_string buf chain_id; W.put_u64 buf 42L; W.put_string buf (sum head); W.put_string buf plan.anchor_state_root;
      W.put_u64 buf 43L; W.put_string buf after; W.put_string buf ready; W.put_string buf (sum profile);
      W.put_bool buf false; W.put_bool buf false) in
    let read table = C.Opening_rules.read ~chain_id ~head ~profile ~table ~ready_config_hash:ready
      ~encrypt:false ~decrypt:false ~renew:false ~continuation_hash in
    let bytes = wire (Some stamp) in
    if shared_calls then begin
      need "opening ignored shared calls" (read (wire ~shared:false (Some stamp)) = Error "balance continuation hash differs");
      let missing = List.map (fun (name, value) -> name, if name = "circle_batch" then None else value) rows in
      need "shared calls lost ordered execution" (R.open_table ~shared_calls ~circle_calls ~chain_id ~root_at missing
        ~table_hash:after ~round_epoch:(Some 43L) = Error "shared calls require ordered execution")
    end;
    if circle_code then begin
      need "opening accepted another code permission" (read (wire ~code:false (Some stamp))
        = Error "balance continuation hash differs");
      need "opening accepted repeated code permission"
        (Result.is_error (read (bytes ^ W.encode (fun buf -> W.put_string buf "circle_code"))))
    end;
    need "opening accepted extra bytes" (Result.is_error (read (bytes ^ "x")));
    match read bytes with Ok graph -> graph | Error reason -> failwith reason in
  (if Option.is_some capacity then opened () else rules), absent, wrong

let proof_prior_circle_profile () =
  let module W = Octra_net.Oce1 in
  let plan = R.{anchor_epoch = 42; anchor_state_root = String.make 64 'a'; activation_epoch = 43} in
  let root_at epoch = if epoch = 42 then R.Root plan.anchor_state_root else R.Missing in
  let prior = R.create ~chain_id ~root_at in
  let active = ["validator_quorum"; "stake"; "seatless"; "standard"; "math";
    "proof_key"; "cipher_migration"; "circle"; "circle_batch"; "vm_bytes"] in
  let rows = R.startup_checks prior |> List.map (fun (row : R.check) ->
    row.name, if List.mem row.name active then Some plan else None) |> List.sort compare in
  let wire = W.encode (fun buf ->
    W.put_string buf chain_id;
    W.put_u64 buf 42L;
    W.put_string buf plan.anchor_state_root;
    W.put_u64 buf 43L;
    W.put_u8 buf 1;
    W.put_u64 buf 43L;
    W.put_u32_int buf (List.length rows);
    List.iter (fun (name, value) -> W.put_string buf name; W.put_bool buf (value <> None)) rows;
    W.put_string buf "circle_calls") in
  let table_hash = Octra_net.Hash_domain.hash_hex "octra:continuation_rules" wire in
  let graph = match R.open_table ~circle_calls:true ~table_hash ~chain_id ~root_at rows
    ~round_epoch:(Some 43L) with
    | Ok value -> value
    | Error reason -> failwith ("proof-prior Circle table: " ^ reason) in
  need "proof-prior Circle table differs"
    (R.circle_calls graph ~epoch:43 = Ok R.Active
     && R.circle_batch graph ~epoch:43 = Ok R.Active
     && R.proof_exec graph ~epoch:43 = Ok R.Prior);
  let profile = Consensus_profile.assigned_profile (Some graph) ~chain_id ~height:43L (fun _ -> None)
    |> Result.get_ok |> Option.get in
  let hash, _, _ = Consensus_profile.report (Some profile) ~chain_id ~epoch:43 (fun _ -> None) in
  let hex = String.to_seq hash |> Seq.map (fun c -> Printf.sprintf "%02x" (Char.code c))
    |> List.of_seq |> String.concat "" in
  Printf.printf "event = circle_prior_proof_profile hash = %s\n%!" hex;
  need "proof-prior Circle profile differs"
    (hex = "a20c6fba9d370d39735bad7c9dedf858b49bb2d1583bb62be664a2f97fb86dfe");
  hex

let compile_routes rules epoch =
  let module Rpc = Program_read_rpc in
  let unused _ = failwith "unexpected Program route" in
  let skip _ = unused in
  Rpc.dispatch Rpc.{
    store_label_read = skip; store_chaindata_read = skip; chaindata_read = skip; no_ctx = skip;
    json0_read = skip; compile_read = compile_params_at ~rules ~chain_id ~epoch;
    compile_files_read = compile_files_at ~rules ~chain_id ~epoch;
    program_info = unused; program_list = unused; program_call = unused; program_abi = unused;
    program_verify = unused; program_save_abi = unused; program_tokens_by_address = unused}

let routed ?(name = "main.aml") rules body =
  let routes = compile_routes rules 43 in
  let get name params = match run ((List.assoc name routes) params) with
    | Ok value -> Yojson.Safe.Util.(member "deploy_payload" value |> to_string),
      Base64.decode_exn Yojson.Safe.Util.(member "program_envelope" value |> to_string)
    | Error error -> failwith error.C.Rpc.message in
  let file = `Assoc ["path", `String name; "source", `String body] in
  let multi = get "octra_compileAmlMulti" (`List [`Assoc ["main", `String name; "files", `List [file]; "program", `Bool true]]) in
  if name = "main.aml" then need "RPC source packages differ"
    (get "octra_compileAml" (`List [`String body; `Bool true]) = multi);
  multi

let durable path engine deploy =
  let domain = "stored-program-rehearsal" in
  let rules, _, _ = assigned ~program_calls:true ~tx_domain:domain () in
  let key, public, owner = identity 123 in
  let epoch_id = if deploy then 43 else 44 in
  let env = {(environment 1800000000. owner) with E.chain_id; epoch_id} in
  let store = run (S.open_store (Filename.concat path "store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let ledger = C.Ledger.create store in
    let fold at = Set_rule.resolve rules ~chain_id ~parent:None at in
    let backend = E.make_live_backend ~rules ~fold store ledger in
    let target, operation, payload, params = if deploy then begin
      let module Voters = Octra_consensus.C_types in
      let validators = Voters.make_weighted_validator_set
        [Voters.{address = owner; pubkey = Base64.decode_exn public}, Z.one] |> Result.get_ok in
      let clock = C.Reward_time.schedule ~chain_id ~origin_ms:(Z.of_string "1800000000000")
        ~window_ms:(Z.of_int 60000) ~grace_ms:(Z.of_int 120000) ~skew_ms:(Z.of_int 2000) ~windows:4
        |> unwrap |> C.Reward_time.finalized_clock in
      let policy = C.Reward_cycle.timed_policy ~clock ~scale:(Z.of_int 10) ~year_seconds:(Z.of_int 31536000)
        ~stake_rate:(Z.one, Z.of_int 20) ~capacity_rate:(Z.one, Z.of_int 25) |> unwrap in
      run (S.set_meta store C.Reward_profile.key (C.Reward_profile.encode {context = {clock; validators}; policy}));
      C.Ledger.add_account_with_pubkey ledger owner initial public |> unwrap;
      run (C.Ledger.flush_dirty_lwt ledger);
      let body = "program Store { state { n: u128 } public view fn read(): u128 { return self.n } "
        ^ "public fn count(a: u128, b: u128): u128 { let k: u128 = 0 "
        ^ "for i in 0..1 { if i < a { k = k + 1 } } self.n = k return k } }" in
      let encoded, raw = routed rules body in
      let target = V.Program.addr_from_code raw owner 1 in
      save (Filename.concat path "target") (`String target);
      target, T.ProgramDeploy, encoded, `List []
    end else
      let target = Yojson.Safe.from_file (Filename.concat path "target") |> Yojson.Safe.Util.to_string in
      target, T.ProgramExec, "count", `List [`Int 7; `Int 99] in
    let nonce = if deploy then 1 else 2 and fee = 2_000_000 in
    let tx = transaction ~timestamp:env.epoch_ts ~public ~sender:owner ~target ~nonce ~fee
      ~operation ~payload ~params in
    let signing = C.Tx_signature.for_domain ~chain_id ~domain in
    let tx = C.Tx_signature.sign signing tx key in
    let before = run (S.state_hash store) in
    (match bundle ~rules ledger env [tx] with Ok _ -> () | Error error ->
      Consensus_proposal.log_reject ~epoch_id:(Int64.of_int epoch_id) error;
      failwith "assigned Program bundle refused");
    if not deploy then begin
      let closed, _, _ = assigned ~tx_domain:domain () in
      need "table signature accepted without its table" (bundle ledger env [tx]
        = Error (Consensus_proposal.Invalid_tx_envelope "transaction network signature is invalid"));
      let network_tx = C.Tx_signature.sign (C.Tx_signature.Network chain_id) tx key in
      need "missing Program table was not refused" (match bundle ledger env [network_tx] with
        | Error (Consensus_proposal.Disabled_operation {op_type = "program_exec"; _}) -> true | _ -> false);
      need "unassigned Program call was not refused" (bundle ~rules:closed ledger env [tx]
        = Error (Consensus_proposal.Invalid_tx_envelope "program calls not assigned"))
    end;
    let wrong mode = C.Tx_signature.sign mode tx key in
    List.iter (fun wrong ->
      need "stored Program signing domain not checked" (bundle ~rules ledger env [wrong]
        = Error (Consensus_proposal.Invalid_tx_envelope "transaction network signature is invalid")))
      [T.sign_with_privkey tx key; wrong (C.Tx_signature.Network chain_id);
       wrong (C.Tx_signature.for_domain ~chain_id ~domain:"other-rehearsal")];
    need "Program bundle verification wrote to the store" (run (S.state_hash store) = before);
    run (backend.begin_batch R.Prior);
    let (ok, reason), _ = if engine = "live" then sender ~rules path backend env tx else validator backend env tx in
    need ("stored Program refused: " ^ reason) ok;
    run (backend.flush_dirty ()); run (backend.commit_batch ());
    let account = C.Ledger.find ledger owner in
    need "stored call debit differs" (account.nonce = nonce &&
      Z.equal account.balance (Z.sub initial (Z.of_int (fee * nonce))));
    let meta = run (S.get_program_meta store target) |> Option.get in
    need "stored Program not source checked" (meta.check = "source");
    if not deploy then begin
      need "stored call did not update field" (List.assoc_opt "n" (fields store target) = Some "1");
      let profile = V.Program_rpc.view_profile rules ~epoch:epoch_id |> Result.get_ok in
      let ctx = V.Program_rpc.make_view_ctx ~trusted:[] ~profile ~store ~ledger ~get_fhe_pubkey:(fun _ -> None) () in
      let view result = need "stored view differs" (result.V.Program.success &&
        match result.return_value with Some (Vm.VU128 n | Vm.VInt n) -> Z.equal n Z.one | _ -> false) in
      view (V.Program.execute_view_call ~ctx store target "read" [] owner);
      view (run (V.Program.view_async ~ctx store target "read" [] owner));
      save (Filename.concat path "root") (`String (run (S.state_hash store)))
    end)

let stored_methods path =
  let rules, absent, wrong = assigned () in
  let profile rules ~epoch = V.Program_rpc.view_profile rules ~epoch
    |> Result.map_error (fun fault -> C.Rpc.err (-32005) (R.fault_message fault) None) in
  let _, raw = routed rules (source "" "a: u128, b: u128" "for i in 0..1 { if i < a { k = k + 1 } }") in
  let _, _, owner = identity 123 in
  let addr = V.Program.addr_from_code raw owner 1 in
  let data = C.Store_chaindata.open_chaindata (Filename.concat path "data") in
  Fun.protect ~finally:(fun () -> C.Store_chaindata.close data) (fun () ->
    let read height probe =
      let dir = Filename.concat path (string_of_int height) in
      let store = run (S.open_store dir) in
      Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
        run (S.set_meta store "last_epoch" (string_of_int height));
        run (S.deploy_program store ~address:addr ~owner ~code_hash:Digestif.SHA256.(digest_string raw |> to_hex)
          ~version:"1" ~ctype:"CUSTOM" ~check:"source" ~bytecode_b64:(Base64.encode_exn raw));
        run (V.Program_rpc.abi_params ~profile:probe ~trusted:[] ~store ~chaindata:data
          (`List [`String addr]))) in
    let check height =
      match read height (profile rules) with
      | Ok value ->
        let open Yojson.Safe.Util in
        need "ABI address differs" (value |> member "address" |> to_string = addr);
        let names = value |> member "methods" |> to_list
          |> List.map (fun row -> row |> member "name" |> to_string) in
        need "derived ABI methods differ" (names = ["count"])
      | Error reason -> failwith ("assigned ABI refused: " ^ reason.C.Rpc.message) in
    check 42;
    let missing = Error (C.Rpc.not_found "program not found") in
    need "ABI accepted method before assignment" (read 41 (profile rules) = missing);
    need "prior ABI reused assigned methods" (read 42 (profile absent) = missing);
    check 43;
    let fault = C.Rpc.err (-32005) (R.fault_message R.Program_stamp_differs) None in
    need "ABI ignored profile refusal" (read 42 (profile wrong) = Error fault);
    need "ABI accepted unrepresentable epoch" (read max_int (profile rules)
      = Error (C.Rpc.err (-32005) "program snapshot epoch invalid" None)))

let record_source padding n = String.make padding ' ' ^ source "" "a: u128, b: u128"
  (Printf.sprintf "for i in 0..1 { if i < a { k = k + %d } }" n)

let record_call ~rules ~store ~data target body =
  V.Program_rpc.verify_params ~rules ~store ~chaindata:data
    (`List [`String target; `String body]) |> run

let saved_source path engine padding raw =
  let body = record_source padding in
  let module Rec = V.Program_record in
  let module J = Yojson.Safe.Util in
  let rules, absent, wrong = assigned () in
  let key, public, owner = identity 123 in
  let target = V.Program.addr_from_code raw owner 1 and hash = sha raw in
  let store = run (S.open_store (Filename.concat path "store")) in
  let data = C.Store_chaindata.open_chaindata (Filename.concat path "lookup") in
  Fun.protect ~finally:(fun () -> C.Store_chaindata.close data; run (S.close store)) (fun () ->
    run (S.set_meta store "last_epoch" "42");
    run (S.deploy_program store ~address:target ~owner ~code_hash:hash ~version:"1" ~ctype:"CUSTOM"
      ~check:"source" ~bytecode_b64:(Base64.encode_exn raw));
    let ledger = C.Ledger.create store in
    C.Ledger.add_account_with_pubkey ledger owner initial public |> unwrap;
    run (C.Ledger.flush_dirty_lwt ledger);
    let read () = run (Rec.read ~store ~address:target ~code_hash:hash ()) |> unwrap in
    let root = run (S.state_hash store) in
    let verify rules = record_call ~rules ~store ~data target (body 1) in
    need "unknown compiler accepted for publication" (match verify wrong with
      | Error error -> error.C.Rpc.message = R.fault_message R.Program_stamp_differs | _ -> false);
    need "prior RPC offered scoped source" (match verify absent with
      | Error error -> error.C.Rpc.code = -32000 | _ -> false);
    let response = match verify rules with
      | Ok value -> value | Error error -> failwith ("source verification refused: " ^ error.C.Rpc.message) in
    let info = J.member "publication" response in
    need "source offer absent" (info <> `Null);
    let text name = info |> J.member name |> J.to_string in
    need "RPC verification committed source" (read () = None && run (S.state_hash store) = root
      && J.member "committed" response = `Bool false);
    need "source offer differs" (text "to" = target && text "amount" = "0" && text "op_type" = "upgrade"
      && text "message" = V.Program_upgrade.source_message ~expected_code_hash:hash);
    let original = text "encrypted_data" in
    let sources = Rec.decode_sources original |> unwrap in
    need "source payload differs" (sources.main = "main.aml"
      && sources.files = [P.{path = sources.main; body = body 1}]);
    let alternate = Rec.encode_sources {sources with files = [P.{path = sources.main; body = body 2}]}
      |> Base64.encode_exn in
    let active = engine <> "prior" in
    let fold at = Set_rule.resolve (if active then rules else absent) ~chain_id ~parent:None at in
    let backend = E.make_live_backend ~fold store ledger in
    let env = {(environment 1800000000. owner) with E.chain_id; epoch_id = 43} in
    let fee = int_of_string (text "ou") in
    let apply nonce fee payload =
      let before = (C.Ledger.find ledger owner).balance in
      let tx = transaction ~timestamp:env.epoch_ts ~public ~sender:owner ~target ~nonce ~fee
        ~operation:T.LegacyUpgrade ~payload ~params:`Null in
      let signing = C.Tx_signature.Network chain_id in
      let tx = C.Tx_signature.sign signing {tx with message = Some (text "message")} key in
      need "source offer signature differs" (Result.is_ok (bundle ledger env [tx]));
      run (backend.begin_batch R.Prior);
      let outcome, _ = if engine = "live" then sender path backend env tx else validator backend env tx in
      run (backend.flush_dirty ()); run (backend.commit_batch ());
      let account = C.Ledger.find ledger owner in
      need "publication debit differs" (account.nonce = nonce &&
        Z.equal account.balance (Z.sub before (Z.of_int fee)));
      outcome in
    if active then begin
      let short = if padding = 0 then 0 else begin
        let cells = (String.length (body 1) + 31) / 32 in
        let encoded = 4 * ((String.length raw + 2) / 3) in
        let expected = 4 * cells * (cells + 1) + 16 * encoded in
        need (Printf.sprintf "publication price differs: expected %d offered %d" expected fee) (fee = expected);
        let sent, reason = apply 1 (fee - 1) original in
        need "insufficient work price accepted" (not sent && reason = "program source work refused" && read () = None);
        1 end in
      let sent, reason = apply (short + 1) fee alternate in
      need ("changed source verdict differs on " ^ engine ^ ": " ^ reason)
        (not sent && reason = "program source bytecode mismatch" && read () = None);
      let nonce = short + 2 in
      let sent, reason = apply nonce fee original in
      need ("publication refused on " ^ engine ^ ": " ^ reason) sent;
      let record = Option.get (read ()) in
      need "committed source differs" (record.source = body 1 && record.code_hash = hash);
      need "publication storage price differs" (if padding = 0 then Z.equal (Rec.fee record) (Z.of_int fee)
        else Z.lt (Rec.fee record) (Z.of_int (fee - 1)));
      let checked = verify rules |> Result.get_ok in
      need "committed source not visible" (J.member "committed" checked = `Bool true);
      let root = run (S.state_hash store) in
      Printf.printf "event = source_record engine = %s fee = %d nonce = %d root = %s\n%!" engine fee nonce root;
      root
    end else begin
      let sent, reason = apply 1 fee original in
      need ("prior publication verdict differs: " ^ reason)
        (not sent && reason = "program source compilation failed" && read () = None);
      root
    end)

let reopen_source path padding target hash root =
  let store = run (S.open_store (Filename.concat path "store")) in
  let data = C.Store_chaindata.open_chaindata (Filename.concat path "empty") in
  Fun.protect ~finally:(fun () -> C.Store_chaindata.close data; run (S.close store)) (fun () ->
    need "source lookup not empty" (C.Store_chaindata.get_program_record data ~address:target ~code_hash:hash = Ok None);
    let visible = run (V.Program_rpc.source ~store ~chaindata:data ~addr:target) |> Result.get_ok in
    need "reopened source differs" (Yojson.Safe.Util.member "source" visible = `String (record_source padding 1)
      && Yojson.Safe.Util.member "committed" visible = `Bool true && run (S.state_hash store) = root);
    let record = run (V.Program_record.read ~store ~address:target ~code_hash:hash ()) |> unwrap in
    need "reopened code hash differs" (Option.map (fun row -> row.C.Store_chaindata.code_hash) record = Some hash))

let record_paths padding path =
  let rules, _, _ = assigned () in
  let _, raw = routed rules (record_source padding 1) in
  let one engine =
    let dir = Filename.concat path engine in
    Unix.mkdir dir 0o700;
    let root = saved_source dir engine padding raw in
    if engine <> "prior" then begin
      let _, _, owner = identity 123 in
      let target = V.Program.addr_from_code raw owner 1 in
      let exe = Sys.executable_name in
      let result = run (Lwt_process.exec (exe, [|exe; "record"; dir; string_of_int padding; target; sha raw; root|])) in
      need "source reader process failed" (result = Unix.WEXITED 0)
    end;
    root in
  if padding = 0 then ignore (one "prior");
  let live = one "live" in
  need "publication roots differ" (one "validator" = live)

let record_wait path =
  let module Rec = V.Program_record in
  let rules, _, _ = assigned () in
  let _, _, owner = identity 123 in
  let package n =
    let body = String.make 8192 ' ' ^ "import Value from \"api/value.aml\"\n" ^
      Printf.sprintf "program Box implements Value { public pure fn read(): int { return %d } }" n in
    let files = P.[{path = "entry.aml"; body};
      {path = "api/value.aml"; body = String.make 2048 ' ' ^ "interface Value { fn read(): int }"}] in
    Rec.{main = "entry.aml"; files; compiler = "package"; loops = false} in
  let raw n = fst (Rec.compile ~metered:true (package n) |> unwrap) in
  let first = raw 1 and next = raw 2 in
  let addr = V.Program.addr_from_code first owner 1 in
  let sources = package 1 in
  let record = Rec.verify ~metered:true sources ~exact:true ~stored:first |> unwrap in
  let store = run (S.open_store (Filename.concat path "store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let install raw = run (S.deploy_program store ~address:addr ~owner ~code_hash:(sha raw) ~version:"1"
      ~ctype:"CUSTOM" ~check:"source" ~bytecode_b64:(Base64.encode_exn raw)) in
    let height n = run (S.set_meta store "last_epoch" (string_of_int n)) in
    let wait ~slots change =
      let saved, finish = Lwt.wait () in
      let task = V.Program_rpc.publication_response ~rules ~slots ~kind:"source" ~store ~addr
        ~encoded_bytes:(String.length (Base64.encode_exn first)) ~record ~sources:(Some sources) ~committed:false saved in
      need "publication response did not wait" (Lwt.is_sleeping task);
      change ();
      Lwt.wakeup_later finish (Ok true);
      run task in
    install first;
    height 40;
    let offer result = Yojson.Safe.Util.(Result.get_ok result |> member "publication" |> member "ou" |> to_string) in
    need "prior publication charged scalar work" (offer (wait ~slots:false (fun () -> height 41)) = Z.to_string (Rec.fee record));
    let retry = Error (C.Rpc.err (-32005) "program changed during verification" None) in
    need "source offer crossed compiler change" (wait ~slots:false (fun () -> height 42) = retry);
    let sum = List.fold_left (fun total (file : P.source) ->
      let cells = (String.length file.body + 31) / 32 in
      total + 4 * cells * (cells + 1)) 0 sources.files in
    let price = sum + 64 * ((String.length first + 2) / 3) in
    need "multi-file source price differs" (offer (wait ~slots:true (fun () -> height 43)) = string_of_int price);
    Printf.printf "event = source_price files = %d fee = %d\n%!" (List.length sources.files) price;
    need "source offer crossed code change" (wait ~slots:true (fun () -> install next) = retry))

let restart dir =
  let engine name =
    let path = Filename.concat dir name in
    Unix.mkdir path 0o700;
    durable path name true;
    let exe = Sys.executable_name in
    let status = run (Lwt_process.exec (exe, [|exe; "stored"; path; name|])) in
    need "stored Program child failed" (status = Unix.WEXITED 0);
    Yojson.Safe.from_file (Filename.concat path "root") in
  let live = engine "live" in
  need "reopened Program roots differ" (live = engine "validator");
  Printf.printf "event = stored_program epoch = 44 root = %s\n%!" (Yojson.Safe.Util.to_string live)

let check_work_report rules legacy name body encoded raw prep base ceiling =
  let file = `Assoc ["path", `String name; "source", `String body] in
  let read graph epoch work =
    let fields = ["main", `String name; "files", `List [file]; "program", `Bool true] in
    let route = List.assoc "octra_compileAmlMulti" (compile_routes graph epoch) in
    run (route (`List [`Assoc (work @ fields)])) in
  let offer fee params = ["deploy_work", `Assoc ["ou", `String fee; "params", `List params]] in
  let result = function Ok value -> value | Error error -> failwith error.C.Rpc.message in
  let plain = read rules 43 [] |> result in
  let check graph capacity fee params limit before stage =
    let value = read graph 43 (offer (string_of_int fee) params) |> result in
    let fields = Yojson.Safe.Util.to_assoc value in
    need "compiler did not return deployment work" (List.mem_assoc "deploy_work" fields);
    let work = List.assoc "deploy_work" fields in
    let field name = Yojson.Safe.Util.member name work in
    let number key n = field key = `String (string_of_int n) in
    need "work response changed package" (Yojson.Safe.Util.member "deploy_payload" value = `String encoded
      && Yojson.Safe.Util.member "program_envelope" value = `String (Base64.encode_exn raw));
    need "work response changed compiler output" (`Assoc (List.remove_assoc "deploy_work" fields) = plain);
    need "work response differs from execution" (number "declared_ou" fee && number "capacity" capacity
      && number "preparation_work" prep
      && number "creation_work" (before - prep) && number "before_constructor" before
      && number "allowance" limit && number "remaining_work" (max 0 (limit - before))
      && field "stage" = `String stage && field "epoch" = `Int 43 && field "chain" = `String chain_id
      && field "table_hash" = `String (Option.get (R.table_hash graph))) in
  check rules ceiling (prep - 1) [] (prep - 1) base "preparation_refused";
  check rules ceiling (base - 1) [] (base - 1) base "creation_refused";
  check rules ceiling base [] base base "constructor_unchecked";
  check rules ceiling (ceiling + 1) [`String (String.make 33 'a')] ceiling (base + 2) "constructor_unchecked";
  check legacy 1_000_000 ceiling [] 1_000_000 base "preparation_refused";
  begin match read rules 42 (offer "0" []) with
  | Error error -> need "inactive work error differs" (error.C.Rpc.message = "Program scalar work is not active")
  | Ok _ -> failwith "inactive work reported"
  end;
  let bad = offer "01" [] in
  List.iter (fun work -> match read rules 43 work with
    | Error error -> need "invalid work query error differs" (error.C.Rpc.code = -32602)
    | Ok _ -> failwith "invalid deployment work accepted")
    [bad; bad @ bad; offer "-1" []; offer "1" [`Assoc []];
     offer (Z.to_string (Z.succ C.Denomination.max_supply)) []];
  need "ordinary compile included deployment work" (Yojson.Safe.Util.member "deploy_work" plain = `Null)

let priced ?name body =
  let ceiling = 16_000_000 in
  let rules, _, _ = assigned ~capacity:ceiling () in
  let legacy, _, _ = assigned () in
  let cap rules height = R.deploy_capacity ~rules ~chain_id height in
  need "price outside assigned epoch" (cap rules 42 = Ok None && cap rules 43 = Ok (Some ceiling)
    && cap legacy 43 = Ok None);
  let encoded, raw = routed ?name rules body in
  let prep = V.Program_package.scalar_cost encoded |> Option.get |> Z.to_int in
  let create = V.Program.creation_work true max_int raw [] |> Option.get in
  let minimum = prep + create in
  check_work_report rules legacy (Option.value name ~default:"main.aml") body encoded raw prep minimum ceiling;
  need "program does not exercise assigned budget" (prep > 1_000_000 && minimum + 100000 < ceiling);
  let key, public, owner = identity 123 in
  let target = V.Program.addr_from_code raw owner 1 in
  let env = {(environment 1800000000. owner) with E.chain_id; epoch_id = 43} in
  let input fee = transaction ~timestamp:env.epoch_ts ~public ~sender:owner ~target ~nonce:1
    ~fee ~operation:T.ProgramDeploy ~payload:encoded ~params:(`List []) in
  let funded dir check =
    let store = run (S.open_store (Filename.concat dir "store")) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      let ledger = C.Ledger.create store in
      C.Ledger.add_account_with_pubkey ledger owner initial public |> unwrap;
      run (C.Ledger.flush_dirty_lwt ledger);
      let fold at = Set_rule.resolve rules ~chain_id ~parent:None at in
      let backend = E.make_live_backend ~rules ~fold store ledger in
      check store ledger backend) in
  let measured = Test_workspace.with_dir "constructor-price" (fun dir ->
    funded dir (fun _ _ backend ->
      run (backend.E.begin_batch R.Prior);
      let (ok, reason), receipt = validator backend env (input ceiling) in
      need ("unsigned constructor refused: " ^ reason) ok;
      let json = Option.get receipt in
      let open Yojson.Safe.Util in
      need "unsigned receipt differs" (member "program" json = `String target &&
        member "method" json = `String "constructor" && member "success" json = `Bool true);
      run (backend.flush_dirty ()); run (backend.commit_batch ());
      member "effort" json |> to_int)) in
  let trial dir fee expected live = funded dir (fun store ledger backend ->
      let tx = C.Tx_signature.sign (C.Tx_signature.Network chain_id) (input fee) key in
      if live && expected = "confirmed" then begin
        C.Tx_staging.clear ();
        let picked = select ~rules ~now:(fun () -> env.epoch_ts) ~at:43 ledger tx in
        need "priced proposal changed" (picked = [tx]);
        C.Tx_staging.clear ()
      end;
      need "priced signature refused" (Result.is_ok (bundle ~rules ledger env [tx]));
      let second = C.Tx_signature.sign (C.Tx_signature.Network chain_id) {tx with nonce = 2;
        to_ = V.Program.addr_from_code raw owner 2; signature = ""} key in
      need "priced lane not enforced" (C.Tx_envelope.check_block_payments ~rules ~chain_id ~epoch:43 [tx; second]
        = Error "program deployment lane full");
      need "pool applied block capacity" (C.Tx_envelope.check_ops rules ~epoch:43 [tx; second] = Ok ());
      let high = {tx with T.ou = Z.shift_left Z.one 100} in
      need "price escaped capacity" (Program_work.deployment_limit ~capacity:ceiling true high = ceiling);
      run (backend.begin_batch R.Prior);
      let (success, reason), receipt = if live then sender ~rules dir backend env tx else validator backend env tx in
      need ("priced deployment differs: " ^ reason) (success = (expected = "confirmed") && String.ends_with ~suffix:expected reason);
      if success then need "signed effort differs from unsigned constructor"
        (Yojson.Safe.Util.member "effort" (Option.get receipt) = `Int measured);
      run (backend.flush_dirty ()); run (backend.commit_batch ());
      let account = Option.get (run (S.get_account store owner)) in
      need "priced debit differs" (account.nonce = 1 && account.balance = Z.sub initial tx.ou);
      need "priced installation differs" (run (S.program_exists store target) = success);
      run (S.state_hash store)) in
  List.iter (fun (fee, reason) ->
    let once live = Test_workspace.with_dir "deployment-price" (fun dir -> trial dir fee reason live) in
    let first = once true in
    need "priced deployment roots differ" (first = once false);
    Printf.printf "event = deployment base = %d work = %d fee = %d result = %S root = %s\n%!"
      minimum measured fee reason first)
    [prep - 1, "Program compilation work exceeds limit"; minimum - 1, "program creation work refused";
     measured, "confirmed"; measured - 1, "constructor failed"; minimum + 100000, "confirmed"]

let circle_update_budget graph epoch =
  let code = Octra_circle_runtime.Circle_exec.update_code_limit ~proof_exec:R.Active in
  List.iter (fun fuel ->
    let capped = min fuel 20_000_000 in
    need "OCTB update work changed before activation" (code ~enhanced_update:false Octb fuel = fuel);
    need "OCTB update exceeded its code limit" (code ~enhanced_update:true Octb fuel = capped);
    need "Wasm update lost its assigned work" (code ~enhanced_update:true Wasm fuel = fuel);
    let nested active wasm =
      let wasm_target target =
        need "unexpected nested target read" (active && fuel > 20_000_000 && target = "target");
        Lwt.return wasm in
      run (Octra_circle_runtime.Wasm_call.target_limit ~enhanced_update:active ~wasm_target "target" fuel) in
    need "prior subcall lost work" (nested false false = fuel);
    need "nested Program exceeded its code limit" (nested true false = capped);
    need "nested Wasm lost its assigned work" (nested true true = fuel))
    [17; 20_000_000; 20_000_001; 154_000_000];
  let calls = R.shared_calls graph ~epoch |> Result.get_ok in
  let enhanced_update = R.circle_update graph ~epoch |> Result.get_ok in
  let expected = C.Resource_lanes.block_budget ~enhanced_update calls C.Resource_lanes.Circle_compute in
  let input = Consensus_profile.circle_update_input ~calls ~enhanced_update in
  let cursor = Octra_net.Oce1.make_cursor input in
  let open Octra_net.Oce1 in
  need "Circle update profile component differs" (get_string cursor = "circle_guest_write_work");
  need "Circle update work binding differs"
    (get_string cursor = Consensus_profile.circle_update_hash ~active:enhanced_update
      ~write_work:"byte_plus_64" ~max_ou:expected.max_ou
      ~input_bytes:C.Circle_wasm_native.max_update_input_bytes);
  need "Circle update profile lane differs" (get_string cursor = "circle_compute");
  need "Circle update profile budget differs" (get_u32_int cursor = expected.max_txs
    && get_u32_int cursor = expected.max_bytes
    && get_string cursor = Z.to_string expected.max_ou
    && get_u32_int cursor = expected.max_proof);
  need "Circle update profile input differs" (get_string cursor = string_of_int C.Circle_wasm_native.max_update_input_bytes
    && remaining cursor = 0)

let suite () =
  ignore (proof_prior_circle_profile ());
  let launch, _, _ = assigned ~circle_code:true ~circle_calls:true ~capacity:16_000_000 () in
  let no_batch, _, _ = assigned ~circle_code:true ~circle_calls:true ~circle_batch:false ~capacity:16_000_000 () in
  let shared, _, _ = assigned ~circle_code:true ~circle_calls:true ~shared_calls:true ~capacity:16_000_000 () in
  let old, _, _ = assigned ~circle_code:true ~capacity:16_000_000 () in
  circle_update_budget launch 43;
  circle_update_budget shared 43;
  let metered graph mode = Octra_circle_runtime.Circle_exec.metered_update
    (Some graph) ~epoch:43 ~proof_exec:mode in
  need "Circle update metering missed the launch table" (metered launch R.Active);
  need "Circle update metering missed shared calls" (metered shared R.Active);
  need "Circle update metering changed prior execution" (not (metered launch R.Prior));
  need "Circle update metering ignored Circle call rights" (not (metered old R.Active));
  let module Profile = Consensus_profile in
  let budget = C.Resource_lanes.block_budget R.Prior C.Resource_lanes.Circle_compute in
  let input_bytes = C.Circle_wasm_native.max_update_input_bytes in
  let binding write_work max_ou input_bytes =
    Profile.circle_update_hash ~active:false ~write_work ~max_ou ~input_bytes in
  let standard = binding "byte_plus_64" budget.max_ou input_bytes in
  need "active Circle storage work omitted from profile"
    (standard <> Profile.circle_update_hash ~active:true ~write_work:"byte_plus_64"
      ~max_ou:budget.max_ou ~input_bytes);
  need "Circle write rate missing from profile" (standard <> binding "byte_plus_65" budget.max_ou input_bytes);
  need "Circle work cap missing from profile" (standard <> binding "byte_plus_64" (Z.succ budget.max_ou) input_bytes);
  need "Circle update input cap missing from profile" (standard <> binding "byte_plus_64" budget.max_ou (input_bytes + 1));
  let launch_profile = Profile.assigned_profile (Some launch) ~chain_id ~height:43L (fun _ -> None)
    |> Result.get_ok |> Option.get in
  let launch_hash, _, _ = Profile.report (Some launch_profile) ~chain_id ~epoch:43 (fun _ -> None) in
  need "launch Circle profile differs" (String.length launch_hash = 32);
  let no_batch_profile = Profile.assigned_profile (Some no_batch) ~chain_id ~height:43L (fun _ -> None)
    |> Result.get_ok |> Option.get in
  let no_batch_hash, _, _ = Profile.report (Some no_batch_profile) ~chain_id ~epoch:43 (fun _ -> None) in
  let hex raw = String.to_seq raw |> Seq.map (fun c -> Printf.sprintf "%02x" (Char.code c))
    |> List.of_seq |> String.concat "" in
  Printf.printf "event = circle_launch_profile hash = %s no_batch = %s\n%!" (hex launch_hash) (hex no_batch_hash);
  need "launch Circle profile differs"
    (hex launch_hash = "ab33183151cb08423ab297ec2d4a662059ed9d771df8e4713ec6bc01379779f4");
  need "Circle batch missing from launch profile"
    (hex no_batch_hash = "98e71d48d2e13fb24e5b0f728fa27dd0c2ff1566042d0c32decf1e494ad11655");
  circle_meter_call launch no_batch;
  let loop = "for i in 0..1 { if i < a { k = k + 1 } }" in
  let unary = "a: u128" and pair = "a: u128, b: u128" in
  Test_workspace.with_dir "flow-slots" (fun dir ->
    let store = run (S.open_store (Filename.concat dir "ledger")) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      let ledger = C.Ledger.create store in
      let key, public, owner = identity 123 in
      C.Ledger.add_account_with_pubkey ledger owner initial public |> unwrap;
      run (C.Ledger.flush_dirty_lwt ledger);
      let check = signed ledger key owner public in
      check (source "" unary loop) [] 1;
      check (source "" pair loop) [] 2;
      check (source "constructor(x: u128, y: u128) { self.n = x }" unary loop)
        [`Int 5; `Int 9] 1));
  let select reg = Vm.[|LDI (0, VInt Z.one); LDI (1, VBool true); JIF (1, 55);
    MSTORE (12, 0); JMP 56; JDEST 55; MSTORE (12, reg); JDEST 56;
    MLOAD (2, 12); SUB (3, 2, 0); STOP|] in
  need "numeric slot at join refused" (Result.is_ok (F.check ~slots:true (select 0)));
  begin match F.check ~slots:true (select 1) with
  | Ok () -> failwith "changed slot was not checked"
  | Error error ->
    let reason = F.error_message error in
    need ("slot error differs: " ^ reason) (reason = "uninitialized register r2 at pc 9")
  end;
  priced ("program Meter { state { n: u128 } constructor() { self.n = 7 } "
    ^ "public view fn read(): u128 { return self.n } }" ^ String.make 16000 ' ');
  cache ();
  Test_workspace.with_dir "flow-store" restart;
  Test_workspace.with_dir "flow-methods" stored_methods;
  Test_workspace.with_dir "flow-record" (record_paths 0);
  Test_workspace.with_dir "source-price" (record_paths 8192);
  Test_workspace.with_dir "flow-wait" record_wait;
  print_endline "status = pass test = flow_slots"

let circle_launch_case path expected =
  let raw = In_channel.with_open_bin path In_channel.input_all in
  let graph = match Result.bind (Opening_release.read raw) (fun trust ->
    Option.to_result ~none:"launch table missing" trust.rules) with
    | Ok graph -> graph | Error reason -> failwith ("launch packet: " ^ reason) in
  let epoch = 13 in
  let mode rule = match rule graph ~epoch with
    | Ok mode -> mode | Error reason -> failwith ("launch rule: " ^ R.fault_message reason) in
  need "launch packet assigned shared calls" (mode R.shared_calls = R.Prior);
  need "launch packet omitted Circle calls" (mode R.circle_calls = R.Active);
  need "launch packet omitted ordered Circle execution" (mode R.circle_batch = R.Active);
  need "launch packet omitted proof execution" (mode R.proof_exec = R.Active);
  need "launch packet disabled Circle update work"
    (Octra_circle_runtime.Circle_exec.metered_update (Some graph)
      ~epoch ~proof_exec:R.Active);
  circle_update_budget graph epoch;
  let profile = match Consensus_profile.assigned_profile (Some graph) ~chain_id ~height:(Int64.of_int epoch)
    (fun _ -> None) with
    | Ok (Some profile) -> profile
    | Ok None -> failwith "launch profile absent"
    | Error reason -> failwith ("launch profile: " ^ reason) in
  let standard, _, _ = Consensus_profile.report (Some profile) ~chain_id ~epoch (fun _ -> None) in
  need "launch Circle profile missing" (String.length standard = 32);
  let hex = String.to_seq standard |> Seq.map (fun c -> Printf.sprintf "%02x" (Char.code c))
    |> List.of_seq |> String.concat "" in
  need "launch packet profile differs" (hex = expected);
  Printf.printf "event = circle_launch_profile hash = %s\n%!" hex

let () = match Array.to_list Sys.argv with
  | [_; "child-calls"; factory; vault] ->
    let rules, _, _ = assigned ~circle_code:true ~circle_calls:true ~capacity:16_000_000 () in
    let shared, _, _ = assigned ~circle_code:true ~circle_calls:true ~shared_calls:true ~capacity:16_000_000 () in
    let closed, _, _ = assigned ~circle_calls:true ~capacity:16_000_000 () in
    Factory_call.check ~closed ~shared rules factory vault
  | [_; "child-state"; dir; root; input] -> Factory_call.reopen dir root input
  | [_; "child-replay"; dir; input; start] ->
    let rules, _, _ = assigned ~circle_code:true ~circle_calls:true ~capacity:16_000_000 () in
    let closed, _, _ = assigned ~circle_calls:true ~capacity:16_000_000 () in
    Factory_call.replay ~closed rules input dir start
  | [_; "circle-price"; path] ->
    let rules, _, _ = assigned ~circle_code:true ~capacity:16_000_000 () in
    let closed, _, _ = assigned ~circle_calls:true ~capacity:16_000_000 () in
    Circle_price.check ~closed rules path
  | [_; "circle-launch-case"; path] ->
    circle_launch_case path "d370cf568b565b4fb1c380e58b0f05e0105185913f0bd624d3d9d31daef9d4e2"
  | [_; "priced"; file] -> priced ~name:(Filename.basename file) (In_channel.with_open_bin file In_channel.input_all)
  | [_; "stored"; path; engine] -> durable path engine false
  | [_; "record"; path; padding; target; hash; root] -> reopen_source path (int_of_string padding) target hash root
  | [_] -> suite ()
  | _ -> failwith "unexpected Program test arguments"