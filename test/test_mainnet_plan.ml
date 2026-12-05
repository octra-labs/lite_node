(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module G = Octra_core.Rule_graph
module Q = Octra_consensus.C_quorum_policy
module T = Octra_consensus.C_epoch_time_policy
module C = Octra_consensus.C_types

let require name value = if not value then failwith name

let rejects name action =
  let rejected = try ignore (action ()); false with Invalid_argument _ -> true in
  require name rejected

let test_unassigned () =
  let chain_id = "octra-mainnet" in
  require "mainnet started without a plan" (not (G.live_chain ~chain_id));
  let graph = G.create ~chain_id ~root_at:(fun _ -> failwith "unexpected anchor read") in
  let checks = G.startup_checks graph in
  require "mainnet check inventory missing" (List.length checks = 37);
  require "mainnet rule names repeated"
    (List.length (List.sort_uniq String.compare
      (List.map (fun (check : G.check) -> check.name) checks)) = 37);
  List.iter (fun (check : G.check) ->
    require "mainnet inherited a date" (check.activation = None);
    let expected = if List.mem check.name
      ["validator_quorum"; "wasm_compute"; "private_payload"] then G.Active else G.Prior in
    List.iter (fun epoch ->
      require "unscheduled mainnet mode changed" (check.evaluate ~epoch = Ok expected))
      [0; 1; 1_842_000; 1_845_000; max_int]) checks;
  require "mainnet inherited quorum plan" (Q.activation_for_chain chain_id = None);
  require "mainnet inherited stake plan" (Q.stake_activation_for_chain chain_id = None);
  require "mainnet inherited seatless plan" (Q.seatless_activation_for_chain chain_id = None);
  require "mainnet inherited time plan" (T.activation_for_chain chain_id = None);
  require "mainnet inherited round plan" (Q.round_epoch ~chain_id = None);
  require "devnet plan changed" (G.live_chain ~chain_id:"octra-devnet-9871-cluster")

let test_next_epoch () =
  List.iter (fun head ->
    let plan : G.activation = {anchor_epoch = head;
      anchor_state_root = String.make 64 'a'; activation_epoch = head + 1} in
    let read at =
      require "continuation read another anchor" (at = head);
      G.Root plan.anchor_state_root in
    require "new rules applied to old head"
      (G.activation_mode ~root_at:(fun _ -> failwith "early anchor read")
        (Some plan) ~epoch:head = Ok G.Prior);
    List.iter (fun epoch ->
      require "first new epoch did not activate"
        (G.activation_mode ~root_at:read (Some plan) ~epoch = Ok G.Active);
      List.iter (fun (root, expected) ->
        require "continuation accepted an invalid anchor"
          (G.activation_mode ~root_at:(fun _ -> root) (Some plan) ~epoch = Error expected))
        [
          G.Missing, G.Anchor_missing head;
          G.Unreadable "disk", G.Anchor_unreadable {epoch = head; reason = "disk"};
          G.Root (String.make 64 'b'), G.Anchor_mismatch {epoch = head;
            expected = plan.anchor_state_root; actual = String.make 64 'b'};
        ])
      [head + 1; head + 2]) [0; 42; 2_400_000; max_int - 2]

let test_plan_inventory () =
  let plan : G.activation = {anchor_epoch = 42;
    anchor_state_root = String.make 64 'a'; activation_epoch = 43} in
  let graph = G.create ~chain_id:"octra-mainnet" ~root_at:(fun _ -> G.Missing) in
  let plans = List.map (fun (check : G.check) -> check.name, Some plan) (G.startup_checks graph) in
  let check plans = G.continuation_plan plans ~round_epoch:(Some 43L) in
  require "complete plan rejected" (check plans = Ok plan);
  require "plan order changed result" (check (List.rev plans) = Ok plan);
  List.iter (fun (name, _) ->
    let rest = List.remove_assoc name plans in
    require "absent rule accepted" (Result.is_error (check rest));
    require "unscheduled rule accepted" (Result.is_error (check ((name, None) :: rest)));
    require "duplicate rule accepted" (Result.is_error (check ((name, Some plan) :: plans)));
    List.iter (fun other ->
      require "different rule plan accepted"
        (Result.is_error (check ((name, Some other) :: rest)))) [
      {plan with anchor_epoch = 41};
      {plan with anchor_state_root = String.make 64 'b'};
      {plan with activation_epoch = 44};
    ]) plans;
  require "unknown rule accepted" (Result.is_error (check (("unknown", Some plan) :: plans)));
  require "empty plan accepted" (Result.is_error (check []));
  List.iter (fun round_epoch ->
    require "different round epoch accepted"
      (Result.is_error (G.continuation_plan plans ~round_epoch))) [None; Some 42L; Some 44L];
  List.iter (fun (other, error) ->
    require "invalid continuation verdict differs"
      (G.continuation_plan (List.map (fun (name, _) -> name, Some other) plans)
        ~round_epoch:(Some (Int64.of_int other.activation_epoch)) = Error error)) [
    {plan with anchor_epoch = -1}, "continuation epoch order";
    {plan with anchor_epoch = max_int}, "continuation epoch order";
    {plan with anchor_epoch = max_int - 1; activation_epoch = max_int}, "continuation epoch order";
    {plan with activation_epoch = 42}, "continuation epoch order";
    {plan with activation_epoch = 44}, "continuation epoch order";
    {plan with anchor_state_root = String.make 63 'a'}, "continuation root format";
    {plan with anchor_state_root = String.make 65 'a'}, "continuation root format";
    {plan with anchor_state_root = String.make 64 'A'}, "continuation root format";
    {plan with anchor_state_root = String.make 64 'g'}, "continuation root format";
  ]

let test_balance small full =
  let root = String.make 64 'a' in
  let old_head_hash = String.make 64 'b' and ready_config_hash = String.make 64 'c'
  and money_profile_hash = String.make 64 'd' in
  let actual = ref (G.Root root) and reads = ref 0 in
  let root_at epoch = require "balance checked another height" (epoch = 42); incr reads; !actual in
  let graph = small root_at |> Result.get_ok and other = full root_at |> Result.get_ok in
  let plain = G.create ~chain_id:"octra-mainnet" ~root_at in
  let both = "d71704661e7db7b2731d91c590b96d0ef81737985d5a88cba9a33af7d7c18cca" in
  let bind ?(old = old_head_hash) ?(ready = ready_config_hash) ?(money = money_profile_hash)
      graph continuation_hash encrypt decrypt =
    G.bind_balance graph ~continuation_hash ~old_head_hash:old ~ready_config_hash:ready
      ~money_profile_hash:money ~encrypt ~decrypt in
  let refused message = function Error reason -> reason = message | Ok _ -> false in
  require "table identity lost" (not (G.has_table plain) && G.has_table graph && G.has_table other);
  List.iter (fun g ->
    require "plain graph has money authority" (G.balance_profile g = None);
    List.iter (fun op -> require "proof key granted balance permission"
      (G.balance_mode g ~epoch:43 op = G.Prior)) [`Encrypt; `Decrypt]) [plain; graph; other];
  require "permission without table" (Result.is_error (bind plain both true true));
  let count = !reads in
  let differs result = require "different continuation accepted"
    (refused "balance continuation hash differs" result) in
  differs (bind other both true true);
  differs (bind ~old:ready_config_hash graph both true true);
  differs (bind ~ready:money_profile_hash graph both true true);
  differs (bind ~money:old_head_hash graph both true true);
  List.iter (fun (pin, old, ready, money) ->
    require "malformed continuation identity accepted" (refused "invalid balance continuation identity"
      (bind ~old ~ready ~money graph pin true true))) [
    "b7596a63b28cea1da13f4d06360a37e69781c2373a01999c6c5b971334ec30f8",
    String.uppercase_ascii old_head_hash, ready_config_hash, money_profile_hash;
    "7ac4d674b2bda9e4db3825fb5ca5bbca1da56dfccb3f35577e8b22cccb4e4450",
    old_head_hash, String.sub ready_config_hash 0 63, money_profile_hash;
    "8c80c693fb7b4a96f5e1623a7478708365d4da9ed4d154a6d363945bcef2e0f0",
    old_head_hash, ready_config_hash, String.make 64 'g';
    String.uppercase_ascii both, old_head_hash, ready_config_hash, money_profile_hash];
  require "invalid identities read parent" (!reads = count);
  List.iter (fun (encrypt, decrypt, pin) ->
    differs (bind graph pin (not encrypt) decrypt);
    differs (bind graph pin encrypt (not decrypt));
    let assigned = bind graph pin encrypt decrypt |> Result.get_ok in
    require "money identity differs"
      (G.balance_profile assigned = if encrypt || decrypt then Some money_profile_hash else None);
    require "Ready identity differs" (G.ready_config_hash assigned = Some ready_config_hash);
    require "continuation was reassigned"
      (refused "balance continuation already assigned" (bind assigned both true true));
    let count = !reads in
    List.iter (fun epoch -> List.iter (fun (op, yes) ->
      require "balance permission crossed scope or epoch"
        (G.balance_mode assigned ~epoch op = (if yes && epoch >= 43 then G.Active else G.Prior)))
      [`Encrypt, encrypt; `Decrypt, decrypt]) [0; 42; 43; 44; max_int];
    require "balance lookup reread snapshot" (!reads = count)) [
    false, false, "199d8a0138b5eb3f8b47b643f06d1b79ac98598ba14197e0f59e4677b09e7b2c";
    true, false, "e82dcf7f29b5905ff39536bf1de7e37135c61a4bfad14702f991047b1b9ea0f7";
    false, true, "89cab6ae973514e106c6e17e1f2a3ddc7a46ae363b07ff200b9b703a067a03a8";
    true, true, both];
  require "proof key did not activate" (G.proof_key graph ~epoch:43 = Ok G.Active);
  let assigned = bind graph both true true |> Result.get_ok in
  List.iter (fun value ->
    actual := value;
    require "new permission inherited cached H" (Result.is_error (bind graph both true true));
    require "unverified snapshot opened" (Result.is_error (small root_at));
    require "previous permission changed" (G.balance_mode assigned ~epoch:43 `Decrypt = G.Active))
    [G.Missing; G.Unreadable "read"; G.Root (String.make 64 'e')];
  require "assignment mutated original graph"
    (G.balance_profile graph = None && G.ready_config_hash graph = None
     && G.balance_mode graph ~epoch:43 `Encrypt = G.Prior)

let enrollment ?proposal ?(exiting = true) rules ~chain_id head =
  let module R = Octra_node_runtime.Status_read_rpc in
  let entry = Octra_core.Validator_entry.{address = "operator"; pubkey = String.make 32 'k';
    bond = Z.of_int 1_000_000; bonded_epoch = 1L;
    ready_epoch = (if exiting then Some 2L else None); exit_epoch = (if exiting then Some 10L else None)} in
  let snapshot = R.{head_epoch = head; head_proposal_id = proposal; recent = [];
    state_root = String.make 64 'a'; chain_id; config_hash = String.make 64 'c';
    entry = Some entry; duty = None; sets = None, None} in
  Lwt_main.run (R.validator_enrollment ~rules:(Some rules) ~snapshot:(Ok snapshot)
    ~validator_address:entry.address ~validator_pubkey:(Base64.encode_exn entry.pubkey))

let test_rule_table emit =
  let chain_id = "octra-mainnet" in
  let plan : G.activation = {anchor_epoch = 42; activation_epoch = 43;
    anchor_state_root = String.make 64 'a'} in
  let root_at at = require "rule read wrong parent" (at = 42); G.Root plan.anchor_state_root in
  let no_read _ = failwith "invalid table read parent" in
  let names = G.startup_checks (G.create ~chain_id ~root_at:no_read)
    |> List.map (fun (check : G.check) -> check.name) in
  let required = ["validator_quorum"; "stake"; "seatless"; "math"; "standard"; "proof_key"; "cipher_migration"] in
  let small = "c1cb0c74d3cf8439c1356f91ea882127d25128a734403da09f76288b962a4730" in
  let full = "80ae02e1cc9a915b22dd4e64030164bec40bba50f9f125d8061080493492a5fd" in
  let open_rows ?(chain_id = chain_id) ?(round_epoch = Some 43L) root_at table_hash rows =
    G.open_table ~chain_id ~table_hash ~root_at rows ~round_epoch in
  let table enabled digest read = open_rows read digest
    (List.map (fun name -> name, if enabled name then Some plan else None) names) in
  test_balance (table (fun name -> List.mem name required) small) (table ((<>) "tx_network") full);
  let prior = table (fun name -> List.mem name required) small root_at |> Result.get_ok in
  let active = table ((<>) "tx_network") full root_at |> Result.get_ok in
  List.iter (fun (rules, head, due, remaining) ->
    let output = enrollment rules ~chain_id head |> Result.get_ok in
    let field name = Yojson.Safe.Util.member name output in
    require "enrollment withdrawal height differs" (field "withdraw_epoch" = `String due);
    require "enrollment remaining wait differs" (field "withdraw_remaining_epochs" = `String remaining))
    [active, 41, "172810", "172769"; active, 42, "8202", "8160"; prior, 43, "172810", "172767";
     active, 43, "8202", "8159"; active, 8201, "8202", "1"; active, 8202, "8202", "0"];
  require "enrollment accepted another network" (match enrollment active ~chain_id:"other" 43 with
    | Error e -> e.message = "transaction rule network differs" | Ok _ -> false);
  let read ?proposal graph head =
    let output = enrollment ?proposal ~exiting:false graph ~chain_id head |> Result.get_ok in
    emit output;
    Yojson.Safe.Util.(member "ready" output |> to_assoc) |> List.assoc_opt "head_proposal_id" in
  require "early readiness required a proposal" (read active 41 = None);
  require "unassigned readiness required a proposal" (read prior 42 = None);
  require "opening readiness omitted the absent proposal" (read active 42 = Some `Null);
  require "active readiness omitted the absent proposal" (read active 43 = Some `Null);
  let proposal = String.make 64 'e' in
  require "committed readiness proposal differs" (read ~proposal active 42 = Some (`String proposal));
  require "unassigned closing quorum" (G.table_quorum (G.create ~chain_id ~root_at:no_read) = None);
  let check_modes enabled digest rows =
    List.iter (fun rows ->
      let graph = match open_rows root_at digest rows with Ok graph -> graph | Error reason -> failwith reason in
      List.iter (fun epoch ->
        let at yes = if yes && epoch >= 43 then G.Active else G.Prior in
        let module Q = Octra_consensus.C_quorum_policy in
        require "closing quorum at height differs" (Option.map (fun policy -> Q.select policy (Int64.of_int epoch))
          (G.table_quorum graph) = Some (if epoch >= 43 then Q.Stake else Q.Prior));
        List.iter (fun (check : G.check) ->
          require ("table assignment differs: " ^ check.name) (check.activation = List.assoc check.name rows);
          require ("table mode differs: " ^ check.name) (check.evaluate ~epoch = Ok (at (enabled check.name))))
          (G.startup_checks graph);
        require "registered inputs ignored round epoch" (G.program_inputs graph ~epoch = Ok (at true));
        let module S = Octra_node_runtime.Set_rule in
        require "execution accepted another network"
          (match S.bind graph ~chain_id:"another" ~parent:None ~epoch with
          | Error "set rule network differs" -> true | _ -> false);
        let keys = S.key_fold graph epoch |> Result.get_ok in
        require "circle selected another key registry" (keys.registered = (epoch >= 43));
        let policy = match S.policy graph epoch with Ok value -> value | Error reason -> failwith reason in
        require "execution selected another key registry" (policy.registered = (epoch >= 43));
        if not (enabled "set_fold") then begin
          let fold = S.bind graph ~chain_id ~parent:None ~epoch |> Result.get_ok in
          let exec = fold epoch |> Result.get_ok in
          require "execution lost key registry" (exec.registered = (epoch >= 43));
          require "execution lost proof rule" (exec.proof_key = at true)
        end)
        [42; 43; 44]) [rows; List.rev rows] in
  let sorted = List.sort String.compare names in
  List.iter (fun (bits, digest) ->
    let rows = List.mapi (fun i name -> name, if bits.[i] = '1' then Some plan else None) sorted in
    check_modes (fun name -> Option.is_some (List.assoc name rows)) digest rows) [
    "1110001110011011100110010101110011110",
    "bb24057e1f77c36a78454b8e9067d87d886050e482221d2a590edf8264836b5a";
    "1110100111001110110011001100111010100",
    "c528b52ed2a9e6245c25ce4348fb4e5f8b88bd663d9e4f3205778d3f74f6c3d8";
    "0111100010111001110010111100110010011",
    "34f57ad69486ed565de2669aa7d83931c2a2626a152d374dfa53440e27bf3e40";
    "0100011111111000110010000010111011111",
    "301188d2a3260800a5692d8a3d2dcbf81964a5482c7a783b8e665866888fcfc1";
    "0100000010000010101111111110111011111",
    "678541ebb1036e6d9aeb819f5fcd23b3b177966361652aa28ff5088537706c7b";
  ];
  List.iter (fun (enabled, digest) ->
    let rows = List.map (fun name -> name, if enabled name then Some plan else None) names in
    check_modes enabled digest rows;
    let denied reason value = match value with
      | Error actual -> require "table refusal differs" (actual = reason)
      | Ok _ -> failwith reason in
    let replace name value = (name, value) :: List.remove_assoc name rows in
    List.iter (fun (name, value) ->
      List.iter (fun wrong -> denied "mainnet rule inventory differs" (open_rows no_read digest wrong))
        [List.remove_assoc name rows; (name, value) :: rows; ("unknown", None) :: rows]) rows;
    if Sys.int_size > 32 then begin
      let last = Int32.to_int Int32.max_int in
      List.iter (fun height ->
        let future = {plan with anchor_epoch = height - 1; activation_epoch = height} in
        let moved = List.map (fun (name, choice) -> name, Option.map (fun _ -> future) choice) rows in
        denied "rule table exceeds epoch index" (open_rows ~round_epoch:(Some (Int64.of_int height)) no_read digest moved))
        [last; last + 1]
    end;
    denied "rule table network differs" (open_rows ~chain_id:"another" no_read digest rows);
    denied "rule table hash differs" (open_rows no_read (String.make 64 '0') rows);
    denied "transaction network rule differs" (open_rows no_read digest (replace "tx_network" (Some plan)));
    denied "mainnet rule plans differ" (open_rows no_read digest
      (replace "settle" (Some {plan with anchor_state_root = String.make 64 'b'})));
    denied "continuation quorum plan missing" (open_rows ~round_epoch:None no_read digest rows);
    denied "continuation quorum plans differ" (open_rows ~round_epoch:(Some 44L) no_read digest rows);
    List.iter (fun name -> denied "required mainnet rules differ" (open_rows no_read digest (replace name None)))
      (List.filter ((<>) "validator_quorum") required);
    List.iter (fun read ->
      require "unverified table opened" (Result.is_error (open_rows (fun _ -> read) digest rows)))
      [G.Missing; G.Unreadable "disk"; G.Root (String.make 64 'b')];
    let changed = replace "settle" (if enabled "settle" then None else Some plan) in
    denied "rule table hash differs" (open_rows no_read digest changed);
    if enabled "proof_exec" then List.iter (fun name ->
      denied "nested circle execution requires circle and wasm compute"
        (open_rows no_read digest (replace name None))) ["circle"; "wasm_compute"];
    if not (enabled "source_create") then begin
      denied "source_create requires program_source" (open_rows no_read digest (replace "source_create" (Some plan)));
      denied "program_result requires program_source" (open_rows no_read digest (replace "program_result" (Some plan)))
    end)
    [(fun name -> List.mem name required), small; (fun name -> name <> "tx_network"), full]

let test_quorum_continuation () =
  let chain_id = "octra-mainnet" in
  List.iter (fun head ->
    let plan : Q.activation = {anchor_epoch = head;
      anchor_state_root = String.make 64 'a'; activation_epoch = head + 1} in
    let at = Int64.of_int plan.activation_epoch in
    let build count stake seatless round_epoch =
      Q.of_plans ~chain_id ~count ~stake ~seatless ~round_epoch in
    let policy = build (Some plan) (Some plan) (Some plan) (Some at) in
    require "old head uses new quorum" (Q.select policy (Int64.of_int head) = Q.Prior);
    require "old head uses new participation" (not (Q.seatless policy (Int64.of_int head)));
    require "old head uses new timer" (not (Q.round_wait policy (Int64.of_int head)));
    List.iter (fun epoch ->
      require "continuation passed through capped quorum" (Q.select policy epoch = Q.Stake);
      require "continuation missed seatless" (Q.seatless policy epoch);
      require "continuation missed round timer" (Q.round_wait policy epoch)) [at; Int64.succ at];
    require "quorum epoch list differs" (Q.epochs policy = [at]);
    require "rewind crossed activation" (not (Q.rewind policy ~from_epoch:at ~to_epoch:(Int64.pred at)));
    require "rewind within profile refused" (Q.rewind policy ~from_epoch:(Int64.succ at) ~to_epoch:at);
    let other = {plan with anchor_state_root = String.make 64 'b'} in
    let other_policy = build (Some other) (Some other) (Some other) (Some at) in
    require "profile omitted anchor root"
      (Q.id_at policy ~chain_id ~epoch_id:at <> Q.id_at other_policy ~chain_id ~epoch_id:at);
    List.iter (fun round ->
      rejects "round override accepted" (fun () -> Q.with_round_epoch policy round);
      rejects "seatless override accepted" (fun () -> Q.with_seatless_epoch policy round))
      [None; Some (Int64.pred at); Some (Int64.succ at)];
    require "round identity override refused"
      (Q.select (Q.with_round_epoch policy (Some at)) at = Q.Stake);
    require "seatless identity override refused"
      (Q.select (Q.with_seatless_epoch policy (Some at)) at = Q.Stake);
    List.iter (fun (count, stake, seatless, round) ->
      rejects "incomplete quorum accepted" (fun () -> build count stake seatless round)) [
      None, Some plan, Some plan, Some at;
      Some plan, None, Some plan, Some at;
      Some plan, Some plan, None, Some at;
      Some plan, Some plan, Some plan, None;
      Some plan, Some other, Some plan, Some at;
      Some plan, Some plan, Some other, Some at;
    ];
    rejects "historical quorum order relaxed"
      (fun () -> Q.make ~count_epoch:at ~stake_epoch:(Some at) ~round_epoch:None))
    [0; 42; 2_400_000; max_int - 2]

let test_weighted_set () =
  let chain_id = "octra-mainnet" in
  let plan : Q.activation = {anchor_epoch = 42;
    anchor_state_root = String.make 64 'a'; activation_epoch = 43} in
  let policy = Q.of_plans ~chain_id ~count:(Some plan) ~stake:(Some plan)
    ~seatless:(Some plan) ~round_epoch:(Some 43L) in
  let expected = "continuation:octra-mainnet:42:" ^ String.make 64 'a'
    ^ ":43:stake:43:seatless:43:single_seat_survival" in
  require "continuation identity differs" (Q.id_at policy ~chain_id ~epoch_id:43L = expected);
  require "historical identity changed"
    (Q.id_at policy ~chain_id ~epoch_id:42L = "resilient:genesis");
  List.iter (fun count ->
    let weighted = List.init count (fun index ->
      let validator : C.validator_info = {address = "seat-" ^ string_of_int index;
        pubkey = Printf.sprintf "%032x" index} in
      validator, Z.of_int (if index < 4 then count else 1)) in
    let set = match C.make_weighted_validator_set weighted with
      | Ok set -> set | Error reason -> failwith reason in
    let voters = List.map (fun (validator, _) -> validator.C.address) weighted in
    let heavy = ["seat-0"; "seat-1"; "seat-2"; "seat-3"] in
    let light = List.filter (fun voter -> not (List.mem voter heavy)) voters in
    List.iter (fun epoch_id ->
      let enough = C.has_quorum_at ~policy ~chain_id ~epoch_id set in
      require "weighted quorum kept seat count" (enough heavy);
      require "many light seats replaced weight" (not (enough light));
      require "duplicate votes added weight"
        (not (enough ["seat-0"; "seat-1"; "seat-2"; "seat-0"]));
      require "unknown vote counted" (not (enough ("unknown" :: heavy)))) [43L; 44L])
    [20; 100; 1000]

let () =
  test_unassigned ();
  test_next_epoch ();
  test_plan_inventory ();
  let rows = Sys.argv = [|Sys.argv.(0); "--ready-rows"|] in
  test_rule_table (fun output -> if rows then print_endline (Yojson.Safe.to_string output));
  test_quorum_continuation ();
  test_weighted_set ();
  if not rows then print_endline "event = test name = mainnet_plan status = passed"