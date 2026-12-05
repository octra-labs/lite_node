(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Graph = Octra_core.Rule_graph

let fail name = failwith name

let require condition name =
  if not condition then fail name

let activation graph =
  match Graph.circle_activation graph with
  | Some value -> value
  | None -> fail "devnet activation missing"

let validator_quorum_activation graph =
  match Graph.validator_quorum_activation graph with
  | Some value -> value
  | None -> fail "devnet validator quorum activation missing"

let epoch_time_activation graph =
  match Graph.epoch_time_activation graph with
  | Some value -> value
  | None -> fail "devnet epoch time activation missing"

let owner_migration_activation graph =
  match Graph.owner_migration_activation graph with
  | Some value -> value
  | None -> fail "devnet owner migration activation missing"

let wasm_compute_activation graph =
  match Graph.wasm_compute_activation graph with
  | Some value -> value
  | None -> fail "devnet wasm compute activation missing"

let private_payload_activation graph =
  match Graph.private_payload_activation graph with
  | Some value -> value
  | None -> fail "devnet private payload activation missing"

let set_fold_activation graph =
  match Graph.set_fold_activation graph with
  | Some value -> value
  | None -> fail "devnet set fold activation missing"

let set_live_activation graph =
  match Graph.set_live_activation graph with
  | Some value -> value
  | None -> fail "devnet set live activation missing"

let object_cost_activation graph =
  match Graph.object_cost_activation graph with
  | Some value -> value
  | None -> fail "devnet object cost activation missing"

let account_pack_activation graph =
  match Graph.account_pack_activation graph with
  | Some value -> value
  | None -> fail "devnet account pack activation missing"

let standard_activation graph =
  match Graph.standard_activation graph with
  | Some value -> value
  | None -> fail "devnet standard activation missing"

let graph root_at =
  Graph.create ~chain_id:"octra-devnet-9871-cluster" ~root_at

let test_start_checks () =
  let expected = ["circle"; "validator_quorum"; "epoch_time"; "owner_migration";
    "wasm_compute"; "private_payload"; "set_fold"; "validator_ready"; "ready_ref";
    "set_live"; "set_fold_cap"; "set_open"; "object_cost"; "account_pack"; "standard";
    "set_plan"; "math"; "exit"; "ready_exec"; "program_source"; "tx_envelope";
    "fhe_work"; "wasm_float"; "circle_batch"; "proof_exec"; "vm_bytes"; "scalar_work";
    "source_create"; "program_result"; "cipher_migration"; "settle"; "stake";
    "program_records"; "duty_marks"; "proof_key"; "tx_network"; "seatless"] in
  let checks = Graph.startup_checks (graph (fun _ -> Graph.Missing)) in
  require (List.map (fun (check : Graph.check) -> check.name) checks = expected)
    "startup rule inventory differs";
  let plans = List.filter_map (fun (check : Graph.check) -> check.activation) checks in
  let roots epoch = match List.find_opt (fun (plan : Graph.activation) ->
    plan.anchor_epoch = epoch) plans with
    | None -> Graph.Missing
    | Some plan -> Graph.Root plan.anchor_state_root in
  let get name root_at = Graph.startup_checks (graph root_at)
    |> List.find (fun (check : Graph.check) -> check.name = name) in
  List.iter (fun (check : Graph.check) -> match check.activation with
    | None -> ()
    | Some plan ->
      require (roots plan.anchor_epoch = Graph.Root plan.anchor_state_root)
        "startup plans disagree on root";
      let waiting = get check.name (fun _ -> fail "startup read before anchor") in
      List.iter (fun epoch ->
        require (Graph.check_start waiting ~epoch = Ok (Graph.Awaiting plan))
          "startup did not await anchor") [0; plan.anchor_epoch];
      List.iter (fun epoch ->
        require (Graph.check_start (get check.name roots) ~epoch = Ok (Graph.Checked Graph.Active))
          "startup rejected correct anchor";
        List.iter (fun (root, fault) ->
          let read at = if at = plan.anchor_epoch then root else roots at in
          require (Graph.check_start (get check.name read) ~epoch = Error fault)
            "startup accepted invalid anchor")
          [Graph.Missing, Graph.Anchor_missing plan.anchor_epoch;
           Graph.Unreadable "read", Graph.Anchor_unreadable {epoch = plan.anchor_epoch; reason = "read"};
           Graph.Root "wrong", Graph.Anchor_mismatch {epoch = plan.anchor_epoch;
             expected = plan.anchor_state_root; actual = "wrong"}])
        [plan.anchor_epoch + 1; plan.activation_epoch; plan.activation_epoch + 1]) checks;
  let chain_id = "octra-devnet-9871-cluster" in
  let from_floor epoch = match Graph.root_after_floor ~chain_id ~floor_epoch:max_int ~epoch with
    | Some root -> Graph.Root root | None -> Graph.Missing in
  List.iter (fun name ->
    require (Graph.check_start (get name from_floor) ~epoch:max_int = Ok (Graph.Checked Graph.Active))
      "startup snapshot policy changed") ["scalar_work"; "source_create"; "program_result"];
  List.iter (fun chain_id ->
    let rules = Graph.create ~chain_id ~root_at:(fun _ -> fail "other chain anchor read") in
    Graph.startup_checks rules |> List.iter (fun check ->
      require (check.Graph.activation = None) "other chain rule scheduled";
      require (Result.is_ok (Graph.check_start check ~epoch:0)) "other chain start refused"))
    ["octra-mainnet"; "octra-test"]

let () = test_start_checks ()

let test_seatless_plan () =
  let chain_id = "octra-devnet-9871-cluster" in
  match Graph.seatless_activation_for_chain chain_id with
  | None -> require (not (Array.mem "--seatless-plan" Sys.argv)) "seatless plan is absent"
  | Some plan ->
    require (Graph.scalar_work_activation_for_chain chain_id = Some plan)
      "weight and work schedules differ";
    let policy = Octra_consensus.C_quorum_policy.for_chain chain_id in
    List.iter (fun epoch ->
      require (not (Octra_consensus.C_quorum_policy.seatless policy (Int64.of_int epoch)))
        "seatless quorum enabled early") [1_841_999; 1_842_000; 1_842_001; 1_844_999];
    List.iter (fun epoch ->
      require (Octra_consensus.C_quorum_policy.seatless policy (Int64.of_int epoch))
        "seatless quorum did not activate") [1_845_000; 1_845_001];
    let make root = Graph.create ~chain_id ~root_at:(fun epoch ->
      require (epoch = plan.anchor_epoch) "seatless read another anchor";
      root) in
    require (Graph.seatless (make Graph.Missing) ~epoch:(plan.activation_epoch - 1) = Ok Graph.Prior)
      "seatless enabled early";
    require (Graph.seatless (make (Graph.Root plan.anchor_state_root))
      ~epoch:plan.activation_epoch = Ok Graph.Active) "seatless did not activate";
    List.iter (fun root ->
      require (Result.is_error (Graph.seatless (make root) ~epoch:plan.activation_epoch))
        "seatless accepted invalid anchor") [Graph.Missing; Graph.Unreadable "read"; Graph.Root "wrong"];
    require (List.mem plan.activation_epoch (Graph.profile_epochs ~chain_id))
      "seatless profile date missing";
    let id = String.concat ":" [string_of_int plan.anchor_epoch; plan.anchor_state_root;
      string_of_int plan.activation_epoch] in
    require (List.mem id (String.split_on_char '|' (Graph.consensus_id ~chain_id ~epoch:plan.activation_epoch)))
      "seatless profile anchor missing";
    require (not (List.mem id (String.split_on_char '|'
      (Graph.consensus_id ~chain_id ~epoch:(plan.activation_epoch - 1))))) "seatless profile changed early";
    require (Graph.root_after_floor ~chain_id ~floor_epoch:plan.anchor_epoch ~epoch:plan.anchor_epoch
      = Some plan.anchor_state_root) "seatless anchor missing after floor";
    List.iter (fun chain_id -> require (Graph.seatless_activation_for_chain chain_id = None)
      "seatless enabled another chain") ["octra-mainnet"; "other-chain"]

let () = test_seatless_plan ()

let test_live_chain () =
  require (Graph.live_chain ~chain_id:"octra-devnet-9871-cluster")
    "devnet plan rejected";
  List.iter (fun chain_id ->
    let graph = Graph.create ~chain_id ~root_at:(fun _ -> fail "batch anchor read") in
    require (Graph.batch_activation_for_chain chain_id = None)
      "circle batch date assigned";
    List.iter (fun epoch ->
      require (Graph.circle_batch graph ~epoch = Ok Graph.Prior)
        "circle batch active without approval") [0; 1_614_500; max_int])
    ["octra-mainnet"; "octra-test"];
  let root = "8e7f0e5a6e582070c040a07e7439caf532973fa09cddc79357a5ed964468065d" in
  let matching = graph (fun epoch ->
    require (epoch = 1_504_440) "batch anchor epoch changed";
    Graph.Root root) in
  List.iter (fun epoch ->
    require (Graph.circle_batch matching ~epoch = Ok Graph.Prior)
      "circle batch active before epoch") [0; 1_614_500; 1_648_974; 1_662_999];
  List.iter (fun epoch ->
    require (Graph.circle_batch matching ~epoch = Ok Graph.Active)
      "circle batch inactive after epoch") [1_663_000; 1_663_001; max_int];
  require (Result.is_error (Graph.circle_batch
    (graph (fun _ -> Graph.Root (String.make 64 '0'))) ~epoch:1_663_000))
    "circle batch ignored anchor";
  List.iter (fun chain_id ->
    require (not (Graph.live_chain ~chain_id)) "missing live plan accepted";
    let prior = Graph.create ~chain_id ~root_at:(fun _ -> fail "anchor read") in
    require (Graph.standard prior ~epoch:max_int = Ok Graph.Prior)
      "historical standard mode changed")
    [""; "octra-mainnet"; "octra-test"; "octra-test-4node"; "octra-devnet";
     "OCTRA-DEVNET-9871-CLUSTER"; "octra-devnet-9871-cluster ";
     "octra-devnet-9871-cluster\n"]

let test_work_rules () =
  let chain_id = "octra-devnet-9871-cluster" in
  let plan = Option.get (Graph.scalar_work_activation_for_chain chain_id) in
  require (plan.activation_epoch = 1_845_000) "work release epoch differs";
  require (Graph.seatless_activation_for_chain chain_id = Some plan) "quorum release epoch differs";
  require (plan.activation_epoch - plan.anchor_epoch >= 10_000)
    "work activation notice too short";
  let cases = [Graph.scalar_work_activation_for_chain, Graph.scalar_work_at, Graph.scalar_work;
    Graph.source_create_activation_for_chain, Graph.source_create_at, Graph.source_create;
    Graph.program_result_activation_for_chain, Graph.program_result_at, Graph.program_result] in
  List.iter (fun (schedule, at, read) ->
    require (schedule chain_id = Some plan) "work schedule differs from confirmed head";
    let before = Graph.create ~chain_id ~root_at:(fun _ -> fail "early work anchor read") in
    List.iter (fun epoch ->
      require (at ~chain_id ~epoch = Graph.Prior) "work profile enabled early";
      require (read before ~epoch = Ok Graph.Prior) "work enabled early")
      [0; 1_769_492; plan.anchor_epoch; 1_841_999; 1_842_000; 1_842_001;
        plan.activation_epoch - 1];
    List.iter (fun epoch ->
      require (at ~chain_id ~epoch = Graph.Active) "work profile disabled";
      List.iter (fun (root, expected) ->
        let rules = Graph.create ~chain_id ~root_at:(fun height ->
          require (height = plan.anchor_epoch) "work read wrong anchor";
          root) in
        require (read rules ~epoch = expected) "work anchor result differs")
        [Graph.Root plan.anchor_state_root, Ok Graph.Active;
         Graph.Missing, Error (Graph.Anchor_missing plan.anchor_epoch);
         Graph.Unreadable "read", Error (Graph.Anchor_unreadable {epoch = plan.anchor_epoch; reason = "read"});
         Graph.Root "wrong", Error (Graph.Anchor_mismatch {epoch = plan.anchor_epoch;
           expected = plan.anchor_state_root; actual = "wrong"})])
      [plan.activation_epoch; plan.activation_epoch + 1; max_int];
    List.iter (fun chain_id ->
      require (schedule chain_id = None) "work enabled for other chain";
      let rules = Graph.create ~chain_id ~root_at:(fun _ -> fail "other work anchor read") in
      require (at ~chain_id ~epoch:max_int = Graph.Prior) "other work profile changed";
      require (read rules ~epoch:max_int = Ok Graph.Prior) "other work execution changed")
      ["octra-mainnet"; "octra-test"; ""; "octra-devnet-9871-cluster "]) cases

let test_set_plan () =
  test_work_rules ();
  let chain_id = "octra-devnet-9871-cluster" in
  let root = "8e7f0e5a6e582070c040a07e7439caf532973fa09cddc79357a5ed964468065d" in
  let seed = graph (fun _ -> fail "set plan read before activation") in
  let plan = Option.get (Graph.set_plan_activation seed) in
  require
    (plan.anchor_epoch = 1_504_440
     && plan.anchor_state_root = root
     && plan.activation_epoch = 1_510_000)
    "set plan activation changed";
  let prior_epochs = [1_500_000; 1_510_000; 1_572_000; 1_614_500; 1_663_000; 1_688_734;
    (Option.get (Graph.stake_activation_for_chain chain_id)).activation_epoch] in
  let epochs = Graph.profile_epochs ~chain_id in
  let seatless = Option.to_list (Graph.seatless_activation_for_chain chain_id)
    |> List.map (fun (plan : Graph.activation) -> plan.activation_epoch) in
  if Option.is_some (Graph.scalar_work_activation_for_chain chain_id) then begin
    let scalar_epoch = (Option.get (Graph.scalar_work_activation_for_chain chain_id)).activation_epoch in
    require (List.filter (fun epoch -> epoch < scalar_epoch) epochs = prior_epochs)
      "historical profile epochs changed";
    require (epochs = List.sort_uniq Int.compare (prior_epochs @ [scalar_epoch] @ seatless))
      "profile epochs changed"
  end else begin
    require (Graph.scalar_work_activation_for_chain chain_id = None) "scalar schedule enabled";
    require (epochs = List.sort_uniq Int.compare (prior_epochs @ seatless)) "inactive profile epochs changed"
  end;
  List.iter (fun epoch ->
    require (Graph.set_plan seed ~epoch = Ok Graph.Prior)
      "set plan active before activation";
    require (Graph.set_plan_at ~chain_id ~epoch = Graph.Prior)
      "set plan profile active before activation")
    [0; 1_500_000; 1_507_999; 1_508_000; 1_508_001; 1_509_999];
  let matching = graph (fun epoch ->
    require (epoch = 1_504_440) "set plan read wrong anchor";
    Graph.Root root) in
  List.iter (fun epoch ->
    require (Graph.set_plan matching ~epoch = Ok Graph.Active)
      "set plan inactive after activation";
    require (Graph.set_plan_at ~chain_id ~epoch = Graph.Active)
      "set plan profile inactive after activation";
    require
      (Graph.set_plan (graph (fun _ -> Graph.Missing)) ~epoch
       = Error (Graph.Anchor_missing 1_504_440))
      "set plan accepted missing anchor";
    require
      (match Graph.set_plan (graph (fun _ -> Graph.Root "other")) ~epoch with
       | Error (Graph.Anchor_mismatch fault) ->
         fault.epoch = 1_504_440 && fault.expected = root && fault.actual = "other"
       | _ -> false)
      "set plan accepted different anchor";
    require
      (match Graph.set_plan (graph (fun _ -> Graph.Unreadable "read")) ~epoch with
       | Error (Graph.Anchor_unreadable fault) ->
         fault.epoch = 1_504_440 && fault.reason = "read"
       | _ -> false)
      "set plan accepted unreadable anchor")
    [1_510_000; 1_510_001; max_int];
  List.iter (fun (floor_epoch, expected) ->
    require
      (Graph.root_after_floor ~chain_id ~floor_epoch ~epoch:1_504_440 = expected)
      "set plan floor root differs")
    [1_504_439, None; 1_504_440, Some root; 1_510_001, Some root];
  let pruned = graph (fun epoch ->
    match Graph.root_after_floor ~chain_id ~floor_epoch:1_510_001 ~epoch with
    | Some root -> Graph.Root root
    | None -> Graph.Missing) in
  require (Graph.set_plan pruned ~epoch:1_510_001 = Ok Graph.Active)
    "set plan rejected verified floor";
  let prior = Graph.consensus_id ~chain_id ~epoch:1_500_000 in
  require (Graph.consensus_id ~chain_id ~epoch:1_509_999 = prior)
    "set plan changed prior graph";
  let entry = "|1504440:" ^ root ^ ":1510000" in
  let active = prior ^ entry ^ entry in
  List.iter (fun epoch ->
    require (Graph.consensus_id ~chain_id ~epoch = active)
      "set plan graph differs")
    [1_510_000; 1_510_001; 1_541_999; 1_542_000; 1_542_001;
     1_566_999; 1_567_000; 1_571_999];
  let chain_id = "other" in
  let other = Graph.create ~chain_id ~root_at:(fun _ -> fail "other anchor read") in
  require (Graph.set_plan_activation other = None) "other set plan present";
  require (Graph.profile_epochs ~chain_id = []) "other profile epochs present";
  require
    (Graph.root_after_floor ~chain_id ~floor_epoch:max_int ~epoch:1_504_440 = None)
    "other floor accepted devnet anchor";
  List.iter (fun epoch ->
    require (Graph.set_plan other ~epoch = Ok Graph.Prior)
      "other set plan active";
    require (Graph.set_plan_at ~chain_id ~epoch = Graph.Prior)
      "other set plan profile active") [0; 1_510_000; 1_510_001; max_int]

let test_math () =
  let chain_id = "octra-devnet-9871-cluster" in
  let missing = graph (fun _ -> Graph.Missing) in
  let plan = Option.get (Graph.math_activation missing) in
  require (plan.activation_epoch = 1_510_000) "math activation differs";
  let matching = graph (fun epoch ->
    require (epoch = plan.anchor_epoch) "math anchor epoch differs";
    Graph.Root plan.anchor_state_root) in
  List.iter (fun epoch ->
    let expected = if epoch < plan.activation_epoch then Graph.Prior else Graph.Active in
    require (Graph.math_at ~chain_id ~epoch = expected) "math profile differs";
    require (Graph.math matching ~epoch = Ok expected) "math rule differs";
    if expected = Graph.Active then begin
      require (Graph.math missing ~epoch = Error (Graph.Anchor_missing plan.anchor_epoch))
        "math missing anchor accepted";
      List.iter (fun root ->
        require (Result.is_error (Graph.math (graph (fun _ -> root)) ~epoch))
          "math invalid anchor accepted")
        [Graph.Root "other"; Graph.Unreadable "read"]
    end else
      require (Graph.math missing ~epoch = Ok Graph.Prior) "math read before activation")
    [0; 1_500_000; 1_507_999; 1_508_000; 1_508_001;
     1_509_999; 1_510_000; 1_510_001; max_int];
  let other = Graph.create ~chain_id:"other" ~root_at:(fun _ -> fail "other math read") in
  require (Graph.math other ~epoch:max_int = Ok Graph.Prior) "other math enabled"

let test_exit () =
  let chain_id = "octra-devnet-9871-cluster" in
  let missing = graph (fun _ -> Graph.Missing) in
  let plan = Option.get (Graph.exit_activation missing) in
  let epoch = plan.activation_epoch in
  require (epoch = 1_572_000) "exit activation differs";
  List.iter (fun epoch ->
    require (Graph.exit missing ~epoch = Ok Graph.Prior) "old exit switch active";
    require (Graph.ready_exec missing ~epoch = Ok Graph.Prior) "old ready switch active";
    require (Graph.exit_at ~chain_id ~epoch = Graph.Prior) "old exit profile active";
    require (Graph.ready_exec_at ~chain_id ~epoch = Graph.Prior) "old ready profile active")
    [1_541_999; 1_542_000; 1_542_001; 1_567_000; epoch - 1];
  let good = graph (fun key ->
    require (key = plan.anchor_epoch) "exit anchor epoch differs";
    Graph.Root plan.anchor_state_root) in
  require (Graph.exit missing ~epoch:(epoch - 1) = Ok Graph.Prior) "exit active too soon";
  List.iter (fun epoch ->
    require (Graph.exit good ~epoch = Ok Graph.Active) "exit inactive";
    require (Graph.exit_at ~chain_id ~epoch = Graph.Active) "exit profile inactive";
    List.iter (fun root ->
      require (Result.is_error (Graph.exit (graph (fun _ -> root)) ~epoch))
        "exit accepted invalid anchor")
      [Graph.Missing; Graph.Root "wrong"; Graph.Unreadable "read"])
    [epoch; epoch + 1; max_int];
  let pruned = graph (fun epoch ->
    match Graph.root_after_floor ~chain_id ~floor_epoch:plan.activation_epoch ~epoch with
    | None -> Graph.Missing
    | Some root -> Graph.Root root) in
  require (Graph.exit pruned ~epoch = Graph.exit good ~epoch) "exit snapshot differs";
  List.iter (fun chain_id ->
    let other = Graph.create ~chain_id ~root_at:(fun _ -> fail "other exit anchor read") in
    require (Graph.exit other ~epoch:max_int = Ok Graph.Prior) "other exit active")
    ["octra-mainnet"; "other"]

let test_program_rule () =
  let chain_id = "octra-devnet-9871-cluster" in
  let plan = Option.get (Graph.program_source_activation_for_chain chain_id) in
  let epoch = plan.activation_epoch in
  require (epoch = 1_572_000) "program activation differs";
  let unread = graph (fun _ -> fail "program anchor read before activation") in
  List.iter (fun epoch ->
    require (Graph.program_source unread ~epoch = Ok Graph.Prior)
      "program source selected before activation";
    require (Graph.program_source_at ~chain_id ~epoch = Graph.Prior)
      "program RPC selected before activation") [0; 1_567_000; epoch - 2; epoch - 1];
  let good = graph (fun at ->
    require (at = plan.anchor_epoch) "program anchor height differs";
    Graph.Root plan.anchor_state_root) in
  let snapshot = graph (fun epoch ->
    match Graph.root_after_floor ~chain_id ~floor_epoch:plan.anchor_epoch ~epoch with
    | None -> Graph.Missing
    | Some root -> Graph.Root root) in
  List.iter (fun epoch ->
    require (Graph.program_source good ~epoch = Ok Graph.Active)
      "program source inactive";
    require (Graph.program_source_at ~chain_id ~epoch = Graph.Active)
      "program RPC inactive";
    require (Graph.program_source snapshot ~epoch = Graph.program_source good ~epoch)
      "program snapshot mode differs";
    List.iter (fun (root, expected) ->
      require (Graph.program_source (graph (fun _ -> root)) ~epoch = Error expected)
        "program anchor refusal differs")
      [Graph.Missing, Graph.Anchor_missing plan.anchor_epoch;
       Graph.Unreadable "read", Graph.Anchor_unreadable {
         epoch = plan.anchor_epoch; reason = "read" };
       Graph.Root "wrong", Graph.Anchor_mismatch {
         epoch = plan.anchor_epoch; expected = plan.anchor_state_root; actual = "wrong" }])
    [epoch; epoch + 1; max_int];
  List.iter (fun chain_id ->
    let other = Graph.create ~chain_id ~root_at:(fun _ -> fail "other program read") in
    require (Graph.program_source other ~epoch:max_int = Ok Graph.Prior)
      "other chain program mode changed";
    require (Graph.program_source_at ~chain_id ~epoch:max_int = Graph.Prior)
      "other chain RPC mode changed") ["octra-mainnet"; "other"]

let test_proof_rule () =
  let chain_id = "octra-devnet-9871-cluster" in
  let plan = Option.get (Graph.proof_activation_for_chain chain_id) in
  require (plan.activation_epoch = 1_663_000) "proof epoch differs";
  let unread = graph (fun _ -> fail "proof read before activation") in
  List.iter (fun epoch ->
    require (Graph.proof_exec unread ~epoch = Ok Graph.Prior)
      "proof active before activation";
    require (Graph.proof_exec_at ~chain_id ~epoch = Graph.Prior)
      "proof profile active before activation")
    [0; 1_614_500; 1_639_999; 1_640_000; 1_640_001;
     1_644_999; 1_645_000; 1_645_001; 1_649_998; 1_649_999;
     1_650_000; 1_650_001; 1_654_999; 1_655_000; 1_655_001;
     1_660_999; 1_661_000; 1_661_001; 1_662_998; 1_662_999];
  let good = graph (fun epoch ->
    require (epoch = plan.anchor_epoch) "wrong proof anchor";
    Graph.Root plan.anchor_state_root) in
  List.iter (fun epoch ->
    require (Graph.proof_exec good ~epoch = Ok Graph.Active)
      "proof inactive after activation";
    require (Graph.proof_exec_at ~chain_id ~epoch = Graph.Active)
      "proof profile inactive after activation";
    List.iter (fun (root, expected) ->
      require (Graph.proof_exec (graph (fun _ -> root)) ~epoch = Error expected)
        "proof anchor accepted")
      [Graph.Missing, Graph.Anchor_missing plan.anchor_epoch;
       Graph.Unreadable "read", Graph.Anchor_unreadable {
         epoch = plan.anchor_epoch; reason = "read" };
       Graph.Root "wrong", Graph.Anchor_mismatch {
         epoch = plan.anchor_epoch; expected = plan.anchor_state_root; actual = "wrong" }])
    [1_663_000; 1_663_001; max_int];
  List.iter (fun chain_id ->
    let other = Graph.create ~chain_id ~root_at:(fun _ -> fail "other proof read") in
    require (Graph.proof_activation_for_chain chain_id = None) "other proof date";
    require (Graph.proof_exec other ~epoch:max_int = Ok Graph.Prior)
      "other proof enabled")
    ["octra-mainnet"; "octra-test"; ""; "octra-devnet-9871-cluster "]

let test_pending_rules () =
  let chain_id = "octra-devnet-9871-cluster" in
  let plan = Option.get (Graph.vm_bytes_activation_for_chain chain_id) in
  require (plan.activation_epoch = 1_688_734) "byte activation date";
  require (Graph.cipher_activation_for_chain chain_id = Some plan) "cipher activation date";
  let good = Graph.create ~chain_id ~root_at:(fun epoch ->
    require (epoch = plan.anchor_epoch) "pending anchor epoch";
    Graph.Root plan.anchor_state_root) in
  List.iter (fun epoch ->
    let prior = Graph.create ~chain_id ~root_at:(fun _ -> fail "early anchor read") in
    require (Graph.vm_bytes prior ~epoch = Ok Graph.Prior) "early byte mode";
    require (Graph.cipher_migration prior ~epoch = Ok Graph.Prior) "early cipher mode")
    [0; 1_663_000; 1_672_000; 1_682_000; plan.activation_epoch - 1];
  List.iter (fun epoch ->
    require (Graph.vm_bytes good ~epoch = Ok Graph.Active) "byte mode not active";
    require (Graph.cipher_migration good ~epoch = Ok Graph.Active) "cipher mode not active";
    require (Graph.vm_bytes_at ~chain_id ~epoch = Graph.Active) "byte profile not active";
    require (Graph.cipher_migration_at ~chain_id ~epoch = Graph.Active)
      "cipher profile not active";
    List.iter (fun (root, error) ->
      let rules = Graph.create ~chain_id ~root_at:(fun _ -> root) in
      require (Graph.vm_bytes rules ~epoch = Error error) "byte anchor accepted";
      require (Graph.cipher_migration rules ~epoch = Error error) "cipher anchor accepted")
      [Graph.Missing, Graph.Anchor_missing plan.anchor_epoch;
       Graph.Root "wrong", Graph.Anchor_mismatch {epoch = plan.anchor_epoch;
         expected = plan.anchor_state_root; actual = "wrong"};
       Graph.Unreadable "read", Graph.Anchor_unreadable {epoch = plan.anchor_epoch;
         reason = "read"}])
    [plan.activation_epoch; plan.activation_epoch + 1; max_int];
  List.iter (fun chain_id ->
    let rules = Graph.create ~chain_id ~root_at:(fun _ -> fail "unplanned anchor read") in
    require (Graph.vm_bytes_activation_for_chain chain_id = None) "byte date assigned";
    require (Graph.cipher_activation_for_chain chain_id = None) "cipher date assigned";
    List.iter (fun epoch ->
      require (Graph.vm_bytes rules ~epoch = Ok Graph.Prior) "unplanned byte mode";
      require (Graph.vm_bytes_at ~chain_id ~epoch = Graph.Prior) "unplanned byte profile";
      require (Graph.cipher_migration rules ~epoch = Ok Graph.Prior) "unplanned cipher mode";
      require (Graph.cipher_migration_at ~chain_id ~epoch = Graph.Prior)
        "unplanned cipher profile")
      [0; 1_663_000; 1_672_000; 1_681_999; 1_682_000; 1_682_001; max_int])
    ["octra-mainnet"; "octra-test"; "";
     "octra-devnet-9871-cluster "];
  let plan = Graph.{anchor_epoch = 17; anchor_state_root = String.make 64 'a';
    activation_epoch = 23} in
  let resolve root epoch = Graph.activation_mode ~root_at:(fun observed ->
    require (observed = plan.anchor_epoch) "plan anchor epoch";
    root) (Some plan) ~epoch in
  require (resolve Graph.Missing 22 = Ok Graph.Prior) "plan active before date";
  List.iter (fun epoch ->
    require (resolve (Graph.Root plan.anchor_state_root) epoch = Ok Graph.Active)
      "plan mode missing";
    require (resolve Graph.Missing epoch = Error (Graph.Anchor_missing 17))
      "plan accepted missing root";
    require (resolve (Graph.Root "wrong") epoch = Error (Graph.Anchor_mismatch {
      epoch = 17; expected = plan.anchor_state_root; actual = "wrong"}))
      "plan accepted wrong root";
    require (resolve (Graph.Unreadable "read") epoch = Error (Graph.Anchor_unreadable {
      epoch = 17; reason = "read"})) "plan accepted unreadable root") [23; 24; max_int]

let () =
  let plan = Graph.{anchor_epoch = 17; anchor_state_root = String.make 64 'a'; activation_epoch = 23} in
  let names = ["program_source"; "program_records"; "scalar_work"; "proof_exec"; "fhe_work"; "vm_bytes"; "standard"] in
  let order source plans = match plans with
    | [program; records; scalar; proof; fhe; bytes; points] ->
      Graph.source_order ~source ~program ~records ~scalar ~proof ~fhe ~bytes ~points
    | _ -> fail "source dependency count" in
  require (order None (List.map (fun _ -> None) names) = Ok ()) "disabled creation needs schedule";
  require (order (Some plan) (List.map (fun _ -> Some plan) names) = Ok ()) "equal dependency epoch refused";
  List.iteri (fun index name ->
    List.iter (fun (value, prefix) ->
      let plans = List.mapi (fun at _ -> if at = index then value else Some plan) names in
      require (order (Some plan) plans = Error (prefix ^ name)) "source dependency order accepted")
      [None, "source_create requires "; Some {plan with activation_epoch = 24}, "source_create precedes "])
    names;
  test_pending_rules ();
  test_proof_rule ();
  test_exit ();
  test_program_rule ();
  test_live_chain ();
  test_math ();
  test_set_plan ();
  let seed = graph (fun _ -> Graph.Unreadable "unused") in
  let plan = activation seed in
  let matching =
    graph (fun epoch ->
      if epoch = plan.anchor_epoch then Graph.Root plan.anchor_state_root
      else Graph.Missing)
  in
  require
    (Graph.circle matching ~epoch:(plan.activation_epoch - 1) = Ok Graph.Prior)
    "new rule differs from prior rule before activation";
  require
    (Graph.circle matching ~epoch:plan.activation_epoch = Ok Graph.Active)
    "new rule inactive at activation";
  require
    (Graph.circle matching ~epoch:(plan.activation_epoch + 1) = Ok Graph.Active)
    "new rule inactive after activation";
  require
    (Graph.root_after_floor
       ~chain_id:"octra-devnet-9871-cluster"
       ~floor_epoch:plan.activation_epoch
       ~epoch:plan.anchor_epoch
     = Some plan.anchor_state_root)
    "verified floor did not recover exact activation root";
  require
    (Graph.root_after_floor
       ~chain_id:"octra-devnet-9871-cluster"
       ~floor_epoch:(plan.activation_epoch - 1)
       ~epoch:plan.anchor_epoch
     = None)
    "pre-activation floor recovered activation root";
  require
    (Graph.root_after_floor
       ~chain_id:"octra-devnet-9871-cluster"
       ~floor_epoch:plan.activation_epoch
       ~epoch:(plan.anchor_epoch + 1)
     = None)
    "floor recovered an unanchored epoch root";
  let missing = graph (fun _ -> Graph.Missing) in
  require
    (match Graph.circle missing ~epoch:plan.activation_epoch with
     | Error (Graph.Anchor_missing epoch) -> epoch = plan.anchor_epoch
     | _ -> false)
    "missing activation anchor accepted";
  let mismatched = graph (fun _ -> Graph.Root (String.make 64 '0')) in
  require
    (match Graph.circle mismatched ~epoch:plan.activation_epoch with
     | Error (Graph.Anchor_mismatch value) ->
       value.epoch = plan.anchor_epoch
       && String.equal value.expected plan.anchor_state_root
     | _ -> false)
    "mismatched activation anchor accepted";
  let unrelated =
    Graph.create
      ~chain_id:"unrelated-chain"
      ~root_at:(fun _ -> Graph.Unreadable "unused")
  in
  require
    (Graph.circle unrelated ~epoch:max_int = Ok Graph.Prior)
    "unrelated network activated devnet rule";
  let quorum_plan = validator_quorum_activation seed in
  let quorum_graph =
    graph (fun epoch ->
      if epoch = quorum_plan.anchor_epoch then
        Graph.Root quorum_plan.anchor_state_root
      else
        Graph.Missing)
  in
  require
    (Graph.validator_quorum
       quorum_graph
       ~epoch:(quorum_plan.activation_epoch - 1)
     = Ok Graph.Prior)
    "validator quorum rule differs before activation";
  require
    (Graph.validator_quorum
       quorum_graph
       ~epoch:quorum_plan.activation_epoch
     = Ok Graph.Active)
    "validator quorum rule inactive at activation";
  require
    (Graph.validator_quorum
       quorum_graph
       ~epoch:(quorum_plan.activation_epoch + 1)
     = Ok Graph.Active)
    "validator quorum rule inactive after activation";
  require
    (Graph.root_after_floor
       ~chain_id:"octra-devnet-9871-cluster"
       ~floor_epoch:quorum_plan.anchor_epoch
       ~epoch:quorum_plan.anchor_epoch
     = Some quorum_plan.anchor_state_root)
    "verified floor did not recover validator quorum anchor";
  require
    (Graph.validator_quorum unrelated ~epoch:0 = Ok Graph.Active)
    "new network did not activate protected quorum at genesis";
  require
    (Graph.validator_quorum unrelated ~epoch:max_int = Ok Graph.Active)
    "new network lost protected quorum after genesis";
  let time_plan = epoch_time_activation seed in
  let time_graph =
    graph (fun epoch ->
      if epoch = time_plan.anchor_epoch then
        Graph.Root time_plan.anchor_state_root
      else
        Graph.Missing)
  in
  require
    (Graph.epoch_time
       time_graph
       ~epoch:(time_plan.activation_epoch - 1)
     = Ok Graph.Prior)
    "epoch time rule differs before activation";
  require
    (Graph.epoch_time
       time_graph
       ~epoch:time_plan.activation_epoch
     = Ok Graph.Active)
    "epoch time rule inactive at activation";
  require
    (Graph.epoch_time
       time_graph
       ~epoch:(time_plan.activation_epoch + 1)
     = Ok Graph.Active)
    "epoch time rule inactive after activation";
  require
    (Graph.root_after_floor
       ~chain_id:"octra-devnet-9871-cluster"
       ~floor_epoch:time_plan.anchor_epoch
       ~epoch:time_plan.anchor_epoch
     = Some time_plan.anchor_state_root)
    "verified floor did not recover epoch time anchor";
  require
    (Graph.epoch_time unrelated ~epoch:0 = Ok Graph.Active)
    "new network did not activate uniform epoch time at genesis";
  require
    (Graph.epoch_time unrelated ~epoch:max_int = Ok Graph.Active)
    "new network lost uniform epoch time after genesis";
  let owner_plan = owner_migration_activation seed in
  let owner_graph =
    graph (fun epoch ->
      if epoch = owner_plan.anchor_epoch then
        Graph.Root owner_plan.anchor_state_root
      else
        Graph.Missing)
  in
  require
    (Graph.owner_migration
       owner_graph
       ~epoch:(owner_plan.activation_epoch - 1)
     = Ok Graph.Prior)
    "owner migration rule differs before activation";
  require
    (Graph.owner_migration
       owner_graph
       ~epoch:owner_plan.activation_epoch
     = Ok Graph.Active)
    "owner migration rule inactive at activation";
  require
    (Graph.owner_migration
       owner_graph
       ~epoch:(owner_plan.activation_epoch + 1)
     = Ok Graph.Active)
    "owner migration rule inactive after activation";
  let owner_missing = graph (fun _ -> Graph.Missing) in
  require
    (match
       Graph.owner_migration
         owner_missing
         ~epoch:owner_plan.activation_epoch
     with
     | Error (Graph.Anchor_missing epoch) -> epoch = owner_plan.anchor_epoch
     | _ -> false)
    "missing owner migration anchor accepted";
  let owner_mismatched = graph (fun _ -> Graph.Root (String.make 64 '0')) in
  require
    (match
       Graph.owner_migration
         owner_mismatched
         ~epoch:owner_plan.activation_epoch
     with
     | Error (Graph.Anchor_mismatch value) ->
       value.epoch = owner_plan.anchor_epoch
       && String.equal value.expected owner_plan.anchor_state_root
     | _ -> false)
    "mismatched owner migration anchor accepted";
  require
    (Graph.root_after_floor
       ~chain_id:"octra-devnet-9871-cluster"
       ~floor_epoch:owner_plan.anchor_epoch
       ~epoch:owner_plan.anchor_epoch
     = Some owner_plan.anchor_state_root)
    "verified floor did not recover owner migration anchor";
  require
    (Graph.owner_migration unrelated ~epoch:max_int = Ok Graph.Prior)
    "unrelated network activated devnet owner migration";
  let compute_plan = wasm_compute_activation seed in
  let compute_graph =
    graph (fun epoch ->
      if epoch = compute_plan.anchor_epoch then
        Graph.Root compute_plan.anchor_state_root
      else
        Graph.Missing)
  in
  require
    (Graph.wasm_compute
       compute_graph
       ~epoch:(compute_plan.activation_epoch - 1)
     = Ok Graph.Prior)
    "wasm compute rule differs before activation";
  require
    (Graph.wasm_compute
       compute_graph
       ~epoch:compute_plan.activation_epoch
     = Ok Graph.Active)
    "wasm compute rule inactive at activation";
  require
    (Graph.wasm_compute
       compute_graph
       ~epoch:(compute_plan.activation_epoch + 1)
     = Ok Graph.Active)
    "wasm compute rule inactive after activation";
  let compute_missing = graph (fun _ -> Graph.Missing) in
  require
    (match
       Graph.wasm_compute
         compute_missing
         ~epoch:compute_plan.activation_epoch
     with
     | Error (Graph.Anchor_missing epoch) -> epoch = compute_plan.anchor_epoch
     | _ -> false)
    "missing wasm compute anchor accepted";
  let compute_mismatched =
    graph (fun _ -> Graph.Root (String.make 64 '0'))
  in
  require
    (match
       Graph.wasm_compute
         compute_mismatched
         ~epoch:compute_plan.activation_epoch
     with
     | Error (Graph.Anchor_mismatch value) ->
       value.epoch = compute_plan.anchor_epoch
       && String.equal value.expected compute_plan.anchor_state_root
     | _ -> false)
    "mismatched wasm compute anchor accepted";
  require
    (Graph.root_after_floor
       ~chain_id:"octra-devnet-9871-cluster"
       ~floor_epoch:compute_plan.anchor_epoch
       ~epoch:compute_plan.anchor_epoch
     = Some compute_plan.anchor_state_root)
    "verified floor did not recover wasm compute anchor";
  require
    (Graph.wasm_compute unrelated ~epoch:0 = Ok Graph.Active)
    "new network did not activate wasm compute at genesis";
  require
    (Graph.wasm_compute unrelated ~epoch:max_int = Ok Graph.Active)
    "new network lost wasm compute after genesis";
  let payload_plan = private_payload_activation seed in
  let payload_graph =
    graph (fun epoch ->
      if epoch = payload_plan.anchor_epoch then
        Graph.Root payload_plan.anchor_state_root
      else
        Graph.Missing)
  in
  require
    (Graph.private_payload
       payload_graph
       ~epoch:(payload_plan.activation_epoch - 1)
     = Ok Graph.Prior)
    "private payload rule differs before activation";
  require
    (Graph.private_payload
       payload_graph
       ~epoch:payload_plan.activation_epoch
     = Ok Graph.Active)
    "private payload rule inactive at activation";
  require
    (Graph.private_payload
       payload_graph
       ~epoch:(payload_plan.activation_epoch + 1)
     = Ok Graph.Active)
    "private payload rule inactive after activation";
  let payload_missing = graph (fun _ -> Graph.Missing) in
  require
    (match
       Graph.private_payload
         payload_missing
         ~epoch:payload_plan.activation_epoch
     with
     | Error (Graph.Anchor_missing epoch) -> epoch = payload_plan.anchor_epoch
     | _ -> false)
    "missing private payload anchor accepted";
  require
    (Graph.private_payload unrelated ~epoch:0 = Ok Graph.Active)
    "new network did not require strict private payloads at genesis";
  let fold_plan = set_fold_activation seed in
  require (fold_plan.activation_epoch = 1_334_000)
    "set fold activation epoch changed";
  let live_plan = set_live_activation seed in
  require (live_plan.activation_epoch = 1_450_000)
    "set live activation epoch changed";
  let validator_policy =
    Octra_core.Validator_policy.Bonded {
      activation_epoch = 100;
      parameters = Octra_core.Validator_policy.parameters;
      snapshot_interval = 64L;
      evidence_epochs = Octra_core.Validator_policy.evidence_epochs;
      exit_wait = Octra_core.Validator_policy.exit_wait;
      exit_window = Octra_core.Validator_policy.exit_window;
    }
  in
  require
    (Octra_core.Validator_policy.snapshot_at
       validator_policy
       ~source_epoch:91L
       ~cadence:4L
       ~delay:8L
     = None)
    "validator snapshot started before evidence boundary";
  require
    (Octra_core.Validator_policy.snapshot_at
       validator_policy
       ~source_epoch:92L
       ~cadence:4L
       ~delay:8L
     = Some 100L)
    "validator snapshot missed activation boundary";
  require
    (Octra_core.Validator_policy.snapshot_at
       validator_policy
       ~source_epoch:94L
       ~cadence:4L
       ~delay:8L
     = None)
    "validator snapshot ignored cadence";
  require
    (Octra_core.Validator_policy.snapshot_at
       validator_policy
       ~source_epoch:96L
       ~cadence:4L
       ~delay:8L
     = Some 104L)
    "validator snapshot delay changed";
  let object_cost_plan = object_cost_activation seed in
  let standard_plan = standard_activation seed in
  let object_cost_graph =
    graph (fun epoch ->
      if epoch = object_cost_plan.anchor_epoch then
        Graph.Root object_cost_plan.anchor_state_root
      else
        Graph.Missing)
  in
  require
    (Graph.object_cost
       object_cost_graph
       ~epoch:(object_cost_plan.activation_epoch - 1)
     = Ok Graph.Prior)
    "object cost rule differs before activation";
  require
    (Graph.object_cost
       object_cost_graph
       ~epoch:object_cost_plan.activation_epoch
     = Ok Graph.Active)
    "object cost inactive at activation";
  require
    (Graph.object_cost
       object_cost_graph
       ~epoch:(standard_plan.activation_epoch - 1)
     = Ok Graph.Active)
    "object cost inactive before standard activation";
  require
    (Graph.object_cost unrelated ~epoch:max_int = Ok Graph.Prior)
    "unrelated network activated devnet object cost";
  let pack_plan = account_pack_activation seed in
  require (pack_plan.activation_epoch = 1_480_000)
    "account pack activation epoch changed";
  let pack_graph =
    graph (fun epoch ->
      if epoch = pack_plan.anchor_epoch then
        Graph.Root pack_plan.anchor_state_root
      else
        Graph.Missing)
  in
  require
    (Graph.account_pack
       pack_graph
       ~epoch:(pack_plan.activation_epoch - 1)
     = Ok Graph.Prior)
    "account pack changed before activation";
  require
    (Graph.account_pack
       pack_graph
       ~epoch:pack_plan.activation_epoch
     = Ok Graph.Active)
    "account pack inactive at activation";
  require
    (match Graph.account_pack missing ~epoch:pack_plan.activation_epoch with
     | Error (Graph.Anchor_missing epoch) -> epoch = pack_plan.anchor_epoch
     | _ -> false)
    "account pack accepted without anchor";
  require
    (Graph.account_pack unrelated ~epoch:max_int = Ok Graph.Prior)
    "unrelated network activated devnet account pack";
  require (standard_plan.activation_epoch = 1_500_000)
    "standard activation epoch changed";
  let standard_graph =
    graph (fun epoch ->
      if epoch = standard_plan.anchor_epoch then
        Graph.Root standard_plan.anchor_state_root
      else if epoch = object_cost_plan.anchor_epoch then
        Graph.Root object_cost_plan.anchor_state_root
      else
        Graph.Missing)
  in
  require
    (Graph.standard
       standard_graph
       ~epoch:(standard_plan.activation_epoch - 1)
     = Ok Graph.Prior)
    "standard changed before activation";
  require
    (Graph.standard
       standard_graph
       ~epoch:standard_plan.activation_epoch
     = Ok Graph.Active)
    "standard inactive at activation";
  require
    (Graph.object_cost
       standard_graph
       ~epoch:standard_plan.activation_epoch
     = Ok Graph.Active)
    "object cost inactive with standard";
  require
    (match Graph.standard missing ~epoch:standard_plan.activation_epoch with
     | Error (Graph.Anchor_missing epoch) -> epoch = standard_plan.anchor_epoch
     | _ -> false)
    "standard accepted without anchor";
  require
    (Graph.standard unrelated ~epoch:max_int = Ok Graph.Prior)
    "unrelated network activated devnet standard";
  require
    (Graph.root_after_floor
       ~chain_id:"octra-devnet-9871-cluster"
       ~floor_epoch:standard_plan.activation_epoch
       ~epoch:standard_plan.anchor_epoch
     = Some standard_plan.anchor_state_root)
    "standard anchor is absent from floor graph";
  let fold_graph =
    graph (fun epoch ->
      if epoch = fold_plan.anchor_epoch then
        Graph.Root fold_plan.anchor_state_root
      else
        Graph.Missing)
  in
  require
    (Graph.set_fold
       fold_graph
       ~epoch:(fold_plan.activation_epoch - 1)
     = Ok Graph.Prior)
    "set fold rule differs before activation";
  require
    (Graph.set_fold
       fold_graph
       ~epoch:fold_plan.activation_epoch
     = Ok Graph.Active)
    "set fold rule inactive at activation";
  require
    (Graph.set_fold
       fold_graph
       ~epoch:(fold_plan.activation_epoch + 1)
     = Ok Graph.Active)
    "set fold rule inactive after activation";
  let fold_missing = graph (fun _ -> Graph.Missing) in
  require
    (match
       Graph.set_fold
         fold_missing
         ~epoch:fold_plan.activation_epoch
     with
     | Error (Graph.Anchor_missing epoch) -> epoch = fold_plan.anchor_epoch
     | _ -> false)
    "missing set fold anchor accepted";
  require
    (Graph.root_after_floor
       ~chain_id:"octra-devnet-9871-cluster"
       ~floor_epoch:fold_plan.activation_epoch
       ~epoch:fold_plan.anchor_epoch
     = Some fold_plan.anchor_state_root)
    "set fold anchor is absent from floor graph";
  require
    (Graph.set_fold unrelated ~epoch:0 = Ok Graph.Prior)
    "unrelated network activated set fold without an anchor";
  require
    (Graph.set_fold unrelated ~epoch:max_int = Ok Graph.Prior)
    "unrelated network activated set fold after genesis";
  let mainnet =
    Graph.create ~chain_id:"octra-mainnet" ~root_at:(fun _ -> Graph.Missing)
  in
  require
    (Graph.epoch_time mainnet ~epoch:max_int = Ok Graph.Prior)
    "mainnet epoch time changed without anchored activation";
  require
    (Graph.owner_migration mainnet ~epoch:max_int = Ok Graph.Prior)
    "unrelated owner migration changed without anchored activation";
  require
    (Graph.set_fold mainnet ~epoch:max_int = Ok Graph.Prior)
    "mainnet set fold changed without anchored activation";
  require
    (Graph.wasm_compute mainnet ~epoch:max_int = Ok Graph.Active)
    "new mainnet did not activate wasm compute at genesis";
  require
    (Graph.private_payload mainnet ~epoch:max_int = Ok Graph.Active)
    "new mainnet did not require strict private payloads at genesis";
  Printf.printf
    "status = pass test = rule_graph before = true activation = true after = true mixed = true\n%!"

let () =
  let chain_id = "octra-devnet-9871-cluster" in
  let plan = Option.get (Graph.duty_marks_activation_for_chain chain_id) in
  require (Graph.program_records_activation_for_chain chain_id = Some plan)
    "publication date differs";
  let old = Option.get (Octra_consensus.C_quorum_policy.activation_for_chain chain_id) in
  let make root = Graph.create ~chain_id ~root_at:(fun epoch ->
    if epoch = plan.anchor_epoch then root
    else if epoch = old.anchor_epoch then Graph.Root old.anchor_state_root
    else Graph.Missing) in
  let valid = make (Graph.Root plan.anchor_state_root) in
  let cases = [Graph.stake; Graph.proof_key; Graph.duty_marks;
    Graph.program_records; Graph.validator_quorum] in
  List.iter (fun read ->
    List.iter (fun epoch ->
      require (read valid ~epoch = Ok Graph.Active) "release inactive";
      List.iter (fun (root, fault) ->
        require (read (make root) ~epoch = Error fault) "release accepted invalid root")
        [Graph.Missing, Graph.Anchor_missing plan.anchor_epoch;
         Graph.Unreadable "read", Graph.Anchor_unreadable {
           epoch = plan.anchor_epoch; reason = "read"};
         Graph.Root "wrong", Graph.Anchor_mismatch {
           epoch = plan.anchor_epoch; expected = plan.anchor_state_root; actual = "wrong"}])
      [plan.activation_epoch; plan.activation_epoch + 1]) cases;
  let before = make (Graph.Unreadable "must not read") in
  require (Graph.validator_quorum before ~epoch:(plan.activation_epoch - 1) = Ok Graph.Active)
    "stake root read before activation";
  List.iter (fun read ->
    require (read before ~epoch:(plan.activation_epoch - 1) = Ok Graph.Prior)
      "release active early") [Graph.stake; Graph.proof_key;
        Graph.duty_marks; Graph.program_records];
  let reads = ref 0 in
  let shared = Graph.create ~chain_id ~root_at:(fun epoch ->
    if epoch = plan.anchor_epoch then begin
      incr reads;
      Graph.Root plan.anchor_state_root
    end else Graph.Root old.anchor_state_root) in
  List.iter (fun read ->
    List.iter (fun epoch ->
      require (read shared ~epoch = Ok Graph.Active)
        "shared anchor refused") [plan.activation_epoch; plan.activation_epoch + 1]) cases;
  require (!reads = 1) "verified anchor read more than once";
  let attempts = ref 0 in
  let recovered = Graph.create ~chain_id ~root_at:(fun epoch ->
    if epoch <> plan.anchor_epoch then Graph.Root old.anchor_state_root
    else begin
      incr attempts;
      if !attempts = 1 then Graph.Unreadable "read"
      else Graph.Root plan.anchor_state_root
    end) in
  require (Graph.proof_key recovered ~epoch:plan.activation_epoch = Error
    (Graph.Anchor_unreadable {epoch = plan.anchor_epoch; reason = "read"}))
    "anchor read error was ignored";
  require (Graph.proof_key recovered ~epoch:plan.activation_epoch = Ok Graph.Active
    && !attempts = 2) "failed anchor read was saved";
  require (Graph.settle valid ~epoch:max_int = Ok Graph.Prior) "settlement enabled";
  require (Graph.root_after_floor ~chain_id ~floor_epoch:plan.anchor_epoch
    ~epoch:plan.anchor_epoch = Some plan.anchor_state_root) "release root missing";
  require (Graph.root_after_floor ~chain_id ~floor_epoch:(plan.anchor_epoch - 1)
    ~epoch:plan.anchor_epoch = None) "release root accepted before snapshot";
  List.iter (fun chain_id ->
    require (Graph.duty_marks_at ~chain_id ~epoch:max_int = Graph.Prior) "other marks enabled";
    require (Graph.program_records_at ~chain_id ~epoch:max_int = Graph.Prior) "other records enabled";
    require (Octra_consensus.C_quorum_policy.linear_epoch ~chain_id = None) "other stake enabled")
    ["octra-mainnet"; "other-chain"];
  print_endline "status = pass test = release_rules"