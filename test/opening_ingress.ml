(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_core
module N = Octra_node_runtime
module S = C.Store_irmin
module T = C.Transaction
module Queue = C.Tx_staging

let run = Lwt_main.run
let require = Opening_payment.require
let ok = Opening_payment.ok

let with_head head f =
  let prior = C.Head_manifest.get_cached () in
  Fun.protect ~finally:(fun () -> C.Head_manifest.cached := prior) (fun () ->
    C.Head_manifest.set_cached head;
    f ())

let point store height =
  run (S.tag_epoch store height);
  let root = run (S.state_hash store) in
  C.Head_manifest.{schema_version = 3; generation = height; epoch_id = height;
    state_root = root; ledger_state_root = Some root; irmin_commit = run (S.get_commit_hash store);
    txid_hi = 0L; txlog_seg = None; txlog_off = None; epochlog_off = None; commit_id = "payment ingress";
    ts = 0.; quorum_cert_hash = None; epoch_index_hash = None; epoch_index_root = None}

let other dir store name f =
  let target = Filename.concat dir name in
  let expected_commit = run (S.get_commit_hash store) |> Option.get in
  ignore (run (S.create_compact_store store ~expected_commit ~target) |> ok);
  let db = run (S.open_store target) in
  Fun.protect ~finally:(fun () -> run (S.close db)) (fun () -> f db)

let profile graph store head parent () =
  C.Ledger.run_s (N.Reward_pool.read_with ~rules:graph parent ~store ~head:(fun () -> Some head)
    ~chain_id:(C.Rule_graph.chain_id graph))

let check_parent dir graph store members parent =
  let head = point store 11 in
  let read current clock = Opening_payment.authority graph store members (Some parent) 12
    current.C.Head_manifest.state_root clock in
  require "payment parent not open" (match profile graph store head read () with
    | Ok (Some (N.Reward_pool.Open pool)) -> pool.epoch = 12L
    | _ -> false);
  other dir store "other-parent" (fun db ->
    let text = run (S.get_meta db C.Epoch_exec.execution_meta_key) |> Option.get in
    let prior = C.Epoch_exec.execution_marker_of_string text |> ok in
    let other = C.Epoch_exec.execution_marker_to_string {prior with profile = String.make 32 'p'} |> ok in
    require "private marker control unchanged" (other <> text);
    run (S.set_meta db C.Epoch_exec.execution_meta_key other);
    let head = point db 11 in
    match profile graph db head read () with
    | Error "execution profile hash differs" -> ()
    | Error reason -> failwith ("private parent refusal differs: " ^ reason)
    | Ok _ -> failwith "private parent accepted another profile")

let relay ?fees ?(early = false) ?refused runtime ledger now tx =
  let module P = Octra_net.P2p_tx_gossip in
  let result = ref None and sends = ref [] in
  let hash = T.hash tx in
  let payload = P.encode (P.Tx {hash; tx_json = Yojson.Safe.to_string (T.to_yojson tx)}) in
  let add_tx item =
    let open Lwt.Syntax in
    let+ answer = N.Node_rest_facade.stage_tx ?fees ~relay:false ~bft_mode:true runtime ledger item in
    result := Some answer;
    answer in
  run (N.P2p_tx_handler.handle ~ingress:runtime.check_ingress ~bft_mode:true N.P2p_tx_handler.{
    guard = Octra_net.P2p_tx_gossip_guard.create (); peer_id = "local"; payload;
    has_tx = (fun key -> Option.is_some (Queue.find_by_hash key)); find_tx = Queue.find_by_hash;
    sender_pk = (fun item -> N.Tx_sender_key.resolve ~find_account:(C.Ledger.find_opt ledger) item);
    find_account = C.Ledger.find_opt ledger; add_tx; signing = runtime.signing;
    timed = (fun () -> N.Reward_pool.timed (runtime.reward_state ()));
    send_payload = (fun _ -> failwith "unexpected payment fetch"); send_batch = (fun _ -> failwith "unexpected payment fetch");
    broadcast_payload = (fun bytes -> sends := bytes :: !sends);
    report_bad_peer = failwith; close_peer = (fun () -> failwith "unexpected payment disconnect");
    now; max_drift = N.Node_rest_facade.max_timestamp_drift});
  match refused with
  | None -> require "signed payment not relayed" (!result = Some (Ok hash) && !sends = [P.encode (P.Inv [hash])])
  | Some _ when early -> require "refused offer reached staging" (!result = None && !sends = [])
  | Some why -> require "wallet relay refusal differs" (!result = Some (Error why) && !sends = [])

let pool graph ledger height state =
  let chain_id = C.Rule_graph.chain_id graph in
  let policy = N.Set_rule.policy graph (height + 1) |> ok in
  let worker = N.Consensus_private_preverify.create ~registered:(fun () -> policy.registered)
    ~keyed:(fun () -> policy.proof_key = C.Rule_graph.Active) ~strict:(fun () -> policy.standard_mode = C.Rule_graph.Active)
    ~field_policy:(fun () -> C.Private_ledger.fields_at graph ~epoch:(height + 1)
      |> Result.map_error C.Rule_graph.fault_message |> ok)
    ~math:(fun () -> policy.math) ~result_policy:(fun () -> C.Private_result_policy.Recoverable) ledger in
  let runtime = N.Node_rest_facade.{swarm_ref = ref None; signing = (fun () -> C.Tx_signature.Network chain_id);
    pin_duty = Test_workspace.no_duty_read;
    check_ingress = check_ingress graph ~head:(fun () -> Some height);
    queue_head = (fun () -> Some (Int64.of_int height));
    proof_mode = C.Resource_lanes.queue_after (Some graph) ~chain_id; reward_state = state; duty = (fun () -> Ok {cfg = Octra_core.Set_fold.participating; point = None; marks = false});
    preverify_admit = (fun tx -> ignore (N.Consensus_private_preverify.admit worker tx); Ok ());
    save_drops = (function [] -> () | _ -> failwith "unexpected pool drop"); find_drop = (fun _ -> None);
    drops_by_addr = (fun _ ~limit:_ ~offset:_ -> [])} in
  runtime, worker

let submit ?fees ?(observer = false) runtime ledger now tx =
  let announced = ref [] in
  let role = if observer then "observer" else "bft" in
  let route = N.Submit_relay.{mode = (fun () -> N.Consensus_mode.of_inputs ~cli_observer:observer ~env_mode:(Some role));
    available = (fun () -> true); offer = (fun hash -> announced := hash :: !announced)} in
  let validate = N.Node_rest_facade.validate_and_submit_tx ~route ?fees ~now runtime ledger in
  match run (N.Submit_rpc.submit ~validate (`List [T.to_yojson tx])) with
  | Ok row ->
      let hash = T.hash tx in
      require "private submission hash differs" (Yojson.Safe.Util.(row |> member "tx_hash" |> to_string) = hash);
      require "payment notice differs" (!announced = (if observer then [hash] else []));
      require "payment bytes differ" (Queue.find_member hash = Some (T.Exact tx))
  | Error e -> failwith ("private submission refused: " ^ e.message ^ " " ^ Yojson.Safe.to_string (Option.value e.data ~default:`Null))

let roles ?fees runtime ledger (tx : T.t) =
  require "role comparison needs an empty queue" (Queue.staging_size () = 0);
  List.iter (fun observer -> Fun.protect ~finally:Queue.clear (fun () ->
    submit ?fees ~observer runtime ledger (fun () -> tx.timestamp) tx)) [false; true]

let check_plan_key dir graph store epoch worker txs =
  let module PL = C.Private_ledger in
  let tx, next = match txs with
    | [tx; next] when tx.T.from <> next.T.from -> tx, next
    | _ -> failwith "expected two payment keys" in
  let policy = N.Set_rule.policy graph epoch |> ok in
  require "payment keys not registered" policy.registered;
  let key owner = run (S.get_pvac_pubkey ~registered:true store owner) |> Option.get in
  let blob = key tx.from and replacement = key next.from in
  require "payment keys do not differ" (blob <> replacement);
  let plan = match N.Consensus_private_preverify.artifacts worker [tx] with
    | [hash, plan] when hash = T.hash tx -> plan
    | _ -> failwith "payment plan missing" in
  let field_policy = PL.fields_at graph ~epoch |> Result.map_error C.Rule_graph.fault_message |> ok in
  other dir store "plan-key" (fun db ->
    let ledger = C.Ledger.create db in
    let hash = run (S.get_pvac_hash db tx.from) |> Option.get in
    require "payment key differs from record" (C.Pvac_registry.full_key_hash blob = hash);
    let bind () = run (PL.bind_private_artifact ~registered:policy.registered
      ~keyed:(policy.proof_key = C.Rule_graph.Active) ~math:policy.math
      ~field_policy ~strict:(policy.standard_mode = C.Rule_graph.Active)
      ~result_policy:C.Private_result_policy.Recoverable ledger tx plan) in
    let unavailable () = try ignore (bind ()); false with C.Exec_resource.Unavailable Host -> true in
    require "missing payment key accepted" (unavailable ());
    S.write_blob db hash blob;
    require "stored payment key refused" (match bind () with PL.Private_prepared _ -> true | _ -> false);
    Out_channel.with_open_bin (S.pvac_blob_path db hash) (fun out -> output_string out replacement);
    require "damaged payment key accepted" (unavailable ());
    run (S.set_pvac_pubkey db tx.from replacement);
    require "changed payment key accepted" (bind () = PL.Private_source_changed));
  let size = Obj.reachable_words (Obj.repr plan) * (Sys.word_size / 8) in
  Printf.printf "event = payment_plan bytes = %d key_bytes = %d\n%!" size (String.length blob);
  require "payment plan retained the key file" (size < String.length blob)

let select dir graph store ledger ~low txs =
  let height = 10 and chain_id = C.Rule_graph.chain_id graph in
  let head = point store height in
  let root = head.state_root in
  let state = profile graph store head N.Reward_pool.missing_parent in
  let at = Int64.of_int (height + 1) in
  let runtime, worker = pool graph ledger height state in
  require "funded pool profile missing" (N.Reward_pool.timed (state ()));
  require "payment pool not empty" (Queue.staging_size () = 0);
  let now () = 0.2 in
  let before () = List.map (fun tx -> C.Ledger.find ledger tx.T.from) txs in
  let accounts = before () in
  let refuse runtime reason =
    List.iter (fun tx ->
      require "private queue refusal differs"
        (N.Node_rest_facade.add_tx_to_staging ~relay:false ~bft_mode:true runtime ledger tx = Error reason);
      require "private submission refusal differs"
        (run (N.Node_rest_facade.validate_and_submit_tx ~now runtime ledger tx) = Error ("malformed_transaction", reason))) txs;
    require "private refusal changed funds" (Queue.staging_size () = 0 && before () = accounts && run (S.state_hash store) = root) in
  List.iter (fun tx ->
    let verdict = N.Node_rest_facade.add_tx_to_staging ~relay:false ~bft_mode:false runtime ledger tx in
    require "private payment entered without consensus" (verdict = Error (T.bft_reject_reason tx.T.op_type))) txs;
  require "nonconsensus refusal changed pool or money" (Queue.staging_size () = 0 && before () = accounts);
  refuse {runtime with reward_state = (fun () -> Ok None)} "private payment profile unavailable";
  refuse {runtime with queue_head = (fun () -> Some 11L)} "private payment parent differs";
  other dir store "other-money" (fun db ->
    let key = C.Reward_profile.key in
    let terms = run (S.get_meta db key) |> Option.get |> C.Reward_profile.decode ~chain_id |> ok in
    let members = Octra_consensus.C_types.weights_of_set terms.context.validators |> List.mapi (fun i (member, weight) ->
      member, if i = 0 then Z.succ weight else weight) |> Octra_consensus.C_types.make_weighted_validator_set |> ok in
    let bytes = C.Reward_profile.encode {terms with context = {terms.context with validators = members}} in
    ignore (C.Reward_profile.decode ~chain_id bytes |> ok);
    run (S.set_meta db key bytes);
    let changed = point db height in
    refuse {runtime with reward_state = profile graph db changed N.Reward_pool.missing_parent} "private opening profile differs");
  Fun.protect ~finally:Queue.clear (fun () ->
    List.iter (fun tx ->
      let verdict = N.Node_rest_facade.add_tx_to_staging ~relay:false ~bft_mode:true runtime ledger tx in
      require "underpriced payment reached queue" (match verdict with
        | Error reason -> String.starts_with ~prefix:"fee too low:" reason
        | Ok _ -> false)) low;
    require "fee refusal changed pool or money" (Queue.staging_size () = 0 && before () = accounts);
    let stage send =
      List.iter (fun tx ->
        send tx;
        require "staged payment differs" (Queue.find_by_hash (T.hash tx) = Some tx)) txs;
      let artifacts = run (N.Consensus_private_preverify.collect worker txs) in
      require "payment worker missed a transaction" (List.sort String.compare (List.map fst artifacts)
        = List.sort String.compare (List.map T.hash txs)) in
    with_head head (fun () -> stage (submit runtime ledger now));
    Queue.clear ();
    N.Consensus_private_preverify.retain worker (fun _ -> false);
    with_head head (fun () -> stage (submit ~observer:true runtime ledger now));
    Queue.clear ();
    N.Consensus_private_preverify.retain worker (fun _ -> false);
    with_head head (fun () -> stage (relay runtime ledger now));
    check_plan_key dir graph store (height + 1) worker txs;
    let selected = Queue.ready_epoch_txs ~accept:(fun tx -> C.Tx_envelope.permits ~rules:graph ~chain_id ~epoch:at tx.T.op_type)
      ~capacity:Queue.max_ou ~confirmed_nonce:(fun sender -> Option.map (fun row -> row.C.Ledger.nonce)
        (C.Ledger.find_opt ledger sender)) |> T.consensus_order in
    require "payment selection differs" (selected = txs && before () = accounts && run (S.state_hash store) = root);
    selected)