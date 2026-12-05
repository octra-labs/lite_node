(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_consensus.C_types
module G = Octra_core.Rule_graph
module M = Octra_bootstrap.State_sync_manifest
module Sync = Octra_bootstrap.State_sync
module Http = Octra_node_runtime.State_sync_http
module H = Octra_consensus.C_hash
module A = Octra_bootstrap.Sync_anchor
module K = Octra_bootstrap.State_sync_checkpoint
module S = Octra_core.Store_irmin
module U = Octra_core.Validator_set_update
module I = Octra_core.Epoch_index_commitment
module E = Mirage_crypto_ec.Ed25519

let get = function Ok x -> x | Error reason -> failwith reason
let run = Lwt_main.run
let chain = "octra-mainnet"
let hex s = Digestif.SHA256.(digest_string s |> to_hex)
let raw s = Digestif.SHA256.(of_hex s |> to_raw_string)
let keys = List.init 5 (fun i ->
  let secret = String.make 32 (Char.chr (41 + i)) in
  let pubkey = E.priv_of_octets secret |> Result.get_ok |> E.pub_of_priv |> E.pub_to_octets in
  let address = Octra_core.Crypto.Address.address_from_pubkey (Base64.encode_exn pubkey) in
  C.{address; pubkey}, secret)

let sign ?stamp ?(tx_hashes = []) ?(txid_hi = 0L) set epoch before root prior signers =
  let header = C.{chain_id = chain; epoch_id = epoch; proto_version = proto_version_current;
    creator_addr = (C.leader_of set ~epoch_id:epoch ~round:0).address;
    prev_state_root = raw before; proposed_state_root = raw root; txid_hi;
    tx_list_hash = Octra_consensus.C_engine.tx_list_hash_for_header tx_hashes; receipt_root = H.receipt_root [];
    ts = Option.value ~default:(Int64.to_float epoch) stamp;
    parent_commit_hash = H.parent_commit_hash_opt prior} in
  let proposal_id = H.proposal_id header in
  let precommits = List.map (fun ((member : C.validator_info), priv_raw) ->
    let v = C.{chain_id = chain; epoch_id = epoch; round = 0; vote_type = Precommit;
      proposal_id; validator = member.address; signature = ""} in
    {v with signature = H.sign_ed25519 ~priv_raw ~msg:(H.vote_sign_bytes v)}) signers in
  C.{chain_id = chain; epoch_id = epoch; commit_round = 0; header; proposal_id; precommits; parent_commit = prior}

let check why result = if not result then failwith why

let read_response task =
  let response, body = run task in
  Cohttp.Response.status response |> Cohttp.Code.code_of_status, run (Cohttp_lwt.Body.to_string body)

let authority rules validators exporters () =
  Ok Octra_node_runtime.Sync_cert.{rules; chain; config = hex "configuration"; validators; exporters}

let expect_http dir rules trusted exporters cert allow =
  let authority = authority rules trusted exporters in
  let cp = cert.M.checkpoint in
  let response, body = read_response (Http.handle_manifest ~authority ~data_dir:dir ~chain_id:chain ~current_epoch:(ref (Int64.to_int cp.epoch + 1))) in
  if allow then check "served certificate differs" (response = 200 && M.parse_certificate_string body = Ok cert)
  else check "refused manifest returned" (response = 503);
  let file = List.find (fun (file : M.file) -> file.path = "state_root") cert.manifest.files in
  let part = List.hd file.chunks in
  let query = ["path", [file.path]; "index", ["0"]; "sha256", [part.sha256]; "snapshot", [cert.manifest.snapshot_id]] in
  let code, data = read_response (Http.handle_chunk ~authority ~data_dir:dir ~chain_id:chain query) in
  if allow then check "served root differs" (code = 200 && data = cp.state_root)
  else check "refused chunk returned" (code = 404)

let local = "f726b601a744f837b0697019b777cc94ef4d2823211f815bc30efe4207969437"
let table () =
  Reward_journal.journal_rules ~height:10 ~anchor:local
    ~digest:"1d53f68716cb75142044e2ff14bf11da5e9813cb9cae6e77cdf1a9f8cc3c74dd" true

let key_env index name =
  if name = "OCTRA_PROGRAM_RELEASE_KEYS" then
    let (key : C.validator_info), _ = List.nth keys index in
    Some (String.concat "=" ["lab"; Base64.encode_exn key.pubkey])
  else None

let ready = "96684434c238810962db9504f58d8ee0594b16aa652c7fd88844165fcc183a51"

let terms ?(origin_ms = Z.of_int 10000) validators =
  let module T = Octra_core.Reward_time in
  let z = Z.of_int in
  let clock = T.schedule ~chain_id:chain ~origin_ms ~window_ms:(z 60000)
    ~grace_ms:(z 120000) ~skew_ms:(z 2000) ~windows:4 |> get |> T.finalized_clock in
  let policy = Octra_core.Reward_cycle.timed_policy ~clock ~scale:(z 10) ~year_seconds:(z 240)
    ~stake_rate:(Z.one, Z.one) ~capacity_rate:(Z.one, Z.one) |> get in
  Octra_core.Reward_profile.{context = {clock; validators}; policy}

let money = "1c5211096ee875dedc05fe98d6dd01620b1a8fc41bb1fea7fdb5c01de28494a8"

let balance encrypt =
  let continuation_hash = if encrypt then "202e261217412709369ca729cc84be3d516723578a0b1715f470d398b2589dc4"
    else "eae98ff6b27dba5bbd2338574ad0081c75a838ff53b6b4eccf759c9e034ed4be" in
  let initial = C.make_weighted_validator_set (List.map (fun (v, _) -> v, Z.one) keys) |> get in
  let profile = Octra_core.Reward_profile.encode (terms initial) in
  G.bind_balance ~profile (table ()) ~old_head_hash:(String.make 64 'b') ~ready_config_hash:ready
    ~money_profile_hash:money ~encrypt ~decrypt:(not encrypt) ~continuation_hash |> get

let execution rules =
  Octra_node_runtime.Consensus_profile.execution_reader (Some rules) Sys.getenv_opt |> get

let check_reward_set rules store epoch =
  let module P = Octra_core.Reward_profile in
  let current = run (S.get_meta store P.key) |> Option.get |> P.decode ~chain_id:chain |> get in
  let members = current.context.validators in
  let rows = C.weights_of_set members in
  let swapped = match rows with
    | (a, x) :: (b, y) :: rest when x <> y -> (a, y) :: (b, x) :: rest
    | _ -> failwith "expected distinct reward weights" in
  let other = C.make_weighted_validator_set swapped |> get in
  check "changed total reward weight" (Z.equal other.total_weight members.total_weight);
  let raw = P.encode {current with context = {current.context with validators = other}} in
  let bytes = run (S.get_meta store Octra_core.Reward_payout.money_key) |> Option.get in
  let money = Octra_core.Reward_cycle.decode current.policy bytes |> get in
  let period = Option.get money.period in
  let module T = Octra_core.Reward_time in
  let time = T.create current.context.clock ~period:period.id ~first:period.closed ~opening:period.opening ~validators:other |> get in
  let read key = if key = P.key then Lwt.return_some raw else if key = Octra_core.Reward_ready.meta_key then
    Lwt.return_some (T.encode time) else S.get_meta store key in
  let verify read stamp = run (Octra_core.Reward_restart.check rules ~read ~balance:(S.get_balance store) ~epoch ~stamp) in
  let stamp = float_of_int epoch in
  check "other reward weights accepted" (verify read stamp = Error "restart reward members differ");
  check "other reward time accepted" (verify (S.get_meta store) (stamp +. 0.25) = Error "reward assignment time differs")

let check_start data floor assigned trust head =
  let module Shell = Octra_node_runtime.Startup_store_shell in
  let module Store = Octra_core.Store_chaindata in
  let module Journal = Octra_core.Epochlog in
  let open_rules chain_id ready_config_hash data_dir floor store =
    Shell.startup_rules ~chain_id ~ready_config_hash ~data_dir ~floor store in
  let ok graph age = G.seatless graph ~epoch:age = Ok G.Active in
  check "source graph did not warm" (ok assigned 11);
  let trust = {trust with Octra_node_runtime.Sync_cert.rules = Some assigned} in
  let restart = Shell.reserve_restart ~trust ~env:(key_env 0) ~lock_wait:0. data in
  let live, store = Shell.open_stores ~restart data in
  Fun.protect ~finally:(fun () -> Fun.protect ~finally:(fun () -> Store.close live)
    (fun () -> run (S.close store))) (fun () ->
    check "writer lost restart record" (Option.bind live.rules G.balance_record = G.balance_record assigned);
    let start config = open_rules chain config data (Some floor) live in
    let graph, roots = start ready |> get in
    if head = 78 then check_reward_set graph store head;
    check "startup lost rule assignment" (G.table_hash graph = Some "1d53f68716cb75142044e2ff14bf11da5e9813cb9cae6e77cdf1a9f8cc3c74dd"
      && G.ready_config_hash graph = Some ready && G.seatless graph ~epoch:10 = Ok G.Prior && ok graph 11);
    check "startup lost money authority" (G.balance_profile graph = Some money && G.balance_mode graph ~epoch:11 `Encrypt = G.Active
      && G.balance_mode graph ~epoch:11 `Decrypt = G.Prior && G.balance_mode graph ~epoch:10 `Encrypt = G.Prior);
    check "startup widened work history" (List.length roots = 1 + min head 64
      && List.mem_assoc 10 roots = (head <= 74));
    check "startup accepted another ready identity" (start (hex "other ready") = Error "startup ready configuration differs");
    let signed = Sync.anchor_path data and window = Filename.concat data Octra_bootstrap.Root_win.name in
    let hidden file f =
      let moved = file ^ ".saved" in
      Unix.rename file moved;
      Fun.protect ~finally:(fun () -> Unix.rename moved file) f in
    hidden signed (fun () -> hidden window (fun () ->
      check "startup accepted missing evidence" (start ready = Error "snapshot opening evidence is missing"))));
  if head = 78 then Test_workspace.with_dir "startup-history" (fun dir ->
    let journal = Store.open_chaindata ~rules:assigned (Filename.concat dir "chaindata") in
    Fun.protect ~finally:(fun () -> Store.close journal) (fun () ->
      let start () = open_rules chain ready dir None journal in
      check "startup accepted absent journal" (start () = Error (G.fault_message (G.Anchor_missing 10)));
      Store.begin_batch journal;
      Store.set_epoch journal {Journal.empty_epoch_header with id = 10; state_root = local};
      Store.commit_batch journal;
      let graph, roots = start () |> get in
      check "full store gained a work window" (roots = []);
      check "startup accepted other network"
        (open_rules "other" ready dir None journal = Error "startup rule network differs");
      Octra_core.Chaindata_index.set_epoch_meta_json journal.index 10 "{}";
      check "running graph lost its opening" (ok graph 11);
      check "startup accepted unreadable journal"
        (start () = Error (G.fault_message (G.Anchor_unreadable {epoch = 10; reason = "epoch index header invalid"})))))

let reopen data root =
  let module Verify = Octra_bootstrap.State_sync_verify in
  let module Store = Octra_core.Store_chaindata in
  let module Floor = Octra_core.History_floor in
  let rules = balance true in
  let profile = execution rules in
  let cert = M.load_certificate (Sync.anchor_path data) |> get in
  check "reopened another state" (cert.checkpoint.state_root = root);
  run (Verify.verify ~rules ~execution_profile:profile cert.checkpoint data) |> get;
  let read ?rules () =
    let store = Store.open_chaindata ?rules ~readonly:true (Filename.concat data "chaindata") in
    Fun.protect ~finally:(fun () -> Store.close store) (fun () -> Store.history_floor store) in
  let head = match Octra_core.Head_manifest.load_result data with
    | Present head -> head | _ -> failwith "restored HEAD unavailable" in
  let store = Store.open_chaindata ~rules ~readonly:true (Filename.concat data "chaindata") in
  Fun.protect ~finally:(fun () -> Store.close store) (fun () ->
    ignore (Octra_core.Recovery_index.inspect ~strict:true store (Some head));
    Octra_core.Head_cut.verify ~rules:store.rules ~head ~index:store.index ~txlog:store.txlog ~epochlog:store.epochlog |> get);
  let floor = read ~rules () |> get |> Option.get in
  check "reopened floor differs" (Floor.epoch floor = head.epoch_id && Floor.state_root floor = root);
  let roots = Verify.startup_roots ~rules:(Some rules) ~data_dir:data ~floor:(Some floor) |> get in
  check "restored rule anchor differs" (List.assoc_opt 10 roots = if head.epoch_id <= 74 then Some local else None);
  let module Shell = Octra_node_runtime.Startup_store_shell in
  let module Trust = Octra_node_runtime.Sync_cert in
  let module Roots = Octra_bootstrap.Root_win in
  let member i = let (v : C.validator_info), _ = List.nth keys i in
    v.address ^ ":" ^ Base64.encode_exn v.pubkey in
  let validators = A.encoded_validator_set (C.make_validator_set (List.map fst keys)) |> get in
  let exporters i = M.validator_set_of_entries [member i] |> get in
  let trust = Trust.{chain; config = hex "configuration"; validators; exporters = exporters 0; rules = Some rules} in
  let start ?(env = key_env 0) ?(path = data) trust =
    try
      let restart = Shell.reserve_restart ~trust ~env ~lock_wait:0. path in
      Shell.release_restart restart;
      Ok ()
    with Octra_core.Startup_recovery.Refused reason -> Error reason in
  let rec contents path = match (Unix.lstat path).st_kind with
    | Unix.S_REG -> [path, In_channel.with_open_bin path In_channel.input_all |> hex]
    | Unix.S_DIR -> Sys.readdir path |> Array.to_list |> List.sort String.compare
      |> List.concat_map (fun name -> contents (Filename.concat path name))
    | _ -> failwith "unexpected snapshot file" in
  let files = List.concat_map (fun name -> contents (Filename.concat data name)) in
  let durable () = files ["HEAD.json"; "irmin_store"; "chaindata/epochlog"; "chaindata/index/data.mdb"] in
  let before = durable () in
  let unavailable = Filename.concat data "absent" in
  let changed name = if name = "OCTRA_FEE_RECIPIENT" then Some (fst (List.hd keys)).address else key_env 0 name in
  List.iter (fun env ->
    List.iter (fun path ->
      check "different Ready identity reached storage" (start ~env ~path trust = Error "restart ready configuration differs");
      check "refused identity changed durable files" (not (Sys.file_exists unavailable) && durable () = before))
      [data; unavailable]) [key_env 1; changed];
  let unreadable name = if name = "OCTRA_PROGRAM_RELEASE_KEYS" then Some "unreadable" else None in
  check "invalid program key reached storage" (start ~env:unreadable ~path:unavailable trust = Error "invalid program release key entry");
  List.iter (fun (source, why) ->
    let answer = start source in
    check ("restart refusal differs: " ^ why ^ ": " ^ Result.fold ~ok:(fun () -> "accepted") ~error:Fun.id answer)
      (answer = Error why);
    check "refused restart changed durable files" (durable () = before)) [
    {trust with rules = Some (balance false)}, "execution profile hash differs";
    {trust with rules = Some (table ())}, "restart continuation missing";
    {trust with rules = None}, "restart rule table missing";
    {trust with chain = "other"}, "restart network differs"];
  start trust |> get;
  let module Head = Octra_core.Head_manifest in
  Fun.protect ~finally:(fun () -> Head.atomic_write data head) (fun () ->
    Head.atomic_write data {head with quorum_cert_hash = Some (hex "other finality")};
    check "different HEAD certificate accepted" (start trust = Error "restart HEAD differs from certificate"));
  check "other restart exporter accepted" (Result.is_error (start {trust with exporters = exporters 1}));
  check "other restart configuration accepted" (start {trust with config = hex "another config"}
    = Error "restart snapshot configuration differs");
  let path = Filename.concat data Roots.opening_name in
  check "unexpected opening file" (Sys.file_exists path = (head.epoch_id > 76));
  if head.epoch_id = 78 then begin
    let read () =
      let c = open_in_bin path in
      Fun.protect ~finally:(fun () -> close_in c) (fun () -> really_input_string c (in_channel_length c)) in
    let saved = read () in
    let write raw =
      let c = open_out_bin path in
      Fun.protect ~finally:(fun () -> close_out c) (fun () -> output_string c raw) in
    Fun.protect ~finally:(fun () -> write saved) (fun () ->
      write (saved ^ "x");
      check "extra history accepted" (start trust = Error "snapshot opening has extra records");
      write (String.sub saved 0 (String.length saved - 1));
      check "short history accepted" (Result.is_error (start trust));
      write saved;
      let length = Int32.to_int (String.get_int32_be saved 0) in
      let module Parent = Octra_consensus.C_parent_commit in
      let first = Parent.decode (String.sub saved 4 length) in
      let cert = first.certificate in
      let (member : C.validator_info), priv_raw = List.nth keys 4 in
      let vote = C.{chain_id = chain; epoch_id = cert.epoch_id; round = cert.commit_round; vote_type = Precommit;
        proposal_id = cert.proposal_id; validator = member.address; signature = ""} in
      let vote = {vote with signature = H.sign_ed25519 ~priv_raw ~msg:(H.vote_sign_bytes vote)} in
      let other = {first with certificate = {cert with precommits = vote :: cert.precommits}} in
      let expected = Parent.{chain_id = chain; epoch_id = cert.epoch_id; proposal_id = cert.proposal_id;
        state_root = cert.header.proposed_state_root; validator_set_hash = Octra_consensus.C_config.validator_set_hash first.validator_set} in
      check "alternate certificate invalid" (Parent.validate ?policy:(G.table_quorum rules) expected other = Parent.Valid);
      let raw = Parent.encode other in
      let prefix = Bytes.create 4 in
      Bytes.set_int32_be prefix 0 (Int32.of_int (String.length raw));
      write (Bytes.to_string prefix ^ raw ^ String.sub saved (4 + length) (String.length saved - 4 - length));
      check "different signed parent accepted" (start trust = Error "snapshot opening parent differs");
      Unix.unlink path;
      check "missing history accepted" (Result.is_error (start trust));
      Unix.mkfifo path 0o600;
      Fun.protect ~finally:(fun () -> Unix.unlink path) (fun () ->
        check "nonregular history accepted" (start trust = Error "snapshot opening file differs")));
    start trust |> get
  end;
  let module Trees = Octra_core.Store_irmin in
  let restart = Shell.reserve_restart ~trust ~env:(key_env 0) ~lock_wait:0. data in
  let chaindata, store = Shell.open_stores ~restart data in
  Fun.protect ~finally:(fun () -> Fun.protect ~finally:(fun () -> Store.close chaindata) (fun () -> run (Trees.close store))) (fun () ->
    check "restored writer lost continuation" (Option.bind chaindata.rules G.balance_record = G.balance_record rules);
    let result = run (Octra_core.Startup_recovery.recover ~data_dir:data ~chaindata ~store) in
    check "recovery height differs" (result.txlog_last_epoch = head.epoch_id && result.irmin_last_epoch_after = head.epoch_id);
    let parent ?(chain_id = chain) ?(epoch = head.epoch_id + 1) graph =
      run (Octra_node_runtime.Consensus_profile.check_execution_parent ~rules:graph ~chain_id
        Sys.getenv_opt ~epoch ~store ~head:(Some head)) in
    let other = Reward_journal.journal_rules ~height:10 ~anchor:local ~timed:false
      ~digest:"5f684b76654b174b27bd6ee63c373b57ed2a88e6345486853b9f3019dab0ded7" true in
    check "recovered parent rejected" (parent rules = Ok ());
    check "recovered parent accepted another clock" (parent other = Error "execution profile hash differs");
    check "recovered parent accepted another network"
      (parent ~chain_id:"other" rules = Error "transaction rule network differs");
    check "recovered parent accepted unknown height"
      (parent ~epoch:(-1) rules = Error "transaction rule epoch out of range");
    check "recovery ledger differs" (run (Trees.get_head_hash store) = Some (Octra_core.Head_manifest.ledger_state_root head));
    let floor = Store.history_floor chaindata |> get |> Option.get in
    check "recovery floor differs" (Floor.epoch floor = head.epoch_id && Floor.state_root floor = root));
  let module Seed = Octra_node_runtime.Sync_finality in
  let module Journal = Octra_node_runtime.Consensus_finality_journal in
  let module Authority = Octra_node_runtime.Snapshot_authority in
  let source = Authority.create ~chain ~rules:(Some rules) (Some trust) |> get in
  let parent = Floor.parent_commit floor in
  let seed authority = Seed.seed ~data_dir:data ~chain_id:chain ~floor:(Ok (Some floor)) ~head:head.epoch_id
    ~root:(Some root) ~txid:(Some head.txid_hi) ~active:parent.validator_set
    ~authority in
  let previous = Octra_consensus.Finality_log.last_entry_fast data in
  let different () = Ok {trust with config = hex "other snapshot configuration"} in
  check "different snapshot assignment seeded" (seed different = Error (Seed.Root "state sync checkpoint assignment differs"));
  check "different assignment changed finality" (Octra_consensus.Finality_log.last_entry_fast data = previous);
  let current = Authority.certificate source in
  (match seed current with
   | Ok (Seed.Seeded | Seed.Current) -> ()
   | Ok _ -> failwith "snapshot journal not installed"
   | Error fault -> failwith ("snapshot journal refused: " ^ Seed.reason fault));
  check "snapshot journal changed on retry" (seed current = Ok Seed.Current);
  check "snapshot journal certificate differs" (match Journal.read_committed_epoch_validated ~rules ~chain_id:chain
    ~validator_set:parent.validator_set ~epoch:cert.checkpoint.epoch data with
    | Journal.Valid record ->
      let module Parent = Octra_consensus.C_parent_commit in
      Parent.encode {parent with certificate = C.certificate_of_finalize record.finalize} = Parent.encode parent
    | Journal.Missing | Journal.Invalid _ -> false);
  check_start data floor rules trust head.epoch_id;
  let count = List.length (Floor.parent_commit floor).certificate.precommits in
  check "reopened prior floor quorum differs" (Result.is_ok (read ()) = (count = 5));
  check "unconfigured restored profile accepted"
    (run (Verify.verify ~rules cert.checkpoint data) = Error "restored execution profile is not configured");
  let wrong ~chain_id:_ ~epoch:_ = Some (raw (hex "different execution")) in
  check "different restored profile accepted"
    (run (Verify.verify ~rules ~execution_profile:wrong cert.checkpoint data) = Error "execution profile hash differs")

let fetch ?migration dir rules trusted exporters (cert : M.certificate) ~historic ~target =
  let profile = execution rules in
  let authority = authority (Some rules) trusted exporters in
  let open Lwt.Syntax in
  let module Client = Octra_bootstrap.State_sync_client in
  let module Source = Octra_bootstrap.State_sync_source in
  let socket = Lwt_unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  let* () = Lwt_unix.bind socket (Unix.ADDR_INET (Unix.inet_addr_loopback, 0)) in
  Lwt_unix.listen socket 4;
  let port = match Lwt_unix.getsockname socket with Unix.ADDR_INET (_, port) -> port | _ -> failwith "manifest listener address differs" in
  let url = Printf.sprintf "http://127.0.0.1:%d" port in
  let source = Source.create ~allow_private_http:false url |> get in
  let callback _ req _ =
    let uri = Cohttp.Request.uri req in
    match Uri.path uri with
    | "/state-sync/chunk" -> Http.handle_chunk ~authority ~data_dir:dir
      ~chain_id:chain (Uri.query uri)
    | "/state-sync/manifest" -> Http.handle_manifest ~authority ~data_dir:dir
      ~chain_id:chain ~current_epoch:(ref (Int64.to_int cert.checkpoint.epoch + 1))
    | _ -> Lwt.fail_with "unexpected snapshot route" in
  let stop, wake = Lwt.wait () in
  let server = Cohttp_lwt_unix.Server.create ~stop ~mode:(`TCP (`Socket socket))
    (Cohttp_lwt_unix.Server.make ~callback ()) in
  Lwt.finalize (fun () ->
    Client.chain_id := chain;
    Client.config_hash := cert.checkpoint.config_hash;
    let* _, received = Client.fetch_manifest ~rules trusted exporters source in
    check "client received another certificate" (received = cert);
    let* () = if historic then Lwt.return_unit else Lwt.catch (fun () ->
        let* _ = Client.fetch_manifest trusted exporters source in
        Lwt.fail_with "unassigned client accepted weighted checkpoint")
        (function Failure reason when reason = (if cert.checkpoint.epoch > 76L then "snapshot opening file differs"
          else "finality qc quorum") -> Lwt.return_unit | exn -> Lwt.fail exn) in
    let* () = Client.run_sync ~rules ?migration ~execution_profile:profile received [source] target in
    if historic then Lwt.return_unit else
      let refused = target ^ "-refused" in
      let* () = Lwt.catch (fun () ->
        let* () = Client.run_sync ~rules ?migration ~verify_state:(fun _ _ -> Lwt.return_ok ()) received [source] refused in
        Lwt.fail_with "unconfigured snapshot installed")
        (function Failure reason when reason = "restored execution profile is not configured" -> Lwt.return_unit
          | exn -> Lwt.fail exn) in
      check "unconfigured snapshot marked ready" (not (Sys.file_exists (Filename.concat refused "snapshot_verified.json")));
      Lwt.return_unit)
    (fun () -> Lwt.wakeup_later wake (); server)

let relay_child data db store rules (prior : Octra_core.Head_manifest.t) (parent : C.parent_commit) stamp =
  let module D = Octra_core.Store_chaindata in
  let module F = Octra_node_runtime.Consensus_finality_journal in
  let module P = Octra_node_runtime.Sync_publish in
  let module Core = Octra_core in
    let set = parent.validator_set and epoch = prior.epoch_id + 1 in
    let profile = execution rules in
    let marker = Core.Epoch_exec.execution_marker_to_string
      {epoch; profile = Option.get (profile ~chain_id:chain ~epoch)} |> get in
    run (Core.Reward_assignment.note store ~ledger:(Core.Ledger.create store) ~write:(S.set_meta store)
      ~clock:(terms set).context.clock ~epoch ~epoch_ts:stamp set);
    List.iter (fun (key, value) -> run (S.set_meta store key value)) [
      Core.Reward_epoch.epoch_key, string_of_int epoch; Core.Epoch_exec.execution_meta_key, marker;
      "last_epoch", string_of_int epoch; "current_epoch", string_of_int (epoch + 1)];
    run (S.tag_epoch store epoch);
    let ledger = run (S.state_hash store) in
    let start = D.next_txid db in
    let hash, index = I.next_root_from_hashes ~prev:(Option.get prior.epoch_index_root) ~epoch_id:epoch ~start_txid:start [] in
    let root = I.folded_state_root ~ledger_state_root:ledger ~epoch_index_root:index in
    let height = Int64.of_int epoch in
    let final = sign ~stamp set height prior.state_root root (Some parent) (List.filteri (fun i _ -> i < 3) keys) in
    D.begin_batch db;
    D.set_epoch db {Core.Epochlog.empty_epoch_header with id = epoch; start_txid = start; state_root = root;
      prev_state_root = prior.state_root; parent_commit = prior.commit_id;
      finalized_at = stamp; finalized_by = final.header.creator_addr;
      proposer = {creator_addr = final.header.creator_addr; commit_round = final.commit_round}};
    D.set_epoch_index_commitment db ~epoch_id:epoch ~epoch_hash:hash ~root:index;
    D.commit_batch db; D.fsync db;
    let record = F.{finalize = final; validator_set = set; bundle = None} in
    let head = run (P.epoch_head ~store ~chaindata:db height record) |> get in
    Core.Head_manifest.atomic_write data head;
    ignore (F.stage ~rules data ~chain_id:chain ~validator_set:set ~bundle:{tx_hashes = []; txs = []; receipts_json = []} final);
    F.promote_applied ~rules data ~epoch:height ~state_root:final.header.proposed_state_root;
    head, C.{certificate = certificate_of_finalize final; validator_set = set}

let relay dir rules trusted exporters wallet data (prior : M.certificate) earlier history =
  let module D = Octra_core.Store_chaindata in
  let module F = Octra_node_runtime.Consensus_finality_journal in
  let module P = Octra_node_runtime.Sync_publish in
  let module R = Octra_bootstrap.Root_win in
  let read_file path = In_channel.with_open_bin path In_channel.input_all in
  let write path raw = Out_channel.with_open_bin path (fun out -> output_string out raw) in
  let root_dir = "OCTRA_STATE_SYNC_SNAPSHOT_DIR" and active = "OCTRA_STATE_SYNC_CERT" in
  let saved = List.map (fun key -> key, Option.value ~default:"" (Sys.getenv_opt key)) [root_dir; active] in
  let outgoing = Filename.concat data "outgoing.json" in
  let db = D.open_chaindata ~rules (Filename.concat data "chaindata") in
  let store = run (S.open_store (Filename.concat data "irmin_store")) in
  Fun.protect ~finally:(fun () -> List.iter (fun (key, value) -> Unix.putenv key value) saved;
    D.close db; run (S.close store)) (fun () ->
    Unix.putenv root_dir (Filename.concat data "outgoing");
    Unix.putenv active outgoing;
    let floor = D.history_floor db |> get |> Option.get in
    let parent = Octra_core.History_floor.parent_commit floor in
    let set = parent.validator_set and stamp = Float.floor (Unix.gettimeofday ()) -. 1. in
    let head, proof = relay_child data db store rules (Octra_core.Head_manifest.load data |> Option.get) parent stamp in
    let root = head.state_root and ledger = Octra_core.Head_manifest.ledger_state_root head in
    let local at = F.read_committed_epoch_validated ~rules ~chain_id:chain ~validator_set:set ~epoch:at data in
    check "relay unexpectedly has archive" (local 77L = F.Missing);
    let module Records = Octra_core.Pvac_migration_check in
    let address = wallet.Octra_core.Crypto.Wallet.address in
    let records amount at =
      let verdict = Octra_core.Pvac_legacy_public_replay.replay_history ~addr:address [`Assoc
        ["from", `String address; "to_", `String address; "op_type", `String "encrypt"; "amount", `String amount]] in
      Records.create ~chain_id:chain ~snapshot_epoch:78 ~state_root:prior.checkpoint.state_root ~activation_epoch:at
        [Records.{address; source_cipher_hash = hex "source"; total = 1; decision = verdict}] |> get in
    let rows = records "3" 79 in
    let migration = Records.root rows and file = Records.state_path data in
    let row_bytes rows = (Records.to_yojson rows |> get |> Yojson.Safe.pretty_to_string) ^ "\n" in
    if not (Sys.file_exists (Filename.dirname file)) then Unix.mkdir (Filename.dirname file) 0o700;
    let deps = P.{rules = Some rules; migration; data_dir = data; chain_id = chain; store; chaindata = db; wallet;
      force_publish = true; config_hash = (fun () -> Ok prior.checkpoint.config_hash);
      trusted_validator_set = (fun () -> Ok trusted); head = (fun () -> Some head);
      read_finality = local; read_root = local; exporter_set = (fun () -> Ok exporters);
      certificate_path = (fun () -> outgoing); now = Unix.gettimeofday; sleep = Lwt_unix.sleep; info = ignore; warn = ignore} in
    let capture deps = run (P.capture deps ~force:true exporters 79L) in
    let fresh_failure result reason = check "wrong fresh publication outcome"
      (result = Error reason && not (Sys.file_exists outgoing)) in
    let future = records "3" 80 in
    write file (row_bytes future);
    fresh_failure (capture {deps with migration = Records.root future}) "migration floor precedes activation";
    write file (row_bytes (records "4" 79));
    fresh_failure (capture deps) "Failure(\"migration artifact root does not match configured root\")";
    write file (row_bytes rows);
    let issued = capture deps |> get in
    let cert = M.load_certificate outgoing |> get in
    let image = Sync.snapshot_dir data cert.manifest.snapshot_id in
    let row = List.find (fun (f : M.file) -> f.path = Records.state_relative_path) cert.manifest.files in
    check "publisher did not preserve verified record bytes"
      (row.sha256 = hex (row_bytes rows) && read_file (Records.state_path image) = row_bytes rows);
    let rejected () = check "existing snapshot ignored migration assignment"
      (capture {deps with migration = None} = Error "unexpected migration accept state"
       && M.load_certificate outgoing = Ok cert) in
    rejected ();
    let module Archive = Octra_bootstrap.Sync_archive in
    get (Archive.run (Sync.snapshot_root data) (fun owner ->
      Unix.rename image (image ^ ".next"); Archive.mark_stage owner cert.manifest.snapshot_id));
    rejected ();
    check "refused stage was published or lost" (not (Sys.file_exists image) && Sys.file_exists (image ^ ".next"));
    check "authorized stage did not resume" (capture deps = Ok issued && M.load_certificate outgoing = Ok cert);
    check "relay checkpoint differs" (issued = 79L && cert.checkpoint.epoch = issued
      && cert.checkpoint.state_root = root && cert.checkpoint.ledger_state_root = ledger);
    let actual = read_file (Filename.concat (Sync.snapshot_dir data cert.manifest.snapshot_id) R.opening_name) in
    let bytes = Buffer.create 4096 in
    List.iter (fun (v : C.finalize) -> if v.epoch_id >= 12L && v.epoch_id <= 14L then
      let wire = Octra_consensus.C_parent_commit.encode (Option.get v.parent_commit) in
      Buffer.add_int32_be bytes (Int32.of_int (String.length wire)); Buffer.add_string bytes wire) history;
    check "relay parent bytes differ from full history" (actual = Buffer.contents bytes);
    let target = Filename.concat dir "second-recipient" in
    run (fetch ?migration data rules trusted exporters cert ~historic:false ~target);
    check "joining node lost migration records" (read_file (Records.state_path (Filename.concat target "data")) = row_bytes rows);
    let argv = [|Sys.executable_name; "--snapshot-reopen"; Filename.concat target "data"; root|] in
    check "relay recipient did not reopen" (run (Lwt_process.exec (Sys.executable_name, argv)) = Unix.WEXITED 0);
    let refused = Filename.concat data "refused.json" in
    Unix.putenv root_dir (Filename.concat data "refused");
    Unix.putenv active refused;
    let deps = {deps with certificate_path = (fun () -> refused)} in
    let refuse reason result = check ("relay allowed: " ^ reason)
      (result = Error reason && not (Sys.file_exists refused)) in
    refuse "ready root finality is invalid: local row differs"
      (capture {deps with read_root = (fun at -> if at = 77L then F.Invalid "local row differs" else local at)});
    refuse "state sync finality record is missing" (capture {deps with read_finality = (fun _ -> F.Missing)});
    let incoming = Sync.anchor_path data in
    let bytes = read_file incoming in
    Fun.protect ~finally:(fun () -> write incoming bytes) (fun () ->
      M.write_json incoming (M.certificate_json earlier);
      refuse "ready root finality is invalid: snapshot differs from installed floor" (capture deps));
    let prefix = Filename.concat data R.opening_name in
    let original = read_file prefix in
    let changed = Bytes.of_string original in
    Bytes.set changed 0 (Char.chr (1 lxor Char.code original.[0]));
    Fun.protect ~finally:(fun () -> write prefix original) (fun () ->
      write prefix (Bytes.to_string changed);
      match capture deps with
      | Error reason when not (Sys.file_exists refused) -> Printf.printf "case = relay_changed_prefix refused = %s\n%!" reason
      | _ -> failwith "relay published changed evidence");
    let next, _ = relay_child data db store rules head proof (stamp +. 1.) in
    let gap = {deps with head = (fun () -> Some next); read_root = (fun at -> if at = 79L then F.Missing else local at)} in
    refuse "ready root finality is missing" (run (P.capture gap ~force:true exporters 80L));
    check "refusal changed published snapshot" (M.load_certificate outgoing = Ok cert);
    Printf.printf "case = snapshot_relay installed = 78 published = 79 root = %s parents = %d\n%!" root (String.length actual))

let price_rules step index members =
  let module Head = Octra_core.Head_manifest in
  let final = step.A.finalize in
  let head = Head.{schema_version; generation = 10; epoch_id = 10; state_root = local;
    ledger_state_root = Some step.ledger_state_root; irmin_commit = None; txid_hi = final.header.txid_hi;
    txlog_seg = None; txlog_off = None; epochlog_off = None; commit_id = A.finalize_hash final; ts = final.header.ts;
    quorum_cert_hash = None; epoch_index_hash = Some (hex "opening index"); epoch_index_root = Some index} in
  let a, b, c, raw = Price_opening.terms "2" in
  Price_opening.assigned ~ready ~profile:(Octra_core.Reward_profile.encode (terms members))
    (Price_opening.wire (raw [a; b "17"; c])) head

type price_copy = Complete | Missing_fhe | Later_fhe

let price_rows store rules height copy =
  let module Core = Octra_core in
  let book = Core.Fee_opening.read rules |> get |> Option.get in
  List.iter (fun (row : Core.Fee_policy.tariff) ->
    let key = "work_price:" ^ Core.Resource_lanes.to_string row.priced.lane in
    let fhe = key = "work_price:fhe" in
    if fhe && copy = Missing_fhe then run (S.remove_path store ["meta"; key])
    else
      let stamp = float_of_int height +. (if fhe && copy = Later_fhe then 60. else 0.) in
      let at = Core.Reward_time.fee_slot row.priced.clock ~epoch_ts:stamp |> get in
      let state = Core.Fee_policy.open_window row.priced ~height:(Int64.of_int height) ~at ~work:Z.zero |> get in
      run (S.set_meta store key (Core.Fee_policy.encode state))) book.tariffs

let test ?(prices = false) () = Test_workspace.with_dir "snapshot-votes" (fun dir ->
  let store = run (S.open_store (Filename.concat dir "store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let old = C.make_validator_set (List.map fst keys) in
    let weights = [25; 24; 23; 15; 13] in
    let members = List.map2 (fun ((v : C.validator_info), _) w ->
      Octra_core.Validator_entry.{address = v.address; pubkey = v.pubkey; weight = Z.of_int w}) keys weights in
    let update = U.make_weighted ~source_epoch:10L ~activate_epoch:11L members |> get in
    let encoded = U.to_string update in
    let next = U.validator_set update |> get in
    run (S.set_meta store U.pending_meta_key encoded);
    run (S.tag_epoch store 10);
    let proof = run (S.merkle_proof_at_epoch store 10 ["meta"; U.pending_meta_key]) |> get in
    let index = hex "checkpoint start index" in
    let first = I.folded_state_root ~ledger_state_root:proof.ledger_state_root ~epoch_index_root:index in
    let parent set final = C.{certificate = certificate_of_finalize final; validator_set = set} in
    let previous, before, roots = List.init 10 Fun.id |> List.fold_left (fun (prior, before, roots) epoch ->
      let root = hex ("prior " ^ string_of_int epoch) in
      let final = sign old (Int64.of_int epoch) before root prior keys in
      Some (parent old final), root, final :: roots) (None, I.genesis_root, []) in
    let old_final = sign old 10L before first previous keys in
    let step = A.{source = Pending; finalize = old_final; ledger_state_root = proof.ledger_state_root;
      epoch_index_root = index; update = encoded; proof = proof.proof} in
    check "opening state differs" (local = first);
    let rules = if prices then price_rules step index next else balance true in
    let profile = execution rules in
    let other = G.create ~chain_id:"other" ~root_at:(fun _ -> G.Missing) in
    run (S.set_meta store U.active_meta_key encoded);
    run (S.remove_path store ["meta"; U.pending_meta_key]);
    let epoch_index_root = hex "checkpoint end index" in
    let trusted = A.encoded_validator_set old |> get in
    let exporter, secret = List.hd keys in
    let wallet = Octra_core.Crypto.Wallet.{address = exporter.address; pub = Base64.encode_exn exporter.pubkey;
      priv = Base64.encode_exn secret} in
    let exporters = M.validator_set_of_entries [wallet.address ^ ":" ^ wallet.pub] |> get in
    let entries = List.map (fun (v : C.validator_info) -> v.address ^ ":" ^ v.pubkey) trusted.validators in
    Unix.putenv "OCTRA_STATE_SYNC_ENABLE" "1";
    Unix.putenv "OCTRA_STATE_SYNC_SNAPSHOT_DIR" (Filename.concat dir "archives");
    Unix.putenv "OCTRA_VALIDATORS" (String.concat "," entries);
    Unix.putenv "OCTRA_STATE_SYNC_EXPORTERS" (wallet.address ^ ":" ^ wallet.pub);
    let module Core = Octra_core in
    let source = terms next in
    let private_keys = List.map (fun (_, bytes) -> E.priv_of_octets bytes |> Result.get_ok) keys in
    let initial, note = Restart_money.prepare store source ~keys:private_keys ~height:10 ~stamp:10. in
    let opening = Core.Reward_cycle.start_period initial ~id:0L ~stake:next.total_weight |> get in
    let period = Option.get opening.period in
    let credits = List.map (fun (address, _) -> address, Z.zero) next.weights in
    let shares = Core.Reward_share.start ~carry:Z.zero opening ~validators:next ~credits |> get in
    let time = Core.Reward_time.create source.context.clock ~period:0L ~first:0 ~opening:period.opening ~validators:next |> get in
    List.iter (fun (key, value) -> run (S.set_meta store key value))
      (List.map (fun (address, _) -> Core.Reward_payout.credit_key address, "0") credits @ [
        Core.Reward_profile.key, Core.Reward_profile.encode source; Core.Reward_payout.money_key, Core.Reward_cycle.encode opening;
        Core.Reward_ready.meta_key, Core.Reward_time.encode time; Core.Reward_payout.shares_key, Core.Reward_share.encode shares;
        Core.Reward_epoch.pool_key, "0";
        "total_supply", Z.to_string (Option.get (Octra_core.Reward_cycle.total opening)); "emission_remaining", Z.to_string opening.remaining]);
    let cursor = ref 10 in
    let saved_manifest = ref None in
    let earlier = ref None in
    let evaluate ?(copy = Complete) height ids historic assigned =
      for epoch = !cursor + 1 to height do note epoch (float_of_int epoch) done;
      cursor := height;
      run (S.set_meta store Core.Reward_epoch.epoch_key (string_of_int height));
      if prices then price_rows store rules height copy;
      let module Exec = Octra_core.Epoch_exec in
      let module Roots = Octra_bootstrap.Root_win in
      let plan = Option.get (G.validator_quorum_activation rules) in
      let marker = Exec.execution_marker_to_string {epoch = height; profile = Option.get (profile ~chain_id:chain ~epoch:height)} |> get in
      List.iter (fun (key, value) -> run (S.set_meta store key value))
        [Exec.execution_meta_key, marker; "last_epoch", string_of_int height; "current_epoch", string_of_int (height + 1)];
      let ledger_state_root = run (S.state_hash store) in
      let state_root = I.folded_state_root ~ledger_state_root ~epoch_index_root in
      let signers = List.map (List.nth keys) ids in
      let rec extend epoch prior before history =
        if epoch = height then sign next (Int64.of_int epoch) before state_root prior signers, history
        else
          let root = hex ("signed height " ^ string_of_int epoch) in
          let block = sign next (Int64.of_int epoch) before root prior (List.filteri (fun i _ -> i < 3) keys) in
          extend (epoch + 1) (Some (parent next block)) root (block :: history) in
      let final, history = extend 11 (Some (parent old old_final)) first (old_final :: roots) in
      let values = List.filteri (fun index _ -> index < Roots.width) history in
      let reads = ref [] in
      let rows = Array.of_list history in
      let row epoch =
        let v = rows.(height - 1 - Int64.to_int epoch) in
        check "snapshot input height differs" (v.epoch_id = epoch); v in
      let read epoch =
        reads := epoch :: !reads;
        Option.to_result ~none:"archived parent missing" (row epoch).parent_commit in
      let anchor = A.make ~steps:[step] ~finalize:final ~validator_set:next in
      let path = A.encode anchor in
      let now = Unix.gettimeofday () |> Int64.of_float in
      let cp = K.{chain_id = chain; epoch = Int64.of_int height; state_root; ledger_state_root; txid_hi = 0L;
        config_hash = hex "configuration"; validator_set_hash = I.raw_hex (Octra_consensus.C_config.validator_set_hash next);
        quorum_cert_hash = Some (A.finalize_hash final); epoch_index_hash = Some (hex "epoch"); epoch_index_root = Some epoch_index_root;
        created_at = now; valid_until = Int64.add now 1200L} in
      let snapshot = Sync.snapshot_dir dir (K.hash cp |> get) in
      let head = Octra_core.Head_manifest.{schema_version; generation = height; epoch_id = height; state_root;
        ledger_state_root = Some cp.ledger_state_root; irmin_commit = run (S.get_commit_hash store); txid_hi = 0L;
        txlog_seg = None; txlog_off = None; epochlog_off = None; commit_id = A.finalize_hash final; ts = final.header.ts;
        quorum_cert_hash = cp.quorum_cert_hash; epoch_index_hash = cp.epoch_index_hash; epoch_index_root = cp.epoch_index_root} in
      let module Capture = Octra_bootstrap.Sync_capture in
      let record = Octra_node_runtime.Consensus_finality_journal.{finalize = final; validator_set = next; bundle = None} in
      let prepared = run (Octra_node_runtime.Sync_publish.prepare ?policy:(G.table_quorum rules) ~chain_id:chain
        ~config_hash:cp.config_hash ~trusted_validator_set:trusted ~validator_set:next ~steps:[step] ~head record) in
      check "publisher quorum differs" (Result.is_ok prepared = assigned);
      let read = if height <> 4109 then read else
        let module F = Octra_node_runtime.Consensus_finality_journal in
        let journal epoch = F.read_committed_epoch ~rules ~chain_id:chain ~epoch dir in
        let put (f : C.finalize) =
          F.persist_certificate dir ~validator_set:next f;
          F.persist_bundle ~rules dir f {tx_hashes = []; txs = []; receipts_json = []};
          F.promote_applied ~rules dir ~epoch:f.epoch_id ~state_root:f.header.proposed_state_root in
        let prior () = M.verify_certificate_lwt ~rules ~validator_set:trusted ~exporter_set:exporters
          (get (M.load_certificate (Option.get !saved_manifest))) in
        let parents read = run (Octra_node_runtime.Sync_publish.parent_reader
          ~rules ~data_dir:dir ~head:final.epoch_id ~plan ~read prior) in
        Core.Head_manifest.atomic_write dir head;
        let missing = parents (fun _ -> F.Missing) in
        check "recent missing journal row used an older snapshot"
          (missing 14L = Error "snapshot opening record missing");
        put (row 14L);
        put final;
        check "finality row missing before rotation" (match journal 14L with F.Valid _ -> true | _ -> false);
        let stored epoch =
          if epoch > cp.epoch then journal epoch else begin
            reads := epoch :: !reads;
            if epoch <= 14L then journal epoch else F.Valid {record with finalize = row epoch}
          end in
        let attached = parents stored in
        let successor = sign next 4110L state_root state_root (Some (parent next final)) keys in
        put successor;
        check "rotation retained the ordinary journal row" (journal 14L = F.Missing);
        let commit_id = A.finalize_hash successor in
        Core.Head_manifest.atomic_write dir {head with generation = head.generation + 1; epoch_id = 4110;
          ts = successor.header.ts; commit_id; quorum_cert_hash = Some commit_id};
        let other = sign next 4110L state_root (hex "other state") (Some (parent next final)) keys in
        let different = parents (fun at -> if at = 4110L then F.Valid {record with finalize = other} else F.Missing) in
        check "unmatched durable head authorized a retired row" (different 14L = Error "snapshot opening record missing");
        let invalid = parents (fun _ -> F.Invalid "invalid journal row") in
        check "invalid recent row used previous evidence" (invalid 14L = Error "invalid journal row");
        let prior_file = Option.get !saved_manifest in
        let window = Filename.concat (Filename.dirname prior_file) Roots.name in
        let original = In_channel.with_open_bin window In_channel.input_all in
        let write raw = Out_channel.with_open_bin window (fun out -> output_string out raw) in
        Fun.protect ~finally:(fun () -> write original) (fun () ->
          write (Roots.encode []);
          check "changed signed ready window supplied a parent"
            (Result.is_error (parents journal 14L)));
        fun at ->
          let proof = attached at in
          if at = 12L && Result.is_ok proof then
            check "publisher read rotating history after exporting the ledger"
              (not (Sys.file_exists (Filename.concat (snapshot ^ ".next") "ledger.dat")));
          proof in
      ignore (run (Capture.build ~opening:(rules, plan, anchor, read) Capture.{data_dir = dir; head; store; roots = values}
        ~target:snapshot) |> get);
      check "archive read unexpected records" (!reads = List.init (max 0 (height - 76)) (fun i -> Int64.of_int (12 + i)));
      let sign_snapshot () =
        let draft = M.build ~checkpoint:cp ~source_dir:snapshot ~chunk_size:M.chunk_size_min |> get in
        M.{checkpoint = cp; checkpoint_hash = draft.checkpoint_hash; manifest = draft.manifest;
          manifest_hash = draft.manifest_hash; authority = Finalized path;
          exporter_signatures = [M.make_exporter_signature ~wallet draft.manifest |> get]} in
      if height = 78 then begin
        let file = Filename.concat snapshot Roots.opening_name in
        let saved = Filename.concat dir "saved_parents" in
        Unix.rename file saved;
        Fun.protect ~finally:(fun () -> Unix.rename saved file) (fun () ->
          let missing = sign_snapshot () in
          let result = M.verify_reference_certificate ~rules ~validator_set:trusted ~exporter_set:exporters missing in
          check "missing signed history accepted" (result = Error "snapshot opening file differs"));
        let plan = {plan with anchor_state_root = hex "another opening"} in
        check "different deep opening accepted"
          (Roots.check_opening ~rules ~plan ~anchor ~values snapshot = Error "snapshot rule anchor differs")
      end;
      let cert = sign_snapshot () in
      if height = 25000 then begin
        let file = List.find (fun (f : M.file) -> f.path = Roots.opening_name) cert.manifest.files in
        check "opening history did not cross the prior file limit"
          (file.size > 32_000_000L && List.length file.chunks > 1);
        let path = Filename.concat snapshot file.path in
        let source () = Roots.saved_parent ~checkpoint:cp.epoch ~size:file.size ~sha256:file.sha256 path in
        let same read at =
          let encode = Octra_consensus.C_parent_commit.encode in
          Result.map encode (read at) = Ok (encode (Option.get (row at).parent_commit)) in
        check "saved history lost the first attached vote" (same (source ()) 12L);
        let later = source () and recent = Int64.sub cp.epoch (Int64.of_int (Roots.width + 1)) in
        check "saved history starts on a different vote" (same later recent);
        let fd = Unix.openfile path [Unix.O_RDWR] 0 in
        Fun.protect ~finally:(fun () -> Unix.close fd) (fun () ->
          let seek () = ignore (Unix.LargeFile.lseek fd (Int64.pred file.size) Unix.SEEK_SET) in
          let last = Bytes.create 1 in
          seek (); check "last vote missing" (Unix.read fd last 0 1 = 1);
          let replace value = seek (); check "last vote not written" (Unix.write fd value 0 1 = 1) in
          Fun.protect ~finally:(fun () -> replace last) (fun () ->
            replace (Bytes.make 1 (Char.chr (Char.code (Bytes.get last 0) lxor 1)));
            check "saved history accepted a changed unread chunk" (Result.is_error (later 12L));
            check "changed signed history was accepted"
              (Result.is_error (Roots.check_opening ~rules ~plan ~anchor ~values snapshot))));
        Printf.printf "case = long_opening bytes = %Ld chunks = %d\n%!" file.size (List.length file.chunks)
      end;
      if height = 77 then earlier := Some cert;
      let file = Sync.snapshot_certificate_path snapshot in
      M.write_json file (M.certificate_json cert);
      if height = 78 then saved_manifest := Some file;
      Unix.putenv "OCTRA_STATE_SYNC_CERT" file;
      Unix.putenv "OCTRA_CONSENSUS_CONFIG_HASH" cp.config_hash;
      List.iter (fun (graph, allowed) ->
        let verified = M.verify_reference_certificate ?rules:graph ~validator_set:trusted ~exporter_set:exporters cert in
        let error = if graph = None && height > 76 then "snapshot opening file differs" else "finality qc quorum" in
        check "reference quorum differs" (verified = if allowed then Ok cert else Error error);
        if not prices then begin
          let module History = Octra_bootstrap.Claim_chain in
          let reads = ref [] in
          let read_finality at = reads := at :: !reads; Ok (row at) in
          let result = History.read ~rules:graph ~chain_id:chain ~config_hash:cp.config_hash
            ~validator_set:trusted ~exporter_set:exporters ~certificate:cert
            ~first_epoch:(height - 1) ~max_epochs:2 ~read_finality in
          match result with
          | Error why -> check "migration history refused another quorum" (not allowed && why = error && !reads = [])
          | Ok history ->
            check "migration history read outside the assigned range"
              (allowed && !reads = [Int64.pred cp.epoch]);
            List.iter (fun mode ->
              check "migration history lost the assigned execution rules" (mode history ~epoch:height = Ok (Option.is_some graph));
              check "migration history accepted an unread epoch" (Result.is_error (mode history ~epoch:(height - 2))))
              [History.math; History.proof_key]
        end;
        expect_http dir graph trusted exporters cert allowed)
        [Some rules, assigned; None, historic; Some rules, assigned];
      check "other network verified snapshot" (Result.is_error
        (M.verify_reference_certificate ~rules:other ~validator_set:trusted ~exporter_set:exporters cert));
      expect_http dir (Some other) trusted exporters cert false;
      let module Client = Octra_bootstrap.State_sync_client in
      let module Roots = Octra_bootstrap.Root_win in
      let child = sign next (Int64.of_int (height + 1)) state_root (hex "later checkpoint") (Some (parent next final)) keys in
      List.iter (fun (graph, allowed) ->
        let policy = Option.bind graph G.table_quorum in
        check "linked parent quorum differs" (Result.is_ok (Roots.verify ?policy ~anchor:child [final]) = allowed);
        check "checkpoint floor quorum differs" (Result.is_ok (Client.floor_of_certificate ?rules:graph cert) = allowed))
        [None, historic; Some rules, assigned];
      if height = 11 && assigned && not historic then begin
        let module Store = Octra_core.Store_chaindata in
        let floor = Client.floor_of_certificate ~rules cert |> get in
        Test_workspace.with_dir "floor-policy" (fun path ->
          let store = Store.open_chaindata path in
          Fun.protect ~finally:(fun () -> Store.close store) (fun () ->
            check "other floor policy accepted" (Result.is_error (Store.seed_history_floor store floor));
            check "refused floor changed store" (Store.history_floor store = Ok None && store.next_txid = 0L)));
        let different = hex "different opening" in
        let fork = sign old 10L before different previous keys in
        let tip = sign next 11L different state_root (Some (parent old fork)) (List.map (List.nth keys) ids) in
        let bytes = A.make ~steps:[step] ~finalize:tip ~validator_set:next |> A.encode in
        Test_workspace.with_dir "snapshot-opening" (fun path ->
          let channel = open_out_bin (Filename.concat path Roots.name) in
          Fun.protect ~finally:(fun () -> close_out channel) (fun () -> output_string channel (Roots.encode (fork :: roots)));
          let actual = Octra_bootstrap.State_sync_verify.checkpoint_roots ~rules {cert with authority = Finalized bytes} path in
          check "different signed opening accepted" (actual = Error "snapshot rule anchor differs"))
      end;
      if prices then begin
        let live = Filename.concat dir "installed" in
        let receive target cert = run (fetch dir rules trusted exporters cert ~historic ~target) in
        let refuse name why cert =
          let target = Filename.concat dir name and prior = Opening_pair.files live in
          (match receive target cert with
           | () -> failwith ("snapshot published: " ^ name)
           | exception Failure reason when reason = why -> ());
          check "refused snapshot marked ready" (not (Sys.file_exists (Filename.concat target "snapshot_verified.json"))
            && not (Sys.file_exists (Sync.anchor_path (Filename.concat target "data"))));
          check "installed copy changed" (Opening_pair.files live = prior) in
        match copy with
        | Missing_fhe -> refuse "missing-price" "fee window missing: work_price:fhe" cert
        | Later_fhe -> refuse "later-price" "stored fee window differs: work_price:fhe" cert
        | Complete ->
          receive live cert;
          let data = Filename.concat live "data" in
          check "priced snapshot not marked ready" (Sys.file_exists (Filename.concat live "snapshot_verified.json"));
          run (Octra_bootstrap.State_sync_verify.verify ~rules ~execution_profile:profile cp data) |> get;
          Core.Head_manifest.atomic_write snapshot {head with ts = head.ts +. 0.001};
          let later = sign_snapshot () in
          M.write_json file (M.certificate_json later);
          refuse "different-time" "restored HEAD time differs from finality" later
      end else if assigned then begin
        let target = Filename.concat dir (Printf.sprintf "install-%d-%d" height (List.length ids)) in
        run (fetch dir rules trusted exporters cert ~historic ~target);
        check "snapshot was not installed" (Sys.file_exists (Filename.concat target "snapshot_verified.json"));
        let argv = [|Sys.executable_name; "--snapshot-reopen"; Filename.concat target "data"; state_root|] in
        check "snapshot process failed" (run (Lwt_process.exec (Sys.executable_name, argv)) = Unix.WEXITED 0);
        if height = 78 then relay dir rules trusted exporters wallet (Filename.concat target "data") cert (Option.get !earlier) history
      end;
      let voters = A.encoded_validator_set next |> get in
      let checkpoint = {cp with K.validator_set_hash = M.set_hash voters} in
      let sign id =
        let (member : C.validator_info), secret = List.nth keys id in
        let w = Octra_core.Crypto.Wallet.{address = member.address; pub = Base64.encode_exn member.pubkey;
          priv = Base64.encode_exn secret} in
        K.make_signature ~wallet:w checkpoint |> get in
      let signatures = List.map sign ids |> List.sort (fun a b -> String.compare a.K.signer b.K.signer) in
      List.iter (fun (policy, allowed) ->
        let result = K.verify_quorum ?policy ~validator_set:voters checkpoint signatures in
        check "signed checkpoint quorum differs" (Result.is_ok result = allowed))
        [None, historic; G.table_quorum rules, assigned];
      Printf.printf "case = snapshot height = %d votes = %d weight = %d historical = %b assigned = %b\n%!" height (List.length ids)
        (List.fold_left (fun sum id -> sum + List.nth weights id) 0 ids) historic assigned in
    if prices then List.iter (fun copy -> evaluate ~copy 11 [0; 1; 2] false true)
      [Complete; Missing_fhe; Later_fhe]
    else begin
      evaluate 11 [0; 1; 2] false true;
      evaluate 11 [0; 3; 4] false false;
      evaluate 11 [0; 1; 2; 3; 4] true true;
      List.iter (fun height -> evaluate height [0; 1; 2] false true) [74; 75; 76; 77];
      evaluate 78 [0; 1; 2] false true;
      evaluate 4109 [0; 1; 2] false true;
      evaluate 25000 [0; 1; 2] false true
    end))