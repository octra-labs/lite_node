(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Octra_consensus

module Driver = C_driver

let assert_msg cond msg =
  if not cond then failwith msg

let validator address =
  C_types.{ address; pubkey = String.make 32 '\x01' }

let header ~chain_id ~epoch_id ~creator_addr =
  C_types.{
    proto_version = C_types.proto_version_current;
    chain_id;
    epoch_id;
    prev_state_root = String.make 32 '\x02';
    tx_list_hash = String.make 32 '\x03';
    receipt_root = C_hash.receipt_root [];
    proposed_state_root = String.make 32 '\x04';
    parent_commit_hash = Octra_net.Hash_domain.nil_hash;
    creator_addr;
    txid_hi = 0L;
    ts = 0.0;
  }

let has_vote outputs =
  List.exists (function C_engine.SendVote _ -> true | _ -> false) outputs

let has_propose outputs =
  List.exists (function C_engine.SendPropose _ -> true | _ -> false) outputs

let has_finalize outputs =
  List.exists (function C_engine.SendFinalize _ | C_engine.Finalized _ -> true | _ -> false) outputs

let make_finalize header =
  let proposal_id = C_hash.proposal_id header in
  C_types.{
    chain_id = header.chain_id;
    epoch_id = header.epoch_id;
    commit_round = 0;
    header;
    proposal_id;
    precommits = [];
    parent_commit = None;
  }

let check_finalize_retention () =
  let chain_id = "finalize-retention-test" in
  let a = validator "octAAAA" in
  let validator_set = C_types.make_validator_set [a] in
  let engine =
    C_engine.create
      ~chain_id
      ~my_addr:a.address
      ~validator_set
      ~start_height:30L
      ~can_vote:(fun () -> true)
  in
  let batch =
    header ~chain_id ~epoch_id:30L ~creator_addr:a.address
    |> make_finalize
  in
  assert_msg
    (C_engine.accept_finalize_batch engine batch)
    "finalize batch is accepted";
  engine.C_engine.outputs <- [];
  assert_msg
    (has_finalize (C_engine.drain_outputs engine))
    "accepted finalize survives output reset";
  assert_msg
    (C_engine.accept_finalize_batch engine batch)
    "pending finalize accepts an identical retry";
  assert_msg
    (has_finalize (C_engine.drain_outputs engine))
    "pending finalize is delivered again";
  assert_msg
    (C_engine.ack_finalized engine batch)
    "applied finalize is acknowledged";
  assert_msg
    (not (C_engine.ack_finalized engine batch))
    "finalize cannot be acknowledged twice";
  assert_msg
    (not (C_engine.accept_finalize_batch engine batch))
    "completed finalize is not accepted again";
  assert_msg
    (not (has_finalize (C_engine.drain_outputs engine)))
    "completed finalize is not delivered again"

let check_future_validator_cutoff () =
  let chain_id = "transition-test" in
  let a = validator "octAAAA" in
  let b = validator "octBBBB" in
  let c = validator "octCCCC" in
  let vs2 = C_types.make_validator_set [a; b] in
  let vs3 = C_types.make_validator_set [a; b; c] in
  let node_c = C_engine.create
    ~chain_id
    ~my_addr:c.address
    ~validator_set:vs2
    ~start_height:10L
    ~can_vote:(fun () -> true) in
  let h10 = header ~chain_id ~epoch_id:10L ~creator_addr:a.address in
  C_engine.do_propose node_c h10 [] ~sign_fn:(fun _ -> String.make 64 '\x05');
  let before_self = C_engine.drain_outputs node_c in
  assert_msg (not (has_propose before_self)) "future validator cannot propose before activation";
  assert_msg (not (has_vote before_self)) "future validator cannot vote before activation";
  let proposal = C_types.{
    chain_id;
    epoch_id = 10L;
    round = 0;
    valid_round = None;
    header = h10;
    tx_hashes = [];
    parent_commit = None;
    proposer = a.address;
    signature = String.make 64 '\x06';
  } in
  C_engine.on_propose node_c proposal
    ~verify_fn:(fun _ _ _ -> true)
    ~execute_fn:(fun _ -> true)
    ~sign_fn:(fun _ -> String.make 64 '\x07');
  let before_remote = C_engine.drain_outputs node_c in
  assert_msg
    (not (has_vote before_remote))
    "future validator verifies proposal without voting";
  assert_msg
    (not (has_finalize before_remote))
    "future validator does not finalize alone before activation";
  C_engine.replace_validator_set node_c vs3;
  C_engine.start_height node_c 11L;
  ignore (C_engine.drain_outputs node_c);
  let h11 = header ~chain_id ~epoch_id:11L ~creator_addr:c.address in
  C_engine.do_propose node_c h11 [] ~sign_fn:(fun _ -> String.make 64 '\x08');
  let after_activation = C_engine.drain_outputs node_c in
  assert_msg (has_propose after_activation) "activated validator can propose";
  assert_msg (has_vote after_activation) "activated validator can vote"

let make_swarm ~chain_id ~addr =
  let pubkey_raw = String.make 32 '\x09' in
  let swarm_config = Octra_net.P2p_swarm.{
    listen_port = 0;
    chain_id;
    node_id = Octra_net.P2p_handshake.node_id_of_pubkey pubkey_raw;
    node_addr = addr;
    pubkey_raw;
    consensus_config_hash = String.make 32 '\x00';
    binary_hash = String.make 32 '\x00';
    require_binary_hash = false;
    upgrade_plan = None;
    profile_plan = [];
    allowed_pubkeys = [];
    bootstrap_peers = [];
    max_peers = 0;
    sign_fn = (fun _ -> String.make 64 '\x09');
    best_epoch_fn = (fun () -> 0L);
    best_root_fn = (fun () -> String.make 32 '\x00');
  } in
  Octra_net.P2p_swarm.create swarm_config

let check_profile_offer () =
  Mirage_crypto_rng_unix.use_default ();
  let priv, pub = Mirage_crypto_ec.Ed25519.generate () in
  let pubkey = Mirage_crypto_ec.Ed25519.pub_to_octets pub in
  let node_id = Octra_net.P2p_handshake.node_id_of_pubkey pubkey in
  let sign value = Mirage_crypto_ec.Ed25519.sign ~key:priv value in
  let offer =
    Octra_net.P2p_handshake.make_profile
      ~chain_id:"profile-test"
      ~node_id
      ~epoch:20L
      ~config_hash:(String.make 32 '\x0a')
      ~sign_fn:sign
  in
  let decoded =
    offer
    |> Octra_net.P2p_handshake.encode_profile
    |> Octra_net.P2p_handshake.decode_profile
  in
  assert_msg
    (Octra_net.P2p_handshake.validate_profile
       ~chain_id:"profile-test"
       ~node_id
       ~pubkey
       decoded
     = Ok ())
    "signed profile offer is valid";
  let changed = { decoded with config_hash = String.make 32 '\x0b' } in
  assert_msg
    (Result.is_error
       (Octra_net.P2p_handshake.validate_profile
          ~chain_id:"profile-test"
          ~node_id
          ~pubkey
          changed))
    "changed profile offer is rejected";
  assert_msg
    (Result.is_error
       (Octra_net.P2p_handshake.validate_profile
          ~chain_id:"other-chain"
          ~node_id
          ~pubkey
          decoded))
    "cross-chain profile offer is rejected";
  let changed_epoch = { decoded with epoch = 21L } in
  assert_msg
    (Result.is_error
       (Octra_net.P2p_handshake.validate_profile
          ~chain_id:"profile-test"
          ~node_id
          ~pubkey
          changed_epoch))
    "changed profile epoch is rejected"

let check_profile_switch () =
  let old_hash = String.make 32 '\x0c' in
  let new_hash = String.make 32 '\x0d' in
  let binary_hash = String.make 32 '\x10' in
  let plan = Some Octra_net.P2p_upgrade_plan.{
    activate_epoch = 20L;
    target_binary_hash = binary_hash;
    target_config_hash = new_hash;
    rollback = None;
  } in
  assert_msg
    (Octra_net.P2p_swarm.keep_profile
       ~target:new_hash
       ~current:old_hash
       ~offered:(Some new_hash))
    "offered target keeps an existing session";
  assert_msg
    (Octra_net.P2p_swarm.keep_profile
       ~target:new_hash
       ~current:new_hash
       ~offered:None)
    "target handshake keeps a new session";
  assert_msg
    (not
       (Octra_net.P2p_swarm.keep_profile
          ~target:new_hash
          ~current:old_hash
          ~offered:None))
    "old session without an offer is removed";
  let pubkey_raw = String.make 32 '\x0e' in
  let swarm =
    Octra_net.P2p_swarm.create
      Octra_net.P2p_swarm.{
        listen_port = 1;
        chain_id = "profile-switch-test";
        node_id = Octra_net.P2p_handshake.node_id_of_pubkey pubkey_raw;
        node_addr = "oct-profile";
        pubkey_raw;
        consensus_config_hash = old_hash;
        binary_hash;
        require_binary_hash = true;
        upgrade_plan = plan;
        profile_plan = [{
          epoch = 20L;
          config_hash = new_hash;
          profile_hash = String.make 32 '\x0f';
        }];
        allowed_pubkeys = [];
        bootstrap_peers = [];
        max_peers = 0;
        sign_fn = (fun _ -> String.make 64 '\x00');
        best_epoch_fn = (fun () -> 19L);
        best_root_fn = (fun () -> String.make 32 '\x00');
      }
  in
  let before = Octra_net.P2p_swarm.make_my_hello swarm in
  assert_msg
    (Octra_net.P2p_swarm.hello_current swarm before)
    "current handshake is accepted before activation";
  let scheduled =
    Octra_net.P2p_upgrade_plan.handshake_hash
      ~epoch:19L
      ~config_hash:old_hash
      ~binary_hash
      ~require_binary_hash:true
      plan
  in
  assert_msg
    (String.equal before.consensus_config_hash scheduled)
    "profile switch preserves the scheduled handshake before activation";
  let first =
    Octra_net.P2p_swarm.switch_profile swarm ~epoch:20L
    |> Lwt_main.run
    |> Result.get_ok
  in
  assert_msg
    (String.equal first (String.make 32 '\x0f'))
    "profile switch returns the runtime profile";
  assert_msg
    (String.equal (Octra_net.P2p_swarm.config_hash swarm) new_hash)
    "profile switch changes the handshake hash";
  assert_msg
    (not (Octra_net.P2p_swarm.hello_current swarm before))
    "crossing handshake is rejected after activation";
  let after = Octra_net.P2p_swarm.make_my_hello swarm in
  assert_msg
    (Octra_net.P2p_swarm.hello_current swarm after)
    "current handshake is accepted after activation";
  let active =
    Octra_net.P2p_upgrade_plan.handshake_hash
      ~epoch:20L
      ~config_hash:new_hash
      ~binary_hash
      ~require_binary_hash:true
      plan
  in
  assert_msg
    (String.equal after.consensus_config_hash active)
    "profile switch advances the wire epoch at a shared edge";
  let repeated =
    Octra_net.P2p_swarm.switch_profile swarm ~epoch:20L
    |> Lwt_main.run
    |> Result.get_ok
  in
  assert_msg
    (String.equal repeated first)
    "profile switch is idempotent"

let check_profile_plan () =
  let module W = Octra_net.P2p_swarm in
  let module H = Octra_net.P2p_handshake in
  let module C = Octra_net.P2p_conn in
  let chain_id = "profile-plan-test" in
  let old_hash = String.make 32 'a' in
  let first = W.{
    epoch = 1_500_000L;
    config_hash = String.make 32 'b';
    profile_hash = String.make 32 'c';
  } in
  let second = W.{
    epoch = 1_510_000L;
    config_hash = String.make 32 'd';
    profile_hash = String.make 32 'e';
  } in
  let key = Mirage_crypto_ec.Ed25519.priv_of_octets (String.make 32 'f')
    |> Result.get_ok in
  let pubkey_raw = Mirage_crypto_ec.Ed25519.pub_of_priv key
    |> Mirage_crypto_ec.Ed25519.pub_to_octets in
  let sign_fn value = Mirage_crypto_ec.Ed25519.sign ~key value in
  let base = make_swarm ~chain_id ~addr:"octProfile" in
  let run offered reverse =
    let head = ref 1_499_999L in
    let local = W.create { base.W.config with
      listen_port = 1;
      consensus_config_hash = old_hash;
      profile_plan = [first; second];
      max_peers = 2;
      best_epoch_fn = (fun () -> !head);
    } in
    let remote = W.create { base.W.config with
      listen_port = 2;
      node_id = H.node_id_of_pubkey pubkey_raw;
      pubkey_raw;
      consensus_config_hash = old_hash;
      binary_hash = String.make 32 'g';
      profile_plan = offered;
      sign_fn;
    } in
    let hello = W.make_my_hello remote in
    local.W.running <- true;
    let fd, writer = Lwt_unix.pipe () in
    let conn = C.create ~peer_class:Octra_net.P2p_frame_budget.Validator
      fd ~peer_id:hello.node_id ~addr:"profile-peer" ~direction:C.Inbound in
    Fun.protect
      ~finally:(fun () ->
        Lwt_main.run (Lwt.join [C.close conn; Lwt_unix.close writer]))
      (fun () ->
        assert_msg (W.add_peer local ~generation:local.W.generation conn hello)
          "prior profile accepts peer";
        assert_msg (W.wire_epoch local = 1_499_999L) "future profile not selected";
        let frames =
          let open Lwt.Syntax in
          let* _, frames = Lwt.both
            (W.send_profile remote conn)
            (Lwt_list.map_s (fun _ -> Lwt_mvar.take conn.C.write_queue) offered)
          in
          Lwt.return frames
        in
        let frames = Lwt_main.run (Lwt.pick [
          frames;
          (let open Lwt.Syntax in
           let* () = Lwt_unix.sleep 1.0 in
           Lwt.fail_with "profile frames missing");
        ]) in
        assert_msg
          (List.map (fun frame ->
             assert_msg (frame.Octra_net.P2p_frame.msg_type = Octra_net.P2p_frame.msg_profile)
               "profile frame type";
             let value = H.decode_profile frame.payload in
             value.H.epoch, value.config_hash) frames
           = List.map (fun profile -> profile.W.epoch, profile.config_hash) offered)
          "profile frames preserve plan";
        let deliver frames = Lwt_main.run (Lwt_list.iter_s (fun frame ->
          W.handle_profile local conn frame.Octra_net.P2p_frame.payload) frames) in
        deliver (if reverse then List.rev frames else frames);
        deliver [List.hd frames];
        let extra = H.make_profile ~chain_id ~node_id:hello.node_id
          ~epoch:1_510_001L ~config_hash:old_hash ~sign_fn in
        Lwt_main.run (W.handle_profile local conn (H.encode_profile extra));
        let peer = Hashtbl.find local.W.profiles hello.node_id in
        assert_msg
          (List.sort compare peer.W.offered
           = List.map (fun profile -> profile.W.epoch, profile.config_hash) offered)
          "offers retain each epoch without duplicates";
        let switch epoch = W.switch_profile local ~epoch |> Lwt_main.run in
        assert_msg (switch first.epoch = Ok first.profile_hash) "first profile selected";
        assert_msg (switch first.epoch = Ok first.profile_hash) "first profile repeat";
        assert_msg (C.is_connected conn) "first offer keeps peer";
        assert_msg (W.wire_epoch local = first.epoch) "first wire epoch advances";
        assert_msg (not (W.hello_current local hello)) "prior hello rejected after switch";
        let middle = W.make_my_hello local in
        assert_msg (W.hello_current local middle) "first profile hello accepted";
        head := 1_509_998L;
        assert_msg (W.wire_epoch local = !head) "second wire epoch waits";
        head := 1_509_999L;
        assert_msg (switch second.epoch = Ok second.profile_hash) "second profile selected";
        assert_msg (W.config_hash local = second.config_hash) "second network hash selected";
        let keep = List.length offered = 2 in
        assert_msg (C.is_connected conn = keep) "second offer decides peer retention";
        assert_msg (W.peer_ids local = if keep then [hello.node_id] else [])
          "second profile peer set";
        assert_msg (W.wire_epoch local = second.epoch) "second wire epoch advances";
        assert_msg (not (W.hello_current local middle)) "first hello rejected after switch";
        assert_msg (switch second.epoch = Ok second.profile_hash) "second profile repeat";
        assert_msg
          (switch first.epoch = Error "profile switch precedes active profile")
          "earlier profile rejected";
        assert_msg (Result.is_error (switch 1_510_001L)) "unknown profile rejected";
        assert_msg (W.config_hash local = second.config_hash) "rejection preserves profile";
        assert_msg (C.is_connected conn = keep) "rejection preserves peer";
        head := 1_510_001L;
        assert_msg (W.wire_epoch local = !head) "wire epoch follows committed head";
        assert_msg (W.hello_current local (W.make_my_hello local))
          "second profile hello accepted")
  in
  run [first; second] false;
  run [first; second] true;
  run [first] false

let make_policy_driver policy ~chain_id ~my_addr ~initial_vs ~target_vs ~activate_epoch =
  let cfg = Driver.{
    activate_epoch;
    validator_set = target_vs;
    fingerprint = "transition-fp";
    eviction = None;
  } in
  let config = Driver.{
    chain_id;
    my_addr;
    sign_fn = (fun _ -> String.make 64 '\x01');
    verify_fn = (fun _ _ _ -> true);
    role_can_vote = (fun () -> true);
    can_vote = (fun () -> true);
    execute_fn = (fun _ -> true);
    verify_proposal = (fun _ ->
      Lwt.return Octra_consensus.C_driver.Proposal_accept);
    verify_parent_commit = (fun ~epoch_id:_ _ -> Ok ());
    on_finalized = (fun ~validator_set:_ _ -> Lwt.return_unit);
    make_proposal = (fun _ -> Lwt.return_none);
    before_precommit_broadcast = (fun ~epoch_id:_ ~round:_ ~proposal_id:_
      ~proposed_state_root:_ ~txid_hi:_ ~proposal_wire:_ ~vote_wire:_ ->
      Lwt.return_true);
    lookup_epoch_root = (fun _ -> None);
    local_head_epoch = (fun () -> 0L);
    lookup_bundle = (fun _ -> None);
    lookup_catchup_range = (fun ~from_epoch:_ ~max_epochs:_ -> `NotFound);
    on_resource_attestation = (fun _ -> Lwt.return_unit);
    scheduled_validator_set_config = Some cfg;
    load_scheduled_validator_set_config = (fun () -> Lwt.return_none);
    resource_committee_config = None;
  } in
  Driver.create_for_policy policy
    ~config
    ~validator_set:initial_vs
    ~swarm:(make_swarm ~chain_id ~addr:my_addr)
    ~start_height:activate_epoch
    ~sync_log:(C_sync_log.memory ())
    ~relief_log:(C_relief_log.memory ())
    ~vote_log:(C_vote_log.memory ())

let make_activation_driver ~chain_id ~my_addr ~initial_vs ~target_vs ~activate_epoch =
  make_policy_driver (C_quorum_policy.for_chain chain_id)
    ~chain_id ~my_addr ~initial_vs ~target_vs ~activate_epoch

let check_set_shape () =
  let chain_id = "seat-guard" in
  let policy = C_quorum_policy.make ~count_epoch:0L ~stake_epoch:(Some 10L) ~round_epoch:None
    |> fun value -> C_quorum_policy.with_seatless_epoch value (Some 30L) in
  let members = List.init 7 (fun index -> C_types.{address = "seat" ^ string_of_int index;
    pubkey = String.make 32 (Char.chr (index + 1))}) in
  let make amount = C_types.make_weighted_validator_set
    (List.mapi (fun index member -> member, Z.of_int (if index = 0 then amount else 1)) members)
    |> Result.get_ok in
  let heavy = make 4 and safe = make 1 in
  let address = (List.hd members).address in
  let future = make_policy_driver policy ~chain_id ~my_addr:address ~initial_vs:safe
    ~target_vs:heavy ~activate_epoch:31L in
  let planned = Option.get future.config.scheduled_validator_set_config in
  assert_msg (Driver.relief_target future planned = heavy) "future rule changed relief input";
  assert_msg (Driver.check_validator_plan ~policy ~chain_id ~head:30L ~current_epoch:30L
    ~current:safe ~finalized:None {planned with activate_epoch = 30L}
    = Error "validator weight reaches blocking threshold") "ordinary plan skipped seat cap";
  let driver = make_policy_driver policy ~chain_id ~my_addr:address ~initial_vs:heavy
    ~target_vs:heavy ~activate_epoch:29L in
  let calls = ref 0 in
  Driver.set_validator_set_activation_handler driver (fun _ _ -> incr calls; Lwt.return_unit);
  let refused action = try action (); false with
    | Invalid_argument _ -> true in
  Lwt_main.run (Driver.maybe_activate_quorum_policy driver ~target_epoch:30L);
  C_engine.start_height driver.engine 30L;
  assert_msg (!calls = 0 && driver.engine.vs = heavy && driver.engine.state.height = 30L)
    "trusted heavy set cannot advance";
  List.iter (fun epoch ->
    let node = C_engine.create_for_policy policy ~chain_id ~my_addr:address ~validator_set:heavy
      ~start_height:epoch ~can_vote:(fun () -> false) in
    assert_msg (node.vs = heavy) "trusted observer set changed") [30L; 31L];
  let scheduled = Driver.{activate_epoch = 30L; validator_set = safe; fingerprint = "safe-plan";
    eviction = None} in
  let replacement = Driver.create_for_policy policy
    ~config:{driver.config with scheduled_validator_set_config = Some scheduled}
    ~validator_set:heavy ~swarm:(make_swarm ~chain_id ~addr:address) ~start_height:29L
    ~sync_log:(C_sync_log.memory ()) ~relief_log:(C_relief_log.memory ()) ~vote_log:(C_vote_log.memory ()) in
  Lwt_main.run (Driver.maybe_activate_scheduled_validator_set replacement ~target_epoch:30L);
  C_engine.start_height replacement.engine 30L;
  assert_msg (replacement.engine.vs = safe) "valid due set did not replace heavy history";
  C_engine.replace_validator_set replacement.engine heavy;
  assert_msg (replacement.engine.vs = heavy) "trusted replacement was clipped";
  C_engine.reconfigure_validator_set replacement.engine ~round:1 heavy;
  assert_msg (replacement.engine.vs = heavy) "trusted relief replacement was clipped";
  let before = replacement.engine.state in
  let member = List.hd heavy.validators in
  let wrong_epoch = {heavy with authors = Some (29L, [member, Z.one])} in
  assert_msg (match C_types.structural_validator_set_for_epoch ~policy ~chain_id
    ~epoch_id:30L wrong_epoch with Error (C_types.Set_shape _) -> true | _ -> false)
    "wrong-epoch author shape was projected before validation";
  let faults = [
    {heavy with n = heavy.n + 1}; {heavy with f = heavy.f + 1};
    {heavy with quorum = heavy.quorum + 1};
    {heavy with total_weight = Z.succ heavy.total_weight};
    {heavy with quorum_weight = Z.succ heavy.quorum_weight};
    {heavy with weights = heavy.weights @ ["extra", Z.one]};
    {heavy with validators = member :: heavy.validators};
    {heavy with authors = Some (30L, [member, Z.one])};
    wrong_epoch;
  ] in
  List.iter (fun set ->
    assert_msg (refused (fun () -> ignore (C_engine.create_for_policy policy ~chain_id
      ~my_addr:address ~validator_set:set ~start_height:30L ~can_vote:(fun () -> false))))
      "malformed observer set accepted";
    assert_msg (refused (fun () -> C_engine.replace_validator_set replacement.engine set))
      "malformed replacement accepted";
    assert_msg (refused (fun () -> C_engine.reconfigure_validator_set replacement.engine ~round:2 set))
      "malformed relief set accepted";
    assert_msg (replacement.engine.vs = heavy && replacement.engine.state = before)
      "malformed replacement mutated engine";
    let invalid = make_policy_driver policy ~chain_id ~my_addr:address ~initial_vs:set
      ~target_vs:set ~activate_epoch:29L in
    if invalid.engine.vs = set then begin
      let saved = invalid.engine.state in
      assert_msg (refused (fun () -> C_engine.start_height invalid.engine 30L))
        "malformed set advanced height";
      assert_msg (invalid.engine.state = saved) "malformed height change mutated engine"
    end;
    assert_msg (refused (fun () -> Lwt_main.run
      (Driver.maybe_activate_quorum_policy invalid ~target_epoch:30L)))
      "malformed trusted policy set accepted") faults

let check_stake_transition () =
  let chain_id = "stake-transition" in
  let policy = C_quorum_policy.make ~count_epoch:0L ~stake_epoch:(Some 30L) ~round_epoch:(Some 30L) in
  let members = List.init 7 (fun index -> C_types.{
    address = "octStake" ^ string_of_int index;
    pubkey = String.make 32 (Char.chr (index + 1))}) in
  let set amount = List.mapi (fun index member ->
    member, Z.of_int (if index = 0 then amount else 2_000_000)) members
    |> C_types.make_weighted_validator_set |> Result.get_ok in
  let first, next = set 16_000_000, set 20_000_000 in
  let hash = C_config.validator_set_hash in
  assert_msg (hash (C_types.count_capped_set first) = hash (C_types.count_capped_set next))
    "test requires equal capped sets";
  let driver = make_policy_driver policy ~chain_id ~my_addr:(List.hd members).address
    ~initial_vs:first ~target_vs:next ~activate_epoch:20L in
  let calls = ref 0 in
  Driver.set_validator_set_activation_handler driver (fun _ _ -> incr calls; Lwt.return_unit);
  Lwt_main.run (Driver.maybe_activate_scheduled_validator_set driver ~target_epoch:20L);
  assert_msg (!calls = 0) "raw update changed callback before stake";
  assert_msg (hash driver.Driver.stake_vs = hash next) "raw update lost";
  C_engine.start_height driver.engine 30L;
  Lwt_main.run (Driver.maybe_activate_quorum_policy driver ~target_epoch:30L);
  assert_msg (hash driver.engine.vs = hash next) "stake switch kept cap";
  let restarted = Driver.create_for_policy policy ~config:driver.config ~validator_set:next
    ~swarm:(make_swarm ~chain_id ~addr:(List.hd members).address) ~start_height:30L
    ~sync_log:(C_sync_log.memory ()) ~relief_log:(C_relief_log.memory ())
    ~vote_log:(C_vote_log.memory ()) in
  assert_msg (hash restarted.engine.vs = hash driver.engine.vs) "restart changed stake";
  assert_msg (hash restarted.stake_vs = hash next) "restart lost raw set";
  let heavy = set 100_000_000 in
  let plan = Driver.{activate_epoch = 30L; validator_set = heavy; fingerprint = "stake-plan";
    eviction = None} in
  let selected = Driver.planned_set restarted ~epoch:30L (Some plan) in
  assert_msg (hash selected = hash heavy) "catchup plan capped raw stake";
  assert_msg (Z.equal (C_types.round_skip_weight selected) (Z.of_int 37_333_334))
    "catchup plan weight threshold changed";
  assert_msg (not (Driver.planned_agreement_reached restarted (Some plan) ~epoch_id:30L ~count:3
    ~weight:(Z.of_int 6_000_000))) "small responders formed stake agreement";
  let repair = Driver.create_for_policy policy
    ~config:{driver.config with local_head_epoch = (fun () -> 29L)}
    ~validator_set:next ~swarm:(make_swarm ~chain_id ~addr:(List.hd members).address)
    ~start_height:30L ~sync_log:(C_sync_log.memory ()) ~relief_log:(C_relief_log.memory ())
    ~vote_log:(C_vote_log.memory ()) in
  let old = C_types.count_capped_set first in
  let seen = ref false in
  let check set _ =
    assert_msg (hash set = hash old) "historical repair used current stake";
    seen := true;
    Error "test stops before replacement" in
  Driver.set_finality_proof_handler repair ~needed:true ~check
    ~resolve:(fun epoch -> assert_msg (epoch = 29L) "historical epoch changed"; Ok old)
    (fun _ _ -> failwith "test must not replace finality");
  let proof = header ~chain_id ~epoch_id:29L ~creator_addr:(List.hd members).address
    |> make_finalize in
  let prior = Driver.create_for_policy policy
    ~config:{driver.config with local_head_epoch = (fun () -> 28L)}
    ~validator_set:next ~swarm:(make_swarm ~chain_id ~addr:(List.hd members).address)
    ~start_height:29L ~sync_log:(C_sync_log.memory ()) ~relief_log:(C_relief_log.memory ())
    ~vote_log:(C_vote_log.memory ()) in
  let prior_seen = ref false in
  Driver.set_finality_proof_handler prior ~needed:true
    ~check:(fun set _ -> prior_seen := true;
      assert_msg (hash set = hash prior.engine.vs) "prior repair changed set";
      Error "test stops before replacement")
    ~resolve:(fun _ -> failwith "prior repair invoked historical resolver")
    (fun _ _ -> failwith "test must not replace prior finality");
  let prior_proof = header ~chain_id ~epoch_id:28L ~creator_addr:(List.hd members).address
    |> make_finalize in
  Lwt_main.run (Driver.accept_finality_proof prior prior_proof);
  assert_msg !prior_seen "prior repair was not checked";
  Lwt_main.run (Driver.accept_finality_proof repair proof);
  assert_msg !seen "historical repair resolver unused";
  seen := false;
  Driver.set_finality_proof_handler repair ~needed:true ~check
    ~resolve:(fun _ -> Error "missing historical set")
    (fun _ _ -> failwith "missing set must not replace finality");
  Lwt_main.run (Driver.accept_finality_proof repair proof);
  assert_msg (not !seen) "missing historical set reached repair"

let check_activation_restart () =
  let chain_id = "transition-driver-test" in
  let a = validator "octAAAA" in
  let b = validator "octBBBB" in
  let c = validator "octCCCC" in
  let vs2 = C_types.make_validator_set [a; b] in
  let vs3 = C_types.make_validator_set [a; b; c] in
  let run target_epoch =
    let driver = make_activation_driver
      ~chain_id
      ~my_addr:c.address
      ~initial_vs:vs2
      ~target_vs:vs3
      ~activate_epoch:20L in
    let activated = ref false in
    Driver.set_validator_set_activation_handler
      driver
      (fun validator_set fingerprint ->
        activated :=
          validator_set.C_types.n = 3
          && fingerprint = "transition-fp";
        Lwt.return_unit);
    Lwt_main.run (Driver.maybe_activate_scheduled_validator_set driver ~target_epoch);
    driver, !activated in
  let before, before_callback = run 19L in
  assert_msg (before.Driver.engine.C_engine.vs.n = 2)
    "scheduled validator set does not activate before target";
  assert_msg (not before_callback)
    "validator activation callback does not run before target";
  assert_msg (not (C_types.is_validator before.Driver.engine.C_engine.vs c.address))
    "future validator stays inactive before target";
  let exact, exact_callback = run 20L in
  assert_msg (exact.Driver.engine.C_engine.vs.n = 3)
    "scheduled validator set activates at target";
  assert_msg exact_callback
    "validator activation callback runs at target";
  assert_msg (C_types.is_validator exact.Driver.engine.C_engine.vs c.address)
    "future validator is active at target";
  assert_msg (Hashtbl.length exact.Driver.activated_validator_set_fingerprints = 1)
    "activation fingerprint recorded at target";
  let after, after_callback = run 21L in
  assert_msg (after.Driver.engine.C_engine.vs.n = 3)
    "scheduled validator set activates after restart past target";
  assert_msg after_callback
    "validator activation callback runs after restart past target";
  assert_msg (C_types.is_validator after.Driver.engine.C_engine.vs c.address)
    "future validator is active after restart past target"

let check_vote_membership () =
  let a = validator "octAAAA" in
  let b = validator "octBBBB" in
  let c = validator "octCCCC" in
  let current = C_types.make_validator_set [a; b] in
  let next = C_types.make_validator_set [a; b; c] in
  let role = ref true in
  let ready = ref true in
  let driver = make_activation_driver
      ~chain_id:"vote-state-test"
      ~my_addr:c.address
      ~initial_vs:current
      ~target_vs:next
      ~activate_epoch:20L in
  let driver = {driver with Driver.config = {
    driver.config with
    role_can_vote = (fun () -> !role);
    can_vote = (fun () -> !ready);
  }} in
  let check expected label =
    let state = driver.engine.state in
    let before = state.height, state.round, state.step, driver.engine.outputs in
    assert_msg (Driver.vote_state driver = expected) label;
    assert_msg (before = (state.height, state.round, state.step, driver.engine.outputs))
      "vote status changed engine"
  in
  check (false, Some "not_member") "nonmember reported voting";
  Lwt_main.run (Driver.maybe_activate_scheduled_validator_set driver ~target_epoch:20L);
  check (true, None) "new member reported nonvoting";
  role := false;
  check (false, Some "role") "observer voting reason changed";
  role := true;
  ready := false;
  check (false, Some "not_ready") "catchup voting reason changed";
  ready := true;
  driver.vote_fault <- Some Driver.{
    epoch_id = driver.engine.state.height;
    round = driver.engine.state.round;
    reason = "vote_sign_failed";
  };
  check (false, Some "vote_sign_failed") "vote fault voting reason changed";
  driver.vote_fault <- None;
  driver.finality_proof_needed := true;
  check (false, Some "finality_proof") "proof hold voting reason changed";
  driver.finality_proof_needed := false;
  driver.vote_log_issue <- Some "vote log wire refused";
  check (false, Some "vote_log_corrupt") "vote log voting reason changed";
  driver.vote_log_issue <- None;
  C_engine.replace_validator_set driver.engine current;
  check (false, Some "not_member") "removed member reported voting";
  C_engine.replace_validator_set driver.engine next;
  check (true, None) "returned member reported nonvoting"

let check_live_plan () =
  let chain_id = "transition-plan-test" in
  let a = validator "octAAAA" in
  let b = validator "octBBBB" in
  let c = validator "octCCCC" in
  let old_vs = C_types.make_validator_set [a; b] in
  let live_vs = C_types.make_validator_set [a; b; c] in
  let old_startup_plan = Driver.{
    activate_epoch = 20L;
    validator_set = old_vs;
    fingerprint = "old-plan";
    eviction = None;
  } in
  let live = Driver.{
    activate_epoch = 20L;
    validator_set = live_vs;
    fingerprint = "live-plan";
    eviction = None;
  } in
  let dynamic = ref (Some live) in
  let config = Driver.{
    chain_id;
    my_addr = c.address;
    sign_fn = (fun _ -> String.make 64 '\x01');
    verify_fn = (fun _ _ _ -> true);
    role_can_vote = (fun () -> true);
    can_vote = (fun () -> true);
    execute_fn = (fun _ -> true);
    verify_proposal = (fun _ ->
      Lwt.return Octra_consensus.C_driver.Proposal_accept);
    verify_parent_commit = (fun ~epoch_id:_ _ -> Ok ());
    on_finalized = (fun ~validator_set:_ _ -> Lwt.return_unit);
    make_proposal = (fun _ -> Lwt.return_none);
    before_precommit_broadcast = (fun ~epoch_id:_ ~round:_ ~proposal_id:_
      ~proposed_state_root:_ ~txid_hi:_ ~proposal_wire:_ ~vote_wire:_ ->
      Lwt.return_true);
    lookup_epoch_root = (fun _ -> None);
    local_head_epoch = (fun () -> 0L);
    lookup_bundle = (fun _ -> None);
    lookup_catchup_range = (fun ~from_epoch:_ ~max_epochs:_ -> `NotFound);
    on_resource_attestation = (fun _ -> Lwt.return_unit);
    scheduled_validator_set_config = Some old_startup_plan;
    load_scheduled_validator_set_config = (fun () -> Lwt.return !dynamic);
    resource_committee_config = None;
  } in
  let driver =
    Driver.create
      ~config
      ~validator_set:old_vs
      ~swarm:(make_swarm ~chain_id ~addr:c.address)
      ~start_height:20L
      ~sync_log:(C_sync_log.memory ())
      ~relief_log:(C_relief_log.memory ())
      ~vote_log:(C_vote_log.memory ())
  in
  let activated = ref [] in
  Driver.set_validator_set_activation_handler
    driver
    (fun _ fingerprint ->
      activated := fingerprint :: !activated;
      Lwt.return_unit);
  Lwt_main.run
    (Driver.maybe_activate_scheduled_validator_set driver ~target_epoch:20L);
  dynamic := None;
  Lwt_main.run
    (Driver.maybe_activate_scheduled_validator_set driver ~target_epoch:21L);
  assert_msg (driver.Driver.engine.C_engine.vs.n = 3)
    "live validator set cannot return to old startup plan";
  assert_msg (List.rev !activated = ["live-plan"])
    "old startup plan never activates after live plan"

let check_start_height_set () =
  let chain_id = "transition-start-height-test" in
  let a = validator "octAAAA" in
  let b = validator "octBBBB" in
  let c = validator "octCCCC" in
  let initial = C_types.make_validator_set [a; b] in
  let target = C_types.make_validator_set [a; b; c] in
  let driver =
    make_activation_driver
      ~chain_id
      ~my_addr:c.address
      ~initial_vs:initial
      ~target_vs:target
      ~activate_epoch:20L
  in
  let activated = ref false in
  Driver.set_validator_set_activation_handler
    driver
    (fun validator_set _ ->
      activated := C_types.is_validator validator_set c.address;
      Lwt.return_unit);
  Lwt_main.run (Driver.start_height driver 20L);
  assert_msg !activated
    "start height activates the scheduled validator set";
  assert_msg
    (C_types.is_validator driver.Driver.engine.C_engine.vs c.address)
    "start height uses the target validator set"

let check_marked_set_repairs_runtime () =
  let chain_id = "transition-repair-test" in
  let a = validator "octAAAA" in
  let b = validator "octBBBB" in
  let c = validator "octCCCC" in
  let initial = C_types.make_validator_set [a; b] in
  let target = C_types.make_validator_set [a; b; c] in
  let driver =
    make_activation_driver
      ~chain_id
      ~my_addr:c.address
      ~initial_vs:initial
      ~target_vs:target
      ~activate_epoch:20L
  in
  Hashtbl.replace
    driver.Driver.activated_validator_set_fingerprints
    "transition-fp"
    true;
  let activations = ref 0 in
  Driver.set_validator_set_activation_handler
    driver
    (fun _ _ ->
      incr activations;
      Lwt.return_unit);
  Lwt_main.run
    (Driver.maybe_activate_scheduled_validator_set driver ~target_epoch:20L);
  assert_msg (!activations = 1)
    "marked validator set repairs old runtime";
  assert_msg
    (C_types.is_validator driver.Driver.engine.C_engine.vs c.address)
    "marked validator set restores active membership";
  Lwt_main.run
    (Driver.maybe_activate_scheduled_validator_set driver ~target_epoch:20L);
  assert_msg (!activations = 1)
    "matching validator set activation is idempotent"

let check_fold_finalized_parent () =
  let chain_id = "transition-fold-test" in
  let a = validator "octAAAA" in
  let b = validator "octBBBB" in
  let c = validator "octCCCC" in
  let validator_set = C_types.make_validator_set [a; b; c] in
  let driver =
    make_activation_driver
      ~chain_id
      ~my_addr:c.address
      ~initial_vs:validator_set
      ~target_vs:validator_set
      ~activate_epoch:20L
  in
  let parent_header = header ~chain_id ~epoch_id:20L ~creator_addr:a.address in
  let proposal_id = C_hash.proposal_id parent_header in
  let vote = C_types.{
    chain_id;
    epoch_id = 20L;
    round = 1;
    vote_type = Precommit;
    proposal_id;
    validator = c.address;
    signature = String.make 64 '\x0a';
  } in
  ignore (C_vote_log.keep driver.Driver.vote_log vote |> Result.get_ok);
  let parent = C_types.{
    validator_set;
    certificate = {
      chain_id;
      epoch_id = 20L;
      commit_round = 1;
      header = parent_header;
      proposal_id;
      precommits = [];
    };
  } in
  let child_header =
    header ~chain_id ~epoch_id:21L ~creator_addr:b.address
  in
  let child_proposal_id = C_hash.proposal_id child_header in
  let local_child_vote = C_types.{
    vote with
    epoch_id = 21L;
    proposal_id = child_proposal_id;
  } in
  let finalize = C_types.{
    chain_id;
    epoch_id = 21L;
    commit_round = 1;
    header = child_header;
    proposal_id = child_proposal_id;
    precommits = [local_child_vote];
    parent_commit = Some parent;
  } in
  begin
    match Driver.fold_event driver finalize with
    | None -> failwith "finalized parent omission did not produce fold event"
    | Some (saved, committed) ->
      assert_msg (saved = vote) "fold event changed durable vote";
      assert_msg
        (committed = parent)
        "fold event changed finalized parent";
      assert_msg
        (C_config.validator_set_hash committed.C_types.validator_set
         = C_config.validator_set_hash validator_set)
        "fold event changed validator set"
  end;
  assert_msg
    (Option.is_some
       (Driver.fold_event driver { finalize with precommits = [] }))
    "local finalize subset suppressed finalized appeal";
  let included = C_types.{
    parent with
    certificate = { parent.certificate with precommits = [vote] };
  } in
  assert_msg
    (Driver.fold_event driver { finalize with parent_commit = Some included }
     = None)
    "finalized signer produced false fold event";
  assert_msg
    (Driver.fold_event driver { finalize with parent_commit = None } = None)
    "missing finalized parent produced fold event"

let check_strict_quorum_history () =
  let chain_id = "octra-devnet-9871-cluster" in
  let make address byte =
    C_types.{ address; pubkey = String.make 32 byte }
  in
  let a = make "octAAAA" '\x01' in
  let b = make "octBBBB" '\x02' in
  let c = make "octCCCC" '\x03' in
  let d = make "octDDDD" '\x04' in
  let validator_set =
    C_types.make_weighted_validator_set [
      a, Z.of_int 100;
      b, Z.one;
      c, Z.one;
      d, Z.one;
    ]
    |> Result.get_ok
  in
  let verdict epoch_id =
    let header = header ~chain_id ~epoch_id ~creator_addr:a.address in
    let proposal_id = C_hash.proposal_id header in
    let vote = C_types.{
      chain_id;
      epoch_id;
      round = 0;
      vote_type = Precommit;
      proposal_id;
      validator = a.address;
      signature = String.make 64 '\x05';
    } in
    C_qc.validate_certificate
      ~chain_id
      ~validator_set
      ~verify_vote:(fun _ -> true)
      C_types.{
        chain_id;
        epoch_id;
        commit_round = 0;
        header;
        proposal_id;
        precommits = [vote];
      }
  in
  assert_msg
    (verdict 1_000_000L = C_qc.Valid)
    "strict validation changed historical weighted quorum";
  assert_msg
    (verdict 1_400_000L = C_qc.Invalid "quorum")
    "strict validation skipped active signer floor"

let () =
  check_set_shape ();
  check_finalize_retention ();
  check_future_validator_cutoff ();
  check_profile_offer ();
  check_profile_switch ();
  check_profile_plan ();
  check_activation_restart ();
  check_vote_membership ();
  check_live_plan ();
  check_start_height_set ();
  check_marked_set_repairs_runtime ();
  check_fold_finalized_parent ();
  check_strict_quorum_history ();
  check_stake_transition ();
  Printf.printf "status = pass test = bft_validator_transition\n%!"