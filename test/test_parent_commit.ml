(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C_types = Octra_consensus.C_types
module C_hash = Octra_consensus.C_hash
module C_engine = Octra_consensus.C_engine
module C_config = Octra_consensus.C_config
module Parent = Octra_consensus.C_parent_commit
module Reward = Octra_node_runtime.Consensus_reward_attribution

let devnet = "octra-devnet-9871-cluster"
let standard_epoch = 1_500_000L

let () =
  Mirage_crypto_rng_unix.use_default ()

let fail message =
  failwith ("test_parent_commit: " ^ message)

let expect label condition =
  if not condition then fail label

let key address weight =
  let private_key, public_key = Mirage_crypto_ec.Ed25519.generate () in
  C_types.{
    address;
    pubkey = Mirage_crypto_ec.Ed25519.pub_to_octets public_key;
  },
  private_key,
  Z.of_int weight

let keys = [
  key "octA" 4;
  key "octB" 3;
  key "octC" 2;
  key "octD" 1;
]

let validator_set =
  match
    C_types.make_weighted_validator_set
      (List.map
         (fun (validator, _, weight) -> validator, weight)
         keys)
  with
  | Ok value -> value
  | Error error -> fail error

let sign address message =
  let _, private_key, _ =
    List.find
      (fun (validator, _, _) -> validator.C_types.address = address)
      keys
  in
  Mirage_crypto_ec.Ed25519.sign ~key:private_key message

let header =
  C_types.{
    proto_version = proto_version_current;
    chain_id = "parent-test";
    epoch_id = 17L;
    prev_state_root = String.make 32 '\x11';
    tx_list_hash = C_engine.tx_list_hash_for_header [];
    receipt_root = C_hash.receipt_root [];
    proposed_state_root = String.make 32 '\x22';
    parent_commit_hash = Octra_net.Hash_domain.nil_hash;
    creator_addr = "octA";
    txid_hi = 50L;
    ts = 1.;
  }

let vote ?(epoch_id = 17L) proposal_id address =
  let unsigned = C_types.{
    chain_id = "parent-test";
    epoch_id;
    round = 2;
    vote_type = Precommit;
    proposal_id;
    validator = address;
    signature = String.make 64 '\x00';
  } in
  {
    unsigned with
    signature = sign address (C_hash.vote_sign_bytes unsigned);
  }

let parent_for_header header addresses =
  let proposal_id = C_hash.proposal_id header in
  C_types.{
    validator_set;
    certificate = C_types.{
      chain_id = "parent-test";
      epoch_id = header.epoch_id;
      commit_round = 2;
      header;
      proposal_id;
      precommits =
        List.map
          (vote ~epoch_id:header.epoch_id proposal_id)
          addresses;
    };
  }

let parent addresses =
  parent_for_header header addresses

let expected (value : C_types.parent_commit) =
  Parent.{
    chain_id = "parent-test";
    epoch_id = 17L;
    proposal_id = value.certificate.proposal_id;
    state_root = header.proposed_state_root;
    validator_set_hash = C_config.validator_set_hash validator_set;
  }

let test_roundtrip () =
  let value = parent ["octB"; "octA"; "octC"] in
  let encoded = Parent.encode value in
  let decoded = Parent.decode encoded in
  expect "roundtrip hash" (Parent.hash decoded = Parent.hash value);
  expect "canonical participants"
    (Parent.participants decoded = ["octA"; "octB"; "octC"]);
  expect "signed weight"
    (Parent.signed_weight decoded = Some (Z.of_int 9));
  expect "canonical wire"
    (Parent.encode (parent ["octA"; "octB"; "octC"]) = encoded);
  expect "trailing bytes rejected"
    (try
       ignore (Parent.decode (encoded ^ "\x00"));
       false
     with _ -> true)

let test_validation () =
  let value = parent ["octA"; "octB"; "octC"] in
  expect "valid parent"
    (Parent.validate (expected value) value = Parent.Valid);
  let bad_expected =
    { (expected value) with Parent.validator_set_hash = String.make 32 '\x44' }
  in
  expect "set mismatch"
    (Parent.validate bad_expected value = Parent.Invalid "validator_set");
  let bad_votes =
    match value.certificate.precommits with
    | first :: rest ->
      { first with C_types.signature = String.make 64 '\x55' } :: rest
    | [] -> []
  in
  let invalid =
    {
      value with
      certificate =
        { value.certificate with precommits = bad_votes };
    }
  in
  expect "signature mismatch"
    (Parent.validate (expected invalid) invalid = Parent.Invalid "qc_signature")

let test_same_block () =
  let left = parent ["octA"; "octB"; "octC"] in
  let right = parent ["octA"; "octC"; "octD"] in
  expect "same block" (Parent.same_block left right);
  expect "different qc hash" (Parent.hash left <> Parent.hash right)

let test_reward_attribution () =
  let value = parent ["octB"; "octA"; "octC"] in
  Unix.putenv "OCTRA_PROPOSAL_PROTOCOL_ACTIVATION_EPOCH" "0";
  let reward =
    Reward.resolve_for_epoch
      ~chain_id:"parent-test"
      ~epoch_id:18L
      ~proposer_addr:"octCurrent"
      ~validator_pubkeys:["octCurrent", "current-key"]
      (Some value)
    |> Result.get_ok
  in
  expect "reward parent proposer"
    (reward.Reward.proposer_addr = "octA");
  expect "reward parent proposer key"
    (reward.proposer_public_key
     = Some
         (Base64.encode_exn
            (List.hd validator_set.validators).C_types.pubkey));
  expect "reward parent participants"
    (List.map
       (fun (validator : Octra_core.Epoch_exec.reward_validator) ->
         validator.address, validator.weight)
       reward.validators
     = ["octA", Z.of_int 4; "octB", Z.of_int 3; "octC", Z.of_int 2]);
  expect "non-signer receives no finalized reward weight"
    (not
       (List.exists
          (fun (validator : Octra_core.Epoch_exec.reward_validator) ->
            String.equal validator.address "octD")
          reward.validators));
  expect "current reward source requires parent commit"
    (Reward.resolve_for_epoch
       ~chain_id:devnet
       ~epoch_id:standard_epoch
       ~proposer_addr:"octCurrent"
       ~validator_pubkeys:["octCurrent", "current-key"]
       None
     = Error "current reward parent commit is missing");
  let current_finalize = C_types.{
    chain_id = devnet;
    epoch_id = standard_epoch;
    commit_round = value.certificate.commit_round;
    header = value.certificate.header;
    proposal_id = value.certificate.proposal_id;
    precommits = value.certificate.precommits;
    parent_commit = None;
  } in
  expect "current finality reward requires parent commit"
    (Reward.bind_finality
       ~validator_set
       current_finalize
       (Reward.full_set
          ~proposer_addr:"octCurrent"
          ~validator_pubkeys:["octCurrent", "current-key"])
     = Error "current reward parent commit is missing");
  let genesis =
    Reward.resolve_for_epoch
      ~chain_id:devnet
      ~epoch_id:0L
      ~proposer_addr:"octCurrent"
      ~validator_pubkeys:["octCurrent", "current-key"]
      None
    |> Result.get_ok
  in
  expect "genesis reward proposer"
    (genesis.proposer_addr = "octCurrent");
  expect "genesis reward participant"
    (List.map
       (fun (validator : Octra_core.Epoch_exec.reward_validator) ->
         validator.address, validator.weight)
       genesis.validators
     = ["octCurrent", Z.one]);
  Unix.putenv "OCTRA_PROPOSAL_PROTOCOL_ACTIVATION_EPOCH" "100";
  let legacy =
    Reward.resolve_for_epoch
      ~chain_id:"parent-test"
      ~epoch_id:99L
      ~proposer_addr:"octCurrent"
      ~validator_pubkeys:["octCurrent", "current-key"]
      None
    |> Result.get_ok
  in
  expect "legacy reward full set"
    (List.map
       (fun (validator : Octra_core.Epoch_exec.reward_validator) ->
         validator.address, validator.weight)
       legacy.validators
     = ["octCurrent", Z.one])

let test_reward_cutover () =
  Unix.putenv "OCTRA_PROPOSAL_PROTOCOL_ACTIVATION_EPOCH" "0";
  let reward =
    Reward.resolve_for_epoch
      ~chain_id:devnet
      ~epoch_id:(Int64.pred standard_epoch)
      ~proposer_addr:"octPrior"
      ~validator_pubkeys:["octPrior", "prior-key"]
      None
    |> Result.get_ok
  in
  expect "prior reward source remains accepted"
    (List.map
       (fun (validator : Octra_core.Epoch_exec.reward_validator) ->
         validator.address, validator.weight)
       reward.validators
     = ["octPrior", Z.one]);
  expect "active reward source requires parent commit"
    (Reward.resolve_for_epoch
       ~chain_id:devnet
       ~epoch_id:standard_epoch
       ~proposer_addr:"octActive"
       ~validator_pubkeys:["octActive", "active-key"]
       None
     = Error "current reward parent commit is missing")

let test_epoch_reward_source () =
  Unix.putenv "OCTRA_PROPOSAL_PROTOCOL_ACTIVATION_EPOCH" "100";
  let validator_pubkeys =
    List.map
      (fun validator ->
        validator.C_types.address,
        Base64.encode_exn validator.pubkey)
      validator_set.validators
  in
  let legacy = {
    Octra_core.Epochlog.empty_epoch_header with
    id = 99;
    finalized_by = "octA";
    proposer = {
      Octra_core.Epochlog.creator_addr = "octA";
      commit_round = 0;
    };
  } in
  let legacy_source =
    Reward.epoch_source
      ~validator_activation_epoch:(Some 200)
      ~validator_pubkeys
      legacy
    |> Result.get_ok
  in
  expect "legacy reward source full set"
    (List.map
       (fun member -> member.C_types.reward_address)
       legacy_source.reward_members
     = ["octA"; "octB"; "octC"; "octD"]);
  let current = {
    legacy with
    id = 100;
    reward_recipients = [
      {
        Octra_core.Epochlog.reward_addr = "octA";
        reward_role = "proposer_validator";
        reward_amount = "1";
      };
      {
        Octra_core.Epochlog.reward_addr = "octB";
        reward_role = "validator";
        reward_amount = "1";
      };
    ];
  } in
  let current_source =
    Reward.epoch_source
      ~validator_activation_epoch:(Some 200)
      ~validator_pubkeys
      current
    |> Result.get_ok
  in
  expect "current reward source exact participants"
    (List.map
       (fun member -> member.C_types.reward_address)
       current_source.reward_members
     = ["octA"; "octB"]);
  let weighted = { current with id = 200; reward_source = None } in
  expect "weighted source missing fails closed"
    (Reward.epoch_source
       ~validator_activation_epoch:(Some 200)
       ~validator_pubkeys
       weighted
     = Error "weighted reward source is missing");
  let persisted = { weighted with reward_source = Some current_source } in
  expect "weighted persisted source accepted"
    (Reward.epoch_source
       ~validator_activation_epoch:(Some 200)
       ~validator_pubkeys
       persisted
     = Ok current_source)

let test_legacy_parent () =
  Unix.putenv "OCTRA_PROPOSAL_PROTOCOL_ACTIVATION_EPOCH" "0";
  let legacy_header = {
    header with
    C_types.proto_version = C_types.proto_version_parent_legacy;
  } in
  let value = parent_for_header legacy_header ["octA"; "octB"; "octC"] in
  let encoded = Parent.encode value in
  let decoded = Parent.decode encoded in
  expect "legacy parent roundtrip"
    (Parent.hash decoded = Parent.hash value);
  expect "legacy parent valid"
    (Parent.validate (expected value) value = Parent.Valid);
  let legacy_finalize = C_types.{
    chain_id = value.certificate.chain_id;
    epoch_id = value.certificate.epoch_id;
    commit_round = value.certificate.commit_round;
    header = value.certificate.header;
    proposal_id = value.certificate.proposal_id;
    precommits = value.certificate.precommits;
    parent_commit = None;
  } in
  let decoded_finalize =
    legacy_finalize
    |> Octra_consensus.C_codec.encode_finalize
    |> Octra_consensus.C_codec.decode_finalize
  in
  expect "legacy finalize roundtrip"
    (decoded_finalize = legacy_finalize);
  let verify_vote (vote : C_types.vote) =
    match C_types.pubkey_of_addr validator_set vote.validator with
    | None -> false
    | Some pubkey -> C_hash.verify_vote ~pubkey_raw:pubkey vote
  in
  expect "legacy live finalize rejected"
    (Octra_consensus.C_qc.validate_finalize
       ~chain_id:"parent-test"
       ~validator_set
       ~verify_vote
       legacy_finalize
     = Octra_consensus.C_qc.Invalid "header_proto_version")

let test_parent_suffix () =
  let module Log = Octra_consensus.Finality_log in
  let module Journal = Octra_node_runtime.Consensus_finality_journal in
  let module Source = Octra_node_runtime.Consensus_parent_commit in
  let module Store = Octra_core.Store_chaindata in
  let base = Test_workspace.unique_dir "parent_suffix" in
  let chaindata = Store.open_chaindata (Filename.concat base "chaindata") in
  Fun.protect
    ~finally:(fun () -> Store.close chaindata)
    (fun () ->
      let value =
        parent_for_header { header with epoch_id = 8192L }
          ["octA"; "octB"; "octC"]
      in
      let proof = value.certificate in
      let finalize = C_types.{
        chain_id = proof.chain_id;
        epoch_id = proof.epoch_id;
        commit_round = proof.commit_round;
        header = proof.header;
        proposal_id = proof.proposal_id;
        precommits = proof.precommits;
        parent_commit = None;
      } in
      Journal.persist_certificate base ~validator_set finalize;
      Journal.persist_bundle base finalize
        Journal.{ tx_hashes = []; txs = []; receipts_json = [] };
      Journal.promote base;
      let entry = Log.of_finalize finalize in
      Log.replace base
        (List.init 8192 (fun index -> { entry with height = index + 1 }));
      expect "suffix matches full read"
        (Log.last_entry_fast base = Log.last base);
      let source =
        Source.create ~chain_id:"parent-test" ~data_dir:base ~chaindata
          (function
            | "OCTRA_PROPOSAL_PROTOCOL_ACTIVATION_EPOCH" -> Some "0"
            | "OCTRA_VALIDATOR_ADMISSION_ACTIVATION_EPOCH" -> Some "99"
            | _ -> None)
        |> Result.get_ok
      in
      let before = Gc.allocated_bytes () in
      for _ = 1 to 8 do
        expect "verified parent from suffix"
          (Source.verify source ~epoch_id:8193L (Some value) = Ok ())
      done;
      let allocated = Gc.allocated_bytes () -. before in
      expect "parent read allocation independent of history"
        (allocated < 16. *. 1024. *. 1024.);
      expect "parent ahead refused"
        (Source.load source ~epoch_id:8192L
         = Error "parent finality entry is ahead");
      expect "parent behind refused"
        (Source.load source ~epoch_id:8194L
         = Error "parent finality entry is behind");
      expect "missing parent refused"
        (Result.is_error (Source.verify source ~epoch_id:8193L None));
      let legacy =
        Source.create ~chain_id:"parent-test" ~data_dir:base ~chaindata
          (function
            | "OCTRA_PROPOSAL_PROTOCOL_ACTIVATION_EPOCH" -> Some "8194"
            | _ -> None)
        |> Result.get_ok
      in
      expect "legacy proposal without parent refused"
        (Source.verify legacy ~epoch_id:8193L None = Ok ());
      expect "legacy proposal loaded parent"
        (Source.proposal legacy ~epoch_id:8193L = Ok None);
      expect "legacy proposal accepted parent"
        (Result.is_error (Source.verify legacy ~epoch_id:8193L (Some value)));
      expect "legacy history lost parent"
        (Source.load legacy ~epoch_id:8193L = Ok (Some value));
      expect "genesis proposal without parent refused"
        (Source.verify source ~epoch_id:0L None = Ok ());
      expect "genesis accepted parent"
        (Result.is_error (Source.verify source ~epoch_id:0L (Some value)));
      expect "negative proposal epoch accepted"
        (Result.is_error (Source.verify legacy ~epoch_id:(-1L) None));
      expect "activation accepted missing history"
        (Result.is_error (Source.verify legacy ~epoch_id:8194L None));
      let cutover =
        Source.create ~chain_id:"parent-test" ~data_dir:base ~chaindata
          (function
            | "OCTRA_PROPOSAL_PROTOCOL_ACTIVATION_EPOCH" -> Some "8193"
            | _ -> None)
        |> Result.get_ok
      in
      expect "activation lost parent"
        (Source.proposal cutover ~epoch_id:8193L = Ok (Some value));
      expect "activation refused verified parent"
        (Source.verify cutover ~epoch_id:8193L (Some value) = Ok ());
      expect "activation accepted absent parent"
        (Result.is_error (Source.verify cutover ~epoch_id:8193L None));
      let output =
        open_out_gen [Open_wronly; Open_append; Open_binary] 0o600 (Log.path base)
      in
      Fun.protect ~finally:(fun () -> close_out output)
        (fun () -> output_string output "{\"height\":");
      expect "incomplete suffix refused"
        (try ignore (Source.load source ~epoch_id:8193L); false with _ -> true);
      expect "incomplete proposal history refused"
        (try ignore (Source.proposal source ~epoch_id:8193L); false with _ -> true);
      Printf.printf "event = parent_suffix reads = 8 allocated_bytes = %.0f\n" allocated)

let test_import_source () =
  let module Source = Octra_node_runtime.Consensus_parent_commit in
  let module Store = Octra_core.Store_chaindata in
  let module Floor = Octra_core.History_floor in
  let module Head = Octra_core.Head_manifest in
  Test_workspace.with_dir "parent-import" (fun base ->
    let chaindata = Store.open_chaindata (Filename.concat base "chaindata") in
    Fun.protect ~finally:(fun () -> Store.close chaindata) (fun () ->
      let ledger = String.make 64 'a' and index = String.make 64 'b' in
      let state_root = Octra_core.Epoch_index_commitment.folded_state_root
        ~ledger_state_root:ledger ~epoch_index_root:index in
      let value = parent_for_header {header with proposed_state_root =
        Digestif.SHA256.(to_raw_string (of_hex state_root))} ["octA"; "octB"; "octC"] in
      let floor = Floor.create ~rules:None ~chain_id:"parent-test" ~epoch:17 ~state_root
        ~ledger_state_root:ledger ~txid_hi:header.txid_hi ~config_hash:(String.make 64 'c')
        ~validator_set_hash:Digestif.SHA256.(to_hex (of_raw_string
          (C_config.validator_set_hash validator_set)))
        ~epoch_index_hash:(String.make 64 'd') ~epoch_index_root:index ~parent_commit:value
        |> Result.get_ok in
      let head = Head.{schema_version = schema_version; generation = 17; epoch_id = 17;
        state_root; ledger_state_root = Some ledger; irmin_commit = None;
        txid_hi = header.txid_hi; txlog_seg = None; txlog_off = None; epochlog_off = None;
        commit_id = "parent-import"; ts = 1.; quorum_cert_hash = None;
        epoch_index_hash = Some (Floor.epoch_index_hash floor); epoch_index_root = Some index} in
      let source chain_id = Source.create ~chain_id ~data_dir:base ~chaindata (fun _ -> None)
        |> Result.get_ok in
      let resolve head = Source.set_at_head (source "parent-test") ~epoch_id:17L head in
      expect "missing floor supplied validator source" (Result.is_error (resolve head));
      Store.seed_history_floor chaindata floor |> Result.get_ok;
      expect "imported floor lost validator source" (resolve head = Ok validator_set);
      List.iter (fun changed ->
        expect "imported source accepted different HEAD" (Result.is_error (resolve changed)))
        [{head with epoch_id = 18}; {head with state_root = String.make 64 '0'};
         {head with txid_hi = Int64.succ head.txid_hi};
         {head with ledger_state_root = None};
         {head with ledger_state_root = Some (String.make 64 '0')};
         {head with epoch_index_hash = None};
         {head with epoch_index_hash = Some (String.make 64 '0')};
         {head with epoch_index_root = None};
         {head with epoch_index_root = Some (String.make 64 '0')}];
      expect "imported source accepted another chain"
        (Result.is_error (Source.set_at_head (source "other-chain") ~epoch_id:17L head));
      let local = source "parent-test" in
      let inspect label verdict =
        let before = Head.load_result base in
        let proposed = Source.proposal local ~epoch_id:18L in
        let verified = Source.verify local ~epoch_id:18L (Some value) in
        expect ("proposal parent differs: " ^ label) (proposed = Result.map (fun () -> Some value) verdict);
        expect ("verified parent differs: " ^ label) (verified = verdict);
        expect "parent lookup changed HEAD" (Head.load_result base = before) in
      inspect "missing HEAD" (Error "proposal floor HEAD is missing");
      Out_channel.with_open_bin (Head.path base) (fun ch -> output_string ch "{}");
      inspect "unreadable HEAD" (Error "proposal floor HEAD is invalid");
      let mismatch = Error "proposal floor differs from durable head" in
      List.iter (fun (label, changed) -> Head.atomic_write base changed; inspect label mismatch)
        ["height", {head with epoch_id = 18}; "root", {head with state_root = String.make 64 '0'};
         "transaction count", {head with txid_hi = Int64.succ head.txid_hi};
         "ledger root", {head with ledger_state_root = Some (String.make 64 '0')};
         "epoch hash", {head with epoch_index_hash = Some (String.make 64 '0')};
         "epoch root", {head with epoch_index_root = Some (String.make 64 '0')};
         "absent index", {head with epoch_index_root = None; epoch_index_hash = None}];
      Head.atomic_write base {head with epoch_id = 19};
      expect "historical parent now needs current HEAD" (Source.load local ~epoch_id:18L = Ok (Some value));
      expect "historical head lookup changed" (Source.load_head local ~epoch_id:17L = Ok (Some value));
      Head.atomic_write base head;
      inspect "matching HEAD" (Ok ());
      let extended = parent_for_header value.certificate.header ["octA"; "octB"; "octC"; "octD"] in
      expect "imported node refused extended parent" (Source.verify local ~epoch_id:18L (Some extended) = Ok ());
      expect "extended parent replaced journal" (Source.proposal local ~epoch_id:18L = Ok (Some value));
      expect "opening certificate reused at next epoch" (Result.is_error (Source.proposal local ~epoch_id:19L));
      expect "source read created finality journal" (not (Sys.file_exists (Filename.concat base "finality")));
      let module Log = Octra_consensus.Finality_log in
      let prior = (parent_for_header {header with epoch_id = 16L} ["octA"; "octB"; "octC"]).certificate in
      let entry = Log.of_finalize C_types.{chain_id = prior.chain_id; epoch_id = prior.epoch_id;
        commit_round = prior.commit_round; header = prior.header; proposal_id = prior.proposal_id;
        precommits = prior.precommits; parent_commit = None} in
      Log.replace base [entry];
      inspect "journal below floor" (Ok ());
      Head.atomic_write base {head with ledger_state_root = None};
      inspect "journal below another HEAD" mismatch;
      expect "parent lookup changed finality log" (Log.last_entry_fast base = Some entry);
      expect "source read changed history floor" (Store.history_floor chaindata = Ok (Some floor))))

module Votes = Octra_consensus.C_parent_votes

let parent_choice held base =
  let check p = match Parent.validate {(expected base) with epoch_id = base.certificate.epoch_id;
    validator_set_hash = C_config.validator_set_hash base.validator_set} p with
    | Parent.Valid -> Ok () | Parent.Invalid why -> Error why in
  match Votes.choose held ~check base with Ok p -> p | Error why -> fail why

let test_parent_choice () =
  let base = parent ["octA"; "octB"; "octC"] in
  let v = vote base.certificate.proposal_id "octD" in
  let held = Votes.create base in
  let resign (v : C_types.vote) = {v with signature = sign "octD" (C_hash.vote_sign_bytes v)} in
  List.iter (fun v -> Votes.note held (resign v)) [
    {v with round = 3}; {v with epoch_id = 16L}; {v with vote_type = Prevote};
    {v with chain_id = "another"}; {v with proposal_id = String.make 32 'x'};
    {v with validator = "octZ"}];
  Votes.note held {v with signature = String.make 64 'x'};
  expect "missing member held quorum" (parent_choice held base = base);
  Votes.note held v;
  expect "selected parent changed" (parent_choice held base = base);
  let held = Votes.create base in
  let c = base.certificate in
  let notice : C_types.finalize = {chain_id = c.chain_id; header = c.header; epoch_id = c.epoch_id;
    commit_round = c.commit_round; proposal_id = c.proposal_id; parent_commit = None; precommits = [v; v]} in
  Votes.observe held {notice with commit_round = 3};
  expect "different certificate filled the set" (parent_choice held base = base);
  let held = Votes.create base in
  Votes.observe held notice;
  expect "different round reused votes" (parent_choice held {base with certificate = {c with commit_round = 3}}
    = {base with certificate = {c with commit_round = 3}});
  expect "refused certificate was selected" (Votes.choose held ~check:(fun _ -> Error "different policy") base = Error "different policy");
  let chosen = parent_choice held base in
  expect "duplicate participant" (Parent.participants chosen = ["octA"; "octB"; "octC"; "octD"]);
  expect "extended certificate did not verify" (Parent.validate (expected base) chosen = Parent.Valid)

let test_late_member ~journal =
  let module Fold = Octra_core.Set_fold in
  let cfg = Fold.participating and start = 18L in
  let members = List.map (fun name -> key name 1) ["octA"; "octB"; "octC"; "octD"; "octE"; "octF"; "octG"] in
  let group = C_types.make_weighted_validator_set (List.map (fun (v, _, w) -> v, w) members) |> Result.get_ok in
  let signed h pid (v, key, _) =
    let draft = C_types.{chain_id = "parent-test"; epoch_id = h; round = 2; vote_type = Precommit;
      proposal_id = pid; validator = v.address; signature = ""} in
    {draft with signature = Mirage_crypto_ec.Ed25519.sign ~key (C_hash.vote_sign_bytes draft)} in
  let advance at parent state = match Fold.advance ~marks:true cfg ~chain_id:"parent-test"
    ~start ~at ~parent:(Some parent) state with
    | Ok (next, None, true) -> next
    | Ok _ -> fail "participation not recorded"
    | Error why -> fail why in
  let rec heights n state =
    if n = 1000 then () else
    let height = Int64.of_int (17 + n) in
    let at = Int64.succ height in
    let row = {header with epoch_id = height} in
    let pid = C_hash.proposal_id row in
    let precommits = List.filteri (fun i _ -> i < 5) members |> List.map (signed height pid) in
    let base = C_types.{validator_set = group; certificate = {chain_id = row.chain_id; epoch_id = height;
      header = row; commit_round = 2; proposal_id = pid; precommits}} in
    let held = Votes.create base in
    Votes.note held (signed height pid (List.nth members 5));
    let next = advance at (if journal then base else parent_choice held base) state in
    let eligible address = Fold.allows cfg ~start ~source:at ~address next in
    expect "late signer lost its seat" (eligible "octF");
    if n = 999 then expect "silent signer retained its seat" (not (eligible "octG"));
    heights (n + 1) next in
  heights 0 Fold.empty

let () =
  test_parent_choice ();
  test_late_member ~journal:(Array.mem "--journal-parent" Sys.argv);
  test_import_source ();
  test_roundtrip ();
  test_validation ();
  test_same_block ();
  test_reward_attribution ();
  test_reward_cutover ();
  test_epoch_reward_source ();
  test_legacy_parent ();
  test_parent_suffix ();
  print_endline "status = pass test = parent_commit"