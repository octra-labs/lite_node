(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_consensus.C_types
module H = Octra_consensus.C_hash
module L = Octra_core.Ledger
module P = Octra_core.Validator_policy
module R = Octra_core.Validator_registry
module S = Octra_core.Store_irmin
module T = Octra_core.Transaction
module X = Octra_core.Epoch_exec
module G = Octra_core.Rule_graph

let expect label condition =
  if not condition then failwith label

let get label = function
  | Ok value -> value
  | Error error -> failwith (label ^ ": " ^ error)

include Exit_seed
let chain_id = if assigned then Octra_node_runtime.Opening_release.chain else "octra-devnet-9871-cluster"
let first_epoch = 1_600_001
let emission_epoch = 1_500_000
let exit_epoch = first_epoch + 1
let mature = exit_epoch + Int64.to_int P.exit_wait
let fee = Z.of_int 1_000

let policy =
  P.of_env_exn (fun name ->
    if name = P.env_name then Some "1266000" else None)

let rules =
  if assigned then
    let trust = Octra_node_runtime.Opening_release.for_chain ~chain_id |> get "exit opening" in
    Option.get trust.rules
  else
  let initial = G.create ~chain_id ~root_at:(fun _ -> G.Missing) in
  let anchors =
    [G.circle_activation; G.wasm_compute_activation;
     G.validator_quorum_activation; G.epoch_time_activation;
     G.owner_migration_activation; G.private_payload_activation;
     G.set_fold_activation; G.validator_ready_activation;
     G.ready_ref_activation; G.set_live_activation; G.set_fold_cap_activation;
     G.set_open_activation; G.object_cost_activation; G.account_pack_activation;
     G.standard_activation; G.set_plan_activation; G.math_activation; G.exit_activation]
    |> List.filter_map (fun activation -> activation initial)
  in
  G.create ~chain_id ~root_at:(fun epoch ->
    match List.find_opt (fun item -> item.G.anchor_epoch = epoch) anchors with
    | None -> G.Missing
    | Some item -> G.Root item.anchor_state_root)

let root_bytes root =
  expect ("state root length = " ^ string_of_int (String.length root))
    (String.length root >= 64);
  Octra_node_runtime.Consensus_epoch_apply_guard.raw32_of_pre_root root

let parent ~epoch ~root ~active =
  let keys = if active then owner :: peers else peers in
  let validator_set =
    List.map
      (fun (key : key) -> C.{ address = key.address; pubkey = key.public }, Z.one)
      keys
    |> C.make_weighted_validator_set
    |> get "parent set"
  in
  let header = C.{
    proto_version = proto_version_current;
    chain_id;
    epoch_id = Int64.of_int (epoch - 1);
    prev_state_root = root_bytes root;
    tx_list_hash = H.receipt_root [];
    receipt_root = H.receipt_root [];
    proposed_state_root = root_bytes root;
    parent_commit_hash = Octra_net.Hash_domain.nil_hash;
    creator_addr = (List.hd peers).address;
    txid_hi = 0L;
    ts = float_of_int (epoch - 1) *. 10.;
  } in
  let proposal_id = H.proposal_id header in
  let precommits =
    List.map
      (fun (key : key) ->
        let vote = C.{
          chain_id;
          epoch_id = header.epoch_id;
          round = 0;
          vote_type = Precommit;
          proposal_id;
          validator = key.address;
          signature = String.make 64 '\000';
        } in
        { vote with signature =
          H.sign_ed25519 ~priv_raw:key.secret ~msg:(H.vote_sign_bytes vote) })
      keys
  in
  C.{ validator_set; certificate = {
    chain_id; epoch_id = header.epoch_id; commit_round = 0;
    header; proposal_id; precommits;
  } }

let transaction ?(sender = owner) ?stamp ?(cost = fee) ?(amount = Z.zero) ?(message = "{}")
    ?(target = owner.address) ~epoch ~nonce op_type =
  let unsigned = T.{
    from = sender.address;
    to_ = target;
    amount;
    nonce;
    ou = cost;
    timestamp = Option.value stamp ~default:(float_of_int epoch *. 10.);
    signature = "";
    public_key = Some (Base64.encode_exn sender.public);
    message = Some message;
    op_type;
    encrypted_data = None;
  } in
  let mode = if assigned then Octra_core.Tx_signature.assigned (Some rules) ~chain_id ~epoch:(Int64.of_int epoch)
    |> get "exit signature domain" else Octra_core.Tx_signature.Network chain_id in
  let signed = Octra_core.Tx_signature.sign mode unsigned (Base64.encode_exn sender.secret) in
  expect "transaction signature" (Octra_core.Tx_signature.verify mode signed (Base64.encode_exn sender.public));
  let decoded = T.of_yojson (T.to_yojson signed) |> get "transaction codec" in
  expect "signed transaction round trip" (decoded = signed);
  signed

let bond ?stamp ?(epoch = first_epoch) ?(nonce = 1) () =
  let payload =
    R.bond_message ~chain_id ~address:owner.address ~amount:P.min_bond
      ~nonce ~pubkey:owner.public
  in
  let proof = H.sign_ed25519 ~priv_raw:owner.secret ~msg:payload in
  let message = Yojson.Safe.to_string (`Assoc [
    "consensus_pubkey", `String (Base64.encode_exn owner.public);
    "proof", `String (Base64.encode_exn proof);
  ]) in
  transaction ?stamp ~epoch ~nonce ~amount:P.min_bond
    ~target:R.escrow_address ~message T.ValidatorBond

type step = {
  epoch : int;
  active : bool;
  txs : T.t list;
}

let step ?(active = false) epoch txs = { epoch; active; txs }

let read_ledger store = if assigned then L.load ~rules store else L.create store

let with_store path action =
  let store = Lwt_main.run (S.open_store path) in
  Fun.protect
    ~finally:(fun () -> Lwt_main.run (S.close store))
    (fun () -> action store (read_ledger store))

let seed path =
  if assigned then Test_workspace.with_dir "exit-parent" (fun dir ->
    let archive = Unix.realpath Sys.argv.(2) in
    let args = [|"tar"; "-xzf"; archive; "-C"; dir; "later-reward/irmin_store"; "exit-parent"; "old/HEAD.json"|] in
    expect "exit source did not unpack" (Lwt_main.run (Lwt_process.exec ("tar", args)) = Unix.WEXITED 0);
    let read file = In_channel.with_open_bin (Filename.concat dir file) In_channel.input_all in
    let raw = Base64.decode_exn Octra_node_runtime.Opening_blob.data |> Yojson.Safe.from_string in
    let head = read "old/HEAD.json" in
    expect "exit source opening HEAD differs" (head = Yojson.Safe.Util.(member "head" raw |> to_string));
    let proof = Octra_consensus.C_codec.decode_parent_commit (read "exit-parent") in
    let src = Lwt_main.run (S.open_store ~readonly:true (Filename.concat dir "later-reward/irmin_store")) in
    Fun.protect ~finally:(fun () -> Lwt_main.run (S.close src)) (fun () ->
      let saved = Lwt_main.run (S.capture_read_snapshot src) |> get "exit source" in
      expect "exit source height differs" (saved.epoch_id = proof.certificate.epoch_id);
      Exit_series.start rules (Octra_core.Head_manifest.of_json head) proof saved.state_root;
      ignore (Lwt_main.run (S.create_compact_store src ~expected_commit:saved.commit_hash ~target:path)
        |> get "exit source copy")))
  else
  with_store path (fun store ledger ->
    List.iter
      (fun key ->
        let amount = if key = owner then balance else Z.zero in
        L.add_account_with_pubkey ledger key.address amount
          (Base64.encode_exn key.public)
        |> get "seed account")
      (owner :: peers);
    Lwt_main.run (L.flush_dirty_lwt ledger);
    let module E = Octra_core.Emission_schedule in
    let retired = Z.sub Octra_core.Denomination.max_supply balance in
    ["emission_remaining", "0";
     "total_supply", Z.to_string balance;
     E.standard_key, "security_curve";
     E.activation_key, string_of_int emission_epoch;
     E.initial_key, "0";
     E.retired_key, Z.to_string retired]
    |> List.iter (fun (name, value) ->
      Lwt_main.run (S.set_meta store name value)))

let backend_at root store ledger step =
  let parent = parent ~epoch:step.epoch ~root ~active:step.active in
  let fold =
    Octra_node_runtime.Set_rule.bind rules ~chain_id ~parent:(Some parent)
      ~epoch:step.epoch
    |> get "current rules"
  in
  let ctx = fold step.epoch |> get "current context" in
  expect "active standard rules" (ctx.X.standard_mode = G.Active);
  expect "active account rules" (ctx.X.account_mode = G.Active);
  let backend =
    X.make_live_backend ~emission_policy:Octra_core.Emission_policy.Guard
      ~emission_schedule:(Archive_terms.schedule emission_epoch)
      ~legacy_total_supply:(Z.to_string balance)
      ~sender_key_activation_epoch:0 ~validator_policy:policy ~fold store ledger
  in
  let env = X.{
    chain_id; epoch_id = step.epoch; proposer_addr = (List.hd peers).address;
    validator_addrs =
      List.map (fun (key : key) -> key.address)
        (if step.active then peers else owner :: peers);
    validator_pubkeys =
      List.map
        (fun (key : key) -> key.address, Base64.encode_exn key.public)
        (owner :: peers);
    prev_state_root = root; epoch_ts = float_of_int step.epoch *. 10.;
    ready_state_root_at = None; ready_max_lag = 0;
  } in
  let reward =
    Octra_node_runtime.Consensus_reward_attribution.of_parent_commit parent
    |> get "parent rewards"
  in
  backend, env, reward

let backend store ledger step =
  backend_at (Lwt_main.run (S.state_hash store)) store ledger step

let execute_lwt backend env reward txs =
  X.run_core ~reward:(Some reward) ~preverify:None ~backend ~env ~txs
    ~process_tx:(X.confirmed_process X.process_standard_tx)

let execute backend env reward txs =
  Lwt_main.run (execute_lwt backend env reward txs)

type view = {
  root : string;
  account : Octra_core.Ledger_types.account;
  escrow : Z.t;
  registry : string option;
  total : Z.t;
  retired : Z.t option;
  remaining : Z.t;
}

let view_lwt store ledger =
  let open Lwt.Syntax in
  let* root = S.state_hash store in
  let* registry = S.get_meta store R.meta_key in
  let* retired = S.get_meta store Octra_core.Emission_schedule.retired_key in
  let number key = let+ bytes = S.get_meta store key in Option.get bytes |> Z.of_string in
  let* remaining = number "emission_remaining" in
  let* total = if assigned then number "total_supply" else Lwt.return (L.get_total_supply ledger) in
  if assigned then expect "assigned supply differs" (Z.add total remaining = Octra_core.Denomination.max_supply);
  Lwt.return {
    root;
    account = L.find ledger owner.address;
    escrow =
      Option.fold ~none:Z.zero ~some:(fun account -> account.L.balance)
        (L.find_opt ledger R.escrow_address);
    registry;
    total; remaining; retired = Option.map Z.of_string retired;
  }

let view store ledger = Lwt_main.run (view_lwt store ledger)

let apply_lwt store ledger step =
  let open Lwt.Syntax in
  let* root = S.state_hash store in
  let backend, env, reward = backend_at root store ledger step in
  let* result = execute_lwt backend env reward step.txs in
  let result = get "epoch execution" result in
  let* state = view_lwt store ledger in
  expect "committed root" (result.X.post_state_root = state.root);
  expect "value conserved"
    Z.(equal (add state.total (Option.get state.retired)) Octra_core.Denomination.max_supply);
  Lwt.return (result.artifacts, state)

let apply store ledger step = Lwt_main.run (apply_lwt store ledger step)

let run path steps =
  with_store path (fun store ledger -> List.map (apply store ledger) steps)

let path name =
  Filename.concat (Test_workspace.unique_dir name) "irmin"

let with_parent store run =
  let module Head = Octra_core.Head_manifest in
  let open Lwt.Syntax in
  let row = List.hd !(Exit_series.rows) in
  let* snap = S.capture_read_snapshot store in
  let snap = get "exit committed parent" snap in
  let header = row.final.header in
  expect "exit fee parent differs" (snap.state_root = row.ledger && snap.epoch_id = header.epoch_id);
  let epoch = Int64.to_int header.epoch_id in
  let* () = S.tag_epoch store epoch in
  let head = Head.{schema_version; epoch_id = epoch; generation = epoch; ts = header.ts;
    state_root = Octra_consensus.Finality_log.hex header.proposed_state_root; ledger_state_root = Some row.ledger;
    irmin_commit = Some snap.commit_hash; txid_hi = header.txid_hi; epoch_index_hash = Some row.index;
    epoch_index_root = Some row.index_root; txlog_seg = None; txlog_off = None; epochlog_off = None;
    quorum_cert_hash = None; commit_id = "exit parent"} in
  let saved = Head.get_cached () in
  Head.set_cached head;
  Lwt.finalize run (fun () -> Head.cached := saved; Lwt.return_unit)

let next_block store ledger data transactions =
  let module A = Opening_payment in
  let module D = Octra_core.Store_chaindata in
  let module N = Octra_node_runtime in
  let open Lwt.Syntax in
  let prior = List.hd !(Exit_series.rows) in
  let height = Int64.to_int prior.final.epoch_id + 1 in
  let stamp = prior.final.header.ts +. 0.001 in
  let txs = transactions height stamp in
  let parent = Some (Exit_series.parent prior) in
  let folded = Octra_consensus.Finality_log.hex prior.final.header.proposed_state_root in
  let* base = S.state_hash store in
  expect "exit writer parent ledger differs" (base = prior.ledger);
  let* preview = A.proposed ~parent_root:folded ~index_root:prior.index_root rules store ledger voters
    parent height stamp base txs in
  let after = A.applied txs preview in
  let backend, env = A.context ~index_root:prior.index_root rules store voters parent height stamp folded store ledger in
  let env = {env with X.ready_state_root_at = Some (fun _ -> Lwt.fail_with "unexpected exit duty mark")} in
  let reward = N.Consensus_reward_attribution.resolve_for_epoch ~rules ~chain_id ~epoch_id:(Int64.of_int height)
    ~proposer_addr:env.proposer_addr ~validator_pubkeys:env.validator_pubkeys parent |> get "exit block rewards" in
  let* () = S.begin_epoch_batch store in
  L.begin_journal ledger |> get "exit block journal";
  D.begin_batch data;
  Lwt.finalize (fun () ->
    let* confirmed, fees, _ = Payment_body.apply ~rules ~store ~ledger ~data ~reward ~parent
      ~closing_source:(Option.get backend.closing_source) ~gate:(Octra_core.Preverify_commit.create []) ~max_fhe:0
      ~recorded:[] ~refused:[] ~ledger_root:base ~parent_root:folded ~env ~set:voters txs in
    expect "exit block body differs" (confirmed = txs);
    let* () = L.flush_dirty_lwt ledger in
    let* written = S.get_batch_tree_hash store in
    expect "exit proposal and execution differ" (written = Some after);
    Exit_series.append ~stamp rules height after confirmed;
    let row = List.hd !(Exit_series.rows) in
    A.verify rules voters parent height folded (Exit_series.parent row) confirmed;
    let* () = S.commit_epoch_batch store "exit block" in
    L.commit_journal ledger |> get "exit block ledger";
    D.commit_batch data;
    let* () = S.tag_epoch store height in
    let* saved = S.capture_read_snapshot_at ~index_root:row.index_root store ~epoch_id:row.final.epoch_id
      ~state_root:(Octra_consensus.Finality_log.hex row.final.header.proposed_state_root) in
    expect "exit committed block differs" ((get "exit stored block" saved).state_root = after);
    Lwt.return (row, fees))
    (fun () -> D.abort_batch data; if S.batch_open store then (S.abort_epoch_batch store; ignore (L.abort_journal ledger));
      Lwt.return_unit)