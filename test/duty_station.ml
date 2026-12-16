(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Core = Octra_core
module N = Octra_node_runtime
module F = Core.Set_fold
module T = Core.Transaction
module S = Core.Store_irmin
module L = Core.Ledger
module Pool = Core.Tx_staging
module R = N.Node_rest_facade
module Sample = Circle_proposal

let run = Lwt_main.run
let ok = function Ok value -> value | Error reason -> failwith reason
let expect reason passed = if not passed then failwith reason
let chain_id = "octra-mainnet"
let voters = List.init 4 (fun i -> Sample.identity (51 + i))
let member = List.nth voters 3
let funds = Z.of_int 10_000_000

let signed_parent ?state_root epoch =
  let parent = Sample.make_parent ~chain_id ?state_root epoch voters in
  let validator_set = ok (Octra_consensus.C_types.make_weighted_validator_set
    (List.map (fun voter -> voter, Z.one) parent.validator_set.validators)) in
  {parent with validator_set}

let proof epoch =
  let signed = signed_parent epoch in
  let certificate = signed.certificate in
  let vote = List.find (fun (v : Octra_consensus.C_types.vote) -> v.validator = member.address) certificate.precommits in
  let precommits = List.filter (fun v -> v <> vote) certificate.precommits in
  F.{vote; commit = {signed with certificate = {certificate with precommits}}}

let proofs = List.map proof [33L; 43L; 44L]

let history = List.fold_left (fun state (proof : F.proof) ->
  let final, signers, active = ok (F.read_parent ~marks:true ~chain_id proof.commit) in
  ok (F.note_final F.participating ~at:(Int64.succ final.epoch) ~active ~final ~signers state)) F.empty (proofs @ [proof 47L])

type site = {
  dir : string;
  source : (N.Consensus_parent_commit.source, string) result;
  rules : Core.Rule_graph.t;
  store : S.t;
  ledger : L.t;
  runtime : R.runtime;
  original : Core.Head_manifest.t;
  tip : Core.Head_manifest.t option ref;
  parent : Octra_consensus.C_types.parent_commit;
  drops : Pool.drop_record list ref;
}

let store_parent ~committed dir rules chaindata head (parent : Octra_consensus.C_types.parent_commit) =
  let module J = N.Consensus_finality_journal in
  let cert = parent.certificate in
  let final = Octra_consensus.C_types.{chain_id; epoch_id = cert.epoch_id; commit_round = cert.commit_round;
    header = cert.header; proposal_id = cert.proposal_id; precommits = cert.precommits; parent_commit = None} in
  let source = N.Consensus_parent_commit.create ~rules ~chain_id ~data_dir:dir ~chaindata (fun _ -> None) in
  let read head = N.Status_read_rpc.head_proposal_id ~source ~chain_id ~head in
  let bundle = J.{tx_hashes = []; txs = []; receipts_json = []} in
  if committed then begin
    ignore (J.stage ~rules dir ~chain_id ~validator_set:parent.validator_set ~bundle final);
    expect "uncommitted certificate used" (Result.is_error (read head));
    J.promote_applied ~rules dir ~epoch:cert.epoch_id ~state_root:cert.header.proposed_state_root;
    expect "committed certificate not readable" (read head = Ok (N.Text.raw_to_hex cert.proposal_id))
  end;
  source, read

let with_site ?(committed = true) rules head use =
  Test_workspace.with_dir "duty-link" (fun dir ->
    Fun.protect ~finally:Pool.clear (fun () -> Recovery_case.with_stores dir (fun chaindata store ->
      Pool.clear ();
      let ledger = L.create store in
      ok (L.add_account_with_pubkey ledger member.address funds (Base64.encode_exn member.public));
      run (L.flush_dirty_lwt ledger);
      run (S.set_meta store F.meta_key (F.to_string history));
      run (S.set_meta store "last_epoch" "48");
      run (S.tag_epoch store 48);
      let ledger_root = run (S.state_hash store) in
      let state_root = Core.Epoch_index_commitment.folded_state_root
        ~ledger_state_root:ledger_root ~epoch_index_root:(String.make 64 'd') in
      let original = {head with Core.Head_manifest.epoch_id = 48; state_root;
        ledger_state_root = Some ledger_root; epoch_index_root = Some (String.make 64 'd')} in
      let parent = signed_parent ~state_root:(N.Consensus_epoch_apply_guard.raw32_of_pre_root state_root) 48L in
      let source, current = store_parent ~committed dir rules chaindata original parent in
      let tip = ref (Some original) and drops = ref [] in
      let height () = Option.map (fun h -> h.Core.Head_manifest.epoch_id) !tip in
      let runtime = R.{swarm_ref = ref None; signing = (fun () -> (Core.Tx_signature.Network chain_id));
        duty = (fun () -> N.Duty_rules.read rules ~lifecycle:false (height ()));
        pin_duty = N.Duty_rules.reference ~head:(fun () -> !tip)
          ~current
          ~history:(fun h -> run (N.Status_read_rpc.duty_state ~store ~head:h));
        queue_head = (fun () -> Option.map Int64.of_int (height ()));
        check_ingress = R.check_ingress rules ~head:height; reward_state = (fun () -> Ok None);
        proof_mode = Core.Resource_lanes.queue_after (Some rules) ~chain_id;
        preverify_admit = (fun _ -> Ok ()); save_drops = (fun rows -> drops := rows @ !drops);
        find_drop = (fun _ -> None); drops_by_addr = (fun _ ~limit:_ ~offset:_ -> [])} in
      use {dir; source; rules; store; ledger; runtime; original; tip; parent; drops})))

let sign ?reference ?(timestamp = 1000.) site extra =
  let cert = (Option.value reference ~default:site.parent).certificate in
  let height = Int64.to_string cert.epoch_id in
  let fields = ["head_epoch", `String height; "catchup_head_epoch", `String height;
    "consensus_pubkey", `String (Base64.encode_exn member.public);
    "state_root", `String (N.Text.raw_to_hex cert.header.proposed_state_root); "chain_id", `String chain_id;
    "config_hash", `String Sample.config; "head_proposal_id",
    `String (N.Text.raw_to_hex cert.proposal_id)] in
  let draft = T.{from = member.address; to_ = member.address; amount = Z.zero; nonce = 1;
    timestamp; ou = Z.zero; signature = ""; op_type = ValidatorReady;
    public_key = Some (Base64.encode_exn member.public); encrypted_data = None;
    message = Some (Yojson.Safe.to_string (`Assoc (fields @ extra)))} in
  let key = Mirage_crypto_ec.Ed25519.priv_to_octets member.secret |> Base64.encode_exn in
  ok (N.Set_delivery.sign ~at:None ~signing:(Core.Tx_signature.Network chain_id) ~key draft)

let propose site build limits =
  let node = N.Consensus_driver_wiring.node_standard_adapters ~rules:site.rules
    ~parent:(fun ~epoch_id -> if epoch_id = 49L then Ok (Some site.parent) else Error "wrong parent height")
    {chain_id; getenv = (fun _ -> None); get_meta = (fun _ -> None); wallet_addr = member.address;
    wallet_pub = Base64.encode_exn member.public; duty_state = (fun _ -> Ok history);
    read_prev_ledger_root = (fun () -> Lwt.return_none); find_account = L.find_opt site.ledger;
    cached_head = (fun () -> !(site.tip)); next_txid = (fun () -> 0L);
    proposal_state = N.Consensus_proposal_state.create (); catchup_active = ref false;
    staging_epoch_capacity = funds; save_drops = ignore; write_pending = ignore;
    validator_pubkeys_for_epoch = (fun ~wallet_addr:_ ~wallet_pub:_ ~epoch:_ -> [])} in
  let deps = {(build 49) with N.Consensus_proposal.staging_txs = node.staging_epoch_txs;
    parent_commit = (fun ~epoch_id:_ -> Ok (Some site.parent)); staging_total = Pool.staging_size} in
  run (N.Consensus_proposal.make_proposal ~rules:site.rules deps ~chain_id ~limits ~root_to_raw32:Fun.id ~epoch_id:49L)