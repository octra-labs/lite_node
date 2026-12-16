(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module S = K.Store_irmin
module L = K.Ledger
module H = K.Head_manifest
module P = Opening_pair
module A = Opening_chain
module J = Yojson.Safe
module V = K.Validator_registry

let run = Lwt_main.run
let get = A.get
let z = Z.of_int

let paid_state dir height root payer recipient proposer file pin signers =
  Price_bridge.using ~readonly:true dir (fun store ->
    let read = S.get_meta store in
    let trust, _ = Octra_node_runtime.Opening_release.sealed ~predecessor:(`Stopped signers) ~sha256:pin
      (Price_bridge.read file) |> get in
    let observed = Option.is_some (K.Opening_funds.assigned trust.rules) in
    let supply = z 8999799 in
    let total, reserve = if observed then None, z 201
      else Some (Z.to_string supply), Z.sub K.Denomination.max_supply supply in
    let cash who base = run (S.get_balance store who) = z (base + if who = proposer then 80 else 0) in
    A.require "unbonded payment balances differ" (cash payer 8398979 && cash recipient 20
      && (proposer = payer || proposer = recipient || cash proposer 0)
      && run (S.get_balance store K.Reward_payout.escrow) = z 720
      && run (S.get_account store V.escrow_address) = None
      && run (S.get_encrypted_balance store recipient) = A.funded_cipher 600000L);
    List.iter (fun (name, expected) -> A.require ("unbonded payment differs: " ^ name) (run (read name) = expected))
      ["total_supply", total; "emission_remaining", Some (Z.to_string reserve);
       "reward_held_fees", Some "720"; K.Reward_fee_settle.pool_key, Some "0"; K.Reward_fee_book.scope, None;
       K.Reward_payout.shares_key, None; "reward_time", Some "[\"reward_awaiting_bonds\"]"; "reward_epoch", Some (string_of_int height)];
    A.require "unbonded payment published a reward set" (run (K.Reward_assignment.unseeded read));
    A.require "unbonded payment cold root differs" (run (S.state_hash store) = root);
    let restart read = run (K.Reward_restart.check (Option.get trust.rules) ~read ~balance:(S.get_balance store)
      ~epoch:height ~stamp:(if height = 11 then 601. else 602.)) in
    restart read |> get;
    let tree = (run (S.capture_read_snapshot store) |> get).tree in
    let scan tree = run (K.Store_inspect.public_accounts trust.rules tree) in
    scan tree;
    if observed then begin
      let set key bytes = run (S.Store.Tree.add tree ["meta"; key] bytes) in
      let refuse tree reason =
        match scan tree with
        | () -> failwith ("cold account read accepted: " ^ reason)
        | exception Invalid_argument error when error = reason -> () in
      let room = Z.sub K.Denomination.max_supply (z (8398979 + 20 + 80 + 720)) in
      scan (set "emission_remaining" (Z.to_string room));
      refuse (set "emission_remaining" (Z.to_string (Z.succ room))) "public balances exceed observed ceiling";
      refuse (set "emission_remaining" "-1") "observed issuance room is invalid";
      refuse (set K.Opening_funds.origin "") "observed account origin differs";
      refuse (set "total_supply" "0") "observed accounts have numerical supply"
    end;
    A.require "restart accepted missing protected fee" (restart (fun key ->
      if key = "reward_held_fees" then Lwt.return_some "719" else read key) = Error "reward escrow balance differs"))

let signed_parent rules voters root creator (tx : K.Transaction.t) =
  let module C = Octra_consensus.C_types in
  let module Q = Octra_consensus.C_hash in
  let stop = Option.get (K.Rule_graph.stopped_parent rules) in
  let header = C.{proto_version = Octra_consensus.C_protocol.version_for_epoch 11L; chain_id = P.chain;
    epoch_id = 11L; creator_addr = creator; ts = tx.timestamp; prev_state_root = stop.previous;
    proposed_state_root = Opening_payment.raw root; parent_commit_hash = Q.parent_commit_hash_opt None;
    txid_hi = Int64.succ stop.head.txid_hi; receipt_root = Q.receipt_root [];
    tx_list_hash = Octra_node_runtime.Consensus_proposal.tx_list_hash [K.Transaction.hash tx]} in
  let proposal_id = Q.proposal_id header in
  let precommits = List.init 5 (fun i ->
    let signer = Circle_proposal.identity (65 + i) in
    let vote = C.{chain_id = P.chain; epoch_id = 11L; round = 0; vote_type = Precommit; proposal_id;
      validator = signer.address; signature = ""} in
    {vote with signature = Mirage_crypto_ec.Ed25519.sign ~key:signer.secret (Q.vote_sign_bytes vote)}) in
  C.{validator_set = voters; certificate = {chain_id = P.chain; epoch_id = 11L; commit_round = 0; header; proposal_id; precommits}}

let check_parent rules store head (prior : Octra_consensus.C_types.parent_commit) short =
  let module N = Octra_node_runtime in
  let module C = Octra_consensus.C_types in
  let snap = run (S.capture_read_snapshot_at store ~epoch_id:11L ~state_root:head.H.state_root) |> get in
  let policy = Option.get (K.Rule_graph.table_quorum rules) in
  let context = run (N.Reward_pool.view_profile ~rules ~chain_id:P.chain ~epoch:11 store) |> get in
  let proof root parent =
    run (N.Reward_pool.confirmed (K.Reward_assignment.certified_snapshot ~rules snap)
      context.clock policy 11 root parent) in
  let active, _, _ = proof head.state_root prior |> get in
  let cert = prior.certificate in
  let wrong = C.make_weighted_validator_set (List.mapi (fun i (v, w) ->
    v, if i = 0 then Z.succ w else w) (C.weights_of_set prior.validator_set)) |> get in
  A.require "unbonded snapshot accepted other weights"
    (proof head.state_root {prior with validator_set = wrong} = Error "reward parent members differ");
  A.require "unbonded snapshot accepted short quorum"
    (proof head.state_root short = Error "reward parent differs: qc_quorum");
  let suffix = if String.ends_with ~suffix:"0" head.state_root then "1" else "0" in
  let root = String.sub head.state_root 0 (String.length head.state_root - 1) ^ suffix in
  A.require "unbonded snapshot ignored the full root" (proof root prior = Error "store snapshot root differs");
  let bad = {(List.hd cert.precommits) with signature = String.make 64 'x'} in
  A.require "unbonded snapshot accepted other signature"
    (Result.is_error (proof head.state_root {prior with certificate = {cert with precommits = bad :: List.tl cert.precommits}}));
  let pool parent = run (N.Reward_pool.read_state ~rules ~parent ~store ~head:(fun () -> Some head) ~chain_id:P.chain head) in
  A.require "unbonded pool opened rewards" (match pool (fun _ _ -> Lwt.return_ok active) with
    | Ok (Some (N.Reward_pool.Unopened (_, 12L, _))) -> true | _ -> false);
  A.require "unbonded pool accepted missing parent" (pool N.Reward_pool.missing_parent = Error "reward parent certificate is missing");
  A.require "successor used the unsigned opening" (run (N.Reward_pool.opening rules ~chain_id:P.chain ~epoch:11 store)
    = Error "unbonded successor requires a parent certificate")

let next_block rules store ledger voters prior head data =
  let module O = Opening_payment in
  let module N = Octra_node_runtime in
  let before = head.H.state_root in
  let preview ?(capture = false) p = run (O.proposed ~capture rules store ledger voters p 12 602. before []) in
  let expected = preview (Some prior) |> O.applied [] in
  let cert = prior.Octra_consensus.C_types.certificate in
  let short = {prior with certificate = {cert with precommits = List.tl cert.precommits}} in
  check_parent rules store head prior short;
  A.require "unbonded successor accepted missing weight" (Result.is_error (preview (Some short))
    && Result.is_error (preview None) && run (S.state_hash store) = before);
  A.require "unbonded successor previews differ" (preview ~capture:true (Some prior) |> O.applied [] = expected);
  let parent = Some prior in
  let backend, env = O.context rules store voters parent 12 602. before store ledger in
  let env = {env with ready_state_root_at = Some (fun _ -> failwith "unexpected unbonded mark")} in
  let reward = N.Consensus_reward_attribution.resolve_for_epoch ~rules ~chain_id:P.chain ~epoch_id:12L
    ~proposer_addr:env.proposer_addr ~validator_pubkeys:env.validator_pubkeys parent |> get in
  run (S.begin_epoch_batch store);
  L.begin_journal ledger |> get;
  K.Store_chaindata.begin_batch data;
  let confirmed, fees, row = run (Payment_body.apply ~rules ~store ~ledger ~data ~reward ~parent
    ~closing_source:(Option.get backend.closing_source) ~gate:(K.Preverify_commit.create []) ~max_fhe:0
    ~recorded:[] ~refused:[] ~ledger_root:before ~parent_root:env.prev_state_root ~env ~set:voters []) in
  run (L.flush_dirty_lwt ledger);
  A.require "unbonded successor money differs" (confirmed = [] && fees = Z.zero && row.plan.base_reward = Z.zero
    && row.plan.fees_burned = Z.zero && run (S.get_batch_tree_hash store) = Some expected);
  run (S.commit_epoch_batch store "unbonded successor");
  L.commit_journal ledger |> get;
  expected

let paid label dir (old : H.t) packet signers voters (tx : K.Transaction.t) =
  let module N = Octra_node_runtime in
  let module O = Opening_payment in
  let module D = K.Store_chaindata in
  let source = Filename.concat dir "old" and target = Filename.concat dir label in
  Opening_archive.copy source target;
  let trust, prepare = N.Opening_release.sealed ~predecessor:(`Stopped signers) ~sha256:(A.digest packet)
    ~head:(H.contents target) packet |> get in
  let rules = Option.get trust.rules and base = H.ledger_state_root old in
  let irmin = Filename.concat target "irmin_store" in
  let root, proposer = Price_bridge.using irmin (fun store -> First_wallet.with_head old (fun () ->
    let frame = run (prepare store) |> get and ledger = L.load ~rules store in
    let preview capture = run (O.proposed ~opening:frame ~capture ~parent_root:old.state_root rules store ledger voters
      None 11 tx.timestamp base [tx]) |> O.applied [tx] in
    let expected = preview false in
    A.require "unbonded paid previews differ" (preview true = expected && run (S.state_hash store) = base);
    let backend, env = O.context rules store voters None 11 tx.timestamp old.state_root store ledger in
    let header = (signed_parent rules voters expected env.proposer_addr tx).certificate.header in
    let verify tx = N.Consensus_proposal.verify_bundle ~rules ?fees:(N.Opening_frame.prices frame)
      {public_key_for_tx = (fun tx -> tx.public_key);
       verify_address_pubkey = (fun ~addr ~pubkey -> K.Crypto.Address.verify_address_pubkey addr pubkey);
       verify_tx_signature = (fun ~signing tx ~pubkey -> K.Tx_signature.verify signing tx pubkey)}
      ~limits:(N.Consensus_proposal.limits ~max_txs:1 ~max_bytes:5242880 ~max_ou:(z 1000000))
      ~header ~expected_tx_count:1 [tx] [] in
    A.require "signed payment bundle refused" (Result.is_ok (verify tx));
    Option.iter (fun (_, domain) ->
      let sign mode = K.Tx_signature.sign mode tx (Cipher_payment.wallet 'A' 'x').signing in
      let prior = K.Transaction.sign_with_privkey tx (Cipher_payment.wallet 'A' 'x').signing in
      List.iter (fun epoch ->
        let scope = K.Tx_signature.assigned (Some rules) ~chain_id:P.chain ~epoch |> get in
        A.require "opening signature scope differs" (scope = Scoped (P.chain, domain));
        A.require "opening accepted an unscoped signature" (Result.is_error (K.Tx_signature.check scope prior)))
        [10L; 11L; 12L];
      List.iter (fun other ->
        A.require "bundle accepted another signing domain"
          (verify other = Error (N.Consensus_proposal.Invalid_tx_envelope "transaction network signature is invalid"));
        A.require "preview accepted another signing domain" (Result.is_error (run (O.proposed
          ~opening:frame ~parent_root:old.state_root rules store ledger voters None 11 tx.timestamp base [other])));
        A.require "refused payment changed the stopped root" (run (S.state_hash store) = base))
        [prior; sign (Network P.chain); sign (Network domain); sign (Scoped ("other-ledger", domain))])
      (K.Rule_graph.signing_plan rules);
    let env = {env with ready_state_root_at = Some (fun _ -> failwith "unexpected unbonded mark")} in
    let reward = N.Consensus_reward_attribution.resolve_for_epoch ~rules ~chain_id:P.chain ~epoch_id:11L
      ~proposer_addr:env.proposer_addr ~validator_pubkeys:env.validator_pubkeys None |> get in
    let data = D.open_chaindata ~rules (Filename.concat target "chaindata") in
    Fun.protect ~finally:(fun () -> D.abort_batch data; D.close data) (fun () ->
      run (N.Consensus_epoch_apply_preflight.store_batch ~opening:frame ~rules ~epoch:11 ~head:(fun () -> Some old) ledger store);
      D.begin_batch data;
      let confirmed, fees, row = run (Payment_body.apply ~rules ~store ~ledger ~data ~reward ~parent:None
        ~closing_source:(Option.get backend.closing_source) ~gate:(K.Preverify_commit.create []) ~max_fhe:0
        ~recorded:[] ~refused:[] ~ledger_root:base ~parent_root:old.state_root ~env ~set:voters [tx]) in
      run (L.flush_dirty_lwt ledger);
      A.require "unbonded paid footer differs" (confirmed = [tx] && fees = z 1001 && row.plan.base_reward = Z.zero
        && row.plan.fees_burned = z 201 && run (S.get_batch_tree_hash store) = Some expected);
      run (S.commit_epoch_batch store "unbonded payment");
      L.commit_journal ledger |> get;
      expected, env.proposer_addr))) in
  let exe = Unix.realpath Sys.executable_name in
  let file = Filename.concat dir (label ^ "-package") in
  Price_bridge.write file packet;
  let cold height state =
    let args = [|exe; "--paid-state"; irmin; string_of_int height; state; tx.from; tx.to_; proposer; file; A.digest packet; signers|] in
    A.require "cold unbonded payment refused" (run (Lwt_process.exec (exe, args)) = Unix.WEXITED 0) in
  cold 11 root;
  Printf.printf "event = unbonded_payment epoch = 11 fee = 1001 burned = 201 proposer = 80 held = 720 issued = 0 root = %s\n%!" root;
  let prior = signed_parent rules voters root proposer tx in
  let after = Price_bridge.using irmin (fun store ->
    let head = {(Opening_ingress.point store 11) with ts = tx.timestamp;
      txid_hi = prior.certificate.header.txid_hi} in
    let data = D.open_chaindata ~rules (Filename.concat target "chaindata") in
    Fun.protect ~finally:(fun () -> D.abort_batch data; D.close data) (fun () ->
      First_wallet.with_head head (fun () -> next_block rules store (L.load ~rules store) voters prior head data))) in
  cold 12 after;
  Printf.printf "event = unbonded_successor epoch = 12 held = 720 issued = 0 root = %s\n%!" after;
  root, after

type archive_mode = Checks of string * string | Single of string * string

let check profile mode dir =
  let at = Filename.concat dir in
  let old_dir = at "old" in
  Unix.mkdir old_dir 0o700;
  let terms = K.Reward_profile.decode ~chain_id:P.chain profile |> get in
  let voters = terms.context.validators in
  let signer = Cipher_payment.wallet 'A' 'x' and target = Cipher_payment.wallet 'B' 'y' in
  let tx = K.Transaction.{from = signer.address; to_ = target.address; amount = z 7;
    ou = z 1000; nonce = 1; timestamp = 0.; message = None; encrypted_data = None;
    op_type = Standard; public_key = Some signer.public; signature = ""} in
  let tx = K.Tx_signature.sign (Network P.chain) tx signer.signing in
  K.Tx_signature.check (Network P.chain) tx |> get;
  let source = run (S.open_store (at "source")) in
  let old, funded, opened = Fun.protect ~finally:(fun () -> run (S.close source)) (fun () ->
    let ledger = L.create source in
    L.add_account_with_pubkey ledger signer.address (z 8401000) signer.public |> get;
    L.add_account_with_pubkey ledger target.address Z.zero target.public |> get;
    L.update_enc_balance ledger target.address (A.funded_cipher 600000L) |> get;
    run (L.flush_dirty_lwt ledger);
    let set k v = run (S.set_meta source k v) in
    set "last_epoch" "10";
    let before = run (S.state_hash source) in
    A.require "historical transfer refused" (Result.is_ok
      (L.transfer ledger ~from:tx.from ~to_:tx.to_ ~amount:tx.amount ~fee:tx.ou tx.nonce));
    run (L.flush_dirty_lwt ledger);
    let old = A.old_copy source (Filename.concat old_dir "irmin_store") in
    let old = Opening_archive.create ~indexed:false old_dir old ~before tx in
    H.atomic_write old_dir old;
    let supply = z 9000000 in
    let reserve = Z.sub K.Denomination.max_supply supply in
    List.iter (fun (k, v) -> set k v) ["current_epoch", "11"; V.meta_key, V.to_string V.empty;
      "total_supply", Z.to_string supply; "emission_remaining", Z.to_string reserve];
    let funded = run (S.state_hash source) in
    let money = K.Reward_cycle.create terms.policy ~supply ~remaining:reserve ~credit:Z.zero |> get in
    List.iter (fun (k, v) -> set k v) ["reward_profile", profile; "reward_time", "[\"reward_awaiting_bonds\"]";
      "reward_cycle", K.Reward_cycle.encode money; "reward_absent_credit", "0"; "reward_burn_credit", "0";
      "reward_epoch", "10"; K.Reward_fee_settle.pool_key, "0"];
    old, funded, run (S.state_hash source)) in
  let head = H.contents old_dir in
  let amounts = A.amounts P.chain head in
  let packet ?domain ?(funded = funded) ?(amounts = amounts) ?(work = true) ?(bonded = true) ~registry expected =
    let money = A.opening_record ~terms:(A.digest profile) P.chain head funded expected in
    let circle, pvac, fhe, raw = Price_opening.terms "2" in
    let prices = Price_opening.wire ?domain ~work ~bonded (raw [circle; pvac "17"; fhe]) in
    let wire = Price_import.linked prices expected (A.digest money) (A.digest amounts) in
    let package = P.snapshot ~wire old ~ready:Price_bridge.ready ~profile ~config:Price_bridge.ready
      ~validators:voters ~exporters:voters in
    let funded = Price_import.funding package money amounts registry |> J.from_string |> J.Util.to_assoc in
    J.to_string (`Assoc (("predecessor", `String "stopped_ledger") :: funded)) in
  let signers = Octra_consensus.Finality_log.hex (Octra_consensus.C_config.validator_set_hash voters) in
  let capture exe argv = run (Lwt_process.with_process_full ~timeout:30. (exe, argv) (fun child ->
    let open Lwt.Syntax in
    let* out, err = Lwt.both (Lwt_io.read child#stdout) (Lwt_io.read child#stderr) in
    let+ status = child#status in status, out ^ err)) in
  let invoke node ?(opened = opened) bytes expected =
    let file = at "package" in
    Price_bridge.write file bytes;
    let argv = [|node; "--check-archive"; old_dir; file; A.digest bytes; "--stopped"; signers|] in
    let status, output = capture node argv in
    let code, line = match expected with
      | None -> 0, Printf.sprintf "event = archive_check status = checked height = 10 epoch = 11 parent = %s funded = %s"
        old.state_root opened
      | Some why -> 2, Printf.sprintf "event = archive_check status = refused reason = %S" (Printexc.to_string (Failure why)) in
    A.require ("unbonded archive expected " ^ line ^ " received " ^ output)
      (status = Unix.WEXITED code && List.mem line (String.split_on_char '\n' output));
    A.require "archive inspection changed HEAD" (H.contents old_dir = head);
    Price_bridge.using ~readonly:true (Filename.concat old_dir "irmin_store") (fun store ->
      A.require "archive inspection changed parent state" (run (S.state_hash store) = H.ledger_state_root old
        && run (S.get_commit_hash store) = old.irmin_commit && run (S.get_meta store V.meta_key) = None));
    print_endline line in
  let scope = K.Opening_funds.domain (A.digest head) voters in
  let observed = K.Opening_funds.record ~chain_id:P.chain ~head_hash:(A.digest head) ~domain:scope in
  let pin = A.digest observed in
  let funded_room, opened_room = Price_bridge.using ~readonly:true (Filename.concat old_dir "irmin_store") (fun db ->
    let tree = (run (S.capture_read_snapshot db) |> get).tree in
    let put rows tree = List.fold_left (fun tree (key, data) -> run (S.Store.Tree.add tree ["meta"; key] data)) tree rows in
    let root tree = Irmin.Type.to_string S.Store.Hash.t (S.Store.Tree.hash tree) in
    let funds = put ["issuance_origin", pin; "emission_remaining", "0"; "current_epoch", "11";
      V.meta_key, V.to_string V.empty] tree in
    let money = J.to_string (`Assoc ["policy", `String (K.Reward_cycle.policy_id terms.policy); "origin", `String pin;
      "remaining", `String "0"; "credit", `String "0"; "period", `Null]) in
    let opened = put ["reward_profile", profile; "reward_time", "[\"reward_awaiting_bonds\"]";
      "reward_cycle", money; "reward_absent_credit", "0"; "reward_burn_credit", "0";
      "reward_epoch", "10"; K.Reward_fee_settle.pool_key, "0"] funds in
    root funds, root opened) in
  let observed_packet domain = packet ~domain ~funded:funded_room ~amounts:observed ~registry:`Null opened_room in
  match mode with
  | Single (address, device) ->
    let members = J.Util.to_assoc (J.from_string (observed_packet scope)) in
    let raw = J.to_string (`Assoc (("devices", `Assoc [address, `String device]) :: members)) in
    let pin = A.digest raw in
    ignore (Octra_node_runtime.Opening_release.sealed ~predecessor:(`Stopped signers) ~sha256:pin ~head raw |> get);
    Price_bridge.write (at "opening.json") raw;
    Price_bridge.write (at "opening_pins.json") (J.to_string (`Assoc
      ["package_sha256", `String pin; "opening_set_hash", `String signers]))
  | Checks (node, inspector) ->
  let invoke = invoke node in
  let file = at "cold-opening" and bytes = observed_packet scope in
  Price_bridge.write file bytes;
  let absent = at "no-store" and pin = A.digest bytes in
  let inspect hash set error =
    let args = [|inspector; "--strict"; absent; "--opening"; file; hash; "--stopped"; set|] in
    let status, log = capture inspector args in
    let line = Printf.sprintf "event = store_check status = refused reason = %S readonly = true" (Printexc.to_string error) in
    A.require ("cold packet refusal differs: " ^ log)
      (status = Unix.WEXITED 2 && List.mem line (String.split_on_char '\n' log)) in
  inspect (String.make 64 '0') signers (Invalid_argument "opening file digest differs");
  inspect pin (String.make 64 '0') (Invalid_argument "opening signer set differs");
  inspect pin signers (Unix.Unix_error (Unix.ENOENT, "lstat", Filename.concat absent "irmin_store"));
  invoke ~opened:opened_room (observed_packet scope) None;
  invoke (observed_packet P.chain) (Some "opening burn record requires the stopped rehearsal domain");
  let valid = packet ~registry:`Null opened in
  invoke (packet ~work:false ~registry:`Null opened) None;
  invoke valid None;
  let certified = J.to_string (`Assoc (List.remove_assoc "predecessor" (J.Util.to_assoc (J.from_string valid)))) in
  let _, prepare = Octra_node_runtime.Opening_release.funding ~sha256:(A.digest certified) ~head certified |> get in
  Price_bridge.using ~readonly:true (Filename.concat old_dir "irmin_store") (fun store ->
    match run (prepare store) with
    | Error why when why = "opening metadata missing: " ^ V.meta_key -> ()
    | Error why -> failwith ("certified opening refusal differs: " ^ why)
    | Ok _ -> failwith "certified opening accepted absent bonds");
  invoke (packet ~bonded:false ~registry:`Null opened) (Some "unbonded opening requires bonded entry");
  invoke (packet ~registry:(`String (V.to_string V.empty)) opened)
    (Some "opening cannot import a registry without bond escrow");
  invoke (packet ~registry:`Null funded) (Some "reward origin output differs");
  Price_bridge.stopped_reward ~owner:target.address ~copy:"first" ~stamp:0.001 dir old valid signers voters;
  let next = K.Tx_signature.sign (Network P.chain) {tx with nonce = 2; amount = z 13; ou = z 1001; timestamp = 601.} signer.signing in
  ignore (paid "paid" dir old valid signers voters next);
  let scoped = K.Tx_signature.sign (Scoped (P.chain, scope)) next signer.signing in
  ignore (paid "observed" dir old (observed_packet scope) signers voters scoped);
  let domain = "octra-copy-test" in
  let keyed = packet ~domain ~registry:`Null opened in
  invoke keyed None;
  invoke (packet ~domain:"not:a:domain" ~registry:`Null opened) (Some "transaction network rule differs");
  let signed = K.Tx_signature.sign (Scoped (P.chain, domain)) next signer.signing in
  let root, after = paid "keyed" dir old keyed signers voters signed in
  let input = at "keyed-input" in
  Price_bridge.write input (J.to_string (K.Transaction.to_yojson signed));
  let exe = Unix.realpath Sys.executable_name in
  let args = [|exe; "--repeat-payment"; dir; A.digest keyed; signers; root; after|] in
  A.require "cold signed payment execution differs" (run (Lwt_process.exec (exe, args)) = Unix.WEXITED 0)

let () = match Array.to_list Sys.argv with
  | [_; "--output-root"; dir; packet; pin; signers] ->
    let module N = Octra_node_runtime in
    let bytes = H.contents dir in
    let head = H.of_json bytes in
    let trust, prepare = N.Opening_release.sealed ~predecessor:(`Stopped signers) ~head:bytes ~sha256:pin
      (Price_bridge.read packet) |> get in
    Price_bridge.using ~readonly:true (Filename.concat dir "irmin_store") (fun store ->
      let old = run (S.Store.tree store.store) in
      let count = (run (K.Store_inspect.output_book old ~epoch:head.epoch_id)).first in
      let frame = run (prepare store) |> get in
      let tree = Option.get (run (N.Opening_frame.wallet_tree frame ~rules:(Option.get trust.rules)
        ~head:(fun () -> Some head) store)) in
      let path = ["meta"; K.Reward_origin.output_key] in
      A.require "expected an opening without an output record" (run (S.Store.Tree.kind tree path) = None);
      let record = J.to_string (`List [`String "octra:output_origin"; `String (A.digest bytes);
        `Int head.epoch_id; `String (Int64.to_string count)]) in
      let marked = run (S.Store.Tree.add tree path record) in
      let root = Irmin.Type.to_string S.Store.Hash.t (S.Store.Tree.hash marked) in
      Printf.printf "event = archive_outputs first = %Ld root = %s\n%!" count root)
  | [_; "--repeat-payment"; dir; pin; signers; root; after] ->
    let at = Filename.concat dir in
    let packet = Price_bridge.read (at "keyed-package") in
    let tx = K.Transaction.of_yojson (J.from_file (at "keyed-input")) |> Result.get_ok in
    let old = H.of_json (H.contents (at "old")) in
    let trust, _ = Octra_node_runtime.Opening_release.sealed ~predecessor:(`Stopped signers) ~sha256:pin packet |> get in
    let voters = (Option.get (K.Rule_graph.stopped_parent (Option.get trust.rules))).voters in
    A.require "cold execution roots differ" (paid "repeated" dir old packet signers voters tx = (root, after))
  | [_; "--paid-state"; dir; height; root; payer; recipient; proposer; file; pin; signers] ->
    paid_state dir (int_of_string height) root payer recipient proposer file pin signers
  | [_; packet; node; inspector] ->
    let profile = J.Util.(J.from_file packet |> member "profile" |> to_string) in
    Test_workspace.with_dir "unbonded-archive" (check profile (Checks (Unix.realpath node, Unix.realpath inspector)))
  | [_; "--single-store"; packet; member; dir] ->
    let module C = Octra_consensus.C_types in
    let text key json = J.Util.(member key json |> to_string) in
    let input = J.from_file member in
    let address, pub = match String.split_on_char ':' (text "entry" input) with
      | [address; key] when K.Crypto.Address.verify_address_pubkey address key -> address, Base64.decode_exn key
      | _ -> invalid_arg "single member identity differs" in
    let voters = C.make_weighted_validator_set [C.{address; pubkey = pub}, z 1000000] |> get in
    let terms = K.Reward_profile.decode ~chain_id:P.chain (text "profile" (J.from_file packet)) |> get in
    let profile = K.Reward_profile.encode {terms with context = {terms.context with validators = voters}} in
    Unix.mkdir dir 0o700;
    check profile (Single (address, text "device" input)) dir
  | _ -> failwith "unexpected unbonded archive arguments"