(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module N = Octra_node_runtime
module R = N.Node_rest_facade
module B = Fee_store_case
module Q = K.Tx_staging
module T = K.Transaction

let funds store (wallet : Cipher_payment.wallet) =
  B.run (K.Store_irmin.set_pvac_pubkey store wallet.address (Bytes.to_string (Pvac_ffi.serialize_pubkey wallet.pk)));
  B.run (K.Store_irmin.set_account store wallet.address
    K.Ledger_types.{empty_account with public_key = Some wallet.public; balance = Z.of_int 100000})

let sweep ?rules epoch_id =
  let module C = N.Consensus_epoch_cleanup in
  let refs = C.refs ~last_epoch_time:(ref 0.) ~tree:(ref (K.Tree.create ~epoch_id ~parent_commit:""))
    ~deferred_stealth_txs:(ref []) ~stealth_in_epoch_counter:(ref 0) ~stealth_defer_count:(Hashtbl.create 1)
    ~fhe_in_epoch_counter:(ref 0) ~swarm_opt:(ref None) ~save_drops:ignore ~confirmed_nonce:(fun _ -> Some 0) in
  B.run (C.run_node ?rules refs {now = 1.; epoch_id; parent_commit = ""; post_consensus_root = "";
    confirmed_count = 0; producer = ""; processed_hashes = []; txs_serialized = []})

let check graph fees store (parent : K.Head_record.t) tx secret premium =
  let chain_id = K.Rule_graph.chain_id graph and epoch = Int64.of_int (parent.epoch_id + 1) in
  let profile = K.Rule_graph.opening_profile graph |> Option.get |> K.Reward_profile.decode ~chain_id |> B.ok in
  let state = N.Reward_pool.Unopened (profile.context, epoch, fun ~automatic:_ ~address:_ ~pubkey:_ -> failwith "unexpected bond") in
  let checks = ref 0 and ledger = K.Ledger.create store in
  let stable () = Some parent.epoch_id in
  let runtime = R.{signing = (fun () -> (K.Tx_signature.Network chain_id)); swarm_ref = ref None;
    duty = (fun () -> Ok {cfg = Octra_core.Set_fold.participating; point = None; marks = false}); pin_duty = Test_workspace.no_duty_read;
    reward_state = (fun () -> Ok (Some state)); proof_mode = K.Resource_lanes.queue_after (Some graph) ~chain_id;
    check_ingress = R.check_ingress graph ~head:stable; queue_head = (fun () -> Some (Int64.pred epoch));
    preverify_admit = (fun _ -> incr checks; Ok ()); save_drops = (function [] -> () | _ -> failwith "unexpected drop");
    find_drop = (fun _ -> None); drops_by_addr = (fun _ ~limit:_ ~offset:_ -> [])} in
  let offer fee =
    let tx = K.Tx_signature.sign (Network chain_id) {tx with T.ou = Z.of_int fee} secret in
    K.Tx_signature.check (Network chain_id) tx |> B.ok; tx in
  let exact = offer (1300 + premium) and low = offer (1299 + premium) in
  let now () = tx.timestamp in
  let env = List.map (fun name -> name, Sys.getenv_opt name) ["OCTRA_CONSENSUS_MODE"; "OCTRA_STEALTH_MIN_OU"] in
  let cached = K.Head_manifest.get_cached () in
  let root () = B.run (K.Store_irmin.state_hash store) in
  let before = root () in
  K.Head_manifest.set_cached parent;
  Unix.putenv "OCTRA_CONSENSUS_MODE" "bft";
  Fun.protect ~finally:(fun () ->
    Q.clear (); K.Head_manifest.cached := cached;
    List.iter (fun (name, old) -> Unix.putenv name (Option.value old ~default:"")) env) (fun () ->
    let why = "verification fee is insufficient" in
    let rpc = R.validate_and_submit_tx ~fees ~now runtime ledger in
    B.need "underpriced RPC offer reached queue" (B.run (rpc low) = Error ("fee_too_low", why));
    Opening_ingress.relay ~fees ~early:(premium = 0) ~refused:why runtime ledger now low;
    B.need "fee refusal started work" (!checks = 0 && Q.staging_size () = 0);
    let staged () = B.need "signed fee not staged" (Q.find_by_hash (T.hash exact) = Some exact); Q.clear () in
    Unix.putenv "OCTRA_STEALTH_MIN_OU" "41";
    Opening_ingress.submit ~fees runtime ledger now exact;
    staged ();
    Unix.putenv "OCTRA_STEALTH_MIN_OU" "74001";
    Opening_ingress.relay ~fees runtime ledger now exact;
    sweep ~rules:graph parent.epoch_id;
    B.need "assigned fee removed after commit" (Q.find_by_hash (T.hash exact) = Some exact);
    sweep parent.epoch_id;
    B.need "historical cleanup changed" (Q.staging_size () = 0);
    B.need "signed offer count differs" (!checks = 2);
    let why = "verification fee parent differs" in
    B.need "unchecked fee reached queue" (R.add_tx_to_staging ~bft_mode:true runtime ledger exact = Error why);
    let moved = {runtime with preverify_admit = (fun _ ->
      K.Head_manifest.set_cached {parent with generation = parent.generation + 1}; Ok ())} in
    B.need "price from prior head entered queue" (B.run (R.stage_tx ~fees ~bft_mode:true moved ledger exact) = Error why);
    B.need "fee check changed parent or pool" (Q.staging_size () = 0 && before = root ());
    Printf.printf "event = signed_fee epoch = %d minimum = %d premium = %d routes = 2\n%!" parent.epoch_id 1300 premium)