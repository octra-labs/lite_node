(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_core
module S = C.Store_irmin
module T = C.Transaction
module L = C.Ledger
module N = Octra_node_runtime
module P = N.Consensus_proposal
module R = Result_payment
module A = Opening_payment

let run = Lwt_main.run
let need = A.require
let read path = In_channel.with_open_bin path In_channel.input_all
let args key = Yojson.Safe.to_string (`List [`String key])
let terms address = R.{accepted_args = args (address 9); refused_args = args (address 10);
  refusal = "execution reverted [fhe pubkey not available: " ^ address 10 ^ "]"; fee = 2_500_000}

let source = "program Keys { state { n: int } constructor() { self.n = 7 } public fn place(target: address) { self.n += 1 let pk = fhe_load_pk(target) } }"

let select graph ledger txs =
  let module Pool = C.Tx_staging in
  let lookup who = Option.map (fun (a : C.Ledger_types.account) -> a.balance, a.nonce) (L.find_opt ledger who) in
  Fun.protect ~finally:(fun () -> Pool.remove_processed (List.map T.hash txs)) (fun () ->
    List.iter (fun tx ->
      C.Tx_signature.check (Network A.chain) tx |> A.ok;
      N.Tx_view.bft_op_check ~at:(graph, 8L) ~bft_mode:true tx |> Result.map_error snd |> A.ok;
      need "wallet call displaced another transaction" (Pool.add_smart ~lookup tx |> A.ok = [])) txs;
    let accept tx = C.Tx_envelope.permits_tx ~rules:graph ~chain_id:R.chain ~epoch:8L tx in
    let queued = Pool.ready_epoch_txs ~capacity:Pool.max_ou_per_epoch ~accept ~confirmed_nonce:(fun who -> Option.map snd (lookup who)) in
    let limits = N.Startup_runtime_limits.proposal_limits {int_value = (fun _ default -> default); opt = (fun _ -> None)}
      ~default_max_ou:Pool.max_ou_per_epoch in
    let selected = P.cap ~limits queued in
    need "proposal omitted signed wallet call" (selected.txs = txs && selected.skipped = 0);
    selected.txs)

let net_supply = Z.of_int 8_400_000

let fund store members registry =
  let module V = C.Validator_registry in
  let module P = C.Reward_payout in
  let terms = Snapshot_votes.terms ~origin_ms:(Z.of_int 7000) members in
  let ledger = L.create store and write = S.set_meta store in
  let supply = Z.add R.initial members.total_weight in
  let remaining = Z.sub C.Denomination.max_supply supply in
  let money = C.Reward_cycle.create terms.policy ~supply ~remaining ~credit:Z.zero |> A.ok in
  run (S.begin_epoch_batch store);
  L.add_account ledger V.escrow_address members.total_weight |> A.ok;
  run (L.flush_dirty_lwt ledger);
  List.iter (fun (k, v) -> run (write k v)) [
    V.meta_key, V.to_string registry; "total_supply", Z.to_string supply; "emission_remaining", Z.to_string remaining;
    C.Reward_profile.key, C.Reward_profile.encode terms; C.Reward_ready.meta_key, C.Reward_ready.unopened;
    P.money_key, C.Reward_cycle.encode money; P.absent_key, "0"; P.burn_key, "0";
    C.Reward_epoch.epoch_key, "7"; C.Reward_epoch.pool_key, "0"];
  run (C.Reward_assignment.seed store ~ledger ~write ~clock:terms.context.clock ~epoch:7 ~epoch_ts:7. members);
  run (S.commit_epoch_batch store "fund wallet parent");
  run (S.tag_epoch store 7);
  need "wallet parent supply differs" (supply = Z.of_int 9_400_000 && run (S.sum_balances store) = supply);
  terms

let cold members address dir = ignore (R.apply ~supply:net_supply ~calls:(terms address) members dir "cold" true true)

let check ~validators ~registry ~key ~address ~certify packed other =
  let calls = terms address in
  Test_workspace.with_dir "wallet-block" (fun dir ->
    let path = Filename.concat dir in
    let expected = R.opened (path "live") (fun store ->
      let keys = [address 9, read packed; address 10, read other] in
      let base, _ = R.seed ~body:source ~keys store (key 8) (address 8) in
      let profile = fund store validators registry in
      let ledger = L.create store and root = run (S.state_hash store) in
      let anchor = R.parent_root root in
      let raw = R.opening ~terms:profile validators store root true R.call_rows ["program_calls"] in
      Out_channel.with_open_bin (path "opening") (fun ch -> output_string ch raw);
      let graph = R.rules raw in
      need "test table did not open monetary keys" (C.Wallet_material.vm_keys graph ~epoch:8);
      let parent = certify [] 7. (fun _ -> true) None 7 validators anchor anchor [] in
      let sign nonce message = C.Tx_signature.sign (Network A.chain)
        {base with nonce; ou = Z.of_int calls.fee; message = Some message; signature = ""}
        (Mirage_crypto_ec.Ed25519.priv_to_octets (key 8) |> Base64.encode_exn) in
      let good = sign 1 calls.accepted_args and bad = sign 2 calls.refused_args in
      let inputs = select graph ledger [good; bad] in
      let propose () = run (A.proposed ~capture:true ~index_root:C.Epoch_index_commitment.genesis_root ~parent_root:anchor graph store ledger validators
        (Some parent) 8 8. root inputs) |> A.ok in
      let preview = propose () in
      let rows = preview.artifacts.rejected in
      need ("wallet call partition differs: " ^ String.concat "; " (List.map (fun (r : C.Epoch_exec.tx_reject) -> r.reason) rows))
        (List.map fst preview.artifacts.confirmed = [good] && match rows with
        | [r] -> r.tx = bad && r.charged && r.reason = calls.refusal && r.error_type = "program_exec_failed" | _ -> false);
      let row = C.Tx_outcome.{tx = bad; reason = calls.refusal; charged = true; error_type = "program_exec_failed"; position = 1} in
      let wire = C.Tx_outcome.encode_rejection row in
      let expected = preview.post_state_root in
      let verify (p : Octra_consensus.C_types.propose) =
        let again = propose () in
        p.header.proposed_state_root = A.raw (R.block_root [good] again.post_state_root)
        && p.header.receipt_root = Octra_consensus.C_hash.receipt_root [wire]
        && P.verify_preview_partition ~inputs ~confirmed:[good] ~rejections:[row] (Ok again) = Ok () in
      need "wallet proposal did not charge both operations" (preview.artifacts.confirmed_fees = Z.of_int (2 * calls.fee));
      let cert = certify [wire] 8. verify (Some parent) 8 validators anchor (R.block_root [good] expected) [good] in
      need "wallet proposal changed parent" (run (S.state_hash store) = root);
      Opening_chain.save (path "parent") parent [];
      Opening_chain.save (path "block") cert [good];
      Yojson.Safe.to_file (path "receipt") (`String wire);
      let cold = path "cold" in
      ignore (run (S.create_compact_store store ~expected_commit:(Option.get (run (S.get_commit_hash store))) ~target:cold) |> A.ok);
      R.opened cold (fun copy -> run (S.tag_epoch copy 7); List.iter (fun (who, bytes) ->
        let hash = Option.get (run (S.get_pvac_hash copy who)) in
        need "cold key digest differs" (C.Pvac_registry.full_key_hash bytes = hash);
        S.write_blob copy hash bytes) keys);
      expected) in
    need "wallet live root differs from proposal" (R.apply ~calls ~supply:net_supply validators dir "live" true true = expected);
    let exe = Unix.realpath Sys.executable_name in
    need "cold wallet block failed" (run (Lwt_process.exec (exe, [|exe; "--read-wallet-block"; dir|])) = Unix.WEXITED 0);
    R.check_saved dir;
    Printf.printf "event = wallet_block confirmed = 1 refused = 1 fees = %d nonce = 2 field = 8 root = %s status = pass\n%!"
      (2 * calls.fee) expected)