(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Cipher_payment
module Note = Wallet_opening
module Core = Octra_core
module S = Core.Store_irmin
module L = Core.Ledger
module X = Core.Epoch_exec
module W = Core.Preverify_worker
module Pool = Octra_node_runtime.Consensus_private_preverify
module Gate = Core.Preverify_commit
module Private = Core.Private_transition
module Rules = Core.Rule_graph

let run = Lwt_main.run
let get = Note.get
let require why valid = if not valid then failwith why
let chain_id = "octra-devnet-9871-cluster"
let fields = Core.Private_ledger.Unique_fields
let proof ?prepared ledger tx =
  run (W.run ~registered:true ~keyed:true ~math:true ~strict:true ~field_policy:fields ?prepared ~ledger tx)
let cipher store w = get (FB.decode_cipher ~strict:true (run (S.get_encrypted_balance store w.address)))

let with_store dir name f =
  let store = run (S.open_store (Filename.concat dir name)) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () -> f store (L.create store))

let initialize store ledger wallets =
  List.iter (fun w ->
    get (L.add_account_with_pubkey ledger w.address (Z.of_int 1000000) w.public);
    run (L.set_pvac_pubkey ledger w.address (Bytes.to_string (P.serialize_pubkey w.pk)));
    L.set_pvac_kat ledger w.address (Core.Pvac_registry.expected_kat ())) wallets;
  run (L.flush_dirty_lwt ledger);
  List.iter (fun (name, value) -> run (S.set_meta store name value))
    ["total_supply", "2000000"; "emission_remaining", "0"; "last_epoch", "0"]

let state store a b epoch =
  let private_units w = match run (S.get_encrypted_balance store w.address) with
    | "" | "0" -> 0L
    | _ -> P.dec_value w.pk w.sk (cipher store w) in
  let pending = match run (S.get_stealth_output_by_id store 0) with
    | None -> require "missing saved output" (epoch < 2); 0L
    | Some row ->
      require "output status differs" (epoch >= 2 && row.claimed = (if epoch < 3 then 0 else 1));
      let amount, _, _ = Option.get (Note.open_note b row) in
      require "output amount is public" (row.amount = "0");
      if row.claimed = 0 then amount else 0L in
  let left = private_units a and right = private_units b in
  let visible = run (S.sum_balances store) in
  let supply = Z.of_string (Option.get (run (S.get_meta store "total_supply"))) in
  require "private principal differs from supply"
    (Z.add visible (Z.of_int64 (Int64.add pending (Int64.add left right))) = supply
      && supply = Z.of_int 2000000 && run (S.get_meta store "emission_remaining") = Some "0");
  require "wallet amounts differ"
    ((left, right, pending) = List.nth [0L,0L,0L; 10L,0L,0L; 3L,0L,7L; 3L,7L,0L; 3L,3L,0L] epoch)

let apply store ledger a epoch tx wire artifacts =
  get (Core.Tx_signature.check (Network chain_id) tx);
  let preverify = Gate.create (get (Gate.receipts_of_strings wire)) |> Gate.with_artifacts artifacts in
  let transition = Private.create ~rules:None ~registered:true ~keyed:true ~math:true ~preverify:(Some preverify)
    ~ledger ~epoch_id:epoch ~owner_migration_mode:Rules.Prior ~proof_mode:Rules.Active ~cipher_mode:Rules.Prior
    ~field_policy:fields ~result_policy:Core.Private_result_policy.Recoverable
    ~legacy_replay:(Core.Pvac_migration_check.decision (Core.Pvac_migration_check.disabled ~chain_id))
    ~limits:Private.{max_fhe = 1; max_stealth = 1} in
  let backend = X.make_live_backend ~proof_mode:Rules.Active ~math:true ~emission_policy:Core.Emission_policy.Guard
    ~emission_schedule:(Core.Emission_schedule.of_env_exn (fun _ -> None))
    ~validator_policy:(Core.Validator_policy.of_env_exn (fun _ -> None)) store ledger in
  let env : X.env = {chain_id; epoch_id = epoch; proposer_addr = a.address; validator_addrs = [a.address];
    validator_pubkeys = []; prev_state_root = run (L.hash ledger); epoch_ts = float_of_int epoch;
    ready_state_root_at = None; ready_max_lag = 0} in
  let result = get (run (X.run_checked ~preverify ~backend ~env ~txs:[tx] ~process_tx:(Private.process transition))) in
  require "signed wallet operation not confirmed" (List.map fst result.artifacts.confirmed = [tx]
    && result.artifacts.rejected = [] && result.artifacts.confirmed_fees = tx.ou);
  let root = run (S.state_hash store) in
  require "committed result differs" (result.post_state_root = root);
  root

let inspect store ledger a b tx =
  let row = Option.get (run (S.get_stealth_output_by_id store 0)) in
  require "wrong wallet opened note" (Note.open_note a row = None);
  let bytes = Bytes.of_string (Base64.decode_exn row.enc_amount) in
  Bytes.set bytes 67 (Char.chr (Char.code (Bytes.get bytes 67) lxor 1));
  require "changed packet opened" (Note.open_note b {row with enc_amount = b64 bytes} = None);
  require "wrong point opened" (Note.open_note b {row with amount_commitment = Note.point 8L (seed 'c')} = None);
  let before = run (S.state_hash store) in
  let item = if row.claimed = 0 then
      Core.Tx_signature.sign (Network chain_id) {tx with T.from = a.address; to_ = a.address; public_key = Some a.public;
        nonce = 3; signature = ""} a.signing
    else Core.Tx_signature.sign (Network chain_id) {tx with T.nonce = 2; signature = ""} b.signing in
  get (Core.Tx_signature.check (Network chain_id) item);
  let reason = if row.claimed = 0 then "invalid_claim_secret" else "already_claimed" in
  (match proof ledger item with
   | W.Skip why -> require ("claim refusal differs: " ^ why) (why = reason)
   | W.Defer why -> failwith why
   | W.Ready _ -> failwith "unexpected claim receipt");
  require "claim refusal changed root" (run (S.state_hash store) = before)

let receive path target =
  let store = run (S.open_store ~readonly:true path) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let row = Option.get (run (S.get_stealth_output_by_id store 0)) in
    require "receipt already spent" (row.claimed = 0);
    let receiver = wallet 'B' 'b' in
    let tx = Core.Tx_signature.sign (Network chain_id) (Note.claim receiver row) receiver.signing in
    Yojson.Safe.to_file target (T.to_yojson tx))

let signed_claim dir =
  let image = Unix.realpath Sys.executable_name in
  let file = Filename.concat dir "receiver-payment" in
  let status = run (Lwt_process.exec (image, [|image; "--receive"; Filename.concat dir "live"; file|])) in
  require "recipient process failed" (status = Unix.WEXITED 0);
  get (T.of_yojson (Yojson.Safe.from_file file))

let wallet_path dir cold =
  let a = wallet 'A' 'a' and b = wallet 'B' 'b' in
  let path epoch = Filename.concat dir ("body-" ^ string_of_int epoch) in
  with_store dir (if cold then "cold" else "live") (fun store ledger ->
    initialize store ledger [a; b];
    let strict () = true in
    let pool = if cold then None else Some (Pool.create ~registered:strict ~keyed:strict ~math:strict
      ~strict ~field_policy:(fun () -> fields) ~result_policy:(fun () -> Core.Private_result_policy.Recoverable) ledger) in
    state store a b 0;
    List.iter (fun epoch ->
      let parent = run (S.state_hash store) in
      let read () = match Yojson.Safe.from_file (path epoch) with
        | `List [`String prior; body; `List rows; `String root] ->
          require "saved parent differs" (parent = prior);
          get (T.of_yojson body), List.map Yojson.Safe.Util.to_string rows, [], Some root
        | _ -> failwith "saved payment is invalid" in
      let prepare owner =
        let tx = match epoch with
          | 1 -> deposit ~fee:5000 ~timestamp:1000. a (seed 'e') (seed 'i')
          | 2 -> Note.send a ~address:b.address ~public:b.public ~opening:(cipher store a)
          | 3 -> signed_claim dir
          | 4 -> withdraw ~fee:5000 ~timestamp:1000. ~nonce:2 b ~opening:(cipher store b) ~balance:7L 4L 'f' 'g' 'h'
          | _ -> failwith "unexpected step" in
        let tx = match epoch with
          | 1 | 2 -> Core.Tx_signature.sign (Network chain_id) tx a.signing
          | 4 -> Core.Tx_signature.sign (Network chain_id) tx b.signing
          | _ -> tx in
        match proof ~prepared:(Pool.await owner) ledger tx with
        | W.Ready receipt ->
          let rows = run (Pool.collect owner [tx]) in
          require "worker payment missing" (List.map fst rows = [T.hash tx]);
          tx, W.json_of_receipts [receipt], rows, None
        | W.Defer reason | W.Skip reason -> failwith reason in
      let tx, wire, artifacts, wanted = match pool with None -> read () | Some owner -> prepare owner in
      if epoch = 3 then inspect store ledger a b tx;
      let root = apply store ledger a epoch tx wire artifacts in
      state store a b epoch;
      Printf.printf "event = wallet_payment epoch = %d workers = %d root = %s\n%!" epoch (List.length artifacts) root;
      if epoch = 3 then inspect store ledger a b tx;
      match wanted with
      | Some recorded -> require "replayed root differs" (root = recorded)
      | None -> Yojson.Safe.to_file (path epoch) (`List [`String parent; T.to_yojson tx;
          `List (List.map (fun s -> `String s) wire); `String root]))
      [1; 2; 3; 4])

let () = match Sys.argv with
  | [|_; "--receive"; path; target|] -> receive path target
  | [|_; "--read"; dir|] -> wallet_path dir true
  | [|_|] -> Test_workspace.with_dir "wallet_output" (fun dir ->
      wallet_path dir false;
      let image = Unix.realpath Sys.executable_name in
      let status = run (Lwt_process.exec (image, [|image; "--read"; dir|])) in
      require "wallet replay failed" (status = Unix.WEXITED 0);
      print_endline "event = wallet_output status = passed")
  | _ -> failwith "unexpected wallet arguments"