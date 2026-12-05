(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module S = Octra_core.Store_irmin
module J = Yojson.Safe.Util

let run = Lwt_main.run
let need reason ok = if not ok then failwith reason
let string key json = J.to_string (J.member key json)

let read path f =
  let store = run (S.open_store ~readonly:true path) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () -> f store)

let initial path base report =
  read path (fun store ->
    let snap = match run (S.capture_read_snapshot store) with Ok v -> v | Error why -> failwith why in
    need "prior archive differs" (snap.epoch_id = Int64.of_int (J.member "epoch" report |> J.to_int) &&
      snap.commit_hash = string "irmin_commit" report && snap.state_root = string "ledger_root" report);
    let record = match run (S.Store.Tree.find_tree snap.tree base) with
      | Some t -> t | None -> failwith "prior Program record absent" in
    let extra = run (S.Store.Tree.list record []) |> List.filter_map (fun (name, child) ->
      if List.mem name ["meta"; "bytecode"; "storage"] then None else
      match run (S.Store.Tree.find child []) with
      | Some v -> Some (name, v)
      | None -> failwith ("unmapped Program subtree: " ^ name)) in
    Irmin.Type.to_string S.Store.Hash.t (S.Store.Tree.hash record), extra)

let reopened address closing dir (root, _, accounts as result) =
  read (Filename.concat dir "store") (fun store ->
    need "reopened interval root differs" (run (S.state_hash store) = root);
    List.iter (fun (part, key) ->
      let hash = run (S.get_tree_hash_at_path store (["contracts"; address] @ part)) in
      need ("closing archive differs: " ^ key) (hash = Some (string key closing)))
      [["storage"], "storage_root"; [], "record_root"];
    need "closing vault balance differs" (run (S.get_balance store address) = Z.of_string (string "balance_raw" closing));
    List.iter (fun (who, value) -> need "reopened participant balance differs" (run (S.get_balance store who) = value)) accounts);
  result

module C = Octra_core
module N = Octra_node_runtime
module T = C.Transaction
module X = C.Epoch_exec
module G = C.Rule_graph
module Fields = Map.Make (String)

let ok = function Ok value -> value | Error why -> failwith why

let lock_fields before ~height ~sender ~eth ~value =
  let get k = Z.of_string (Fields.find k before) in
  let add k = Z.to_string (Z.add (get k) value) in
  let id = Z.to_string (Z.succ (get "lock_nonce")) and day = Z.of_int (height / 8640) in
  let daily = if Z.equal (get "last_lock_day") day then add "daily_locked" else Z.to_string value in
  List.fold_left (fun rows (k, v) -> Fields.add k v rows) before
    ["lock_nonce", id; "total_locked", add "total_locked"; "daily_locked", daily; "last_lock_day", Z.to_string day;
     "user_last_lock_epoch:" ^ sender, string_of_int height; "lock_history:" ^ id, sender;
     "lock_amounts:" ^ id, Z.to_string value; "lock_eth_recipients:" ^ id, eth], id

let payment vault dir =
  let archive = ok (N.Opening_release.archive ()) in
  need "bridge packet differs" (archive.sha256 = "9e9d8b565a722d33fcb7aa942e48402e6b8fbc2ef493ad10934ac023041f136e");
  let trust = ok (Lazy.force N.Opening_release.assigned) in
  let rules = Option.get trust.rules in
  let old = Option.get (G.stopped_parent rules) in
  let height = G.successor_height old and chain_id = G.chain_id rules in
  let epoch = Int64.to_int height in
  need "bridge opening height differs" (height = 2483504L);
  let mode = ok (C.Tx_signature.assigned (Some rules) ~chain_id ~epoch:height) in
  need "bridge signing domain not scoped" (match mode with Scoped (chain, _) -> chain = chain_id | _ -> false);
  let secret = Digestif.SHA256.(digest_string "BridgeVault local payment check" |> to_raw_string) in
  let public = Mirage_crypto_ec.Ed25519.(priv_of_octets secret |> Result.get_ok |> pub_of_priv |> pub_to_octets) |> Base64.encode_exn in
  let sender = C.Crypto.Address.address_from_pubkey public and eth = "0x1234567890123456789012345678901234567890" in
  let fee = Z.of_int 100000 and amount = Z.of_int 3000001 and left = Z.of_int 4000000 in
  let stamp = old.head.ts +. 1. in
  let tx = T.{from = sender; to_ = vault; amount; nonce = 1; ou = fee; timestamp = stamp; op_type = LegacyCall;
    public_key = Some public; message = Some (Yojson.Safe.to_string (`List [`String eth]));
    encrypted_data = Some "lock_to_eth"; signature = ""} in
  let signed = C.Tx_signature.sign mode tx (Base64.encode_exn secret) in
  need "bridge signature crossed domains" (Result.is_error (C.Tx_signature.check Historical signed)
    && Result.is_error (C.Tx_signature.check (Network chain_id) signed));
  ok (C.Tx_signature.check mode signed);
  ok (C.Tx_envelope.check_epoch ~rules ~chain_id ~epoch:height [signed]);
  let path = Filename.concat dir "store" in
  let rules_at rule = rule rules ~epoch |> Result.map_error G.fault_message |> ok in
  let fold = ok (N.Set_rule.bind rules ~chain_id ~parent:None ~epoch) in
  let policy = ok (fold epoch) in
  let members = List.map (fun (v : Octra_consensus.C_types.validator_info) -> v.address, v.pubkey) trust.validators.validators in
  let db = run (S.open_store path) in
  let root, money, reserve = Fun.protect ~finally:(fun () -> run (S.close db)) (fun () ->
    let book = C.Ledger.create db in
    need "local bridge sender already present" (C.Ledger.find_opt book sender = None);
    let cells store = S.sorted_storage_pairs (run (S.load_program_storage store vault)) |> List.to_seq |> Fields.of_seq in
    let expected, nonce = lock_fields (cells db) ~height:epoch ~sender ~eth ~value:amount in
    let reserve = run (S.get_balance db vault) in
    ok (C.Ledger.add_account_with_pubkey book sender Z.(amount + fee + left) public);
    run (C.Ledger.flush_dirty_lwt book);
    let prev_state_root = run (S.state_hash db) in
    let env = X.{chain_id; epoch_id = epoch; epoch_ts = stamp; proposer_addr = fst (List.hd members);
      validator_pubkeys = members; validator_addrs = List.map fst members; ready_max_lag = 0;
      prev_state_root; ready_state_root_at = None} in
    let backend = X.make_live_backend ~rules ~math:policy.math ~proof_mode:policy.standard_mode ~fold db book in
    let process receipts =
      run (N.Consensus_vm_transition.process_tx ~backend ~env ~circle_mode:(rules_at G.circle)
        ~wasm_compute_mode:(rules_at G.wasm_compute) ~object_cost:(rules_at G.object_cost = G.Active)
        ~program_trust:Octra_vm.Program_trust.empty
        ~save_receipt_raw:(fun ~tx_hash ~json -> receipts := (tx_hash, Yojson.Safe.from_string json) :: !receipts) signed) in
    let receipts = ref [] in
    run (S.begin_epoch_batch db);
    (match process receipts with
    | Ok (X.Confirmed charged) -> need "bridge fee differs" (Z.equal charged fee)
    | Ok (Rejected_after_fee rejected) -> failwith ("bridge lock refused after fee: " ^ rejected.reason)
    | Error (kind, why) -> failwith ("bridge lock refused: " ^ kind ^ ": " ^ why));
    (match !receipts with
    | [hash, row] ->
      need "bridge receipt differs" (hash = T.hash signed && J.(member "success" row |> to_bool)
        && J.(member "epoch" row |> to_int) = epoch && string "program" row = vault
        && string "method" row = "lock_to_eth" && J.member "error" row = `Null);
      (match J.(member "events" row |> to_list) with
      | [event] -> need "bridge lock event differs" (string "program" event = vault
          && J.(member "depth" event |> to_int) = 0 && string "event" event = "Locked"
          && J.(member "values" event |> to_list |> List.map to_string) = [sender; Z.to_string amount; eth; nonce])
      | _ -> failwith "bridge event count differs")
    | _ -> failwith "bridge receipt count differs");
    run (C.Ledger.flush_dirty_lwt book);
    run (S.commit_epoch_batch db "bridge lock");
    let root = run (S.state_hash db) in
    let money store =
      let wallet = Option.get (run (S.get_account store sender)) in
      need "bridge custody or payer differs" (wallet.nonce = 1 && wallet.balance = left
        && run (S.get_balance store vault) = Z.add reserve amount);
      need "bridge lock fields differ" (Fields.equal String.equal (cells store) expected) in
    money db;
    let again = ref [] in
    run (S.begin_epoch_batch db);
    need "repeated bridge lock not refused by nonce" (match process again with
      | Error (_, "Invalid nonce") -> !again = [] | _ -> false);
    run (C.Ledger.flush_dirty_lwt book);
    run (S.commit_epoch_batch db "repeated bridge lock");
    need "repeated bridge lock changed root" (run (S.state_hash db) = root);
    root, money, reserve) in
  read path (fun store ->
    need "reopened bridge lock root differs" (run (S.state_hash store) = root);
    money store;
    let wallet = Option.get (run (S.get_account store sender)) in
    Printf.printf "event = bridge_custody before_raw = %s after_raw = %s payer_raw = %s nonce = %d\n%!"
      (Z.to_string reserve) (Z.to_string (run (S.get_balance store vault))) (Z.to_string wallet.balance) wallet.nonce);
  root