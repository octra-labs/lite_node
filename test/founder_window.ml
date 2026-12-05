(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module N = Octra_node_runtime
module C = Octra_consensus.C_types
module S = K.Store_irmin
module X = K.Epoch_exec
module P = K.Reward_payout
module T = K.Reward_time
module Tx = K.Transaction

let run = Lwt_main.run
let need = Opening_chain.require
let get = Opening_chain.get
let z = Z.of_int
let address = Bond_retirement.address

let check ~transfers ~path ~dir ~rules ~(terms : K.Reward_profile.t) ~epoch ~stamp ~proposer ~voters ~signers ~operators ~amount ~previous ~included ~height =
  let chain_id = K.Rule_graph.chain_id rules and stop = K.Rule_graph.stopped_parent rules |> Option.get in
  let signing = K.Tx_signature.assigned (Some rules) ~chain_id ~epoch:(Int64.of_int height) |> get in
  let use f = let db = run (S.open_store (Filename.concat dir "store")) in
    Fun.protect ~finally:(fun () -> run (S.close db)) (fun () -> f db) in
  let balances db = List.map (fun k -> let who = address k in
    let a = run (S.get_account db who) |> Option.get in who, (a.balance, a.nonce)) operators in
  let initial = use balances in
  let clock = terms.context.clock in
  let daily = match T.windows clock with 1440 -> true | 4 -> false | _ -> invalid_arg "unexpected reward window count" in
  let initial_room = 17494 in
  let scale = if daily then Z.pow (z 10) 18 else z 10 in
  let divisor = if daily then 25 * 365 * 1440 else 4 in
  let earned = Z.div (Z.mul (z initial_room) scale) (z divisor) in
  let minted, fraction = Z.ediv_rem earned scale in
  let members = List.map (fun (v : C.validator_info) -> v.address, Base64.encode_exn v.pubkey) voters.C.validators in
  let workers = List.filteri (fun i _ -> i < 4) signers in
  let closers = List.filteri (fun i _ -> i <> 3) signers in
  let model phase db =
    let m = if phase >= 1 then 4 else 0 and c = if phase < 3 then 0 else if phase = 3 then 3 else 4 in
    let final = c = 4 in
    let traffic = if transfers && phase >= 1 then 10 else 0 in
    let read = S.get_meta db and balance = S.get_balance db in
    let share = if final then Z.to_int Z.(div earned (mul scale (z 5))) else 0 in
    let fees = (m + traffic) * 720 / 5 in
    let expected = List.mapi (fun i key -> let who = address key in
      let before, nonce = List.assoc who initial in
      let closes = (i < 3 && i < c) || (i = 4 && final) in
      let sent = if i >= 5 then traffic / 2 else 0 in
      let value = if i = 5 then sent else if i = 6 then -sent else 0 in
      let charges = Bool.to_int (i < m) + Bool.to_int closes + sent in
      let gross = if final && i < 4 then share + fees else 0 in
      let author = if who = proposer then 80 * (m + c + traffic) else 0 in
      who, (Z.add before (z (gross + author + value - 1000 * charges)), nonce + charges)) operators in
    need "founder payout balance or nonce differs" (balances db = expected);
    let issued = if final then Z.to_int minted else 0 in
    let missed = if final then share + fees else 0 in
    let escrow = 720 * (m + c + traffic) + issued - missed - (if final then 4 * (fees + share) else 0) in
    let reserve = initial_room + 200 * (m + c + traffic) + missed - issued in
    let pool = (if final then 0 else 720 * (m + traffic)) + 720 * c in
    need "founder payout escrow differs" (run (balance P.escrow) = z escrow
      && run (read K.Reward_fee_settle.pool_key) = Some (string_of_int pool)
      && run (balance K.Validator_registry.escrow_address) = Z.mul (z 7) amount && run (read P.held_key) = None);
    need "founder payout reserve differs" (run (read "total_supply") = None
      && run (read "emission_remaining") = Some (string_of_int reserve));
    let profile = K.Reward_profile.decode ~chain_id (Option.get (run (read K.Reward_profile.key))) |> get in
    let origin = Option.get (K.Opening_funds.assigned (Some rules)) in
    let money = K.Reward_cycle.decode ~origin profile.policy (Option.get (run (read P.money_key))) |> get in
    need "founder payout clock or fractional issue differs" (money.credit = (if final then fraction else Z.zero)
      && Option.map (fun p -> p.K.Reward_cycle.id) money.period = Some (if final then 1L else 0L));
    if phase = 4 then begin
      let actual = balances db in
      let deltas = List.map (fun (who, (balance, _)) -> Z.to_string (Z.sub balance (fst (List.assoc who initial)))) actual in
      Printf.printf "event = founder_window windows = %d transfers = %d issued = %d work_fee_share = %d issue_share = %d absent_burn = %d room = %d escrow = %d credit = %s deltas = %s\n%!"
        (T.windows clock) traffic issued fees share missed reserve escrow (Z.to_string money.credit) (String.concat "," deltas)
    end in
  let origin = T.opening_ms clock Z.zero in
  let close = if daily then 86408 else 363 in
  let seconds = [61; 90; close; close + 1; close + 2; close + 3] in
  let rec blocks phase previous included parent_ts roots = function
    | [] -> List.rev roots
    | second :: rest ->
      let h = height + phase and now = Z.add origin (z (1000 * second)) in
      let ts = Z.to_float now /. 1000. in
      let parent, confirmed, root = use (fun db ->
        let snap, root, parent, closing_source = Bond_retirement.certified ~parent_ts ~path ~dir ~rules ~epoch ~stamp
          ~proposer ~voters ~signers db ~previous ~included ~height:h in
        let head = {stop.head with epoch_id = h - 1; state_root = root; ledger_state_root = Some snap.state_root;
          irmin_commit = Some snap.commit_hash; ts = parent_ts; txid_hi = parent.certificate.header.txid_hi} in
        let head () = Some head in
        let authority _ clock = Lwt_result.map fst (closing_source.parent clock) in
        let profile ~epoch = Some (N.Reward_pool.view_profile ~rules ~chain_id ~epoch:(epoch - 1)) in
        let offer key =
          let who = address key in
          let result = run (N.Ready_sender.read_duty ~rules ~parent:authority ~profile ~store:db ~head ~address:who
            ~now_ms:(fun () -> now) (N.Ready_sender.draft_with (Some rules) ~address:who ~key)) |> get in
          let tx = match result with Some tx -> tx | None -> failwith "first window has no signed offer" in
          get (K.Tx_signature.check signing tx);
          need "first window sender chose a different operation" (tx.from = who && tx.to_ = who && tx.ou = z 1000
            && K.Reward_close.is_close tx.message = (phase <> 1));
          let state = run (N.Reward_pool.read_state ~rules ~parent:authority ~store:db ~head ~chain_id (Option.get (head ()))) in
          get (N.Reward_pool.pending ~signing state tx);
          tx in
        run (S.tag_epoch db (h - 1));
        let duties = List.map offer (match phase with 1 -> workers | 3 -> List.filteri (fun i _ -> i < 3) closers
          | 4 -> [List.nth closers 3] | _ -> []) in
        let payments = if transfers && phase = 1 then List.init 10 (fun n ->
          let i = n mod 2 in
          let key = List.nth operators (5 + i) in
          let tx = Tx.{from = address key; to_ = address (List.nth operators (6 - i)); amount = z (i + 1);
            nonce = 2 + n / 2; ou = z 1000; timestamp = ts; signature = ""; public_key = Some (Bond_retirement.public key);
            message = None; op_type = Standard; encrypted_data = None} in
          let raw_key = Mirage_crypto_ec.Ed25519.priv_to_octets key |> Base64.encode_exn in
          let signed = Tx.of_yojson (Tx.to_yojson (K.Tx_signature.sign signing tx raw_key)) |> get in
          get (K.Tx_signature.check signing signed); signed) else [] in
        let expected = duties @ payments in
        let txs = if phase = 5 then included else expected in
        let fold = N.Set_rule.bind rules ~chain_id ~epoch:h ~parent:(Some parent) |> get in
        let backend = X.make_live_backend ~rules ~fold ~voting_set:(h, voters) ~closing_source db (K.Ledger.create db) in
        let env = X.{chain_id; epoch_id = h; epoch_ts = ts; proposer_addr = proposer;
          validator_pubkeys = members; validator_addrs = List.map fst members; prev_state_root = root;
          ready_max_lag = 0; ready_state_root_at = None} in
        let applied = run (X.run ~backend ~env ~txs ~process_tx:X.process_standard_tx) |> get in
        let receipt = applied.artifacts in
        let confirmed = List.map fst receipt.confirmed in
        let row tx = tx.Tx.from, tx.nonce, Tx.hash tx in
        need "first window transaction receipt differs" (List.map row confirmed = List.sort compare (List.map row expected)
          && List.map snd receipt.confirmed = List.mapi (fun i _ -> i) expected
          && receipt.confirmed_fees = z (1000 * List.length expected)
          && (if phase = 5 then match receipt.rejected, included with
            | [row], [tx] -> not row.charged && Tx.hash row.tx = Tx.hash tx
            | _ -> false else receipt.rejected = []));
        parent, confirmed, applied.post_state_root) in
      use (fun db ->
        need "first payment root differs after reopen" (run (S.state_hash db) = root);
        model phase db;
        get (run (K.Reward_restart.check rules ~read:(S.get_meta db) ~balance:(S.get_balance db) ~epoch:h ~stamp:ts)));
      Printf.printf "event = reopened_founder_window phase = %d confirmed = %d root = %s\n%!" phase (List.length confirmed) root;
      blocks (phase + 1) (Some parent) confirmed ts (root :: roots) rest in
  blocks 0 previous included (stamp +. float_of_int (height - 1 - epoch)) [] seconds