(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module B = Compute_paid_block
module C = Octra_consensus.C_types
module H = Octra_consensus.C_hash
module N = Octra_node_runtime
module X = Octra_core.Epoch_exec
module I = Octra_core.Epoch_index_commitment
module D = Octra_core.Compute_funding
module S = Octra_core.Store_irmin
module L = Octra_core.Ledger
module Tx = Octra_core.Transaction

let run = Lwt_main.run
let ok = B.ok
let need = B.need
let path = Filename.concat
let opening_index = I.next_root_from_hashes ~prev:I.genesis_root ~epoch_id:7 ~start_txid:1L []
let pin parent = B.hex (H.parent_commit_hash parent)
let balance ledger who = Option.fold ~none:Z.zero ~some:(fun (a : L.account) -> a.balance) (L.find_opt ledger who)

let signers () =
  List.init 3 (fun i ->
    let module E = Mirage_crypto_ec.Ed25519 in
    let key = E.priv_of_octets (String.make 32 (Char.chr (i + 41))) |> Result.get_ok in
    let pubkey = E.pub_to_octets (E.pub_of_priv key) in
    let address = Octra_core.Crypto.Address.address_from_pubkey (Base64.encode_exn pubkey) in
    C.{address; pubkey}, key)

let evidence members capability commitment reveal =
  let module Cap = Octra_consensus.Resource_compute_capability in
  let module Sel = Octra_consensus.Resource_compute_selection in
  let one ((m : C.validator_info), key) =
    let sign = Mirage_crypto_ec.Ed25519.sign ~key in
    let node = m.address in
    let cap = Cap.{capability with node_id = node} in
    let commit = Sel.{commitment with node_id = node; nonce_hash = nonce_hash node} in
    let commit = Sel.{commit with signature = sign (commitment_sign_bytes commit)} in
    let show = Sel.{reveal with node_id = node; nonce = node} in
    Cap.{cap with signature = sign (sign_bytes cap)}, commit, Sel.{show with signature = sign (reveal_sign_bytes commit show)} in
  let items = (capability, commitment, reveal) :: List.map one members in
  List.map (fun (c, _, _) -> c) items, List.map (fun (_, c, _) -> c) items, List.map (fun (_, _, r) -> r) items

let opened dir f =
  let store = run (S.open_store dir) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () -> f store (L.create_from_store store))

let head store index = I.folded_state_root ~ledger_state_root:(run (S.state_hash store)) ~epoch_index_root:index

let signed (record : B.Wire.catchup_epoch_record) =
  let f = Option.get record.finality in
  C.{certificate = certificate_of_finalize f.finalize; validator_set = f.validator_set}

let execute ?opening ~rules ~store ~ledger ~index parent stamp tx attempts =
  let h = parent.C.certificate.header in
  need "work history opening differs" (head store index = B.hex h.proposed_state_root);
  let reward = B.reward ~rules parent in
  let inputs = tx :: attempts in
  let apply = B.apply ?opening:(Option.map snd opening) ~index ~rules ~parent ~source:store ~stamp ~proposer:h.creator_addr ~reward inputs in
  let epoch_id = Int64.to_int h.epoch_id + 1 in
  run (S.tag_epoch store (epoch_id - 1));
  let prior = run (S.state_hash store) in
  let inspect () = run (Octra_core.State_preview.with_state ~rules ~base_store:store ~base_ledger:ledger
    ~epoch_id ~proposal_id:"work funding history" apply) |> ok in
  let preview = match opening with None -> inspect () | Some (head, _) -> First_wallet.with_head head inspect in
  need "work funding preview changed history" (run (S.state_hash store) = prior);
  if Option.is_none opening then begin
    let actual = run (apply store ledger) |> ok in
    need "work funding preview differs" (preview = actual && actual.post_state_root = run (S.state_hash store))
  end;
  let accepted, receipts = B.partition inputs preview in
  if accepted <> [tx] then
    failwith (String.concat "; " (List.map (fun (r : X.tx_reject) -> r.reason) preview.artifacts.rejected));
  let fees = match attempts with [] -> tx.ou | [charged; _] -> Z.add tx.ou charged.ou
    | _ -> failwith "unexpected work attempts" in
  need "work funding fees differ" (preview.artifacts.confirmed_fees = fees &&
    List.map (fun (r : X.tx_reject) -> r.tx) preview.artifacts.rejected = attempts);
  preview.post_state_root, receipts

type activity = Opening | Held | Paid of Z.t list * Z.t * string

let moves ~timed ~initial ~fund ~provider ~members ~id stage store ledger =
  let epoch, held, owner, earned, charges, paid = match stage with
    | Opening -> 7, Z.zero, initial, Z.zero, [], None
    | Held -> 8, fund.Tx.amount, Z.sub initial fund.amount, Z.zero, [fund.ou], None
    | Paid (fees, charge, bill) -> 9, Z.zero, Z.sub initial charge, charge, fund.ou :: fees, Some (9L, bill) in
  let fees = List.fold_left Z.add Z.zero charges in
  let voters = List.map (fun ((m : C.validator_info), _) -> m.address) members in
  let workers = provider :: List.filteri (fun i _ -> i < 2) voters |> List.sort String.compare in
  let split amount addresses =
    let share, rem = Z.ediv_rem amount (Z.of_int (List.length addresses)) in
    List.mapi (fun i who -> who, if Z.lt (Z.of_int i) rem then Z.succ share else share) addresses in
  let block amount =
    let leader = Z.div (Z.mul amount (Z.of_int 7)) (Z.of_int 10) in
    let roster = provider :: voters in
    let each, rem = Z.ediv_rem (Z.sub amount leader) (Z.of_int (List.length roster)) in
    (List.hd voters, Z.add leader rem) :: List.map (fun who -> who, each) roster in
  let rewards = List.concat_map (fun fee -> if not timed then block fee else
    let _, leader, _ = Work_money.fees fee in [List.hd voters, leader]) charges in
  if timed && charges = [] then need "work opening already has rewards"
    (run (S.get_meta store Octra_core.Reward_profile.key) = None
     && balance ledger Octra_core.Validator_registry.escrow_address = Z.of_int 4
     && L.get_total_supply ledger = Z.add initial (Z.of_int 4))
  else if timed then Work_money.check ~initial ~bonded:(Z.of_int 4) ~charges store ledger
  else need "work public supply differs" (L.get_total_supply ledger = initial);
  let amounts = (fund.from, Z.sub owner fees) :: split earned workers @ rewards in
  let expected who = List.fold_left (fun sum (address, amount) ->
    if who = address then Z.add sum amount else sum) Z.zero amounts in
  need "work custody amount differs" (balance ledger D.escrow = held && balance ledger fund.from = expected fund.from
    && balance ledger provider = expected provider && (L.find ledger fund.from).nonce = List.length charges
    && List.for_all (fun who -> balance ledger who = expected who) voters);
  let deposit = run (D.read store ~id) |> ok in
  match epoch, deposit with
  | 7, None -> ()
  | (8 | 9), Some row ->
    let terms = D.terms row.permission in
    need "work custody record differs" (row.opened_epoch = 8L && row.returned_epoch = None && row.request_id = id
      && terms.payer = fund.from && Z.of_int64 terms.amount = fund.amount
      && row.paid = paid)
  | _ -> failwith "work custody origin differs"

let apply ?opening ~store ~directory ~rules ~parent ~index ~index_hash ~resume ~refusals (record : B.Wire.catchup_epoch_record) =
  let h = parent.C.certificate.header in
  let link = Option.get (Option.get record.finality).finalize.parent_commit in
  need "work history parent differs" (pin parent = pin link && record.epoch_id = Int64.succ h.epoch_id
    && record.prev_state_root = h.proposed_state_root);
  let height = Int64.to_int h.epoch_id and chain_id = h.chain_id in
  let set_hash = Octra_consensus.C_config.validator_set_hash parent.validator_set in
  ignore (N.Consensus_catchup_shell.validate_record ~rules ~chain_id ~expected_validator_set_hash:set_hash
    ~prev_eic:index ~start_txid:(Int64.succ h.txid_hi) ~head_before_record:height record |> ok);
  need "work history base differs" (head store index = B.hex h.proposed_state_root);
  run (S.tag_epoch store height);
  let policy = Option.get (Octra_core.Rule_graph.table_quorum rules) in
  let authority clock = Octra_core.Reward_assignment.certified ~index_root:index store ~clock ~policy ~epoch:height
    ~state_root:(B.hex h.proposed_state_root) ~proposal:parent.certificate.proposal_id ~set_hash parent in
  let closing = X.{quorum_at = Some policy; parent = (fun clock -> Lwt_result.map (fun active -> active, None) (authority clock))} in
  run (Work_replay.check ?opening ~resume ~refusals ~rules ~store ~directory ~parent ~pin:(pin parent)
    ~index ~index_hash ~closing record)

let policy ~directory ~anchor ~packet parent =
  if packet = "prior" then Compute_table_case.rules ~chain_id:B.chain_id ~root:anchor true, None else
  let rules, head, prepare = Work_opening.read directory ~anchor ~pin:packet parent in
  rules, Some (fun store -> head, run (prepare store) |> ok)

let resumed ~packet ~directory ~anchor ~origin name =
  let first = B.read (path directory "fund.block") in
  let start = Option.get (Option.get first.finality).finalize.parent_commit in
  let rules, _ = policy ~directory ~anchor ~packet start in
  let parent, index_hash, index = Work_journal.resume ~rules ~directory ~anchor ~origin in
  opened (path directory "origin") (fun store _ ->
    apply ~store ~directory ~rules ~parent ~index ~index_hash ~resume:true ~refusals:(packet <> "prior") (B.read (path directory name)))

let funding_scope ~anchor fund =
  Octra_core.Tx_signature.check (Network B.chain_id) fund |> ok;
  need "work funding operation differs" (fund.Tx.op_type = ComputeFund);
  List.iter (fun (bytes, settle) ->
    let rules = Compute_table_case.rules ~bytes ~chain_id:B.chain_id ~root:anchor settle in
    List.iter (fun epoch ->
      let expected = epoch >= 8L && bytes && settle in
      let envelope = Octra_core.Tx_envelope.check_epoch ~rules ~chain_id:B.chain_id ~epoch [fund] in
      need "work funding envelope differs" (Result.is_ok envelope = expected);
      need "work funding proposal differs" (B.Proposal.first_disabled_bft_tx ~rules ~chain_id:B.chain_id ~epoch [fund]
        = if expected then None else Some fund)) [7L; 8L; 9L]) [false, false; false, true; true, true]

let replay ~packet ~directory ~index ~anchor ~pin:origin first last =
  let fund = B.read (path directory first) and pay = B.read (path directory last) in
  let records = [fund; pay] in
  Octra_consensus.C_catchup.verify_chain_continuity ~records ~from_epoch:8L ~prev_root:(B.raw anchor) |> ok;
  let parent = Option.get (Option.get fund.finality).finalize.parent_commit in
  let rules, opening = policy ~directory ~anchor ~packet parent in
  need "work opening certificate differs" (pin parent = origin && snd opening_index = index);
  let copy = path directory "origin" in
  let middle = if packet = "prior" then None else
    let tx = List.hd fund.txs_json |> Yojson.Safe.from_string |> Octra_core.Tx_payload.decode_final |> ok in
    let initial = opened copy (fun _ ledger -> balance ledger tx.from) in
    Some (Work_money.check ~initial ~bonded:parent.validator_set.total_weight ~charges:[tx.ou]) in
  opened copy (fun store _ ->
    let opening = Option.map (fun prepare -> prepare store) opening in
    apply ?opening ~store ~directory ~rules ~parent ~index ~index_hash:(fst opening_index) ~resume:false ~refusals:false fund);
  Option.iter (opened copy) middle;
  let exe = Sys.executable_name in
  let resume digest =
    let args = [|exe; "--resume-order"; directory; anchor; origin; last; digest|] in
    run (Lwt_process.exec (exe, args)) in
  if packet <> "prior" then begin
    let at = opened copy (fun store _ -> run (S.state_hash store)) in
    need "work restart accepted another package" (resume (Opening_chain.digest (packet ^ "changed")) = Unix.WEXITED 6);
    opened copy (fun store _ -> need "refused work restart changed ledger" (run (S.state_hash store) = at));
    ignore (Work_journal.resume ~rules ~directory ~anchor ~origin)
  end;
  need "work restart failed" (resume packet = Unix.WEXITED 0);
  Work_journal.check ~directory ~rules ~index records

let check ~timed ~packet ~directory ~store ~(env : X.env) ~initial ~index ~parent ~members ~provider ~fund ~id ~before ~invoice ~after_pay =
  let anchor = head store index in
  let rules, prepare = policy ~directory ~anchor ~packet parent in
  let set = parent.C.validator_set in
  need "work history committee differs" (set.n = 4 && set.total_weight = Z.of_int 4 && List.length members = 3
    && List.for_all (fun ((m : C.validator_info), _) -> m.address <> provider && m.address <> fund.Tx.from) members);
  let check = moves ~timed ~initial ~fund ~provider ~members ~id in
  check Opening store (L.create_from_store store);
  before store index;
  let copy = path directory "origin" in
  let expected_commit = Option.get (run (S.get_commit_hash store)) in
  run (S.create_compact_store store ~expected_commit ~target:copy) |> ok |> ignore;
  let produce (parent, index, start) (height, tx, attempts, name) =
    let stamp = float_of_int height in
    let env = X.{env with epoch_id = height; epoch_ts = stamp; prev_state_root = head store index} in
    need "work order refused by proposal" (B.Proposal.first_disabled_bft_tx ~rules ~chain_id:B.chain_id ~epoch:(Int64.of_int height) [tx] = None);
    let opening = if height = 8 then Option.map (fun f -> f store) prepare else None in
    let post, receipts = execute ?opening ~rules ~store ~ledger:(L.create_from_store store) ~index parent stamp tx attempts in
    let record, root = B.seal ~rules ~env ~members ~validators:set ~parent ~eic:index ~start ~post [tx] receipts in
    Option.iter (fun opening ->
      let local = path directory "proposer" in
      Unix.mkdir local 0o700;
      apply ~opening ~store ~directory:local ~rules ~parent ~index ~index_hash:(fst opening_index) ~resume:false ~refusals:false record) opening;
    B.write (path directory name) record;
    let _, after = I.next_root_from_hashes ~prev:index ~epoch_id:height ~start_txid:start [Tx.hash tx] in
    need "work history signed root differs" (head store after = root);
    record, (signed record, after, Int64.succ start) in
  need "local profile already admits deposit" (not (Tx.bft_consensus_admits_op fund.Tx.op_type));
  funding_scope ~anchor fund;
  let funded, middle = produce (parent, index, 1L) (8, fund, [], "fund.block") in
  check Held store (L.create_from_store store);
  let _, mid, _ = middle in
  let pay, attempts, charge, bill = invoice store mid funded in
  let paid, (_, after, _) = produce middle (9, pay, attempts, "pay.block") in
  if timed then begin
    let rows = (B.O.decode_final ~confirmed:[pay] paid.receipts_json |> ok).rejections in
    need "funded order refusal receipts differ" (match rows with
      | [r; u] -> r.position = 1 && r.charged && r.reason = "compute payment has no unpaid work"
        && r.tx.message = pay.message && r.tx.from = pay.from && r.tx.nonce = pay.nonce + 1
        && u.position = 2 && not u.charged && u.reason = "compute fee or nonce differs"
        && u.tx.message = pay.message && u.tx.from = pay.from && u.tx.nonce = r.tx.nonce + 1
      | _ -> false)
  end;
  let fees = if timed then [pay.ou; Z.succ pay.ou] else [pay.ou] in
  let settled = Paid (fees, charge, bill) in
  check settled store (L.create_from_store store);
  after_pay store after paid;
  let exe = Sys.executable_name in
  let args = [|exe; "--fund-scope"; directory; anchor|] in
  need "work operator scope differs" (run (Lwt_process.exec ~env:(B.operator_env ()) (exe, args)) = Unix.WEXITED 0);
  let replay first last =
    let args = [|exe; "--read-deposit"; directory; index; anchor; pin parent; first; last; packet|] in
    run (Lwt_process.exec (exe, args)) in
  B.write (path directory "changed.block") {funded with txs_json = paid.txs_json};
  need "work funding gap accepted" (replay "pay.block" "pay.block" = Unix.WEXITED 4);
  need "work funding input accepted" (replay "changed.block" "pay.block" = Unix.WEXITED 5);
  opened copy (fun cold accounts ->
    check Opening cold accounts;
    need "work funding refusal changed history" (head cold index = anchor));
  need "work funding cold replay failed" (replay "fund.block" "pay.block" = Unix.WEXITED 0);
  opened copy (fun cold accounts ->
    check settled cold accounts;
    need "work history reopened root differs" (head cold after = head store after));
  Printf.printf "test = work_history packet = %s opening = %Ld funded = %Ld paid = %Ld held = %s charged = %s refund = %s root = %s\n%!"
    packet parent.certificate.epoch_id funded.epoch_id paid.epoch_id (Z.to_string fund.amount) (Z.to_string charge)
    (Z.to_string (Z.sub fund.amount charge)) (head store after)