(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module S = K.Store_irmin
module H = K.Head_record
module T = K.Transaction
module C = Octra_consensus.C_types
module P = Price_payment
module A = Opening_payment
module J = Yojson.Safe
module N = Octra_node_runtime
module R = N.Node_rest_facade
module Q = K.Tx_staging
module W = K.Reward_ready
module E = Mirage_crypto_ec.Ed25519

let run = Lwt_main.run
let ok = A.ok
let need = A.require
let z = Z.of_int

let market = 4, 16, 8, 1000, 100000

let listed = ["compute_return"; "standard"; "validator_bond"; "validator_evidence"; "validator_exit"; "validator_ready";
  "validator_set_update"; "validator_withdraw"]

let floors = ["compute_return", 900; "validator_evidence", 100; "validator_ready", 100]

let services = ["validator_evidence"; "validator_ready"]

let floor_of op = let _, _, _, floor, _ = market in Option.value (List.assoc_opt op floors) ~default:floor

let required op price = let _, _, _, floor, _ = market in if List.mem op services then floor_of op else floor_of op + price - floor

let graph ?(shift = 0) first profile =
  let circle, pvac, fhe, raw = Price_opening.terms "1" in
  let target, capacity, speed, floor, ceiling = market in
  let text values = `List (List.map (fun value -> `String (string_of_int value)) values) in
  let floor_of op = floor_of op + if op = "standard" then shift else 0 in
  let row = `List [`String "standard"; text [target; capacity; speed; floor; ceiling];
    `List (List.map (fun op -> `List [`String op; `String (string_of_int (floor_of op))]) listed)] in
  Price_opening.assigned ~ready:Opening_pair.ready ~profile (Price_opening.wire (raw [row; circle; pvac "17"; fhe])) first

let windows graph store heads =
  let book = K.Fee_opening.read graph |> ok |> Option.get in
  List.map (fun head -> List.map (fun (tariff : K.Fee_policy.tariff) ->
    let row = run (K.Fee_state.read store tariff.priced head) |> ok in
    K.Resource_lanes.to_string tariff.priced.lane, (Z.to_int row.at.index, Z.to_int row.work, Z.to_int row.next_price)) book.tariffs) heads

let leaf store = run (S.get_meta store "work_price:standard") |> Option.get

let expected () =
  let _, _, _, floor, _ = market in
  let raised = Table_cover.step market floor 6 in
  need "standard model step differs" (raised = 1062);
  let proof window = List.map (fun lane -> lane, (window, 0, 7)) ["circle_compute"; "pvac"; "fhe"] in
  [("standard", (0, 6, floor)) :: proof 0; ("standard", (1, 0, raised)) :: proof 1; ("standard", (1, 1, raised)) :: proof 1;
    ("standard", (1, 2, raised)) :: proof 1]

let refusal = "Insufficient balance"

let mixed_fees = required "standard" 1062 + required "validator_ready" 1062

let fees height = if height = 15 then Some (z mixed_fees) else None

let outcome dir height = Filename.concat dir (string_of_int height ^ ".rejections")

let rejections dir height =
  let path = outcome dir height in
  if not (Sys.file_exists path) then [] else
  let raws = J.from_file path |> J.Util.to_list |> List.map J.Util.to_string in
  (K.Tx_outcome.split raws |> ok).rejections

let send ((a : Cipher_payment.wallet), (b : Cipher_payment.wallet)) nonce timestamp fee =
  K.Tx_signature.sign (Network A.chain) T.{from = b.address; to_ = a.address; public_key = Some b.public; amount = z 37; nonce;
    ou = z fee; timestamp; signature = ""; op_type = Standard; message = None; encrypted_data = None} b.signing

let cold dir raw rows =
  let first = H.of_json raw in
  let heads = J.from_string rows |> J.Util.to_list |> List.map (fun row -> H.of_json (J.Util.to_string row)) in
  let live = Fee_store_case.open_store ~readonly:true dir (fun store ->
    let profile = run (S.get_meta store K.Reward_profile.key) |> Option.get in
    windows (graph first profile) store heads, leaf store) in
  let path height = Filename.concat dir (string_of_int height) in
  let copy = Filename.concat dir "replay" in
  Fee_store_case.open_store copy (fun store ->
    let profile = run (S.get_meta store K.Reward_profile.key) |> Option.get in
    let members = (K.Reward_profile.decode ~chain_id:A.chain profile |> ok).context.validators in
    let graph = graph first profile and parent, txs = Opening_chain.read (path 11) in
    A.verify graph members None 11 first.state_root parent txs;
    need "replay needs the opening ledger" (txs = [] && parent.certificate.header.proposed_state_root = A.raw (run (S.state_hash store)));
    let last = List.nth heads (List.length heads - 1) in
    let rec repeat prior height =
      if height <= last.epoch_id then begin
        let cert, txs = Opening_chain.read (path height) in
        let head = P.point store (height - 1) prior.C.certificate.header.ts in
        let wire = P.prepare graph store height txs in
        let rejections = rejections dir height and fees = fees height in
        First_wallet.with_head head (fun () -> P.apply ~rejections ?fees copy ~commit:true graph store members prior cert txs wire (fun _ -> ()));
        repeat cert (height + 1)
      end in
    repeat parent 12;
    need "replayed standard root differs" ((P.point store last.epoch_id last.ts).state_root = last.state_root);
    need "replayed standard window differs" ((windows graph store heads, leaf store) = live && fst live = expected ()))

let refuse dir owners graph store members certify parent (head : H.t) =
  let low = [send owners 7 60.25 1061] in
  let wire = P.prepare graph store 14 low in
  let receipts = K.Preverify_commit.receipts_of_strings wire |> ok in
  let preview = match run (A.proposed ~receipts ~max_fhe:8 graph store (K.Ledger.create store) members (Some parent) 14 60.25
    head.state_root low) with
    | result -> Result.map ignore result
    | exception Failure why -> Error why in
  need "author preview accepted a transfer under the standard price" (preview = Error "verification fee is insufficient");
  let signed = certify wire (fun _ -> true) 60.25 (Some parent) 14 head.state_root head.state_root low in
  (match P.apply dir ~commit:false graph store members parent signed low wire (fun _ -> ()) with
  | () -> failwith "apply accepted a transfer under the standard price"
  | exception Failure why -> need "standard apply refusal differs" (why = "verification fee is insufficient"));
  need "refused transfer changed the parent" (run (S.state_hash store) = head.state_root)

let pulse (owner : Cipher_payment.wallet) nonce timestamp =
  let message = J.to_string (`Assoc ["consensus_pubkey", `String owner.public; "head_epoch", `String "13";
    "state_root", `String (String.make 64 'a')]) in
  T.{from = owner.address; to_ = owner.address; public_key = Some owner.public; amount = Z.zero; nonce; ou = Z.zero;
    timestamp; signature = ""; op_type = ValidatorReady; message = Some message; encrypted_data = None}

let runtime graph (head : H.t) = R.{signing = (fun () -> K.Tx_signature.assigned (Some graph)
  ~chain_id:(K.Rule_graph.chain_id graph) ~epoch:(Int64.succ (Int64.of_int head.epoch_id)) |> ok); swarm_ref = ref None;
  duty = (fun () -> Ok {cfg = Octra_core.Set_fold.participating; point = Some (Int64.of_int head.epoch_id, K.Rule_graph.Prior); marks = false});
  pin_duty = Test_workspace.no_duty_read; reward_state = (fun () -> Ok None); proof_mode = (fun _ -> Ok K.Rule_graph.Prior);
  check_ingress = R.check_ingress graph ~head:(fun () -> Some head.epoch_id);
  queue_head = (fun () -> Some (Int64.of_int head.epoch_id)); preverify_admit = (fun _ -> Ok ());
  save_drops = ignore; find_drop = (fun _ -> None); drops_by_addr = (fun _ ~limit:_ ~offset:_ -> [])}

let duty dir graph lines store owners (head : H.t) =
  let book = K.Fee_opening.read graph |> ok |> Option.get in
  let a, _ = owners in
  let ledger = K.Ledger.create store in
  let draft = pulse a ((K.Ledger.find ledger a.Cipher_payment.address).nonce + 1) 60.25 in
  let at epoch = Some (graph, Int64.of_int epoch) in
  let _, _, _, _, ceiling = market in
  let sign ?book at = N.Set_delivery.sign ?book ~at ~signing:(Network A.chain) ~key:a.signing draft |> ok in
  let tx = sign ~book (at (head.epoch_id + 1)) in
  need "duty limit differs from the row" (tx.ou = z (required "validator_ready" ceiling) && tx.ou = z 100);
  need "full table predicate differs" (K.Fee_opening.full book
    && not (K.Fee_opening.full (K.Fee_opening.read lines |> ok |> Option.get)));
  need "duty limit outside a full table differs" (List.for_all (fun at -> (sign at).ou = z 1000)
    [None; Some (lines, Int64.of_int (head.epoch_id + 1))]);
  let low = K.Tx_signature.sign (Network A.chain) {draft with ou = z (required "validator_ready" 1062 - 1)} a.signing in
  let state = runtime graph head in
  let stage ?guard ?(ledger = ledger) tx = Result.map ignore (run (N.Set_delivery.stage ?guard ~fees:book ~bft_mode:true state ledger tx)) in
  let shown = function Ok () -> "staged" | Error why -> why in
  let before = run (S.state_hash store) in
  let control = Filename.concat dir "control" in
  Unix.mkdir control 0o700;
  let control = K.Validator_control.create ~data_dir:control in
  let identity = K.Validator_intent.{chain_id = A.chain; address = a.address; pubkey = a.public; bonded_epoch = 1L} in
  let guard stage = K.Validator_control.guard control identity stage in
  Fun.protect ~finally:Q.clear (fun () ->
    Q.clear ();
    let c = Cipher_payment.wallet 'Z' 'z' and outside = K.Ledger.create store in
    K.Ledger.add_account outside c.address (z 1_000_000) |> ok;
    let stray = N.Set_delivery.sign ~book ~at:(at (head.epoch_id + 1)) ~signing:(Network A.chain) ~key:c.signing (pulse c 1 60.25) |> ok in
    let staged = Result.map ignore (run (R.stage_tx ~fees:book ~bft_mode:true state outside stray)) in
    need ("pulse outside the set refused: " ^ shown staged) (staged = Ok ());
    need "pulse outside the set got the duty turn" (Option.fold ~none:false ~some:(fun turn -> turn > 0) (Q.turn_of (T.hash stray))
      && (Q.staging_bytes ()).duty = 0);
    Q.clear ();
    let d = Cipher_payment.wallet 'Y' 'y' in
    let amount = K.Validator_policy.min_bond_at graph (Int64.of_int (head.epoch_id + 1)) in
    K.Ledger.add_account outside d.address (Z.add amount (z 1_000_000)) |> ok;
    let context = (K.Reward_profile.decode ~chain_id:A.chain (run (S.get_meta store K.Reward_profile.key) |> Option.get) |> ok).context in
    let voters = {context with W.validators = {context.W.validators with C.validators = [C.{address = d.address; pubkey = d.public}]}} in
    let bond ~automatic:_ ~address:_ ~pubkey:_ = Ok (Some 0L) in
    let opened = {state with R.reward_state = (fun () -> Ok (Some (N.Reward_pool.Unopened (voters, Int64.of_int (head.epoch_id + 1), bond))))} in
    let pubkey = Base64.decode_exn d.public and key = E.priv_of_octets (Base64.decode_exn d.signing) |> Result.get_ok in
    let proof = K.Validator_registry.bond_message ~chain_id:A.chain ~address:d.address ~amount ~nonce:1 ~pubkey
      |> E.sign ~key |> Base64.encode_exn in
    let payload = J.to_string (`Assoc ["consensus_pubkey", `String d.public; "proof", `String proof]) in
    let stake = K.Tx_signature.sign (opened.signing ()) {(pulse d 1 60.25) with op_type = ValidatorBond;
      to_ = K.Validator_registry.escrow_address; amount; ou = z (required "validator_bond" 1062); message = Some payload} d.signing in
    Opening_ingress.roles ~fees:book opened outside stake;
    let epoch = string_of_int head.epoch_id in
    let message = J.to_string (`Assoc ["consensus_pubkey", `String d.public; "head_epoch", `String epoch; "state_root", `String (String.make 64 'a');
      "chain_id", `String A.chain; "config_hash", `String (String.make 64 'b'); "catchup_head_epoch", `String epoch]) in
    let voter = N.Set_delivery.sign ~book ~at:(at (head.epoch_id + 1)) ~signing:(Network A.chain) ~key:d.signing
      {(pulse d 1 60.25) with message = Some message} |> ok in
    Opening_ingress.roles ~fees:book opened outside voter;
    let staged = Result.map ignore (run (R.stage_tx ~fees:book ~bft_mode:true opened outside voter)) in
    need ("voter outside the registry refused: " ^ shown staged) (staged = Ok ());
    need "voter outside the registry lost the duty turn" (Q.turn_of (T.hash voter) = Some 0 && (Q.staging_bytes ()).duty > 0);
    Q.clear ();
    need "duty under the parent price staged" (stage low = Error "verification fee is insufficient" && Q.staging_size () = 0);
    need "unpriced path staged a priced duty"
      (R.add_tx_to_staging ~bft_mode:true state ledger tx = Error "verification fee parent differs" && Q.staging_size () = 0);
    let short = "verification fee is insufficient" in
    need "transfer under the floor passed submit" (state.check_ingress [send owners 7 60.25 999] = Error short);
    need "transfer under the parent price entered the pool"
      (run (R.stage_tx ~fees:book ~bft_mode:true state ledger (send owners 7 60.25 1061)) = Error short && Q.staging_size () = 0);
    let unlisted = K.Tx_signature.sign (Network A.chain) {draft with op_type = Op01Burn; message = None; ou = z 5000} a.signing in
    let staged = Result.map ignore (run (R.stage_tx ~fees:book ~bft_mode:true state ledger unlisted)) in
    let submit = Result.map ignore (state.check_ingress [unlisted]) in
    need ("pool staged an operation without a row: " ^ shown staged)
      (submit = Error "operation has no price" && staged = submit && Q.staging_size () = 0);
    let poor = K.Ledger.create store in
    let funds = (K.Ledger.find poor a.address).balance in
    K.Ledger.debit_amount_only poor a.address (Z.sub funds (Z.pred tx.ou)) |> ok;
    let staged = stage ~ledger:poor tx in
    need ("duty limit above the balance differs: " ^ shown staged)
      (staged = Error "insufficient balance (including pending)" && Q.staging_size () = 0);
    K.Validator_control.request control identity ~privkey:a.signing |> ok |> ignore;
    let staged = stage ~guard tx in
    need ("duty staged after an exit intent: " ^ shown staged)
      (staged = Error "validator exit intent pauses duty" && Q.staging_size () = 0);
    K.Validator_control.cancel control identity ~privkey:a.signing |> ok;
    need "duty at the limit not staged" (stage ~guard tx = Ok () && Q.find_by_hash (T.hash tx) = Some tx);
    need "set member lost the duty turn" (Q.turn_of (T.hash tx) = Some 0 && (Q.staging_bytes ()).duty > 0);
    let calls = ref 0 in
    let deliver _ _ = incr calls; Lwt.return_ok () in
    need "duty retry at the limit refused" (run (N.Set_delivery.retry ~guard ~fees:book ~bft_mode:true state ledger ~deliver tx) = Ok ()
      && !calls = 1 && Q.staging_size () = 1);
    let directory = Filename.concat dir "outbox" in
    Unix.mkdir directory 0o700;
    let save, restore = N.Ready_sender.journal_using (Some graph) ~directory ~chain_id:A.chain ~address:a.address in
    run (save (Some (N.Ready_sender.Reward tx)));
    match run (restore ()) with
    | Ok (Some (N.Ready_sender.Reward back)) ->
      need "restored duty differs" (back = tx && T.hash back = T.hash tx);
      need "restored duty made a second transaction" (stage back = Ok () && Q.staging_size () = 1
        && Q.find_by_hash (T.hash tx) = Some tx)
    | _ -> failwith "duty outbox not restored");
  need "duty staging changed the parent" (run (S.state_hash store) = before)

let share fee =
  let burn = (fee + 4) / 5 in
  let author = (fee - burn) / 10 in
  burn, author, fee - burn - author

let split dir graph store members certify parent ((a, b) as owners) =
  let funds () = let row = run (S.get_account store b.Cipher_payment.address) |> Option.get in row.K.Ledger_types.balance, row.nonce in
  let branch txs fees =
    let cert, wire = P.build graph store members certify parent 12 0.25 txs in
    P.apply ~fees dir ~commit:false graph store members parent cert txs wire (fun (env : K.Epoch_exec.env) ->
      let balance address = run (S.get_balance store address) in
      (run (S.get_meta store "total_supply") |> Option.get |> Z.of_string, balance env.proposer_addr, balance K.Reward_payout.escrow),
      funds ()) in
  let (supply, leader, escrow), (balance, nonce) = branch [] Z.zero in
  let (after, cash, pool), (left, count) = branch [send owners 1 0.25 5000] (z 1000) in
  let burn, author, held = share 1000 in
  need "split model differs" ((burn, author, held) = (200, 80, 720));
  let lead = (C.leader_of members ~epoch_id:12L ~round:0).address in
  let returned address = if address = lead then author else 0 in
  let moved address = (if address = a.Cipher_payment.address then 37 else 0) - (if address = b.address then 37 + 1000 else 0) in
  need "limit transfer charge differs" (Z.sub balance left = z (37 + 1000 - returned b.address) && count = nonce + 1);
  need "charged fee split differs" (Z.sub supply after = z burn && Z.sub pool escrow = z held
    && Z.sub cash leader = z (author + moved lead))

let mark ~key graph store members (prior : C.parent_commit) height stamp index =
  let context = (K.Reward_profile.decode ~chain_id:A.chain (run (S.get_meta store K.Reward_profile.key) |> Option.get) |> ok).context in
  let secret = key index in
  let public = E.pub_of_priv secret |> E.pub_to_octets |> Base64.encode_exn in
  let address = K.Crypto.Address.address_from_pubkey public in
  let head = P.point store (height - 1) prior.certificate.header.ts in
  let draft = N.Ready_sender.draft_with (Some graph) ~address ~key:secret in
  let root = run (S.state_hash store) in
  let parent _ clock = A.authority graph store members (Some prior) height root clock in
  let tx = run (N.Ready_sender.read_duty ~rules:graph ~parent ~profile:(N.Ready_sender.fixed context) ~store
    ~head:(fun () -> Some head) ~address ~now_ms:(fun () -> z (int_of_float (stamp *. 1000.))) draft) |> ok |> Option.get in
  let _, _, _, _, ceiling = market in
  need "mark limit differs from the row" (tx.ou = z (required "validator_ready" ceiling) && Result.is_ok (W.decode tx.message));
  tx

let unpriced graph store members prior height stamp (txs : T.t list) =
  let root = run (S.state_hash store) and ledger = K.Ledger.create store in
  run (S.begin_epoch_batch store);
  K.Ledger.begin_journal ledger |> ok;
  let results = Fun.protect ~finally:(fun () -> S.abort_epoch_batch store; ignore (K.Ledger.abort_journal ledger)) (fun () ->
    let backend, env = A.context graph store members (Some prior) height stamp root store ledger in
    let backend = {(run (K.Epoch_exec.reward_backend ~backend ~env)) with K.Epoch_exec.prices = None} in
    List.map (fun tx -> run (K.Epoch_exec.process_validator_ready_tx ~backend ~env tx)) txs) in
  need "unpriced mark check changed the parent" (run (S.state_hash store) = root);
  results = List.map (fun (tx : T.t) -> Ok tx.T.ou) txs

let mixed ~key dir graph store members certify (prior : C.parent_commit) ((a : Cipher_payment.wallet), (b : Cipher_payment.wallet)) =
  let height = 15 and stamp = 62.5 in
  let pay (from : Cipher_payment.wallet) (target : Cipher_payment.wallet) nonce amount fee =
    K.Tx_signature.sign (Network A.chain) T.{from = from.address; to_ = target.address; public_key = Some from.public; amount; nonce;
      ou = z fee; timestamp = stamp; signature = ""; op_type = Standard; message = None; encrypted_data = None} from.signing in
  let transfer = pay a b 1 (z 37) (5 * 1062) and short = pay b a 8 (Z.pow (z 10) 12) 1062 in
  let quoted op = Fee_quote.minimum graph store (Option.get (K.Head_manifest.get_cached ())) op in
  let sent = quoted "standard" and marked = quoted "validator_ready" in
  need "parent quotes differ from the model" (sent = required "standard" 1062 && marked = required "validator_ready" 1062);
  let ready = mark ~key graph store members prior height stamp 1 in
  let signer = Base64.encode_exn (E.priv_to_octets (key 1)) in
  let again = K.Tx_signature.sign (Network A.chain) {ready with nonce = ready.nonce + 1; signature = ""} signer in
  let constant (tx : T.t) = K.Tx_signature.sign (Network A.chain) {tx with ou = T.ou_cost tx; signature = ""} signer in
  need "repeated window mark without prices differs" (unpriced graph store members prior height stamp (List.map constant [ready; again]));
  let txs = T.consensus_order [transfer; short; ready; again] in
  let root = run (S.state_hash store) in
  let wire = P.prepare graph store height txs in
  let receipts = K.Preverify_commit.receipts_of_strings wire |> ok in
  let result = run (A.proposed ~receipts ~max_fhe:8 graph store (K.Ledger.create store) members (Some prior) height stamp root txs) |> ok in
  let rejected = result.artifacts.rejected in
  let rows = List.map (fun (row : K.Epoch_exec.tx_reject) -> row.tx, row.reason, row.charged) rejected in
  need ("author refusal differs: " ^ String.concat "," (List.map (fun ((tx : T.t), why, _) ->
    T.op_type_to_string tx.op_type ^ " " ^ why) rows))
    (List.sort compare rows = List.sort compare [short, refusal, false; again, "validator ready changes nothing", false]);
  need "author confirmations differ" (List.map fst result.artifacts.confirmed = List.filter (fun tx -> tx <> short && tx <> again) txs
    && Z.equal result.artifacts.confirmed_fees (z mixed_fees));
  let records = K.Tx_outcome.build ~inputs:txs (List.map (fun (row : K.Epoch_exec.tx_reject) ->
    row.tx, row.error_type, row.reason) rejected) |> ok in
  J.to_file (outcome dir height) (`List (List.map (fun raw -> `String raw) (K.Tx_outcome.encode [] records)));
  let next = result.post_state_root in
  let cert = certify wire (fun (p : C.propose) -> p.header.proposed_state_root = A.raw next) stamp (Some prior) height root next txs in
  let leader = (C.leader_of members ~epoch_id:15L ~round:0).address in
  let addresses = List.sort_uniq compare [a.address; b.address; leader] in
  let funds () = List.map (fun address -> (K.Ledger.find (K.Ledger.create store) address).balance) addresses in
  let supply () = run (S.get_meta store "total_supply") |> Option.get |> Z.of_string in
  let escrow () = run (S.get_balance store K.Reward_payout.escrow) in
  let nonce () = (K.Ledger.find (K.Ledger.create store) b.address).nonce in
  let before = funds () and supply_before = supply () and escrow_before = escrow () and count = nonce () in
  P.apply ~rejections:(rejections dir height) ?fees:(fees height) dir ~commit:true graph store members prior cert txs wire (fun _ -> ());
  let author = List.fold_left (fun sum fee -> let _, cut, _ = share fee in sum + cut) 0
    [required "standard" 1062; required "validator_ready" 1062] in
  let charge address = (if address = a.address then 37 + required "standard" 1062 else 0)
    + (if address = b.address then required "validator_ready" 1062 - 37 else 0) - (if address = leader then author else 0) in
  let spent = List.map2 Z.sub before (funds ()) in
  need "mixed block mark signer differs" (ready.from = b.address && again.from = b.address);
  need "repeated window mark moved the nonce" (count + 1 = ready.nonce && nonce () = ready.nonce);
  need ("mixed block charges differ: " ^ String.concat "," (List.map Z.to_string spent))
    (List.for_all2 (fun address paid -> Z.equal paid (z (charge address))) addresses spent);
  let indexed = Fee_index.block dir ~epoch:height [transfer, sent, 5 * 1062;
    ready, marked, required "validator_ready" 100000] [short; again] in
  let burn = Z.sub supply_before (supply ()) and pool = Z.sub (escrow ()) escrow_before in
  let earned = List.fold_left2 (fun sum address paid ->
    if address = leader then Z.sub (z (charge address + author)) paid else sum) Z.zero addresses spent in
  need ("indexed fees differ from burn, author and pool: " ^ String.concat "," (List.map Z.to_string [indexed; burn; earned; pool]))
    (Z.equal indexed (z mixed_fees) && Z.equal indexed (Z.add burn (Z.add earned pool)));
  Fee_index.rows dir ~fee:(required "standard" 1062) transfer (send (a, b) 8 62.5 1000) short (send (a, b) 9 62.5 1062);
  Opening_chain.save (Filename.concat dir (string_of_int height)) cert txs;
  cert

let check ~key dir profile original members certify =
  let first = P.anchor original in
  let shifted = graph ~shift:1 first profile in
  let graph = graph first profile in
  let book = K.Fee_opening.read graph |> ok |> Option.get in
  need "standard row not opened" (List.map (fun (t : K.Fee_policy.tariff) -> K.Resource_lanes.to_string t.priced.lane) book.tariffs
    = ["standard"; "circle_compute"; "pvac"; "fhe"]);
  Fee_quote.shifted ~market graph shifted original first;
  let parent = P.first_block original graph members first 0.001 certify in
  First_wallet.with_head (P.point original 11 parent.C.certificate.header.ts) (fun () ->
    split dir graph original members certify parent (Opening_cipher.owners ()));
  let expected_commit = run (S.get_commit_hash original) |> Option.get in
  let dir = Filename.concat dir "standard" in
  let copy = Filename.concat dir "replay" in
  List.iter (fun root -> Unix.mkdir root 0o700) [dir; copy];
  List.iter (fun root ->
    let target = Filename.concat root "irmin_store" in
    ignore (run (S.create_compact_store original ~expected_commit ~target) |> ok);
    Opening_cipher.copy original target) [dir; copy];
  Opening_chain.save (Filename.concat dir "11") parent [];
  let owners = Opening_cipher.owners () in
  let heads = Fee_store_case.open_store dir (fun store ->
    let advance prior height stamp txs =
      let cert = P.advance dir graph store members certify prior height stamp txs in
      Opening_chain.save (Filename.concat dir (string_of_int height)) cert txs;
      cert in
    let point cert = let header = cert.C.certificate.header in P.point store (Int64.to_int header.epoch_id) header.ts in
    let crowd = T.consensus_order (List.init 6 (fun i -> send owners (i + 1) 0.25 1000)) in
    let busy = advance parent 12 0.25 crowd in
    ignore (Fee_index.block dir ~epoch:12 (List.map (fun tx -> tx, 1000, 1000) crowd) []);
    let loaded = point busy in
    let quiet = advance busy 13 60. [] in
    let head = point quiet in
    let quoted = First_wallet.with_head head (fun () ->
      let book = K.Fee_opening.read graph |> ok |> Option.get and ledger = K.Ledger.create store in
      let a, b = owners in
      let lines = P.graph first profile in
      Fee_quote.levels ~market ~price:1062 graph store head a;
      Fee_quote.reads (fun graph -> runtime graph head) graph lines ledger head a;
      Fee_quote.submit graph (runtime graph head) ledger book ~required:1062 (send owners 7 60.25);
      Opening_ingress.roles ~fees:book (runtime graph head) ledger (send owners 7 60.25 1062);
      Fee_quote.charges (runtime graph head) ledger book head a;
      Fee_quote.unpriced lines (runtime lines head) ledger (K.Fee_opening.read lines |> ok |> Option.get) a (send owners 7 60.25 5310);
      Fee_index.vm dir (run (K.Fee_state.block store book ~parent:head) |> ok) (Fee_quote.offer a T.CircleCall 9 5000) (send owners 9 60.25 5310);
      let early = K.Tx_signature.sign (Network A.chain) T.{from = a.address; to_ = b.address; public_key = Some a.public; amount = z 37;
        nonce = 1; ou = z 1062; timestamp = 60.25; signature = ""; op_type = Standard; message = None; encrypted_data = None}
        a.signing in
      Pool_turn.node (runtime graph head) ledger book early (send owners 7 60.25 (10 * 1062));
      Pool_turn.blocked (runtime graph head) ledger book early;
      Pool_turn.seats (K.Validator_registry.of_string (run (S.get_meta store K.Validator_registry.meta_key) |> Option.get)) a.address;
      Fee_quote.minimum graph store head "standard") in
    First_wallet.with_head head (fun () ->
      duty dir graph (P.graph first profile) store owners head;
      Table_fees.unpriced graph (P.graph first profile) store head (fst owners);
      Table_fees.charged graph store head (fst owners) (snd owners).Cipher_payment.address;
      Table_fees.thresholds graph store head (fst owners);
      refuse dir owners graph store members certify quiet head);
    let single = send owners 7 60.25 1062 in
    let paid = advance quiet 14 60.25 [single] in
    need "transfer quote differs from the model" (quoted = 1062);
    ignore (Fee_index.block dir ~epoch:14 [single, quoted, 1062] []);
    let settled = point paid in
    let last = First_wallet.with_head settled (fun () -> mixed ~key dir graph store members certify paid owners) in
    let heads = [loaded; head; settled; point last] in
    need "standard price differs from the model" (windows graph store heads = expected ());
    heads) in
  let exe = Unix.realpath Sys.executable_name in
  let rows = `List (List.map (fun head -> `String (H.to_json head)) heads) |> J.to_string in
  need "standard block cold replay failed" (run (Lwt_process.exec
    (exe, [|exe; "--read-table-block"; dir; H.to_json first; rows|])) = Unix.WEXITED 0);
  print_endline "event = table_block transfers = 8 refused = 3 marks = 2 repeated_mark = refused unpriced_repeat = paid first = 12 last = 15 floor = 1000 raised = 1062 split_burn = 200 split_author = 80 split_pool = 720 duty = 100 cold = passed"