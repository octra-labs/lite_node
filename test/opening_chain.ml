(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module S = Octra_core.Store_irmin
module C = Octra_consensus.C_types
module H = Octra_consensus.C_hash
module Parent = Octra_consensus.C_parent_commit
module Replay = Octra_node_runtime.Consensus_replay
module Profile = Octra_core.Reward_profile
module T = Octra_core.Reward_time
module Money = Octra_core.Reward_cycle

let run = Lwt_main.run
let raw = Octra_node_runtime.Consensus_epoch_apply_guard.raw32_of_pre_root
exception Refused of string
let require reason valid = if not valid then raise (Refused reason)
let get = function Ok value -> value | Error reason -> raise (Refused reason)
let profile_hash = "b5b7f88dd5bbba1479ae984fbddbc1c6d62b6c69b65280cd17e35449d18f467f"

let old_copy store target =
  let module Head = Octra_core.Head_manifest in
  let prior = Option.get (run (S.Store.Head.find store.S.store)) in
  let tree = S.Store.Commit.tree prior in
  let info = S.Store.Info.v ~author:"opening" ~message:"old parent" 10L in
  let fixed = run (S.Store.Commit.v store.repo ~info ~parents:[] tree) in
  run (S.Store.Head.set store.store fixed);
  let snapshot = run (S.capture_read_snapshot store) |> get in
  let expected_commit = snapshot.commit_hash in
  run (S.create_compact_store store ~expected_commit ~target) |> get |> ignore;
  let index = String.make 64 'a' in
  let state_root = Octra_core.Epoch_index_commitment.folded_state_root
    ~ledger_state_root:snapshot.state_root ~epoch_index_root:index in
  Head.{schema_version = 3; generation = 7; epoch_id = 10; state_root;
    ledger_state_root = Some snapshot.state_root; irmin_commit = Some expected_commit;
    txid_hi = 0L; txlog_seg = None; txlog_off = None; epochlog_off = None; commit_id = "old parent";
    ts = 0.; quorum_cert_hash = None; epoch_index_hash = Some (String.make 64 'b'); epoch_index_root = Some index}

let digest bytes = Digestif.SHA256.(to_hex (digest_string bytes))

let funded_cipher amount =
  let module P = Pvac_ffi in
  let module F = Octra_core.Crypto.FheBalance in
  let pk, sk = P.keygen_from_seed (P.default_params ()) (Bytes.make 32 'k') in
  let raw = F.encode_cipher (P.enc_value_seeded pk sk amount (Bytes.make 32 'o')) in
  require "sample cipher value differs" (P.dec_value pk sk (get (F.decode_cipher ~strict:true raw)) = amount);
  raw

let amounts ?(public = "8400000") ?(encrypted = "600000") ?(notes = "0") chain head =
  Yojson.Safe.to_string (`Assoc ["kind", `String "octra:opening_amounts"; "chain", `String chain;
    "head_sha256", `String (digest head); "public", `String public; "encrypted", `String encrypted;
    "unclaimed", `String notes])

let opening_record ?(terms = profile_hash) chain head funded unopened =
  Yojson.Safe.to_string (`List (List.map (fun s -> `String s)
    ["octra:reward_opening"; chain; digest head; funded; unopened; terms]))

let check_copy tool dir chain profile record expected unopened ~head ~funded ~accounts ~sample =
  let path = Filename.concat dir in
  let write name bytes = Out_channel.with_open_bin (path name) (fun out -> output_string out bytes) in
  write "terms" profile;
  write "opening" record;
  let heads prior input = List.map (fun name ->
    let store = run (S.open_store ~readonly:true (path name)) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      let saved = run (S.capture_read_snapshot store) |> get in
      saved.commit_hash, saved.state_root)) [prior ^ "/irmin_store"; input] in
  let module Head = Octra_core.Head_manifest in
  let check ?(prior = "old") ?(input = "copy") ?inventory ?seal ?(omit = false) terms pin result line =
    let before = heads prior input in
    let head = Head.to_json (Option.get (Head.load (path prior))) in
    let body = Option.value inventory ~default:(amounts chain head) in
    write "amounts" body;
    let args = [tool; "--check-opening"; path prior; path input; path "opening"; pin; path terms; chain] in
    let args = Array.of_list (if omit then args else args @ [path "amounts"; Option.value seal ~default:(digest body)]) in
    let status, output = run (Lwt_process.with_process_full ~timeout:120. (tool, args) (fun child ->
      let open Lwt.Syntax in
      let* out, err = Lwt.both (Lwt_io.read child#stdout) (Lwt_io.read child#stderr) in
      let+ status = child#status in status, out ^ err)) in
    require ("offline opening verdict differs: " ^ prior ^ " " ^ input ^ " expected " ^ line ^ " received " ^ output)
      (status = Unix.WEXITED result);
    require ("offline opening output differs: " ^ output) (List.mem line (String.split_on_char '\n' output));
    require "offline opening changed a committed store" (heads prior input = before);
    Printf.printf "event = funding_check prior = %s input = %s exit = %d\n%!" prior input result in
  check "terms" expected 0 ("event = reward_opening status = checked root = " ^ unopened);
  let refused reason = Printf.sprintf "event = store_copy status = refused reason = %S"
    (Printexc.to_string (Failure reason)) in
  check "terms" (String.make 64 '0') 2 (refused "reward opening record differs");
  check "opening" expected 2 (refused "reward origin profile differs");
  let head_bytes = Head.to_json head in
  let initial = amounts chain head_bytes in
  let reject inventory reason = check ~inventory "terms" expected 2 (refused reason) in
  check ~omit:true "terms" expected 2 (Printf.sprintf "event = store_copy status = refused reason = %S"
    (Printexc.to_string (Invalid_argument "opening amounts and digest required")));
  check ~inventory:(amounts ~encrypted:"599999" ~notes:"1" chain head_bytes)
    ~seal:(digest initial) "terms" expected 2 (refused "opening amounts digest differs");
  reject (amounts "elsewhere" head_bytes) "opening amounts network differs";
  reject (amounts chain (head_bytes ^ " ")) "opening amounts HEAD differs";
  reject (amounts ~public:"8399999" chain head_bytes) "opening public amount differs";
  reject (amounts ~public:"8399999" ~encrypted:"600001" chain head_bytes) "opening public amount differs";
  reject (amounts ~encrypted:"599999" ~notes:"1" chain head_bytes) "opening unclaimed amount has no output";
  reject (amounts ~encrypted:"599999" chain head_bytes) "opening issued amount differs";
  reject (amounts ~notes:"89999" chain head_bytes) "opening issued amount differs";
  let fields = Yojson.Safe.Util.to_assoc (Yojson.Safe.from_string initial) in
  let permuted = Yojson.Safe.to_string (`Assoc (List.rev fields)) in
  check ~inventory:permuted "terms" expected 0 ("event = reward_opening status = checked root = " ^ unopened);
  let replace field value = Yojson.Safe.to_string (`Assoc ((field, value) :: List.remove_assoc field fields)) in
  reject (replace "kind" (`String "amounts")) "opening amounts fields differ";
  reject (replace "public" (`Int 8400000)) "opening amounts fields differ";
  reject (Yojson.Safe.to_string (`Assoc (("other", `String "0") :: fields))) "opening amounts fields differ";
  reject (Yojson.Safe.to_string (`Assoc (List.remove_assoc "unclaimed" fields))) "opening amounts fields differ";
  reject (Yojson.Safe.to_string (`Assoc (("public", `String "8400000") :: fields))) "opening amounts fields differ";
  List.iter (fun raw -> reject (amounts ~notes:raw chain head_bytes) "opening amount is invalid")
    ["-1"; "unknown"; "00"; "1000000000000001"];
  let module Ledger = Octra_core.Ledger in
  let left, right, spare = accounts in
  let copy source target =
    let old = run (S.open_store ~readonly:true (path source)) in
    Fun.protect ~finally:(fun () -> run (S.close old)) (fun () ->
      let expected_commit = Option.get (run (S.get_commit_hash old)) in
      run (S.create_compact_store old ~expected_commit ~target) |> get |> ignore) in
  let compare_prior ?(input = "copy") ?(funds = funded) ?(output = unopened)
      ?(holdings = fun chain head -> amounts chain head) ?(reason = "reward funding changes prior state") prior edit valid =
    let parent = path prior in
    Unix.mkdir parent 0o700;
    let target = Filename.concat parent "irmin_store" in
    copy "old/irmin_store" target;
    let db = run (S.open_store target) in
    let snap = Fun.protect ~finally:(fun () -> run (S.close db)) (fun () ->
      run (S.begin_epoch_batch db);
      edit db;
      run (S.commit_epoch_batch db "opening history");
      run (S.capture_read_snapshot db) |> get) in
    let state_root = Octra_core.Epoch_index_commitment.folded_state_root
      ~ledger_state_root:snap.state_root ~epoch_index_root:(Option.get head.Head.epoch_index_root) in
    let prior_head = {head with Head.state_root; ledger_state_root = Some snap.state_root;
      irmin_commit = Some snap.commit_hash} in
    Head.atomic_write parent prior_head;
    let record = opening_record chain (Head.to_json prior_head) funds output in
    write "opening" record;
    let pin = digest record in
    let inventory = holdings chain (Head.to_json prior_head) in
    if valid then check ~prior ~input ~inventory "terms" pin 0 ("event = reward_opening status = checked root = " ^ output)
    else check ~prior ~input ~inventory "terms" pin 2 (refused reason) in
  let changed source target edit =
    copy source (path target);
    let db = run (S.open_store (path target)) in
    Fun.protect ~finally:(fun () -> run (S.close db)) (fun () ->
      edit db;
      run (S.state_hash db)) in
  let deposit db =
    let ledger = Ledger.create db in
    Ledger.debit_amount_only ledger left Z.one |> get;
    Ledger.add_account ledger Octra_core.Reward_payout.escrow Z.one |> get;
    run (Ledger.flush_dirty_lwt ledger) in
  let funds = changed "copy" "deposit-funds" deposit in
  let opened = changed "approved" "deposit-opened" (fun db ->
    deposit db; run (S.set_meta db "reward_escrow_deposits" "1")) in
  compare_prior ~input:"deposit-funds" ~funds ~output:opened "prior-deposit" deposit true;
  let shifted name delta =
    let total = Z.of_int (9000000 + delta) in
    let reserve = Z.sub Octra_core.Denomination.max_supply total in
    let counters db =
      run (S.set_meta db "total_supply" (Z.to_string total));
      run (S.set_meta db "emission_remaining" (Z.to_string reserve)) in
    let input = name ^ "-funds" in
    let funds = changed "copy" input counters in
    let opened = changed "approved" (name ^ "-opened") (fun db ->
      counters db;
      let terms = Profile.decode ~chain_id:chain profile |> get in
      let money = Money.create terms.policy ~supply:total ~remaining:reserve ~credit:Z.zero |> get in
      run (S.set_meta db Octra_core.Reward_payout.money_key (Money.encode money))) in
    let record = opening_record chain (Head.to_json head) funds opened in
    write "opening" record;
    check ~input "terms" (digest record) 2 (refused "opening issued amount differs") in
  shifted "less-issued" (-7);
  shifted "more-issued" 7;
  let bytes = In_channel.with_open_bin sample In_channel.input_all in
  require "historical cipher digest differs" (digest bytes =
    "b48553371a9fe9879980d834ec68cfb3dda0cdd761fb9c163f378baeb5c78630");
  let value = Octra_core.Crypto.FheBalance.prefix ^ Base64.encode_exn bytes in
  let rest = funded_cipher 599993L in
  let cipher db =
    run (S.set_encrypted_balance db right rest);
    run (S.set_encrypted_balance db left value);
    require "stored historical cipher differs" (run (S.get_encrypted_balance db left) = value) in
  let input = "cipher-funds" in
  let funds = changed "copy" input cipher and output = changed "approved" "cipher-opened" cipher in
  compare_prior ~input ~funds ~output "kept-cipher" cipher true;
  compare_prior "dropped-cipher" cipher false;
  let populated ?(holdings = fun chain head -> amounts chain head) name edit decision =
    let input = name ^ "-funds" in
    let funds = changed "copy" input edit and output = changed "approved" (name ^ "-opened") edit in
    match decision with
    | Ok () -> compare_prior ~input ~funds ~output ~holdings name edit true
    | Error reason -> compare_prior ~input ~funds ~output ~holdings ~reason name edit false in
  let invalid name edit reason = populated name edit (Error reason) in
  let extra balance db =
    let account = Octra_core.Ledger_types.{empty_account with balance = Z.of_int balance} in
    run (S.set_account db spare account) in
  let no_cipher db =
    let account = Option.get (run (S.get_account db right)) in
    run (S.set_account db right {account with encrypted_balance = None}) in
  populated ~holdings:(amounts ~public:"9000000" ~encrypted:"0") "full-supply" (fun db ->
    no_cipher db; extra 600000 db) (Ok ());
  invalid "no-ciphers" no_cipher "opening encrypted amount has no account";
  invalid "zero-field" (fun db -> run (S.set_encrypted_balance db right "0")) "opening encrypted amount has no account";
  let field = Octra_core.Crypto.FheBalance.prefix ^ Base64.encode_exn (History_images.field_alias ()) in
  let module M = Octra_core.Pvac_migration in
  let status = M.status_of_state ~cap:true ~cipher:field ~pubkey:None in
  require "field alias route differs" (status.route = M.Blocked &&
    match status.cipher_class with M.Malformed _ -> true | _ -> false);
  populated "field-alias" (fun db ->
    run (S.set_encrypted_balance db right field);
    require "opening changed account cipher" (run (S.get_encrypted_balance db right) = field)) (Ok ());
  invalid "foreign-cipher" (fun db -> run (S.set_encrypted_balance db right "hfhe_v1/other")) "opening account cipher unreadable";
  invalid "above-supply" (extra 600001) "reward origin public exceeds total";
  let module Notes = Octra_core.Crypto.StealthAddress in
  let secret, ephemeral = Notes.generate_ephemeral () in
  let view, recipient = Notes.derive_view_keypair (Base64.encode_exn (String.make 32 'v')) in
  let shared = get (Notes.ecdh_shared_secret secret recipient) in
  let wallet = get (Notes.ecdh_shared_secret view ephemeral) in
  let make_transfer units =
    let face = Z.of_int units in
    let packet = Notes.encrypt_stealth_amount shared face in
    require "sample output amount differs" (get (Notes.decrypt_stealth_amount wallet packet) = face);
    let point = Pvac_ffi.pedersen_commit_amount (Z.to_int64 face) (Bytes.make 32 'p') in
    fun db hash ->
      run (S.insert_stealth_output db ~stealth_tag:(Notes.stealth_tag_to_hex (Notes.compute_stealth_tag shared))
        ~eph_pub:(Base64.encode_exn ephemeral) ~enc_amount:packet ~amount:"0" ~epoch_id:10 ~tx_hash:hash
        ~sender_addr:left ~claim_pub:(Notes.stealth_tag_to_hex (Notes.compute_claim_pub (Notes.compute_claim_secret shared) right))
        ~delta_cipher_stored:"" ~amount_hash:"" ~amount_commitment:(Base64.encode_exn (Bytes.to_string point))) |> get in
  let transfer = make_transfer 90000 and all = make_transfer 600000 in
  let lesser = funded_cipher 510000L in
  let sent = digest "sample send" in
  let paid db =
    run (S.set_encrypted_balance db right lesser);
    ignore (transfer db sent) in
  let held = amounts ~encrypted:"510000" ~notes:"90000" in
  populated ~holdings:held "outstanding" paid (Ok ());
  populated ~holdings:(amounts ~encrypted:"0" ~notes:"600000") "output-only" (fun db ->
    no_cipher db; ignore (all db sent)) (Ok ());
  populated ~holdings:held "sparse-outstanding" (fun db ->
    run (S.write db ["index"; "stealth_counter"] "3"); paid db) (Ok ());
  let claimed db = run (S.mark_stealth_claimed db 0 (digest "sample claim")) |> get in
  populated ~holdings:held "already-claimed" (fun db -> paid db; claimed db)
    (Error "opening unclaimed amount has no output");
  populated "redeemed" (fun db -> ignore (transfer db sent); claimed db) (Ok ());
  populated ~holdings:held "mixed-outputs" (fun db ->
    ignore (all db (digest "first send")); claimed db; paid db) (Ok ());
  invalid "send-repeated" (fun db -> ignore (transfer db sent); claimed db; ignore (transfer db sent))
    "stealth transaction reference repeated";
  invalid "claim-repeated" (fun db ->
    ignore (transfer db sent); claimed db; ignore (transfer db (digest "second send"));
    run (S.mark_stealth_claimed db 1 (digest "sample claim")) |> get) "stealth transaction reference repeated";
  invalid "send-claim-reference" (fun db ->
    ignore (transfer db sent); run (S.mark_stealth_claimed db 0 sent) |> get) "stealth transaction reference repeated";
  invalid "send-reference" (fun db -> ignore (transfer db "unknown")) "stealth send reference differs";
  invalid "output-counter" (fun db -> run (S.write db ["index"; "stealth_counter"] "1"))
    "stealth counter differs from outputs";
  invalid "claim-reference" (fun db ->
    ignore (transfer db sent); run (S.mark_stealth_claimed db 0 "unknown") |> get) "stealth claim reference differs";
  let data_path = S.account_data_path left in
  invalid "missing-account" (fun db ->
    run (S.write db (S.account_part_path left (digest bytes)) bytes);
    run (S.remove_path db data_path)) ("store record is missing: " ^ String.concat "/" data_path);
  let bad change db =
    let item = Option.get (run (S.get_account db left)) in
    run (S.set_account db left (change item)) in
  let reason = "account values are negative" in
  invalid "negative-balance" (bad (fun item -> {item with balance = Z.minus_one})) reason;
  invalid "negative-nonce" (bad (fun item -> {item with nonce = -1})) reason;
  invalid "negative-allowance" (bad (fun item -> {item with decrypt_allowance = Z.minus_one})) reason;
  let amount = Z.of_int 7 in
  compare_prior "equal-supply" (fun db ->
    let ledger = Ledger.create db in
    let mass = Ledger.get_total_supply ledger in
    Ledger.debit_amount_only ledger left amount |> get;
    Ledger.credit ledger right amount |> get;
    run (Ledger.flush_dirty_lwt ledger);
    require "transfer changed test supply" (Z.equal mass (Ledger.get_total_supply ledger))) false;
  compare_prior "cipher-row" (fun db ->
    run (S.write db (S.account_part_path left "0") "old cipher bytes")) false;
  compare_prior "prior-terms" (fun db -> run (S.set_meta db "total_supply" "1")) false;
  compare_prior "nested-terms" (fun db -> run (S.write db ["meta"; "emission_remaining"; "other"] "x")) false;
  compare_prior "prior-registry" (fun db -> run (S.set_meta db Octra_core.Validator_registry.meta_key "[]")) false;
  let same db =
    let ready = run (S.open_store ~readonly:true (path "copy")) in
    Fun.protect ~finally:(fun () -> run (S.close ready)) (fun () ->
      List.iter (fun name -> run (S.set_meta db name (Option.get (run (S.get_meta ready name)))))
        ["current_epoch"; "total_supply"; "emission_remaining"; Octra_core.Validator_registry.meta_key]) in
  compare_prior "already-funded" same true;
  let input = "extra-funds" in
  let note db = run (S.set_meta db "operator_note" "extra row") in
  let funded = changed "copy" input note and opened = changed "approved" "extra-opened" note in
  let record = opening_record chain (Head.to_json head) funded opened in
  write "opening" record;
  check ~input "terms" (digest record) 2 (refused "reward funding changes prior state")

let readers ~chain store height =
  let module N = Octra_node_runtime in
  let module Pool = N.Reward_pool in
  run (S.tag_epoch store height);
  let root = run (S.state_hash store) in
  let head = Octra_core.Head_manifest.{schema_version = 3; generation = height; epoch_id = height;
    state_root = root; ledger_state_root = Some root; irmin_commit = run (S.get_commit_hash store);
    txid_hi = 0L; txlog_seg = None; txlog_off = None; epochlog_off = None; commit_id = "opening-reader";
    ts = 0.; quorum_cert_hash = None; epoch_index_hash = None; epoch_index_root = None} in
  let pool = run (Pool.read_state ~store ~head:(fun () -> Some head) ~chain_id:chain head) in
  let context = function
    | Some (Pool.Open state) -> Ok state.context
    | Some (Pool.Unopened (context, _, _)) -> Ok context
    | None -> Error "missing reward reader" in
  let wallet = run (N.Ready_sender.with_wallet_view store head (Pool.view_profile ~chain_id:chain ~epoch:height)) in
  require "profile reader changed parent" (run (S.state_hash store) = root);
  [Result.bind pool context; wallet]

let committee ~chain ~initial store ~root height =
  let module A = Octra_node_runtime.Consensus_validator_anchor in
  let module U = Octra_core.Validator_set_update in
  let commit = Option.get (run (S.Store.Head.find store.S.store)) in
  let tree = S.Store.Commit.tree commit in
  require "opening validator source root differs"
    (Irmin.Type.to_string S.Store.Hash.t (S.Store.Tree.hash tree) = root);
  let read name = run (S.Store.Tree.find tree ["meta"; name]) in
  let committed = int_of_string (Option.get (read "last_epoch")) in
  require "opening validator source height differs" (committed + 1 = height);
  let active = read U.active_meta_key and pending = read U.pending_meta_key in
  match active, pending with
  | None, None when height <= 12 -> initial
  | None, None -> raise (Refused "opening validator source missing")
  | _ ->
    match A.expected_set A.{chain_id = chain; rules = None; getenv = (fun _ -> None);
      current_height = (fun () -> Int64.of_int committed); active_raw = (fun () -> active);
      pending_raw = (fun () -> pending); relief = (fun _ -> Ok None)} ~epoch:(Int64.of_int height) with
    | Ok set -> set
    | Error reason -> raise (Refused reason)

let save path certificate txs =
  Yojson.Safe.to_file path (`List [`String (Base64.encode_exn (Parent.encode certificate));
    `List (List.map Octra_core.Transaction.to_yojson txs)])

let read path =
  match Yojson.Safe.from_file path with
  | `List [`String wire; body] -> Parent.decode (Base64.decode_exn wire), Replay.parse_bundle body
  | _ -> raise (Refused "opening packet differs")

let restore ~chain ~initial ~apply path origin packets =
  let store = run (S.open_store path) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let ledger = Octra_core.Ledger.create store in
    require "opening source differs" (run (S.state_hash store) = origin);
    let meta key = Option.get (run (S.get_meta store key)) in
    let opening = meta Profile.key in
    require "opening profile differs" (Digestif.SHA256.(to_hex (digest_string opening)) = profile_hash);
    let source = Profile.decode ~chain_id:chain opening |> get in
    let step (height, previous, count) packet =
      let before = run (S.state_hash store) in
      let set = committee ~chain ~initial store ~root:before height in
      let carried, txs = read packet in
      let cert = carried.certificate in
      let header = cert.header and epoch = Int64.of_int height in
      let expected = Parent.{chain_id = chain; epoch_id = epoch; proposal_id = H.proposal_id header;
        state_root = header.proposed_state_root; validator_set_hash = Octra_consensus.C_config.validator_set_hash set} in
      (match Parent.validate expected carried with
       | Parent.Valid -> ()
       | Parent.Invalid reason -> raise (Refused reason));
      require "opening parent differs" (header.prev_state_root = raw before
        && header.parent_commit_hash = H.parent_commit_hash_opt previous);
      let ids = List.map (fun tx -> raw (Octra_core.Transaction.hash tx)) txs in
      let next = Int64.add count (Int64.of_int (List.length ids)) in
      require "opening body differs" (Octra_consensus.C_engine.tx_list_hash_for_header ids = header.tx_list_hash
        && header.txid_hi = next);
      require "opening receipts differ" (header.receipt_root = H.receipt_root []);
      let plan = Replay.build_plan ~parent_commit:previous ~header ~commit_round:cert.commit_round ~receipts_json:[] ~txs in
      apply store ledger height header.ts before set header.creator_addr plan.txs;
      require "opening result differs" (raw (run (S.state_hash store)) = header.proposed_state_root);
      let saved = meta Profile.key in
      let profile = Profile.decode ~chain_id:chain saved |> get in
      let clock = profile.context.clock in
      require "opening terms differ" (T.encode_schedule clock = T.encode_schedule source.context.clock
        && Money.encode_policy profile.policy = Money.encode_policy source.policy);
      let money = Money.decode source.policy (meta Octra_core.Reward_payout.money_key) |> get in
      (match money.period with
       | None -> require "unopened profile changed" (saved = opening)
       | Some period ->
         let slot = Z.mul (Z.of_int64 period.id) (Z.of_int (T.windows clock)) in
         let _, members = run (Octra_core.Reward_assignment.at store ~clock ~epoch:height ~slot) in
         require "opening funds or members differ" (C.same_voting_set members profile.context.validators
           && period.stake = members.total_weight));
      height + 1, Some carried, next in
    let height, _, _ = List.fold_left step (11, None, 0L) packets in
    require "opening sequence incomplete" (height = 17))