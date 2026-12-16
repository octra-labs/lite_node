(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module G = K.Rule_graph
module H = K.Head_record
module V = K.Validator_registry
module S = K.Store_irmin
module Tree = S.Store.Tree
module P = Opening_pair

let run = Lwt_main.run
let get = Opening_chain.get
let need = Opening_chain.require
let digest = Opening_chain.digest
let root tree = Irmin.Type.to_string S.Store.Hash.t (Tree.hash tree)
let empty = V.to_string V.empty
let read file = In_channel.with_open_bin file In_channel.input_all

let table_wire ?names ?domain ?amounts ?prices ?private_work ?capacity ?programs ?(calls = false) ?(circle_calls = false) ?(bonded = false) ?terms ?(marks = false) ?(retain = false) ?(scalar = false) ?(founders = false) ?(release = G.After_election) ?(retire = false) ?(settle = false) head =
  let record = H.of_json head in
  let amounts = Option.value ~default:(Opening_chain.amounts P.chain head) amounts in
  let table h =
    let module W = Octra_net.Oce1 in
    let rows = if bonded then ["set_fold"; "set_live"; "set_open"; "set_fold_cap"; "validator_ready";
      "ready_ref"; "ready_exec"; "duty_marks"; "set_plan"; "exit"] else [] in
    let rows = if marks || retain then "vm_bytes" :: rows else rows in
    let rows = if circle_calls then "circle" :: rows else rows in
    let rows = if scalar then "scalar_work" :: rows else rows in
    let rows = if settle then "settle" :: rows else rows in
    let rows = if Option.is_some private_work then "private_payload" :: rows else rows in
    let rows = if Option.is_some programs then "fhe_work" :: "program_records" :: rows else rows in
    let rows = if calls then ["program_source"; "tx_envelope"; "vm_bytes"; "proof_exec"; "scalar_work";
      "program_result"; "circle"; "wasm_compute"] @ rows else rows in
    P.table ~extra:(if Option.is_some domain then "tx_network" :: rows else rows) h ^ W.encode (fun b ->
      Option.iter (fun labels -> W.put_string b "source_names"; W.put_string b (K.Opening_labels.encode labels)) names;
      Option.iter (fun _ -> List.iter (W.put_string b) ["program_slots"; Octra_vm.Source_stamp.id]) programs;
      if circle_calls then W.put_string b "circle_calls";
      Option.iter (fun n -> W.put_string b "deploy_capacity"; W.put_u64 b (Int64.of_int n)) capacity;
      if calls then W.put_string b "program_calls";
      Option.iter (fun (rows, flags) -> List.iter (W.put_string b) ("stored_programs" :: G.program_directory rows :: flags)) programs;
      Option.iter (fun n -> W.put_string b "private_work"; W.put_u64 b n) private_work;
      Option.iter (fun raw -> W.put_string b "verification_prices"; W.put_string b raw) prices;
      if bonded then W.put_string b "bonded_entry";
      Option.iter (fun raw -> W.put_string b "set_terms"; W.put_string b raw) terms;
      if marks then W.put_string b "paid_marks";
      if founders then W.put_string b "founder_entry";
      (match release with
      | G.After_election -> ()
      | Roster_only -> W.put_string b "roster_bonds"
      | Public_at height -> W.put_string b "public_bonds"; W.put_u64 b height
      | Stepped_at height -> W.put_string b "public_bond_step"; W.put_u64 b height
      | Paced_at height -> W.put_string b "paced_bonds"; W.put_u64 b height);
      if retire then W.put_string b "unearned_burn";
      Option.iter (fun name -> W.put_string b "tx_domain"; W.put_string b name) domain) in
  let linked = Price_import.linked table (String.make 128 '1') (digest "read") (digest amounts) in
  record, linked, amounts

let graph ?names ?domain ?amounts ?prices ?private_work ?capacity ?calls ?bonded ?terms ?marks ?retain ?scalar ?founders ?release ?retire profile voters head =
  let record, wire, amounts = table_wire ?names ?domain ?amounts ?prices ?private_work ?capacity ?calls ?bonded ?terms ?marks ?retain ?scalar ?founders ?release ?retire head in
  let pin = P.payment_record ~head_bytes:head record ~wire ~ready:P.ready ~profile ~payments:false in
  let rules = K.Opening_rules.read ~chain_id:P.chain ~head ~profile ~table:(wire record)
    ~ready_config_hash:P.ready ~encrypt:false ~decrypt:false ~renew:false ~continuation_hash:pin |> get in
  let stopped = G.bind_stopped rules ~head ~sha256:(digest "test package") ~voters |> get in
  rules, stopped, (amounts, wire record)

let circle_inspection profile head =
  let load retain =
    let record, wire, _ = table_wire ~circle_calls:true ~retain head in
    let pin = P.payment_record ~head_bytes:head record ~wire ~ready:P.ready ~profile ~payments:false in
    K.Opening_rules.read ~chain_id:P.chain ~head ~profile ~table:(wire record)
      ~ready_config_hash:P.ready ~encrypt:false ~decrypt:false ~renew:false ~continuation_hash:pin in
  need "opening accepted Circle without module inspection"
    (load false = Error "circle calls require vm_bytes at opening");
  let graph = get (load true) in
  let epoch = (H.of_json head).epoch_id + 1 in
  let policy = get (Octra_node_runtime.Set_rule.policy graph epoch) in
  need "opening uses a different inspection schedule from calls"
    (G.circle_calls graph ~epoch = Ok G.Active && policy.vm_bytes = G.Active)

let refusal_names profile voters head =
  let labels = K.Opening_labels.{program = digest "program"; delivery = digest "delivery";
    policy = digest "policy"; output = digest "output"; root = String.make 128 '0'} in
  let prior, _, _ = graph profile voters head and named, _, _ = graph ~names:labels profile voters head in
  Opening_read_proof.check ~prior ~named (H.of_json head);
  let first = (H.of_json head).epoch_id + 1 in
  Test_workspace.with_dir "refusal-names" (fun dir ->
    let store = run (S.open_store (Filename.concat dir "irmin_store")) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      let address = V.escrow_address and before = run (S.state_hash store) in
      need "future table enabled a wallet reader" (K.Wallet_material.reader (Some named) ~epoch:(first-1) store = None);
      let text graph =
        let reader = Option.get (K.Wallet_material.reader (Some graph) ~epoch:first store) in
        match run (K.Wallet_material.check reader address) with
        | Error value -> value | Ok () -> failwith "missing wallet key accepted" in
      need "prior key refusal changed" (text prior = K.Wallet_material.absent);
      need "opening key refusal differs" (text named = ("pvac_key_unlinked", snd K.Wallet_material.absent));
      let module M = K.Pvac_migration_check in
      let disabled = M.disabled ~chain_id:P.chain in
      let why = "migration record artifact unavailable" in
      List.iter (fun epoch ->
        let d = M.decision disabled ~epoch ~address ~cipher:"saved" in
        need "missing migration record permitted" (not d.can_public_migrate && d.effects = []
          && d.public_net = None && d.commitment_net = None && d.audit_class = K.Pvac_legacy_public_replay.Poisoned);
        need "migration refusal depends on height" (d.reason = why && d.blockers = [why]))
        [first-1; first; first+1];
      List.iter (fun (issue, expected) -> need "migration refusal wording differs"
        (M.lookup_message issue = "migration record " ^ expected))
        M.[Unavailable, "artifact unavailable"; Not_active, "is not active"; Not_found, "not found";
          Cipher_mismatch, "source ciphertext mismatch"];
      let module X = K.Epoch_exec in
      let module T = K.Transaction in
      let ledger = K.Ledger.create store in
      Opening_private_text.check ledger address;
      let row rules height op apply =
        let backend = X.make_live_backend ~rules store ledger in
        let env = X.{chain_id = P.chain; epoch_id = height; epoch_ts = 1.; prev_state_root = before;
          proposer_addr = address; validator_addrs = []; validator_pubkeys = []; ready_state_root_at = None; ready_max_lag = 0} in
        let tx = T.{from = address; to_ = address; amount = Z.zero; nonce = 1; ou = Z.of_int 1000; timestamp = 1.;
          signature = ""; public_key = None; message = None; encrypted_data = None; op_type = op} in
        match run (apply ~backend ~env tx) with
        | Error (error_type, reason) -> K.Tx_outcome.{position = 0; tx; error_type; reason; charged = false}
        | Ok _ -> failwith "inactive validator operation accepted" in
      List.iter (fun (op, apply) ->
        let old = row prior first op apply and early = row named (first-1) op apply and next = row named first op apply in
        need "validator refusal depends on height" (early = old && old = next);
        need "opening validator refusal bytes differ" (K.Tx_outcome.encode_rejection next =
          K.Tx_outcome.encode_rejection {old with reason = "validator entry is inactive"}))
        T.[ValidatorBond, X.process_validator_bond_tx; ValidatorExit, X.process_validator_exit_tx;
          ValidatorWithdraw, X.process_validator_withdraw_tx; ValidatorEvidence, X.process_validator_evidence_tx];
      need "refusal checks changed state" (run (S.state_hash store) = before)))

let room tree ~head ~voters ~domain =
  let open Lwt.Syntax in
  let amounts = K.Opening_funds.record ~chain_id:P.chain ~head_hash:(digest head) ~domain in
  let _, stopped, _ = graph ~domain ~amounts "funding check" voters head in
  let+ result = K.Reward_origin.funding_inputs stopped tree ~head ~registry:None ~amounts in
  amounts, result

let check_room ?(basis = K.Opening_funds.Fees) tree ~head ~voters ~domain =
  let open Lwt.Syntax in
  let* amounts, result = room tree ~head ~voters ~domain in
  let funded = get result in
  let height = (H.of_json head).epoch_id in
  let* expected = Lwt_list.fold_left_s (fun tree (key, value) -> Tree.add tree ["meta"; key] value) tree
    [V.meta_key, empty; "current_epoch", string_of_int (height + 1);
      "issuance_origin", digest amounts; "emission_remaining", "0"] in
  let* total = Tree.kind funded ["meta"; "total_supply"] in
  need "stopped issuance projection differs" (root expected = root funded && total = None && root tree <> root funded);
  let* _, wrong = room tree ~head ~voters ~domain:P.chain in
  need "public signing domain selected rehearsal funds"
    (wrong = Error "opening burn record requires the stopped rehearsal domain");
  let bonded scope entry =
    let raw = K.Opening_funds.burn_record Fees_and_bonds ~chain_id:P.chain ~head_hash:(digest head) ~domain:scope in
    let _, rules, _ = graph ~domain:scope ~amounts:raw ~bonded:entry "bond burn projection" voters head in
    let+ result = K.Reward_origin.funding_inputs rules tree ~head ~registry:None ~amounts:raw in
    raw, result in
  let check_bonds scope =
    let* raw, made = bonded scope true in
    let state = get made in
    let* projected = Tree.add expected ["meta"; K.Opening_funds.origin] (digest raw) in
    let* origin = Tree.find state ["meta"; K.Opening_funds.origin] in
    let* room = Tree.find state ["meta"; "emission_remaining"] in
    let+ total = Tree.kind state ["meta"; "total_supply"] in
    need "bond burn projection manufactured supply" (origin = Some (digest raw) && room = Some "0" && total = None);
    need "bond burn funding tree differs" (root state = root projected && root state <> root funded);
    raw, root state in
  let* _ = check_bonds P.chain in
  let* scoped = check_bonds domain in
  let+ () = Lwt_list.iter_s (fun (scope, entry) ->
    let+ _, result = bonded scope entry in
    need "bond burn projection ignored its domain or membership" (result = Error "bond retirement differs from the scoped opening"))
    ["other.copy", true; P.chain, false] in
  match basis with Fees -> amounts, root funded | Fees_and_bonds -> scoped

let restart profile voters head =
  let domain = K.Opening_funds.domain (digest head) voters in
  let amounts = K.Opening_funds.record ~chain_id:P.chain ~head_hash:(digest head) ~domain in
  let _, rules, _ = graph ~domain ~amounts profile voters head in
  let policy = (get (K.Reward_profile.decode ~chain_id:P.chain profile)).policy in
  let module R = K.Reward_cycle in
  let pin = digest amounts and epoch = (H.of_json head).epoch_id in
  let state = get (R.observed policy pin) in
  let counted = R.create policy ~supply:K.Denomination.max_supply ~remaining:Z.zero ~credit:Z.zero |> get in
  let wire = Yojson.Safe.(from_string (R.encode state) |> Util.to_assoc) in
  need "issuance basis accepted another encoding" (Result.is_error (R.decode policy (R.encode state))
    && Result.is_error (R.decode ~origin:pin policy (R.encode counted))
    && Result.is_error (R.decode ~origin:(String.make 64 'd') policy (R.encode state))
    && Result.is_error (R.decode ~origin:pin policy (Yojson.Safe.to_string (`Assoc (("supply", `String "0") :: wire)))));
  Test_workspace.with_dir "issuance-restart" (fun dir ->
    let use action =
      let db = run (S.open_store (Filename.concat dir "store")) in
      Fun.protect ~finally:(fun () -> run (S.close db)) (fun () -> action db) in
    let write db k v = run (S.set_meta db k v) in
    let money ?rules db = run (K.Reward_restart.money ?rules ~read:(S.get_meta db) ~epoch policy) in
    let save db state = List.iter (fun (k, v) -> write db k v)
      ((K.Reward_payout.money_key, R.encode state) :: R.counters state) in
    let boot db assigned amount =
      let module B = Octra_node_runtime.Startup_node_boot_shell in
      let data = K.Store_chaindata.open_chaindata ?rules:assigned (Filename.concat dir "chaindata") in
      Fun.protect ~finally:(fun () -> K.Store_chaindata.close data) (fun () ->
        let book = K.Ledger.of_accounts ?rules:assigned db [] in
        let who = (List.hd voters.validators).address in
        get (K.Ledger.add_account book who amount);
        let deps = B.{data_dir = dir; store = db; chaindata = data; total_tx_count = ref 0;
          observer_mode = false; wallet = {address = who; pub = ""}; consensus_mode = true; voting_consensus_mode = true;
          consensus_port_configured = (fun () -> true); validators = (fun () -> []); int_value = (fun _ n -> n);
          env = (fun _ -> None); exit_fatal = (fun () -> raise Exit)} in
        match B.check_supply deps ~chain:P.chain book with () -> true | exception Exit -> false) in
    use (fun db -> write db K.Opening_funds.origin pin; write db K.Reward_epoch.epoch_key (string_of_int epoch); save db state);
    use (fun db ->
      let prior = get (money ~rules db) in
      need "restart measured private balances" (R.total prior = None && R.counters prior = ["emission_remaining", "0"]);
      need "unassigned monetary state accepted" (Result.is_error (money db));
      let next, _ = get (R.collect prior ~excluded:false [Z.of_int 11]) in
      save db next);
    use (fun db ->
      let after = get (money ~rules db) in
      need "restart lost paid burn" (R.total after = None && after.remaining = Z.of_int 3
        && run (S.get_meta db "total_supply") = None);
      let next = epoch + 1 in
      let parent = H.of_json head in
      K.Head_manifest.atomic_write dir {parent with epoch_id = next};
      write db K.Reward_epoch.epoch_key (string_of_int next);
      let public = Z.sub K.Denomination.max_supply (Z.of_int 3) in
      let _, measured, _ = graph profile voters head in
      let reader graph subtotal =
        let module N = Octra_node_runtime in
        N.Supply_read.create ~rules:graph ~chain_id:P.chain ~head:(fun () -> Some next)
          ~public:(fun () -> subtotal) ~read:(S.get_meta db) (fun _ -> failwith "assigned RPC read env") in
      let supply graph subtotal = run (Octra_node_runtime.Account_read_rpc.supply (reader graph subtotal)) in
      let unknown = Error (K.Rpc.err 110 "historical total supply is unknown" None) in
      let invalid = Error K.Rpc.supply_violation in
      need "verified unknown total reported as a violation" (supply rules public = unknown);
      Supply_case.observed ~rules ~dir ~epoch:next ~parent:(Option.get (run (S.get_commit_hash db)))
        ~ledger:(K.Ledger.create db) ~validator_set:voters (reader rules public);
      need "excess public subtotal reported as unknown" (supply rules (Z.succ public) = invalid);
      need "negative public subtotal reported as unknown" (supply rules Z.minus_one = invalid);
      need "startup refused observed supply" (boot db (Some rules) public);
      need "startup accepted excess public balance" (not (boot db (Some rules) (Z.succ public)));
      need "startup accepted missing historical supply" (not (boot db None Z.one));
      need "startup accepted missing measured supply" (not (boot db (Some measured) Z.one));
      write db "emission_remaining" "2";
      need "different reserve reported as unknown" (supply rules public = invalid);
      need "startup accepted another reserve" (not (boot db (Some rules) Z.one));
      write db "emission_remaining" "3";
      write db K.Opening_funds.origin (String.make 64 'd');
      need "different issuance origin reported as unknown" (supply rules public = invalid);
      need "startup accepted another origin" (not (boot db (Some rules) Z.one));
      run (S.remove_path db ["meta"; K.Opening_funds.origin]);
      need "startup accepted missing origin" (not (boot db (Some rules) Z.one));
      write db K.Opening_funds.origin pin;
      write db "total_supply" (Z.to_string public);
      need "invented total accepted by RPC" (supply rules public = invalid);
      need "startup accepted an invented total" (not (boot db (Some rules) Z.one));
      run (S.remove_path db ["meta"; K.Opening_funds.origin]);
      let measured_state = get (R.create policy ~supply:public ~remaining:(Z.of_int 3) ~credit:Z.zero) in
      save db measured_state;
      need "startup refused valid measured supply" (boot db (Some measured) public);
      need "measured RPC total differs" (match supply measured public with
        | Ok json -> Yojson.Safe.Util.member "total_supply_raw" json = `String (Z.to_string public)
        | Error _ -> false);
      run (S.remove_path db ["meta"; "total_supply"]);
      need "startup accepted a deleted measured total" (not (boot db (Some measured) public));
      need "deleted measured total reported as unknown" (supply measured public = invalid);
      write db K.Opening_funds.origin pin;
      save db after;
      need "startup refused restored records" (boot db (Some rules) public);
      need "restored origin did not recover RPC result" (supply rules public = unknown);
      write db K.Reward_epoch.epoch_key (string_of_int epoch);
      let change k = if k = K.Opening_funds.origin then Lwt.return_some (String.make 64 'd') else S.get_meta db k in
      need "restart accepted another monetary origin" (Result.is_error
        (run (K.Reward_restart.money ~rules ~read:change ~epoch policy)));
      write db "total_supply" "0";
      need "restart treated unknown as zero" (money ~rules db = Error "restart value differs: total_supply")))

let received_position rules (parent : H.t) =
  let module D = K.Store_chaindata in
  let module Log = K.Txlog in
  let pin = digest "test package" and last = parent.txid_hi and first = parent.epoch_id + 1 in
  let next = Int64.succ last in
  Test_workspace.with_dir "received-position" (fun dir ->
    let use f =
      let data = D.open_chaindata ~rules dir in
      Fun.protect ~finally:(fun () -> D.close data) (fun () -> f data) in
    use (fun data ->
      need "archive accepted a missing transaction" (Result.is_error (D.txlog_end data first 0 last));
      List.iter (fun (k, v) -> D.set_meta data k v) (K.Stopped_cursor.entries pin next));
    use (fun data ->
      get (K.Stopped_cursor.received data (Option.get (G.stopped_parent rules)) pin);
      let start = 0, Log.header_size in
      let position h count id = D.txlog_end data h count id in
      need "received empty epoch lost its physical end" (position first 0 last = Ok start);
      need "opening input accepted as a successor" (Result.is_error (position parent.epoch_id 0 last));
      need "received origin accepted a populated epoch" (Result.is_error (position first 1 last));
      need "received origin covered a missing new transaction" (Result.is_error (position first 0 next));
      D.begin_batch data;
      D.save_tx data ~hash:(digest "later transaction") ~epoch_id:(first + 2) ~from_addr:"from"
        ~to_addr:"to" ~tx_json:"{}" ~op_type:"standard" ~encrypted_data:"" ~message:"";
      D.commit_batch data;
      let later = Log.current_position data.txlog in
      need "later transaction was not indexed" (later <> start && position (first + 2) 1 next = Ok later);
      need "received epoch followed the current write position" (position (first + 1) 0 last = Ok start);
      need "received empty epoch ignored an earlier transaction" (Result.is_error (position (first + 3) 0 last));
      let map = data.index.txid_loc in
      Lmdb.Map.set map last "short";
      need "unreadable index row was treated as absent" (position first 0 last = Error "transaction span row differs");
      Lmdb.Map.remove map last;
      D.set_meta data K.Stopped_cursor.key (digest "other package");
      need "received position accepted another packet" (Result.is_error (position first 0 last))))

let snapshot_prices db rules epoch stamp =
  let module Check = Octra_bootstrap.State_sync_checkpoint in
  let module Verify = Octra_bootstrap.State_sync_verify in
  let root = run (S.state_hash db) and old = (Option.get (G.stopped_parent rules)).head in
  let index = digest "snapshot index" in
  let state_root = K.Epoch_index_commitment.folded_state_root ~ledger_state_root:root ~epoch_index_root:index in
  let point = Check.{chain_id = G.chain_id rules; epoch = Int64.of_int epoch; state_root;
    ledger_state_root = root; txid_hi = old.txid_hi; config_hash = Option.get (G.table_hash rules);
    validator_set_hash = P.ready; quorum_cert_hash = None; epoch_index_hash = Some index;
    epoch_index_root = Some index; created_at = 0L; valid_until = 0L} in
  let head = {old with H.epoch_id = epoch; ts = stamp; state_root; ledger_state_root = Some root} in
  let prices = get (Verify.restored_prices (Some rules) point head ~stamp) in
  if Option.is_some prices then need "snapshot fee check ignored the ledger root"
    (run (Verify.verify_prices prices {point with ledger_state_root = digest "other ledger"} db)
      = Error "restored price ledger differs from checkpoint");
  run (Verify.verify_prices prices point db)

let window (series : K.Fee_policy.series) epoch stamp =
  let module F = K.Fee_policy in
  let at = get (K.Reward_time.fee_slot series.clock ~epoch_ts:stamp) in
  let rec advance (state : F.window) =
    if state.height = Int64.of_int epoch then state else
    advance (get (F.observe state ~height:(Int64.succ state.height) ~at ~work:Z.one)) in
  advance (get (F.open_window series ~height:series.activation ~at ~work:Z.one))

let save_windows db (book : K.Fee_opening.t) epoch stamp =
  List.iter (fun (tariff : K.Fee_policy.tariff) ->
    let series = tariff.priced in
    run (S.set_meta db ("work_price:" ^ K.Resource_lanes.to_string series.lane) (K.Fee_policy.encode (window series epoch stamp))))
    book.tariffs

let carried graph parent ~height ~stamp =
  let book epoch = Option.get (get (K.Fee_opening.at graph ~epoch)) in
  let before = K.Fee_opening.lanes (book (height - 1)) and after = book height in
  let head = {parent with H.epoch_id = height - 1; ts = stamp} in
  let saved (series : K.Fee_policy.series) =
    List.find_opt (fun (old : K.Fee_policy.series) -> old.lane = series.lane) before
    |> Option.map (fun old -> K.Fee_policy.encode (window old (height - 1) stamp)) in
  let shown = function
    | Ok (K.Fee_state.Recorded _) -> "recorded"
    | Ok K.Fee_state.Opening -> "opening"
    | Error why -> why in
  K.Fee_opening.lanes after |> List.map (fun series -> shown (K.Fee_state.prior ~book:after series head (saved series)))
  |> List.sort_uniq compare |> String.concat " "

let saved_price_rows rules keep reprice book at stamp =
  Test_workspace.with_dir "table-prices" (fun dir ->
    let path = Filename.concat dir "irmin_store" in
    let use readonly check =
      let db = run (S.open_store ~readonly path) in
      Fun.protect ~finally:(fun () -> run (S.close db)) (fun () -> check db) in
    use false (fun db ->
      let inspect graph epoch =
        run (S.set_meta db "last_epoch" (string_of_int epoch));
        snapshot_prices db graph epoch stamp in
      need "unpriced history required a fee window" (inspect rules (at - 1) = Ok ());
      let missing = Error "fee window missing: work_price:circle_compute" in
      need "snapshot accepted missing fee windows at the table change" (inspect rules at = missing);
      need "snapshot lost the fee windows after the change" (inspect rules (at + 1) = missing);
      save_windows db book (at - 1) stamp;
      need "snapshot used future prices before the change" (inspect reprice (at - 1) = Ok ());
      save_windows db book at stamp;
      need "snapshot refused unchanged price windows" (inspect keep at = Ok ()));
    use true (fun db ->
      need "cold snapshot refused unchanged price windows" (snapshot_prices db keep at stamp = Ok ());
      need "cold snapshot accepted the previous tariff"
        (snapshot_prices db reprice at stamp = Error "stored fee window differs: work_price:pvac")))

let series_snapshots voters rules first series direct x y =
  let module N = Octra_node_runtime in
  let module M = Octra_bootstrap.State_sync_manifest in
  let module Cycle = Octra_bootstrap.Sync_cycle in
  let validators = get (Octra_bootstrap.Sync_anchor.encoded_validator_set voters) in
  let config = digest "snapshot configuration" in
  let trust graph = N.Sync_cert.{rules = Some graph; validators; exporters = validators; chain = P.chain; config} in
  let cache row = N.Sync_cert.trust_hash (trust row) in
  let old table = digest (Yojson.Safe.to_string (`List [`String (M.set_hash validators);
    `String (M.set_hash validators); `String P.chain; `String config; table])) in
  let origin = Option.get (G.table_hash rules) in
  let marked = Option.get (G.table_hash_at series ~epoch:x) in
  need "prior snapshot cache key changed" (cache rules = old (`String origin)
    && cache first = old (`List [`String origin; `Int x; `String marked]));
  let authority graph = N.Snapshot_authority.create ~chain:P.chain ~rules:(Some graph) (Some (trust series)) in
  List.iter (fun chain ->
    need "snapshot without opening accepted"
      (N.Snapshot_authority.create ~chain ~rules:None None = Error "mainnet rule plan missing"))
    [P.chain; "other"];
  need "snapshot accepted a different intermediate table" (cache series <> cache direct
    && Result.is_ok (authority series) && Result.is_error (authority direct));
  List.iter (fun height ->
    let epoch = Int64.of_int height in
    let event = N.Sync_publish.cycle_event ~rules:(Some series) ~chain_id:P.chain ~epoch in
    let state = Cycle.init ~published:(Some (Int64.pred epoch)) in
    need "publisher missed a table change" (snd (get (Cycle.step Cycle.default state event)) = [Cycle.Capture epoch])) [x; y]

let unchanged_peers old planned at =
  let module Peer = Octra_node_runtime.Consensus_profile in
  let env _ = None in
  let report peer = Peer.report peer ~chain_id:P.chain ~epoch:(at - 1) env in
  let current, graph, rows = report old and next, next_graph, announced = report planned in
  need "future table changed earlier peer profiles" (current = next && graph = next_graph
    && rows = List.filter (fun (start, _) -> start < at) announced);
  let peer profile epoch = Peer.peer_hash ?profile ~chain_id:P.chain ~epoch env in
  let heights = at - 1 :: List.concat_map (fun (start, _) -> [max 0 (start - 1); start]) rows in
  List.iter (fun epoch -> need "future table changed an earlier handshake"
    (peer old epoch = peer planned epoch)) heights;
  need "new table did not change the handshake" (peer old at <> peer planned at)

let funded_peers rules series x =
  let module Peer = Octra_node_runtime.Consensus_profile in
  let env _ = None in
  let load graph = get (Peer.assigned_profile (Some graph) ~chain_id:P.chain ~height:0L env) in
  let hash profile epoch = Peer.peer_hash ?profile ~chain_id:P.chain ~epoch env in
  let bare = load rules and planned = load series in
  let h = (Option.get (G.standard_activation rules)).G.activation_epoch in
  need "funded profile heights differ" (h + 1 < x - 1 && G.table_changes rules = []
    && List.map fst (G.table_changes series) = [x; x + 2]
    && Option.is_some (G.opening_ledger rules) && Option.is_some (G.balance_record rules));
  List.iter (fun epoch ->
    let view = get (G.stored_table series ~epoch) in
    need "table view lost the opening balance" (G.balance_record view = G.balance_record rules
      && G.opening_ledger view = G.opening_ledger rules && G.opening_profile view = G.opening_profile rules))
    [h; h + 1; x - 1; x];
  List.iter (fun epoch -> need "planned tables changed a funded peer profile" (hash bare epoch = hash planned epoch))
    [h; h + 1; x - 1];
  need "first change kept the funded peer profile" (hash bare x <> hash planned x)

let table_series voters install rules marked priced at =
  let module Peer = Octra_node_runtime.Consensus_profile in
  let pin graph = Option.get (G.table_hash graph) in
  let marked, marks_wire = marked and priced, price_wire = priced in
  let x = at and y = at + 2 in
  let first = get (install rules x (pin rules) (pin marked) marks_wire) in
  let second start prior = install first start prior (pin priced) price_wire in
  let series = get (second y (pin marked)) in
  let direct = get (install rules y (pin rules) (pin priced) price_wire) in
  series_snapshots voters rules first series direct x y;
  need "table series ignored height or predecessor" (List.for_all Result.is_error
    [second y (pin rules); second x (pin marked); second (x - 1) (pin marked)]);
  need "table series pins differ" (G.table_changes series = [x, pin marked; y, pin priced]);
  let profile graph = get (Peer.assigned_profile (Some graph) ~chain_id:P.chain ~height:0L (fun _ -> None)) in
  let peer = profile series and short = profile first and skipped = profile direct in
  need "missing opening funding" (Option.is_some (G.opening_ledger rules) && Option.is_some (G.balance_record rules));
  funded_peers rules series x;
  unchanged_peers (profile rules) short x;
  unchanged_peers short peer y;
  let report peer epoch = Peer.report peer ~chain_id:P.chain ~epoch (fun _ -> None) in
  List.iter (fun (epoch, graph) ->
    let current, _, rows = report peer epoch in
    let previous, _, _ = report short epoch and single, _, _ = report skipped epoch in
    need "peer reported the wrong schedule" (List.mem_assoc x rows && List.mem_assoc y rows
      && ((current = previous) = (epoch < y)) && ((current = single) = (epoch < x || epoch >= y)));
    need "stored table lost its preceding interval" (G.table_hash_at series ~epoch = Some (pin graph)
      && G.table_hash (get (G.stored_table series ~epoch)) = Some (pin graph)
      && G.prices_at series ~epoch = G.prices_at graph ~epoch
      && G.paid_marks (Some (series, Int64.of_int epoch)) = (epoch >= x)))
    [y + 1, priced; x - 1, rules; y, priced; x, marked; y - 1, marked]

let price_document profile voters head domain amounts at =
  let make ?prices ?(retire = false) marks = graph ~domain ~amounts ~bonded:true ~retain:true
    ~private_work:8123L ?prices ~marks ~retire profile voters head in
  let circle, pvac, fhe, raw = Price_opening.terms "2" in
  let prices = raw [circle; pvac "17"; fhe] in
  let _, before, _ = make false in
  let _, after, (_, table) = make ~prices true in
  let packet = digest "test package" and pin t = Option.get (G.table_hash t) in
  let install ?(packet = packet) ?(height = at) ?(next = pin after) ?(prior = pin before) rules data =
    K.Opening_rules.change rules ~domain ~chain_id:P.chain ~directory:None ~packet ~height ~prior ~next data in
  let changed = get (install before table) in
  need "table document on a table view accepted" (install changed table = Error "table change pins differ"
    && install (get (G.stored_table changed ~epoch:(at - 1))) table = Error "table view cannot take a table change");
  let clock = (get (K.Reward_profile.decode ~chain_id:P.chain profile)).context.clock in
  let _, priced, _ = make ~prices false in
  let _, marked, (_, plain) = make true in
  table_series voters (fun rules height prior next wire -> install ~height ~prior ~next rules wire)
    before (marked, plain) (after, table) at;
  List.iter (fun (old, wire, target) ->
    let bytes = get (G.marked_bytes old) in
    need "short change differs from the full table bytes" (bytes = wire);
    let changed = get (install ~prior:(pin old) ~next:(pin target) old bytes) in
    need "short change selected a different table" (G.table_hash_at changed ~epoch:(at - 1) = Some (pin old)
      && G.table_hash_at changed ~epoch:at = Some (pin target)))
    [before, plain, marked; priced, table, after];
  let _, dearer, (_, repriced) = make ~prices:(raw [circle; pvac "18"; fhe]) true in
  let keep = get (install ~prior:(pin priced) priced table) in
  let reprice = get (install ~prior:(pin priced) ~next:(pin dearer) priced repriced) in
  saved_price_rows changed keep reprice (Option.get (get (K.Fee_opening.read priced))) at
    (Z.to_float (K.Reward_time.opening_ms clock Z.zero) /. 1000.);
  need "opening origin changed with the tariff" (pin changed = pin before && G.opening_prices changed = None
    && G.balance_record changed = G.balance_record before && G.opening_ledger changed = G.opening_ledger before);
  List.iter (fun (epoch, cost, marked, hash) ->
    need "table document selected the wrong child" (G.prices_at changed ~epoch = cost
      && G.paid_marks (Some (changed, Int64.of_int epoch)) = marked && G.table_hash_at changed ~epoch = Some hash))
    [at - 1, None, false, pin before; at, Some prices, true, pin after; at + 1, Some prices, true, pin after];
  let _, other, (_, data) = make ~prices ~retire:true true in
  need "table document changed fee retirement" (install ~next:(pin other) before data = Error "next table differs from the permitted changes");
  let flat ops = `List [`String "standard"; `List (List.map (fun v -> `String v) ["2"; "4"; "8"; "7"; "50"]);
    `List (List.map (fun op -> `List [`String op; `String "1000"]) ops)] in
  let successor ops =
    let record, linked, _ = table_wire ~domain ~amounts ~bonded:true ~retain:true ~private_work:8123L
      ~prices:(raw [flat ops; circle; pvac "17"; fhe]) ~marks:true head in
    let table = linked record in
    install ~next:(Octra_net.Hash_domain.hash_hex "octra:continuation_rules" table) before table in
  need "successor without a price for a permitted operation accepted"
    (match successor ["standard"] with Error reason -> String.starts_with ~prefix:"operation has no price" reason | Ok _ -> false);
  need "successor pricing every permitted operation refused"
    (Result.is_ok (successor ["compute_return"; "standard"; "validator_bond"; "validator_evidence"; "validator_exit"; "validator_ready";
      "validator_set_update"; "validator_withdraw"]));
  List.iter (fun result -> need "invalid table document accepted" (Result.is_error result))
    [install changed table; install ~packet:(digest "other") before table;
     install ~height:(H.of_json head).epoch_id before table; install ~next:(pin before) before table;
     install ~prior:(pin after) before table; install before (table ^ "x")];
  let height = (H.of_json head).epoch_id + 3 in
  let record, linked, _ = table_wire ~domain ~amounts ~bonded:true ~retain:true ~private_work:8123L
    ~prices:Price_switch.prices ~marks:true head in
  let switch = linked record in
  let next = Octra_net.Hash_domain.hash_hex "octra:continuation_rules" switch in
  let release ?(table = switch) graph =
    let next = Octra_net.Hash_domain.hash_hex "octra:continuation_rules" table in
    Octra_node_runtime.Opening_release.change_table ~changes:[height, pin graph, next, `Table (Base64.encode_exn table)]
      ~archive:(Some (packet, `Stopped "release signers")) graph packet [] in
  let switched = get (release priced) in
  need "release lost the table change" (G.table_changes switched = [height, next] && pin switched = pin priced);
  need "release accepted a fee book without opening prices" (release before = Error "fee book requires opening prices");
  let number n = `String (string_of_int n) in
  let program = `List [`String "program_work"; `List (List.map number [10000; 40000; 8; 2; 9]); number 2000000; number 300000; number 41] in
  let opened rows =
    let _, stopped, _ = graph ~domain ~amounts ~bonded:true ~retain:true ~private_work:8123L ~calls:true ~prices:(raw rows) profile voters head in
    stopped in
  let wired rows =
    let record, linked, _ = table_wire ~domain ~amounts ~bonded:true ~retain:true ~private_work:8123L ~calls:true ~prices:(raw rows)
      ~marks:true head in
    linked record in
  let worked = opened [circle; pvac "17"; fhe; program] and unworked = opened [circle; pvac "17"; fhe] in
  need "release refused a kept Program work row" (Result.is_ok (release ~table:(wired [circle; pvac "18"; fhe; program]) worked));
  List.iter (fun (graph, rows) -> need "release accepted a changed Program work row"
    (release ~table:(wired rows) graph = Error "Program work price differs from the opening"))
    [worked, [circle; pvac "18"; fhe]; unworked, [circle; pvac "18"; fhe; program]];
  let standard = flat ["compute_return"; "standard"; "validator_bond"; "validator_evidence"; "validator_exit"; "validator_ready";
    "validator_set_update"; "validator_withdraw"] in
  let shown = Result.fold ~ok:(fun _ -> "opened") ~error:Fun.id in
  let chain graph changes = Octra_node_runtime.Opening_release.change_table ~changes
    ~archive:(Some (packet, `Stopped "release signers")) graph packet [] in
  let x = at and y = at + 2 and stamp = Z.to_float (K.Reward_time.opening_ms clock Z.zero) /. 1000. in
  let outcome = Result.fold ~ok:(fun graph -> carried graph (H.of_json head) ~height:y ~stamp) ~error:Fun.id in
  let short = chain priced [x, pin priced, pin after, `Paid_marks] in
  need ("short release of a priced table: " ^ shown short) (match short with
    | Ok graph -> G.table_changes graph = [x, pin after] && G.paid_marks (Some (graph, Int64.of_int x))
      && not (G.paid_marks (Some (graph, Int64.of_int (x - 1))))
    | Error _ -> false);
  let _, raised, (_, lifted) = make ~prices:(raw [circle; pvac "18"; fhe]) false in
  let marked_first = chain priced [x, pin priced, pin after, `Paid_marks; y, pin after, pin dearer, `Table (Base64.encode_exn repriced)] in
  let priced_first = chain priced [x, pin priced, pin raised, `Table (Base64.encode_exn lifted); y, pin raised, pin dearer, `Paid_marks] in
  need ("chain after a short change: " ^ outcome marked_first) (outcome marked_first = "recorded"
    && Result.map (fun graph -> (Option.get (get (K.Fee_opening.at graph ~epoch:y))).start) marked_first = Ok y);
  need ("chain after a price change: " ^ outcome priced_first) (outcome priced_first = "fee window transition is not installed");
  let narrowed = install ~height:(height + 2) ~prior:next ~next:(pin dearer) switched repriced in
  need ("successor of the changed table: " ^ shown narrowed) (narrowed = Error "successor table drops a price lane: standard");
  let opens ?settle rows =
    let record, wire, _ = table_wire ~domain ~amounts ~bonded:true ~retain:true ~private_work:8123L ~calls:true ?settle ~prices:(raw rows) head in
    let pin = P.payment_record ~head_bytes:head record ~wire ~ready:P.ready ~profile ~payments:false in
    K.Opening_rules.read ~chain_id:P.chain ~head ~profile ~table:(wire record) ~ready_config_hash:P.ready
      ~encrypt:false ~decrypt:false ~renew:false ~continuation_hash:pin in
  let bare = opens [standard; circle; pvac "17"; fhe] and paid = opens [standard; circle; pvac "17"; fhe; program] in
  need ("full table without a Program row: " ^ shown bare) (Result.is_ok bare);
  need ("full table with a Program row: " ^ shown paid) (Result.is_ok paid);
  need ("three rows without a Program row: " ^ shown (opens [circle; pvac "17"; fhe])) (Result.is_ok (opens [circle; pvac "17"; fhe]));
  let settled = opens ~settle:true [standard; circle; pvac "17"; fhe; program] in
  need ("funded full table with settled compute: " ^ shown settled) (settled = Error "operation has no payment path: compute_fund");
  need ("funded three rows with settled compute: " ^ shown (opens ~settle:true [circle; pvac "17"; fhe]))
    (Result.is_ok (opens ~settle:true [circle; pvac "17"; fhe]));
  let worked_full = opened [standard; circle; pvac "17"; fhe; program] in
  let _, opened, _ = make ~prices:(raw [standard; circle; pvac "17"; fhe]) false in
  let follow ?(calls = false) ?(from = opened) rows =
    let record, linked, _ = table_wire ~domain ~amounts ~bonded:true ~retain:true ~private_work:8123L ~calls ~prices:(raw rows) ~marks:true head in
    let table = linked record in
    install ~prior:(pin from) ~next:(Octra_net.Hash_domain.hash_hex "octra:continuation_rules" table) from table in
  need ("successor without the Program work row: " ^ shown (follow ~calls:true ~from:worked_full [standard; circle; pvac "18"; fhe]))
    (follow ~calls:true ~from:worked_full [standard; circle; pvac "18"; fhe] = Error "successor table drops a price lane: program");
  need ("successor keeping the Program work row: " ^ shown (follow ~calls:true ~from:worked_full [standard; circle; pvac "18"; fhe; program]))
    (Result.is_ok (follow ~calls:true ~from:worked_full [standard; circle; pvac "18"; fhe; program]));
  let book graph = Option.get (get (K.Fee_opening.read graph)) in
  let paying = book (get paid) and three = book priced and plain = book opened in
  need "payment path on books differs" (K.Fee_opening.payable paying [K.Transaction.ProgramExec; K.Transaction.ProgramDeploy] = Ok ()
    && K.Fee_opening.payable plain [K.Transaction.ProgramExec; K.Transaction.ComputeFund] = Ok ()
    && K.Fee_opening.payable three [K.Transaction.ComputeFund] = Ok ()
    && K.Fee_opening.payable paying [K.Transaction.ComputeFund] = Error "operation has no payment path: compute_fund");
  need "lane keeping on books differs" (K.Fee_opening.keeps ~prior:plain ~next:three = Error "successor table drops a price lane: standard"
    && K.Fee_opening.keeps ~prior:paying ~next:plain = Error "successor table drops a price lane: program"
    && K.Fee_opening.keeps ~prior:three ~next:three = Ok () && K.Fee_opening.keeps ~prior:plain ~next:paying = Ok ());
  need "operator table check differs" (K.Fee_opening.full_held opened None = Ok true && K.Fee_opening.full_held priced None = Ok false
    && K.Fee_opening.full_held switched (Some (height - 1)) = Ok false && K.Fee_opening.full_held switched (Some height) = Ok true);
  let dropped lane = Error ("successor table drops a price lane: " ^ lane) in
  List.iter (fun (rows, expected) -> need ("successor of a full table: " ^ shown (follow rows)) (follow rows = expected))
    [[circle; pvac "18"; fhe], dropped "standard"; [standard; circle; pvac "18"], dropped "fhe"];
  need ("successor keeping every lane: " ^ shown (follow [standard; circle; pvac "18"; fhe])) (Result.is_ok (follow [standard; circle; pvac "18"; fhe]));
  Price_switch.check ~snapshot:snapshot_prices ~opening:priced ~graph:switched ~height;
  Ready_case.check ~opening:priced ~graph:switched ~height

let terms_document profile voters head domain amounts at =
  let module V = K.Validator_policy in
  let module Terms = Terms_case in
  let opened ?(bonded = true) terms =
    let record, wire, _ = table_wire ~domain ~amounts ~bonded ~retain:true ~private_work:8123L ?terms head in
    let pin = P.payment_record ~head_bytes:head record ~wire ~ready:P.ready ~profile ~payments:false in
    K.Opening_rules.read ~chain_id:P.chain ~head ~profile ~table:(wire record) ~ready_config_hash:P.ready
      ~encrypt:false ~decrypt:false ~renew:false ~continuation_hash:pin in
  let make terms = graph ~domain ~amounts ~bonded:true ~retain:true ~private_work:8123L ?terms profile voters head in
  let plain = get (opened None) and standard = get (opened (Some (Terms.raw ()))) in
  let hash t = Option.get (G.table_hash t) in
  let first = (H.of_json head).epoch_id + 1 in
  let bonded t = match V.opening t with V.Bonded value -> value | V.Inactive -> failwith "bonded table read inactive" in
  let shown = bonded plain and read = bonded standard in
  need "table without terms left the constants" (G.set_terms plain = None && shown = {V.activation_epoch = first;
    parameters = V.parameters; snapshot_interval = 64L; evidence_epochs = 86_400L; exit_wait = 8192L; exit_window = 4096L});
  need "table terms differ from the written values" (G.set_terms standard = Some (Terms.raw ()) && hash standard <> hash plain
    && read = {V.activation_epoch = first; parameters = {K.Validator_entry.min_bond = Z.of_int 1_000_000; max_validators = 64;
      activation_delay = 8L; unbonding_epochs = 8192L}; snapshot_interval = 4L; evidence_epochs = 4096L;
      exit_wait = 8192L; exit_window = 4096L});
  let hashes = List.map (fun (name, value) -> hash (get (opened (Some (Terms.raw ~set:[name, value] ()))))) Terms.others in
  need "a term left the table hash" (List.length (List.sort_uniq compare (hash standard :: hash plain :: hashes)) = 15);
  need ("terms without bonded entry opened: " ^ Result.fold ~ok:(fun _ -> "opened") ~error:Fun.id
    (opened ~bonded:false (Some (Terms.raw ()))))
    (opened ~bonded:false (Some (Terms.raw ())) = Error "set terms require bonded entry");
  List.iter (fun change -> need "table terms outside the limits opened" (Result.is_error (opened (Some (Terms.raw ~set:change ())))))
    Terms.outside;
  let module F = K.Set_fold in
  let module N = Octra_node_runtime in
  let wide = get (opened (Some (Terms.raw ~set:["challenge", "20"] ()))) and h = first + 20 in
  let marks = F.encode_marks (List.init 17 (fun index -> F.{epoch = Int64.of_int (h - index); signature = String.make 64 'm'})) in
  let address, public, key = Ready_case.identity 0 in
  let pub = Base64.encode_exn public in
  let message = Yojson.Safe.to_string (`Assoc ["duty_marks", `String marks; "consensus_pubkey", `String pub;
    "head_epoch", `String (string_of_int h); "state_root", `String (String.make 64 'a'); "chain_id", `String P.chain;
    "head_proposal_id", `String (String.make 64 'b')]) in
  let duty = K.Transaction.{from = address; to_ = address; amount = Z.zero; nonce = 1; ou = Z.zero; timestamp = 1.; signature = "";
    public_key = Some pub; message = Some message; op_type = ValidatorReady; encrypted_data = None} in
  let deliver rules =
    let signing = K.Tx_signature.of_graph rules in
    let duty = K.Tx_signature.sign signing duty (Base64.encode_exn (Mirage_crypto_ec.Ed25519.priv_to_octets key)) in
    N.Set_control.delivery_at ~rules ~signing:(fun () -> signing) ~timed:(fun _ -> false)
    ~head:(Some h) ~bonded_epoch:0L ~snapshot:(Error "no snapshot") duty in
  need "duty delivery left the table challenge" (deliver wide = N.Set_post.Eligible && deliver plain = N.Set_post.Expired);
  let packet = digest "test package" in
  let install ?(height = at) prior terms =
    let record, linked, _ = table_wire ~domain ~amounts ~bonded:true ~retain:true ~private_work:8123L ?terms head in
    let table = linked record in
    K.Opening_rules.change prior ~domain ~chain_id:P.chain ~directory:None ~packet ~height ~prior:(hash prior)
      ~next:(Octra_net.Hash_domain.hash_hex "octra:continuation_rules" table) table in
  let _, before, _ = make None and _, kept, _ = make (Some (Terms.raw ())) in
  let _, _, (_, marked) = graph ~domain ~amounts ~bonded:true ~retain:true ~private_work:8123L ~terms:(Terms.raw ()) ~marks:true profile voters head in
  need "short change dropped the table terms" (G.marked_bytes kept = Ok marked);
  let raised = Terms.raw ~set:["min_bond", "10000000000"] () in
  let changed = get (install before (Some raised)) in
  let floor epoch = V.min_bond_at changed (Int64.of_int epoch) in
  let least epoch = match V.at (Some changed) ~chain_id:P.chain ~epoch V.Inactive with
    | Ok (V.Bonded value) -> value.parameters.min_bond
    | _ -> failwith "successor terms not read" in
  need "successor terms read before the change" (G.set_terms_at changed ~epoch:(at - 1) = None
    && G.set_terms_at changed ~epoch:at = Some raised && hash changed = hash before
    && floor first = Z.of_int 1_000_000 && floor (at - 1) = Z.of_int 1_000_000 && floor at = Z.of_string "10000000000"
    && least (at - 1) = Z.of_int 1_000_000 && least at = Z.of_string "10000000000");
  let refused = "next table differs from the permitted changes" in
  need "successor changed the duty window" (install before (Some (Terms.raw ~set:["window", "33"] ())) = Error refused);
  need "successor removed the terms" (install kept None = Error refused);
  need "successor changed a fixed term" (install kept (Some (Terms.raw ~set:["cadence", "5"] ())) = Error refused);
  let exits = get (install kept (Some (Terms.raw ~set:["exit_wait", "9000"; "exit_window", "4500"] ()))) in
  let leaving asked = K.Validator_entry.{address = "exit"; pubkey = String.make 32 'E'; bond = Z.of_int 1_000_000;
    bonded_epoch = Int64.of_int (first - 1); ready_epoch = None; exit_epoch = Some (Int64.of_int asked)} in
  let due asked = V.withdraw_epoch ~rules:(Some exits) ~chain_id:P.chain ~epoch:(at + 10) (leaving asked) in
  need "status exit wait differs from the executor" (due (at - 1) = Ok (Int64.of_int (at - 1 + 8192))
    && due at = Ok (Int64.of_int (at + 9000)) && due (first - 1) = Ok (Int64.of_int (first - 1 + 9000)));
  let entry bond bonded_epoch = K.Validator_entry.{address = string_of_int bonded_epoch; pubkey = String.make 32 (Char.chr (65 + bonded_epoch mod 26));
    bond = Z.of_string bond; bonded_epoch = Int64.of_int bonded_epoch; ready_epoch = Some (Int64.of_int bonded_epoch); exit_epoch = None} in
  let early = entry "5000000000" (at - 1) and late = entry "5000000000" at and full = entry "10000000000" at in
  let params = (match V.at (Some changed) ~chain_id:P.chain ~epoch:(at + 10) V.Inactive with
    | Ok (V.Bonded value) -> value.parameters | _ -> failwith "successor policy missing") in
  let chosen ?floor () = K.Validator_entry.select_members ?floor params ~source_epoch:(Int64.of_int (at + 10)) [early; late; full]
    |> List.map (fun (m : K.Validator_entry.member) -> m.address) in
  let module E = Mirage_crypto_ec.Ed25519 in
  let key = E.priv_of_octets (String.make 32 'Q') |> Result.get_ok in
  let raw = E.pub_to_octets (E.pub_of_priv key) in
  let public = Base64.encode_exn raw in
  let owner = K.Crypto.Address.address_from_pubkey public and amount = Z.of_string "5000000000" in
  let proof = K.Validator_registry.bond_message ~chain_id:P.chain ~address:owner ~amount ~nonce:1 ~pubkey:raw |> E.sign ~key in
  let payload = K.Validator_registry.bond_payload_of_message (Some (Yojson.Safe.to_string
    (`Assoc ["consensus_pubkey", `String public; "proof", `String (Base64.encode_exn proof)]))) |> get in
  let bond epoch = match V.at (Some changed) ~chain_id:P.chain ~epoch V.Inactive with
    | Ok (V.Bonded value) -> K.Validator_registry.apply_bond value.parameters ~chain_id:P.chain ~epoch:(Int64.of_int epoch)
      ~address:owner ~sender_pubkey_b64:public ~amount ~nonce:1 payload K.Validator_registry.empty |> Result.map ignore
    | _ -> Error "successor policy missing" in
  need "bond under the successor minimum differs" (bond (at - 1) = Ok () && bond at = Error "validator bond is below minimum");
  need "accepted bond under the new minimum left the selection" (chosen ~floor:(V.min_bond_at changed) () = [full.address; early.address]
    && chosen () = [full.address]);
  Printf.printf "event = terms_document opened = 15 change = %d min_bond = 10000000000 kept = early\n%!" at

let program_table_prices profile voters (parent : H.t) =
  let address = (List.hd voters.Octra_consensus.C_types.validators).address in
  let image = Base64.encode_exn "stored image" and limit = Octra_bootstrap.State_sync_manifest.manifest_limit in
  let head, (proof, rows) = Test_workspace.with_dir "program-table" (fun dir ->
    let store = run (S.open_store (Filename.concat dir "store")) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      run (S.set_meta store "last_epoch" (string_of_int parent.epoch_id));
      run (S.deploy_program store ~address ~code_hash:(digest image) ~version:"1" ~owner:address
        ~ctype:"program" ~check:"binary" ~bytecode_b64:image);
      let state_root = run (S.state_hash store) and commit = Option.get (run (S.get_commit_hash store)) in
      H.to_json {parent with state_root; ledger_state_root = None; epoch_index_root = None; irmin_commit = Some commit},
      get (run (K.Program_origin.produce store ~limit ~epoch:parent.epoch_id ~commit ~root:state_root)))) in
  let directory = Some (limit, proof) and domain = K.Opening_funds.domain (digest head) voters in
  let terms = Terms_case.raw () and packet = digest "test package" and height = parent.epoch_id + 3 in
  let circle, pvac, fhe, encode = Price_opening.terms "2" in
  let prices n = encode [circle; pvac n; fhe] in
  let table flags prices = table_wire ~domain ~programs:(rows, flags) ~calls:true ~bonded:true
    ~private_work:8123L ~terms ~prices head in
  let open_flags flags prices =
    let record, wire, _ = table flags prices in
    let pin = P.payment_record ~head_bytes:head record ~wire ~ready:P.ready ~profile ~payments:false in
    let rules = get (K.Opening_rules.read_catalogs ~circles:None ~directory ~chain_id:P.chain ~head ~profile
      ~table:(wire record) ~ready_config_hash:P.ready ~encrypt:false ~decrypt:false ~renew:false ~continuation_hash:pin) in
    get (G.bind_stopped rules ~head ~sha256:packet ~voters) in
  let change old flags prices =
    let record, wire, _ = table flags prices in
    let bytes = wire record in
    K.Opening_rules.change old ~directory ~chain_id:P.chain ~domain ~packet ~height ~prior:(Option.get (G.table_hash old))
      ~next:(Octra_net.Hash_domain.hash_hex "octra:continuation_rules" bytes) bytes in
  let flags = ["program_factory"; "archived_calls"; "program_bytes"; "program_xcalls"] in
  let old = prices "17" and next = prices "18" in
  let full = open_flags flags old in
  let changed = get (change full flags next) in
  let key = "child:" ^ Option.get (G.table_hash full) in
  List.iter (fun (epoch, price) ->
    let view = get (G.stored_table changed ~epoch) in
    need "price or set terms differ at table height"
      (Option.map snd (G.opening_prices view) = Some price && G.set_terms view = Some terms);
    need "Program factory key changed with prices" (G.factory_key view ~epoch = Ok (Some key));
    need "archived Program read changed with prices" (match G.archived_reader view ~epoch with
      | Ok (Some read) -> read ~address ~mode:"binary" image | _ -> false);
    need "Program byte or call mode changed with prices"
      (G.program_bytes view ~epoch = Ok G.Active && G.program_xcalls view ~epoch = Ok G.Active))
    [height - 1, old; height, next];
  let wrong = List.concat_map (fun name ->
    let without = List.filter ((<>) name) flags in
    ["drop", change full without old; "add", change (open_flags without old) flags old]
    |> List.filter_map (fun (side, result) -> match result with
      | Error "next table differs from the permitted changes" -> None
      | Error why -> Some (side ^ " " ^ name ^ ": " ^ why)
      | Ok _ -> Some (side ^ " " ^ name ^ ": accepted"))) flags in
  need ("unexpected Program table changes: " ^ String.concat "; " wrong) (wrong = []);
  Printf.printf "event = program_table_prices height = %d flags = %d\n%!" height (List.length flags)

let deploy_tables make domain at first next premarket =
  let cap = G.vm_floor in
  let add old height (target, bytes) =
    K.Opening_rules.change old ~directory:None ~chain_id:P.chain ~domain ~packet:(digest "test package")
      ~height ~prior:(Option.get (G.table_hash_at old ~epoch:(height - 1))) ~next:(Option.get (G.table_hash target)) bytes in
  let base, _ = make None None in
  let prior = get (add premarket at (make (Some cap) None)) in
  need "existing unpriced deployment changed" (G.deploy_capacity ~rules:prior ~chain_id:P.chain at = Ok (Some cap));
  let priced = get (add base at (make None (Some first))) in
  let y = at + 2 in
  let second = make (Some cap) (Some first) in
  let series = get (add priced y second) in
  let both = get (add base y second) in
  let newer = get (add series (y + 1) (make (Some cap) (Some next))) in
  List.iter (fun rules -> List.iter (fun epoch ->
    let expected = if epoch < y then None else Some cap in
    let read rules = G.deploy_capacity ~rules ~chain_id:P.chain epoch in
    need "Program deployment capacity differs at stored height"
      (read rules = Ok expected && read (get (G.stored_table rules ~epoch)) = Ok expected))
    [y + 1; at - 1; y; at; y - 1]) [series; both; newer];
  let refused old height target reason = need "unexpected Program capacity decision" (match add old height target with
    | Error why -> why = reason | Ok _ -> false) in
  let no_price = "new deployment capacity requires Program pricing" in
  refused base at (make (Some cap) None) no_price;
  refused series (y + 1) (make (Some cap) None) no_price;
  List.iter (fun capacity -> refused series (y + 1) (make capacity (Some first))
    "next table differs from the permitted changes") [None; Some (cap + 1)]

let range_prices profile voters head domain amounts at =
  let circle, pvac, fhe, encode = Price_opening.terms "2" in
  let checks = [circle; pvac "17"; fhe] in
  let make ?capacity floor =
    let row cost = `List [`String "program_work"; `List (List.map (fun n -> `String n) ["10"; "40"; "8"; "2"; "9"]);
      `String "1000000"; `String (Z.to_string cost); `String "41"] in
    let prices = encode (checks @ Option.to_list (Option.map row floor)) in
    let _, rules, (_, bytes) = graph ?capacity ~domain ~amounts ~prices ~private_work:8123L ~calls:true profile voters head in
    rules, bytes in
  let first = Z.of_int 300000 and next = Z.of_int 400000 in
  let _, premarket, _ = graph ~capacity:G.vm_floor ~domain ~amounts ~private_work:8123L ~calls:true profile voters head in
  deploy_tables (fun capacity -> make ?capacity) domain at first next premarket;
  let after, bytes = make (Some next) in
  let pin rules = Option.get (G.table_hash rules) in
  List.iter (fun old ->
    let before, _ = make old in
    let rules = get (K.Opening_rules.change before ~directory:None ~chain_id:P.chain ~domain
      ~packet:(digest "test package") ~height:at ~prior:(pin before) ~next:(pin after) bytes) in
    let book epoch = Octra_bootstrap.State_sync.method_book (Some rules) epoch in
    List.iter (fun (epoch, want) ->
      let got = Option.bind (get (book (Int64.of_int epoch))) (fun (_, prices) ->
        Option.map (fun work -> work.K.Fee_opening.call_floor) prices.K.Fee_opening.work) in
      need (Printf.sprintf "range Program price differs at %d" epoch) (Option.equal Z.equal got want))
      [at + 1, Some next; at - 1, old; at, Some next];
    need "range accepted an oversized height" (Result.is_error (book Int64.max_int))) [None; Some first]

let lane_capacity profile voters head domain amounts at =
  let circle, pvac, fhe, encode = Price_opening.terms "2" in
  let target, room, speed, floor, ceiling = Table_block.market in
  let standard = `List [`String "standard"; `List (List.map (fun n -> `String (string_of_int n)) [target; room; speed; floor; ceiling]);
    `List (List.map (fun op -> `List [`String op; `String (string_of_int (Table_block.floor_of op))]) Table_block.listed)] in
  let checks = [circle; pvac "17"; fhe] in
  let change capacity =
    let _, prior, _ = graph ~capacity ~domain ~amounts ~prices:(encode checks) ~private_work:8123L ~calls:true profile voters head in
    let record, linked, _ = table_wire ~domain ~amounts ~prices:(encode (standard :: checks)) ~private_work:8123L ~capacity
      ~calls:true head in
    let table = linked record in
    K.Opening_rules.change prior ~directory:None ~chain_id:P.chain ~domain ~packet:(digest "test package") ~height:at
      ~prior:(Option.get (G.table_hash prior)) ~next:(Octra_net.Hash_domain.hash_hex "octra:continuation_rules" table) table
    |> Result.map ignore in
  let over = change 5_000_001 in
  need ("table change over the deployment lane differs = " ^ Result.fold ~ok:(fun () -> "assigned") ~error:Fun.id over)
    (change 5_000_000 = Ok () && over = Error "program deployment capacity exceeds lane")

let snapshot_switch prior changed at =
  let module Cycle = Octra_bootstrap.Sync_cycle in
  let at = Int64.of_int at in
  let tick graph state epoch =
    let event = Octra_node_runtime.Sync_publish.cycle_event ~rules:(Some graph) ~chain_id:P.chain ~epoch in
    get (Cycle.step Cycle.default state event) in
  let last = Int64.pred at in
  let state = Cycle.init ~published:(Some last) in
  (match Octra_node_runtime.Sync_publish.cycle_event ~rules:(Some changed) ~chain_id:"different-network" ~epoch:at with
   | exception Invalid_argument reason when reason = "snapshot rule chain differs" -> ()
   | _ -> failwith "publisher accepted another chain's rules");
  need "publisher scheduled a premature table snapshot" (snd (tick changed state last) = []);
  need "unchanged table requested a snapshot" (snd (tick prior state at) = []);
  need "publisher ignored the exact switch height" (snd (tick changed state at) = [Cycle.Capture at]);
  let running, effects = tick changed state (Int64.succ at) in
  need "publisher missed the first snapshot under the new table" (effects = [Cycle.Capture at]);
  let saved, _ = get (Cycle.step Cycle.default running (Cycle.Completed {epoch = at; outcome = Cycle.Published at})) in
  need "publisher repeated the table snapshot" (snd (tick changed saved (Int64.succ at)) = [])

let program_stamp profile voters head domain amounts at =
  let module Vm = Octra_vm in
  let make marks =
    let _, table, _ = graph ~domain ~amounts ~bonded:true ~retain:true ~scalar:true ~marks profile voters head in table in
  let prior = make false and next = make true in
  let hash table = Option.get (G.table_hash table) in
  let rules = get (G.schedule_marks prior ~chain_id:P.chain ~domain ~packet:(digest "test package")
    ~height:at ~prior:(hash prior) ~next:(hash next)) in
  snapshot_switch prior rules at;
  let file = `Assoc ["path", `String "main.aml"; "source", `String "program Count { public fn count(): u128 { return 1 } }"] in
  let json = Some (`Assoc ["files", `List [file]; "program", `Bool true]) in
  let compile () = Vm.Program_rpc.compile_aml_files ~slots:true ~compiler:Vm.Program_package.Preview ~point_ops:true ~loops:true ~json in
  let offer = Some (`Assoc ["deploy_work", `Assoc ["ou", `String "1000"; "params", `List []]]) in
  List.iter (fun (epoch, expected) ->
    match run (Octra_node_runtime.Program_work.with_report ~rules ~chain_id:P.chain ~epoch ~json:offer compile) with
    | Error e -> failwith e.K.Rpc.message
    | Ok answer ->
      let work = Yojson.Safe.Util.member "deploy_work" answer in
      need "Program work reports another execution table"
        (Yojson.Safe.Util.member "epoch" work = `Int epoch && Yojson.Safe.Util.member "table_hash" work = `String (hash expected)))
    [at - 1, prior; at, next; at + 1, next]

let pending_bond profile voters head =
  let module E = Mirage_crypto_ec.Ed25519 in
  let module B = K.Validator_policy in
  let module Cash = K.Reward_payout in
  let domain = K.Opening_funds.domain (digest head) voters in
  let amounts = K.Opening_funds.record ~chain_id:P.chain ~head_hash:(digest head) ~domain in
  let _, rules, _ = graph ~domain ~amounts ~bonded:true profile voters head in
  let _, assigned, _ = graph ~domain ~amounts ~bonded:true ~marks:true profile voters head in
  let height = Int64.of_int (H.of_json head).epoch_id in
  need "paid marks changed a prior packet" (not (G.paid_marks (Some (rules, Int64.succ height))));
  need "paid marks assignment differs" (G.table_hash rules <> G.table_hash assigned
    && not (G.paid_marks (Some (assigned, height))) && G.paid_marks (Some (assigned, Int64.succ height)));
  let terms = get (K.Reward_profile.decode ~chain_id:P.chain profile) in
  let epoch = (H.of_json head).epoch_id + 1 in
  program_stamp profile voters head domain amounts (epoch + 5);
  price_document profile voters head domain amounts (epoch + 5);
  range_prices profile voters head domain amounts (epoch + 5);
  lane_capacity profile voters head domain amounts (epoch + 5);
  Terms_case.check ();
  terms_document profile voters head domain amounts (epoch + 5);
  let stamp = Z.to_float (K.Reward_time.opening_ms terms.context.clock Z.zero) /. 1000. +. 1. in
  let key = E.priv_of_octets (String.make 32 'V') |> Result.get_ok in
  let pubkey = E.pub_of_priv key |> E.pub_to_octets in
  let public = Base64.encode_exn pubkey in
  let address = K.Crypto.Address.address_from_pubkey public in
  let amount = B.min_bond in
  let message = V.bond_message ~chain_id:P.chain ~address ~amount ~nonce:1 ~pubkey in
  let payload = V.{consensus_pubkey_b64 = public; proof_b64 = Base64.encode_exn (E.sign ~key message)} in
  let registry = get (V.apply_bond B.parameters ~chain_id:P.chain ~epoch:(Int64.of_int epoch) ~address
    ~sender_pubkey_b64:public ~amount ~nonce:1 payload V.empty) in
  let money = get (K.Reward_cycle.observed terms.policy (digest amounts)) in
  Waiting_payment.election terms epoch (fun ~founders ~release ~retire ~bonds ~marks ~retain profile voters ->
    let domain = K.Opening_funds.domain (digest head) voters in
    let basis = if bonds then K.Opening_funds.Fees_and_bonds else Fees in
    let amounts = K.Opening_funds.burn_record basis ~chain_id:P.chain ~head_hash:(digest head) ~domain in
    let _, rules, _ = graph ~domain ~amounts ~bonded:true ~founders ~retire ~release ~marks ~retain profile voters head in rules);
  Waiting_payment.check ~rules ~profile:terms ~epoch ~stamp ~key ~payload ~amount money;
  let money, fees, held_fees = get (K.Reward_cycle.hold_fees money ~held:Z.zero ~excluded:false
    [Z.of_int 1001; Z.of_int 11]) in
  need "waiting fee split differs" (fees.burned = Z.of_int 204 && fees.proposer = Z.of_int 80
    && held_fees = Z.of_int 728 && money.remaining = Z.of_int 204 && money.period = None);
  let deposits = Z.of_int 17 in
  let protected = Z.add deposits held_fees in
  let example held cash expected = Test_workspace.with_dir "pending-bond" (fun dir ->
    let use f =
      let db = run (S.open_store (Filename.concat dir "store")) in
      Fun.protect ~finally:(fun () -> run (S.close db)) (fun () -> f db) in
    use (fun db ->
      List.iter (fun (k, v) -> run (S.set_meta db k v)) [
        K.Opening_funds.origin, digest amounts; K.Reward_ready.meta_key, K.Reward_ready.awaiting_bonds;
        K.Reward_profile.key, profile; K.Reward_epoch.epoch_key, string_of_int epoch; Cash.absent_key, "0";
        Cash.burn_key, "0"; K.Reward_fee_settle.pool_key, "0"; Cash.money_key, K.Reward_cycle.encode money;
        Cash.held_key, Z.to_string held_fees; Cash.surplus_key, Z.to_string deposits;
        "emission_remaining", Z.to_string money.remaining; V.meta_key, V.to_string registry; "last_epoch", string_of_int epoch];
      let ledger = K.Ledger.create db in
      get (K.Ledger.add_account ledger V.escrow_address held);
      get (K.Ledger.add_account ledger Cash.escrow cash);
      run (K.Ledger.flush_dirty_lwt ledger);
      run (S.tag_epoch db epoch));
    use (fun db ->
      let read = S.get_meta db and balance = S.get_balance db in
      let original = run (S.state_hash db) in
      let next = try
        let prepared = run (K.Reward_origin.prepare ~rules db ~write:(fun _ _ -> failwith "unexpected reward write")
          ~epoch:(epoch + 1) ~epoch_ts:stamp terms) in
        if K.Reward_profile.encode prepared = profile then Ok () else Error "pending bond changed the reward profile"
        with Failure why -> Error why in
      let current = {(H.of_json head) with epoch_id = epoch; state_root = original; ledger_state_root = None} in
      let authority = K.Reward_time.authority ~since:(Int64.of_int epoch) voters |> get in
      let pool = run (Octra_node_runtime.Reward_pool.read_state ~rules ~parent:(fun _ _ -> Lwt.return_ok authority)
        ~store:db ~head:(fun () -> Some current) ~chain_id:P.chain current) in
      let pool = Result.bind pool (function
        | Some (Octra_node_runtime.Reward_pool.Unopened (_, height, lookup))
          when height = Int64.of_int (epoch + 1) && lookup ~automatic:false ~address ~pubkey:public = Ok (Some (Int64.of_int epoch)) -> Ok ()
        | _ -> Error "pool did not retain the pending bond") in
      let boot = run (K.Reward_restart.check rules ~read ~balance ~epoch ~stamp) in
      List.iter (fun (name, result) -> need ("pending bond " ^ name ^ ": " ^ Result.fold ~ok:(fun () -> "accepted")
        ~error:Fun.id result) (result = expected)) ["execution", next; "pool", pool; "restart", boot];
      need "reading the pending bond changed the ledger" (run (S.state_hash db) = original))) in
  example amount protected (Ok ());
  example (Z.succ amount) protected (Ok ());
  example (Z.pred amount) protected (Error "waiting bond escrow is below registry");
  example (Z.succ amount) (Z.pred protected) (Error "reward escrow balance differs");
  example amount (Z.succ protected) (Error "reward escrow balance differs")

let wallet_domain profile head =
  let module T = K.Transaction in
  let module Sig = K.Tx_signature in
  let domain = "rehearsal.wallet" in
  let parent = H.of_json head in
  let wire h = P.table ~extra:["tx_network"; "private_payload"] ~wallet_entry:true h ^ Octra_net.Oce1.encode (fun b ->
    Octra_net.Oce1.put_string b "tx_domain"; Octra_net.Oce1.put_string b domain) in
  let record = P.payment_record ~head_bytes:head parent ~wire ~ready:P.ready ~profile ~payments:true in
  let pin = Octra_net.Hash_domain.hash_hex "octra:wallet_renewal" record in
  let rules = K.Opening_rules.read ~chain_id:P.chain ~head ~profile ~table:(wire parent) ~ready_config_hash:P.ready
    ~encrypt:true ~decrypt:true ~renew:true ~continuation_hash:pin |> get in
  let secret = Mirage_crypto_ec.Ed25519.priv_of_octets (String.make 32 'q') |> Result.get_ok in
  let priv = Base64.encode_exn (Mirage_crypto_ec.Ed25519.priv_to_octets secret) in
  let pub = Mirage_crypto_ec.Ed25519.(pub_to_octets (pub_of_priv secret)) |> Base64.encode_exn in
  let addr = K.Crypto.Address.address_from_pubkey pub in
  let epoch = parent.epoch_id + 1 in
  Test_workspace.with_dir "wallet-domain" (fun dir ->
    let db = run (S.open_store (Filename.concat dir "store")) in
    Fun.protect ~finally:(fun () -> run (S.close db)) (fun () ->
      let ledger = K.Ledger.create db in
      get (K.Ledger.add_account ledger addr (Z.of_int 10000));
      let cases name apply =
        let tx = T.{from = addr; to_ = addr; amount = Z.zero; nonce = 1; ou = Z.of_int 5000;
          timestamp = 1.; signature = ""; public_key = Some pub; message = Some name;
          encrypted_data = Some "{}"; op_type = KeySwitch} in
        let check_state () = run (S.state_hash db), K.Ledger.find ledger addr, run (S.get_pvac_hash db addr) in
        let before = check_state () in
        let verdict mode = run (apply ~rules ~epoch ~ledger ~expected:"" (Sig.sign mode tx priv)) in
        let signed = verdict (Sig.Scoped (P.chain, domain)) and other = verdict (Sig.Network P.chain) in
        let prior = run (apply ~rules ~epoch ~ledger ~expected:"" (T.sign_with_privkey tx priv)) in
        let refused reason = Error (name ^ "_refused", reason) in
        signed = refused (if name = "wallet_entry" then "wallet entry fields differ" else "wallet renewal fields differ")
        && other = refused "transaction network signature is invalid" && prior = other && check_state () = before in
      let entry = cases "wallet_entry" (fun ~rules ~epoch ~ledger ~expected tx ->
        K.Wallet_entry.apply ~rules ~epoch ~ledger ~expected ~least:(get (K.Fee_state.threshold None tx)) ~due:(get (K.Fee_state.due None tx)) tx) in
      get (K.Ledger.update_enc_balance ledger addr "stored");
      run (K.Ledger.set_pvac_pubkey ledger addr "registered");
      let renewal = cases "wallet_renewal" (fun ~rules ~epoch ~ledger ~expected tx ->
        K.Wallet_renewal.apply ~rules ~epoch ~ledger ~expected ~fee:tx.T.ou tx) in
      need (Printf.sprintf "wallet signature domain differs: entry = %b renewal = %b" entry renewal) (entry && renewal)))

let bond_step profile voters head =
  let module C = Octra_consensus.C_types in
  let module D = Octra_consensus.C_driver in
  let module Q = Octra_consensus.C_quorum_policy in
  let module U = K.Validator_set_update in
  let at = Int64.of_int ((H.of_json head).epoch_id + 3) in
  let policy release =
    let rules, _, _ = graph ~domain:(K.Opening_funds.domain (digest head) voters)
      ~bonded:true ~founders:true ~release profile voters head in
    Option.get (G.table_quorum rules) in
  let old = policy (Public_at at) and stepped = policy (Stepped_at at) in
  let chain_id = P.chain in
  let prior_epoch = Int64.pred at in
  need "bond step identity differs" (Q.id_at stepped ~chain_id ~epoch_id:prior_epoch = Q.id_at old ~chain_id ~epoch_id:prior_epoch
    && Q.id_at stepped ~chain_id ~epoch_id:at <> Q.id_at old ~chain_id ~epoch_id:at
    && not (Q.rewind stepped ~from_epoch:at ~to_epoch:prior_epoch));
  let row i weight =
    let pubkey = Digestif.SHA256.(to_raw_string (digest_string (string_of_int i))) in
    C.{address = K.Crypto.Address.address_from_pubkey (Base64.encode_exn pubkey); pubkey}, weight in
  let seven = List.init 7 (fun i -> row i (Z.of_int 2)) in
  let set entries = get (C.make_weighted_validator_set entries) in
  let total = List.fold_left (fun sum (_, weight) -> Z.add sum weight) Z.zero in
  let fraction rows names = total (List.filter (fun (member, _) -> List.mem member names) rows) in
  let groups = List.fold_left (fun subsets key -> subsets @ List.map (List.cons key) subsets) [[]] in
  let verify ~policy ~epoch ~limited before after =
    let keys = List.sort_uniq compare (List.map fst (before @ after)) in
    let allowed = not limited || List.for_all (fun names ->
      Z.(lt (of_int 3 * (fraction after names * total before - fraction before names * total after)) (total before * total after)))
      (groups keys) in
    let current = set before and target = set after in
    let rows = List.map (fun ((v : C.validator_info), weight) ->
      K.Validator_entry.{address = v.address; pubkey = v.pubkey; weight}) after in
    let update = get (U.make_weighted ~source_epoch:(Int64.pred epoch) ~activate_epoch:epoch rows) in
    let cfg = D.{activate_epoch = epoch; validator_set = target; fingerprint = update.fingerprint; eviction = None} in
    let expected = if allowed then target else current in
    need "driver bond step differs from group shares" (C.same_voting_set expected
      (D.scheduled_voting_set ~policy ~current ~chain_id ~epoch_id:epoch cfg));
    let choice = get (K.Epoch_exec.validator_promotion ~policy ~chain_id ~epoch_id:epoch ~active:(Some current) update) in
    need "applied bond step differs from group shares" (match choice with
      | C.Pending_set chosen -> allowed && C.same_voting_set expected chosen
      | C.Active_set chosen -> not allowed && C.same_voting_set current chosen);
    allowed in
  let now = verify ~policy:stepped ~epoch:at ~limited:true in
  let edge extra = seven @ [row 7 (Z.of_int 3); row 8 (Z.of_int extra)] in
  need "scheduled bond step changed history" (verify ~policy:old ~epoch:at ~limited:false seven (edge 4)
    && verify ~policy:stepped ~epoch:prior_epoch ~limited:false seven (edge 4));
  need "bond step edge did not hold" (now seven (edge 3) && not (now seven (edge 4))
    && not (now seven (edge 5)) && now seven (seven @ [row 7 Z.one]) && now seven (List.tl seven));
  let scaled = List.rev_map (fun (v, w) -> v, Z.shift_left w 150) seven in
  need "bond step treated scale as transfer" (now seven scaled && now scaled seven);
  let rekey n = List.mapi (fun i ((v : C.validator_info), w) ->
    (if i < n then {v with pubkey = (fst (row (10 + i) w)).pubkey} else v), w) seven in
  need "bond step keyed only by address" (now seven (rekey 2) && not (now seven (rekey 3)));
  need "bond step accepted no parent" (Result.is_error (C.pending_set_for_epoch ~policy:stepped
    ~chain_id ~epoch_id:at ~active:None (set seven)));
  let table release = let rules, _, _ = graph ~domain:(K.Opening_funds.domain (digest head) voters)
    ~bonded:true ~founders:true ~release profile voters head in rules in
  let paced = table (Paced_at at) in
  let plan epoch rows = rows |> List.map (fun (v, weight) ->
    K.Validator_entry.{address = v.C.address; pubkey = v.pubkey; weight})
    |> U.make_weighted ~source_epoch:(Int64.pred epoch) ~activate_epoch:epoch |> get in
  let schedule rules first before update = K.Bond_pace.schedule ~rules:(Some rules) ~first
    ~current:(fun () -> Ok (set before)) update |> get in
  let target before = before @ List.init 3 (fun i -> row (7 + i) (Z.of_int 24)) in
  let full = target seven in
  let offered = plan at full in
  let safe = plan at (seven @ [row 7 Z.one]) in
  need "funded plan changed without pacing" (schedule (table (Stepped_at at)) false seven offered = Some offered
    && schedule paced true seven offered = Some offered && schedule paced false seven safe = Some safe
    && schedule paced false seven (plan prior_epoch full) = Some (plan prior_epoch full));
  let check before goal =
    let distance rows = List.fold_left (fun d v ->
      let weight xs = Option.value ~default:Z.zero (List.assoc_opt v xs) in
      Z.(d + abs (weight goal - weight rows))) Z.zero
      (List.sort_uniq compare (List.map fst (rows @ goal))) in
    let rec walk epoch before =
      let remaining = distance before in
      if Z.equal remaining Z.zero then epoch else
      let update = plan epoch goal in
      let next = match schedule paced false before update with
        | None -> failwith "funded voting weight stopped before the target"
        | Some next -> get (U.of_string (U.to_string next)) in
      need "funded plan depends on input order" (schedule paced false (List.rev before)
        (plan epoch (List.rev goal)) = Some next);
      let rows = C.weights_of_set (get (U.validator_set next)) in
      need "funded voting weight did not advance" (Z.lt (distance rows) remaining);
      need "scheduled weight exceeds its own bond" (List.for_all (fun (v, w) ->
        List.exists (fun (holder, bond) -> holder = v && Z.sign w > 0 && Z.leq w bond) goal) rows);
      need "funded snapshot exceeds signer share" (verify ~policy:(Option.get (G.table_quorum paced))
        ~epoch ~limited:true before rows);
      walk (Int64.succ epoch) rows in
    need "large bond did not use intermediate weights" (walk at before > Int64.succ at) in
  check seven full;
  check seven (target (List.tl seven));
  let large = List.map (fun (v, w) -> v, Z.shift_left w 160) in
  check (large seven) (large full);
  need "unbacked identities entered a gradual replacement"
    (schedule paced false seven (plan at (List.init 7 (fun i -> row (20 + i) Z.one))) = None)

let source profile voters (old : H.t) =
  let add tree path value = run (Tree.add tree path value) in
  let base = add (Tree.empty ()) ["meta"; "last_epoch"] (string_of_int old.epoch_id) in
  let base = add base ["accounts"; "reader"; "data"] "untouched" in
  let make tree =
    let head = H.to_json {old with state_root = root tree; ledger_state_root = None; epoch_index_root = None} in
    let prior, stopped, (amounts, _) = graph profile voters head in
    let fund ?(input = tree) ?(bytes = head) rules registry =
      run (K.Reward_origin.funding_inputs rules input ~head:bytes ~registry ~amounts) in
    head, prior, stopped, fund in
  let head, prior, stopped, fund = make base in
  circle_inspection profile head;
  program_table_prices profile voters old;
  bond_step profile voters head;
  received_position stopped (H.of_json head);
  pending_bond profile voters head;
  wallet_domain profile head;
  restart profile voters head;
  let scope head = K.Opening_funds.domain (digest head) voters in
  ignore (run (check_room base ~head ~voters ~domain:(scope head)));
  List.iter (fun path ->
    let tree = add base path (string_of_int old.epoch_id) in
    let head, _, _, _ = make tree in
    let _, result = run (room tree ~head ~voters ~domain:(scope head)) in
    need "opening accepted another stored height" (result = Error "opening metadata differs: current_epoch"))
    [["meta"; "current_epoch"]; ["meta"; "current_epoch"; "child"]];
  List.iter (fun (key, path) ->
    let tree = add base ("meta" :: path) "0" in
    let head, _, _, _ = make tree in
    let _, result = run (room tree ~head ~voters ~domain:(scope head)) in
    need "opening inherited unreviewed monetary data"
      (result = Error ("opening monetary entry already exists: " ^ key)))
    ["total_supply", ["total_supply"]; "supply_retired", ["supply_retired"];
      "emission_remaining", ["emission_remaining"; "row"]; "issuance_origin", ["issuance_origin"]];
  let funded = fund stopped None |> get in
  let expected = List.fold_left (fun tree (key, value) -> add tree ["meta"; key] value) base
    [V.meta_key, empty; "current_epoch", string_of_int (old.epoch_id + 1);
      "total_supply", "9000000"; "emission_remaining", Z.to_string (Z.sub K.Denomination.max_supply (Z.of_int 9000000))] in
  need "unbonded registry altered accounts" (root expected = root funded
    && run (Tree.kind base ["meta"; V.meta_key]) = None);
  let refuse result reason = match result with
    | Error why when why = reason -> ()
    | Error why -> failwith ("opening registry refusal differs: " ^ why)
    | Ok _ -> failwith ("opening registry accepted: " ^ reason) in
  let missing = "opening metadata missing: " ^ V.meta_key in
  refuse (fund prior None) missing;
  List.iter (fun raw -> refuse (fund stopped (Some raw)) "opening cannot import a registry without bond escrow")
    [empty; "unverified registry"];
  refuse (fund ~input:(add base ["meta"; "other"] "1") stopped None) "opening registry parent differs";
  let account = ["accounts"; V.escrow_address] in
  let check tree offer expected =
    let _, _, stopped, fund = make tree in
    match expected with
    | Error reason -> refuse (fund stopped offer) reason
    | Ok bytes -> let output = fund stopped offer |> get in
      need "opening did not retain registry" (run (Tree.find output ["meta"; V.meta_key]) = Some bytes) in
  check (add base account "wrong shape") None (Error "opening bond escrow is unreadable");
  check (add base ["accounts"] "wrong shape") None (Error "opening accounts are unreadable");
  check (add base (account @ ["other"]) "occupied") None (Error "opening bond escrow is unreadable");
  let backed = add base (account @ ["data"]) "{\"balance\":\"700000\"}" in
  check backed None (Error missing);
  check backed (Some empty) (Ok empty);
  let present = add base ["meta"; V.meta_key] empty in
  check present None (Ok empty);
  check present (Some empty) (Error ("opening metadata differs: " ^ V.meta_key));
  check (add base ["meta"; V.meta_key; "row"] "occupied") None (Error ("opening metadata differs: " ^ V.meta_key))

let public_rows () =
  let row c = "oct" ^ String.make 44 c ^ "\t" ^ digest "public bytes" ^ "\n" in
  let a = row '1' and b = row '2' in
  let parse pin rows = K.Opening_keys.read (`List [`String pin; `String rows]) in
  need "sorted public key list refused" (Result.is_ok (parse (digest (a ^ b)) (a ^ b)));
  need "public key list digest was ignored" (Result.is_error (parse (digest b) a));
  List.iter (fun rows -> need "invalid public key list accepted" (Result.is_error (parse (digest rows) rows)))
    [""; a ^ a; b ^ a; String.trim a; row '0']

let state_names () =
  let module N = K.Opening_labels in
  let module Move = K.Opening_state_names in
  let module C = K.Circles in
  let addr = "oct" ^ String.make 44 '1' in
  let path = ["circles"; addr] in
  let old = K.Circle_hfhe_policy.key "former_mode" and next = K.Circle_hfhe_policy.verify_keyed_mode_key in
  let labels = N.{program = digest "former_check"; delivery = digest "former_queue";
    policy = C.stable_key_hash old; output = digest "former_output"; root = String.make 128 '0'} in
  let build name delivery mark policy =
    let add tree path raw = run (Tree.add tree path raw) in
    let tree = Tree.empty () in
    let tree = add tree ["contracts"; addr; "meta"] (Yojson.Safe.to_string (`Assoc
      ["address", `String addr; "balance", `String "42"; name, `String "source"])) in
    let tree = add tree ["stealth"; "4"] (Yojson.Safe.to_string (`Assoc
      ["amount_hash", `String mark; "claim_tx_hash", `String "kept"])) in
    let tree = add tree (path @ [delivery; "outbox"; "kept"; "status"]) "ready" in
    let row = C.make_stable_entry policy (C.Inline "any_registered") in
    let tree = add tree (path @ ["stable"; "by_hash"; row.key_hash]) (Yojson.Safe.to_string (C.yojson_of_stable_entry row)) in
    let tree = add tree (path @ ["stable"; "untouched"]) "preserved" in
    add tree (path @ ["stable_root"]) (Move.root (run (Tree.get_tree tree (path @ ["stable"])))) in
  let prior = build "former_check" "former_queue" "former_output" old in
  let expected = build "check" "outbound" "keyed_output" next in
  let before = Move.root prior in
  let result = run (Move.project labels prior) in
  need "opening state names differ from independent tree" (Move.root result = Move.root expected && Move.root prior = before);
  let wrong tree = try ignore (run (Move.project labels tree)); false with Invalid_argument _ -> true in
  let extra = "oct" ^ String.make 44 '2' in
  let at tree path = run (Tree.add tree ("contracts" :: extra :: path) "[]") in
  let annotated = at prior ["abi"] in
  need "opening changed separate ABI" (Move.root (run (Move.project labels annotated)) = Move.root (at expected ["abi"]));
  need "opening accepted ABI directory" (wrong (at prior ["abi"; "child"]));
  List.iter (fun key ->
    need "opening accepted extra field without metadata" (wrong (at annotated [key])))
    ["bytecode"; "storage"; "source"; "certificate"; "verification"; "other"];
  need "opening state accepted existing destination" (wrong expected);
  need "opening state accepted wrong stable root" (wrong (run (Tree.add prior (path @ ["stable_root"]) "wrong")));
  need "opening state changed without assignment" (Move.root (run (Move.prepare None prior)) = before);
  let raw = N.encode {labels with root = Move.root result} in
  need "opening name encoding changed" (N.encode (get (N.decode raw)) = raw && Result.is_error (N.decode (raw ^ "!")))

let () =
  match Array.to_list Sys.argv with
  | [_; package] ->
    state_names ();
    public_rows ();
    let json = Yojson.Safe.from_string (read package) in
    let field key = Yojson.Safe.Util.(member key json |> to_string) in
    let profile = field "profile" in
    let voters = (get (K.Reward_profile.decode ~chain_id:P.chain profile)).context.validators in
    refusal_names profile voters (field "head");
    source profile voters (H.of_json (field "head")); print_endline "status = pass case = opening_registry"
  | [_; ("--funding-room" | "--bond-funding-room" as mode); path; pin; roster; roster_pin; file] ->
    let head = read path and members = read roster in
    need "funding witness pins differ" (digest head = pin && digest members = roster_pin);
    let json = Yojson.Safe.from_string members in
    let field name = Yojson.Safe.Util.(member name json |> to_string) in
    need "funding roster HEAD differs" (field "head_sha256" = pin);
    let voters = Octra_consensus.C_codec.decode_validator_set (Base64.decode_exn (field "validators")) in
    let domain = K.Opening_funds.domain pin voters in
    need "funding roster digest differs" (domain = "rehearsal." ^ pin ^ "." ^ field "opening_set_hash");
    let raw = read file in
    let module Proof = Tree.Proof in
    let proof = Irmin.Type.unstage (Irmin.Type.of_bin_string Proof.t) raw |> Result.get_ok in
    need "funding proof differs" (Proof.before proof = Proof.after proof
      && Irmin.Type.unstage (Irmin.Type.to_bin_string Proof.t) proof = raw);
    let visit tree =
      let open Lwt.Syntax in
      need "funding proof parent differs" (root tree = get (H.checked_ledger_root (H.of_json head)));
      let basis = if mode = "--bond-funding-room" then K.Opening_funds.Fees_and_bonds else Fees in
      let* amounts, funded = check_room ~basis tree ~head ~voters ~domain in
      let* accounts = Tree.get_tree tree ["accounts"] in
      let+ index = Tree.get_tree tree ["index"] in
      tree, `Assoc ["amounts", `String amounts; "amounts_sha256", `String (digest amounts);
        "parent", `String (root tree); "funded", `String funded; "proof_sha256", `String (digest raw);
        "accounts", `String (root accounts); "index", `String (root index)] in
    let _, receipt = match run (Tree.verify_proof proof visit) with
      | Ok value -> value
      | Error (`Proof_mismatch why) -> failwith why in
    print_endline (Yojson.Safe.to_string receipt)
  | _ -> failwith "expected opening package or HEAD and proof"