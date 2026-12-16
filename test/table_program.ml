(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module S = K.Store_irmin
module H = K.Head_record
module T = K.Transaction
module C = Octra_consensus.C_types
module V = Octra_vm
module N = Octra_node_runtime
module P = Price_payment
module A = Opening_payment
module D = K.Store_chaindata
module J = Yojson.Safe
module W = Octra_net.Oce1
module R = N.Node_rest_facade
module Q = K.Tx_staging
module X = K.Epoch_exec
module Package = V.Program_package

let run = Lwt_main.run
let ok = A.ok
let need = A.require
let z = Z.of_int

let capacity = 1_500_000

let reason = "execution reverted [order closed]"

let format = "invalid contract call format"

let input = "invalid program call format"

let used = "nonce too low (already used)"

let faults = [17]

let orders = "program Orders { state { n: int } constructor() { self.n = 7 } public fn place(opened: bool) { self.n += 1 require(opened, \"order closed\") } }"

let meter = "program Meter { state { n: int } constructor() { self.n = 17 } }"

let shut = "program Shut { state { n: int } constructor() { self.n = 1 require(false, \"shut\") } }"

let heavy = meter ^ String.make 16_384 ' '

let image = "program Image { state { n: int } constructor() { self.n = 1 } public fn ping(): int { return self.n } " ^
  "public fn pad(): string { return \"" ^ String.make 60_000 'x' ^ "\" } }"

let factory = "program Factory { state { made: bool } constructor() { self.made = false } " ^
  "public fn create(code: string, n: int): address { self.made = true return deploy(code, n) } }"

let child pad = "program Child { state { number: int } constructor(n: int) { require(n > 0, \"positive\") self.number = n } }" ^
  String.make pad ' '

let three_rows = ["89a3315881a94d3fe6a78797a2aa77866d322c9577ed3401ef2eb8af253861f9";
  "3b1cdc09c6e8bcfdb2d599f244e542aee35f30d8b8a681e91f3d8dfb07ef1436"]

let least size = 200_000 + 1_000 * ((size + 1_023) / 1_024)

let burn fee = (fee + 4) / 5

let author fee = (fee - burn fee) / 10

let window name terms floors =
  `List [`String name; `List (List.map (fun value -> `String value) terms);
    `List (List.map (fun (op, floor) -> `List [`String op; `String floor]) floors)]

let launch_pvac = window "pvac" ["3"; "7"; "8"; "3000"; "6000"]
  ["claim", "3000"; "decrypt", "3000"; "encrypt", "3000"; "private", "5000"; "stealth", "5000"]

let launch_fhe = window "fhe" ["1"; "3"; "8"; "3000"; "6000"]
  ["circle_balance_cell_put", "5000"; "circle_register_cell_put", "5000"; "key_switch", "3000"; "recrypt", "5000"]

let prices ?(owners = false) full =
  let circle, pvac, fhe, raw = Price_opening.terms "1" in
  let target, room, speed, floor, ceiling = Table_block.market in
  let text values = `List (List.map (fun value -> `String (string_of_int value)) values) in
  let row = `List [`String "standard"; text [target; room; speed; floor; ceiling];
    `List (List.map (fun op -> `List [`String op; `String (string_of_int (Table_block.floor_of op))]) Table_block.listed)] in
  let metadata = window "circle_metadata" ["4"; "16"; "8"; "1000"; "100000"] ["circle_slot_policy_put", "1000"] in
  raw (if full then [row; circle] @ (if owners then [metadata] else []) @ [launch_pvac; launch_fhe] else [circle; pvac "17"; fhe])

let wire ?(rules = []) ?(cap = capacity) ?stamp ?(tags = []) ?domain ?(circle = false) ?(owners = false) ~full ~deploy directory head =
  Opening_pair.table ~extra:(["program_result"; "program_source"; "tx_envelope"; "vm_bytes"; "proof_exec"; "scalar_work";
    "private_payload"; "circle"; "wasm_compute"] @ rules) head
  ^ W.encode (fun buf ->
    Option.iter (fun value -> W.put_string buf "program_slots"; W.put_string buf value) stamp;
    if circle then W.put_string buf "circle_calls";
    if owners then begin W.put_string buf "circle_writes"; W.put_list W.put_string buf ["circle_slot_policy_put"] end;
    if deploy then begin W.put_string buf "deploy_capacity"; W.put_u64 buf (Int64.of_int cap) end;
    if circle then W.put_string buf "shared_calls";
    List.iter (W.put_string buf) (["program_calls"; "stored_programs"; directory] @ tags @ ["private_work"]);
    W.put_u64 buf 8123L;
    W.put_string buf "verification_prices";
    W.put_string buf (prices ~owners full);
    Option.iter (fun value -> W.put_string buf "tx_domain"; W.put_string buf value) domain)

let packet ?(full = true) ?rules ?cap ?stamp ?tags ?domain ?circle ?owners ~deploy store (first : H.t) profile =
  let limit = Octra_bootstrap.State_sync_manifest.manifest_limit in
  let proof, rows = run (K.Program_origin.produce store ~limit ~epoch:first.epoch_id
    ~commit:(Option.get first.irmin_commit) ~root:(H.ledger_state_root first)) |> ok in
  let wire = wire ?rules ?cap ?stamp ?tags ?domain ?circle ?owners ~full ~deploy (K.Rule_graph.program_directory rows) and ready = Opening_pair.ready in
  J.to_string (`Assoc ["head", `String (H.to_json first); "directory", `String proof; "profile", `String profile;
    "table", `String (Base64.encode_exn (wire first));
    "record", `String (Opening_pair.payment_record first ~wire ~ready ~profile ~payments:true)])

let source body = Package.compile_sources_at ~compiler:Package.Preview ~point_ops:true ~metered:false ~loops:false
  ~main:"main.aml" ~sources:[Package.{path = "main.aml"; body}] |> Result.map_error Package.error_message |> ok

let record ?(body = orders) ?(parent = false) store (owner : Cipher_payment.wallet) =
  let package = source body in
  let admitted = Package.admit_base64 ~compiler:Package.Preview ~point_ops:true (Base64.encode_exn package.package)
    |> Result.map_error Package.error_message |> ok in
  let journal = V.Program_journal.create () in
  let rec nonce at = if parent && not (N.Program_spawn.non_key (V.Program.addr_from_code package.envelope owner.address at))
    then nonce (at + 1) else at in
  let target, made = V.Program.deploy ~journal ~admitted:admitted.program store owner.address "CUSTOM" [||] package.envelope
    (nonce 1000) in
  need "recorded Program refused" made.success;
  Fee_store_case.batch store (fun () -> V.Program_store.stage store journal; run (S.commit_epoch_batch store "recorded Program"));
  target

let compiled graph height body =
  let policy = N.Set_rule.policy graph height |> ok in
  let active = K.Rule_graph.Active in
  Package.compile_source_fields ~slots:policy.slots ~view:false ~metered:policy.registered ~loops:(policy.proof_exec = active)
    ~compiler:(Package.compiler_mode ~preview:policy.fhe_work policy.program_mode) ~point_ops:(policy.standard_mode = active)
    ~main:"main.aml" ~sources:[Package.{path = "main.aml"; body}]
  |> Result.map_error Package.error_message |> ok

let sign (owner : Cipher_payment.wallet) (tx : T.t) fee =
  K.Tx_signature.sign (Network A.chain) {tx with T.ou = z fee; signature = ""} owner.signing

let body (owner : Cipher_payment.wallet) op_type ~target nonce fee message data =
  sign owner T.{from = owner.address; to_ = target; public_key = Some owner.public; amount = Z.zero; nonce; ou = Z.zero;
    timestamp = 0.25; signature = ""; op_type; message; encrypted_data = Some data} fee

let size (tx : T.t) = String.length (Option.get tx.encrypted_data)

let deployment owner ~target nonce package =
  let tx = body owner T.ProgramDeploy ~target nonce 0 (Some "[]") (Base64.encode_exn package) in
  sign owner tx (least (size tx))

let staged state ledger book tx = Result.map ignore (run (R.stage_tx ~fees:book ~bft_mode:true state ledger tx))

let inject action =
  Unix.putenv "OCTRA_CHAOS_FAIL_AT" "vm_commit_after_program";
  Fun.protect ~finally:(fun () -> Unix.putenv "OCTRA_CHAOS_FAIL_AT" "") action

let fault height action = if List.mem height faults then inject action else action ()

let holds text part =
  let size = String.length part in
  List.exists (fun at -> String.sub text at size = part) (List.init (max 0 (String.length text - size + 1)) Fun.id)

let outcome txs (rejected : X.tx_reject list) =
  K.Tx_outcome.build ~charged:(List.filter_map (fun (row : X.tx_reject) -> if row.charged then Some row.tx else None) rejected)
    ~inputs:txs (List.map (fun (row : X.tx_reject) -> row.tx, row.error_type, row.reason) rejected) |> ok

let rows txs rejected =
  List.map (fun row -> Digestif.SHA256.(digest_string (K.Tx_outcome.encode_rejection row) |> to_hex)) (outcome txs rejected)

let gates graph store (head : H.t) (owner : Cipher_payment.wallet) txs =
  let book = K.Fee_opening.read graph |> ok |> Option.get in
  let block = run (K.Fee_state.block store book ~parent:head) |> ok in
  let state = Table_block.runtime graph head and ledger = K.Ledger.create store and short = "verification fee is insufficient" in
  let epoch = Int64.of_int (head.epoch_id + 1) in
  List.iter (fun ((tx : T.t), minimum) ->
    let under = sign owner tx (minimum - 1) and at = sign owner tx minimum and above = sign owner tx (minimum + 1) in
    let name = T.op_type_to_string tx.op_type in
    need ("signed minimum differs: " ^ name) (K.Fee_opening.signed book tx.op_type
      && K.Fee_state.required block under = Ok (z minimum)
      && K.Fee_state.due (Some block) tx = Ok {K.Fee_policy.required = z minimum; charge = tx.ou}
      && K.Fee_state.due (Some block) under = Error short && not (K.Fee_state.listed (Some block) tx.op_type));
    need ("submit took a signature under the minimum: " ^ name)
      (state.check_ingress [under] = Error short && Result.is_ok (state.check_ingress [at]));
    need ("block check took a signature under the minimum: " ^ name)
      (K.Fee_state.check_offers block ~rules:graph [T.Exact under] = Error short
      && K.Fee_state.check_offers block ~rules:graph [T.Exact at] = Ok ());
    let pin tx = match run (K.Fee_state.pin store (Some book) ~head:(fun () -> Some head) ~at:(Some (graph, epoch)) tx) with
      | Ok (Some pin) when pin.K.Fee_state.full && Z.equal pin.required (z minimum) && pin.head = head -> "pinned"
      | Ok (Some _) -> "pin differs" | Ok None -> "unpriced" | Error why -> why in
    need ("pool pin differs: " ^ name) (pin under = short && pin at = "pinned" && pin above = "pinned");
    Opening_ingress.roles ~fees:book state ledger at;
    Fun.protect ~finally:Q.clear (fun () ->
      Q.clear ();
      need ("pool took a signature under the minimum: " ^ name) (staged state ledger book under = Error short && Q.staging_size () = 0);
      let taken = staged state ledger book at in
      need ("pool refused the minimum: " ^ name ^ " " ^ Result.fold ~ok:(fun () -> "staged") ~error:Fun.id taken)
        (taken = Ok () && Option.fold ~none:false ~some:(fun turn -> turn > 0) (Q.turn_of (T.hash at))))) txs;
  let call, _ = List.hd txs in
  let accept (tx : T.t) = Lwt.return_ok (T.hash tx) in
  let reply = Fee_quote.reply state ledger book accept call in
  need ("accepted Program call reply differs: " ^ J.to_string reply)
    (reply = Fee_quote.accepted call ["ou_cost", `String (Z.to_string call.ou); "parent_epoch", `Int head.epoch_id])

let inputs graph store (head : H.t) unread kept broken =
  let book = K.Fee_opening.read graph |> ok |> Option.get in
  let state = Table_block.runtime graph head and ledger = K.Ledger.create store in
  Fun.protect ~finally:Q.clear (fun () ->
    Q.clear ();
    List.iter (fun (tx : T.t) ->
      let taken = staged state ledger book tx in
      need ("unreadable call reached the pool result = " ^ Result.fold ~ok:(fun () -> "staged") ~error:Fun.id taken)
        (state.check_ingress [tx] = Error input && taken = Error input && Q.staging_size () = 0)) unread;
    need "call with object arguments refused before the block"
      (Result.is_ok (state.check_ingress [kept]) && staged state ledger book kept = Ok ()));
  need "unreadable package reached the pool" (run (N.Tx_view.payload_check ~limits:N.Tx_view.payload_limits broken)
    = Error ("malformed_transaction", "malformed or oversized encrypted_data"))

let levels graph bare three store (head : H.t) (deploy : T.t) =
  let read = Fee_quote.reader graph store head in
  let answer lane value = let n = string_of_int value in Fee_quote.answer head lane [n; n; n; n; "signed"; n; "0"] in
  let terms value = match answer "program" value with
    | `Assoc fields -> `Assoc (fields @ ["work_per_raw", `String "1000"; "work_cap", `String "10000000"])
    | json -> json in
  let capped = match answer "program_deploy" (least (size deploy)) with
    | `Assoc fields -> `Assoc (fields @ ["work_cap", `String (string_of_int capacity)])
    | json -> json in
  let call = Fee_quote.quote read "program_exec" and stored = Fee_quote.quote read "call" in
  let sized = Fee_quote.quote ~size:(size deploy) read "program_deploy" and blank = Fee_quote.quote read "program_deploy" in
  need ("Program call levels differ: " ^ J.to_string call) (call = terms 1000 && stored = terms 1000);
  need ("Program deployment levels differ: " ^ J.to_string sized) (sized = capped);
  let prior params = N.Rest_read_rpc.recommended_fee_from_env ~params in
  let plain rules = Fee_quote.quote ~size:(size deploy) (Fee_quote.reader ~prior rules store head) "program_deploy" in
  let open_book = plain bare and line = plain three in
  need ("deployment quote without a capacity differs bare = " ^ J.to_string open_book ^ " three = " ^ J.to_string line)
    (open_book = answer "program_deploy" (least (size deploy)) && Fee_quote.field "work_cap" line = `Null
      && Fee_quote.number "base_fee" line = least (size deploy));
  need ("Program deployment quoted without a size: " ^ J.to_string blank)
    (Fee_quote.failure (-32602) (`String "expected payload wire size") blank);
  let raw = K.Compute_bill.encode_request ~fuel:1000 ["settle"] in
  let settle fields = Fee_quote.call read (`List [`String "compute_settle"; `Assoc fields]) in
  let paid = settle ["message", `String raw] and twice = settle ["message", `String raw; "message", `String raw] in
  need ("Program settlement levels differ: " ^ J.to_string paid) (paid = answer "program" (4_194_304 + 10_000 + 1_000 + 2 * String.length raw)
    && Fee_quote.failure (-32602) (`String "expected a single settlement message") twice);
  let asset = Fee_quote.quote read "circle_asset_put" and listed = Fee_quote.quote ~size:5461 read "circle_asset_put" in
  need ("asset quote without a size differs: " ^ J.to_string asset) (Fee_quote.failure (-32602) (`String "expected payload wire size") asset
    && Fee_quote.failure (-32602) (`String "operation has no price") listed)

let lane_reserve rules (head : H.t) lane tx =
  let module L = K.Resource_lanes in
  let module Gate = K.Preverify_commit in
  let terms = K.Fee_opening.gate_terms ~rules ~chain_id:A.chain (Int64.of_int (head.epoch_id + 1)) |> ok in
  Result.map (fun used -> (List.assoc lane used).L.ou)
    (Gate.check_work (Gate.with_terms terms (Gate.create [])) (List.map (fun lane -> lane, L.zero) L.all) tx)

let routes graph bare three (head : H.t) (deploy : T.t) =
  let epoch = Int64.of_int (head.epoch_id + 1) in
  let held rules = lane_reserve rules head K.Resource_lanes.Program_deploy deploy in
  need "deployment reserve differs" (held graph = Ok (z capacity));
  need "deployment reserve without capacity differs" (held bare = Ok (z 1_000_000) && held three = Ok (z 1_000_000));
  let open_to rules = Result.is_ok (N.Tx_view.bft_op_check ~at:(rules, epoch) ~bft_mode:true deploy),
    N.Consensus_proposal.first_disabled_bft_tx ~rules ~chain_id:A.chain ~epoch [deploy] = None in
  need "deployment without capacity differs" (open_to graph = (true, true) && open_to bare = (false, false));
  let limit ?rate fee = N.Program_work.deployment_limit ~capacity ?rate true {deploy with ou = z fee} in
  need "deployment work limit differs" (limit (least (size deploy)) = 1_000_000 && limit (2 * capacity) = capacity);
  let rate rules = let _, _, rate, _ = K.Fee_opening.gate_terms ~rules ~chain_id:A.chain epoch |> ok in rate in
  need "deployment rate differs" (rate graph = K.Resource_lanes.Signed {capacity = Some capacity}
    && rate bare = K.Resource_lanes.Signed {capacity = None} && rate three = K.Resource_lanes.Declared);
  need "signed deployment limit differs" (limit ~rate:(rate graph) (least (size deploy)) = capacity);
  need "deployment limit under the minimum differs" (limit ~rate:(rate graph) (least (size deploy) - 1) = 1_000_000);
  need "deployment limit without a signed capacity differs" (limit ~rate:(rate bare) (least (size deploy)) = 1_000_000
    && limit ~rate:(rate three) (least (size deploy)) = 1_000_000)

let outside graph three (head : H.t) (owner : Cipher_payment.wallet) =
  let at = head.epoch_id + 1 in
  let epoch = Int64.of_int at in
  let charged ?(compute = K.Rule_graph.Active) rules tx error_type = K.Tx_envelope.check_charged ~at:(rules, at)
    ~program:K.Rule_graph.Active compute [{K.Tx_outcome.position = 0; tx; error_type; reason = "refused"; charged = true}] = Ok () in
  List.iter (fun (op, error_type) ->
    let tx = body owner op ~target:owner.address 1 1000 (Some "[]") "AA==" and name = T.op_type_to_string op in
    let refused = Result.is_error (N.Tx_view.bft_op_check ~at:(graph, epoch) ~bft_mode:true tx)
      && N.Consensus_proposal.first_disabled_bft_tx ~rules:graph ~chain_id:A.chain ~epoch [tx] <> None in
    need ("launch table permission differs op = " ^ name) (refused = (op <> T.MultiExec));
    need ("refusal charge differs op = " ^ name) (charged graph tx error_type && not (charged three tx error_type)))
    [T.MultiExec, "multi_exec_failed"; T.LegacyUpgrade, "program_upgrade_rejected"; T.LegacyDeploy, "program_profile_required"];
  let fund = body owner T.ComputeFund ~target:owner.address 1 1000 None "AA==" in
  need "compute refusal charge differs" (charged graph fund "compute_request_refused"
    && not (charged ~compute:K.Rule_graph.Prior graph fund "compute_request_refused"));
  let input message = N.Program_input.check ~scalar_work:true ~max_calls:8
    (body owner T.MultiExec ~target:"multi_exec" 1 1000 message "") in
  need "multi_exec input check differs" (input None = Error "multi_exec requires calls payload"
    && input (Some "[]") = Error "multi_exec requires at least one call"
    && input (Some ("[{\"to\":\"" ^ owner.address ^ "\",\"method\":\"place\",\"params\":[true]}]")) = Ok ())

let executed graph store (head : H.t) (owner : Cipher_payment.wallet) =
  let book = K.Fee_opening.read graph |> ok |> Option.get in
  let block = run (K.Fee_state.block store book ~parent:head) |> ok in
  let ledger = K.Ledger.create store in
  let account () = K.Ledger.find ledger owner.address in
  let start = account () in
  let env = {X.chain_id = A.chain; epoch_id = head.epoch_id + 1; proposer_addr = owner.address; validator_addrs = [];
    validator_pubkeys = []; prev_state_root = head.state_root; epoch_ts = 0.25; ready_state_root_at = None; ready_max_lag = -1} in
  let process prices tx = run (N.Consensus_vm_transition.process_tx ~backend:{(X.make_live_backend ~rules:graph store ledger)
    with X.prices} ~env ~circle_mode:K.Rule_graph.Active ~wasm_compute_mode:K.Rule_graph.Active
    ~program_trust:V.Program_trust.empty ~object_cost:false tx) in
  let txs = List.mapi (fun index (op, message, data) -> body owner op ~target:owner.address (start.nonce + index + 1) 1000 message data)
    [T.MultiExec, None, ""; T.MultiExec, Some "[1", ""; T.LegacyUpgrade, Some "[]", "not a payload"; T.LegacyDeploy, Some "[]", "AA=="] in
  Fee_store_case.batch store (fun () ->
    need "unpriced multi_exec refusal differs" (process None (List.hd txs) = Error ("malformed_transaction", "multi_exec requires calls payload")
      && account () = start);
    let results = List.map (process (Some block)) txs in
    let kinds = List.map (function Ok (X.Rejected_after_fee row) when Z.equal row.fee (z 1000) -> row.error_type | _ -> "unpaid") results in
    let after = account () in
    need ("executor refusals differ kinds = " ^ String.concat " " kinds) (not (List.mem "unpaid" kinds)
      && Z.equal (Z.sub start.balance after.balance) (z 4000) && after.nonce = start.nonce + 4))

let journal dir graph read =
  let data = D.open_chaindata ~rules:graph (Filename.concat dir "price-journal") in
  Fun.protect ~finally:(fun () -> D.close data) (fun () -> read data)

let receipts dir graph txs = journal dir graph (fun data ->
  List.map (fun (tx : T.t) -> D.get_program_receipt_raw data ~tx_hash:(T.hash tx)) txs)

let rejected dir graph txs = journal dir graph (fun data -> List.map (fun (tx : T.t) ->
  Option.map (fun (from, target, amount, nonce, kind, reason, epoch, _) -> from, target, amount, nonce, kind, reason, epoch)
    (D.get_rejected_tx data (T.hash tx))) txs)

let refusals path rows = J.to_file path (`List (List.map (fun ((tx : T.t), why) -> `List [`String (T.hash tx); `String why]) rows))

let refused_at path txs = match J.from_file path with
  | `List rows -> List.map (function
    | `List [`String hash; `String why] -> List.find (fun tx -> T.hash tx = hash) txs, why
    | _ -> failwith "refusal record differs") rows
  | _ -> failwith "refusal record differs"

let rates graph store height txs =
  let epoch = Int64.of_int height and parent = Option.get (K.Head_manifest.get_cached ()) in
  let prices = run (K.Fee_state.execution store ~rules:(Some graph) ~chain_id:A.chain ~epoch ~root:parent.state_root
    ~head:K.Head_manifest.get_cached (List.map (fun tx -> T.Exact tx) txs)) |> ok in
  let table = K.Fee_opening.call_rate ~rules:graph ~chain_id:A.chain epoch in
  need ("call rate sources differ height = " ^ string_of_int height)
    (K.Fee_state.call_rate ~rules:graph ~chain_id:A.chain epoch prices = table
      && (table <> Ok K.Resource_lanes.Declared) = K.Fee_state.pays_refusal prices T.ProgramExec)

let captured graph store members parent height txs =
  let txs = T.consensus_order txs in
  let wire = P.prepare graph store height txs in
  let receipts = K.Preverify_commit.receipts_of_strings wire |> ok in
  run (A.proposed ~capture:true ~receipts ~max_fhe:8 graph store (K.Ledger.create store) members (Some parent) height
    (0.25 *. float_of_int (height - 11)) (run (S.state_hash store)) txs) |> Result.map ignore

let prepare graph store members parent height stamp root txs =
  if K.Rule_graph.circle_batch graph ~epoch:height <> Ok K.Rule_graph.Active then P.prepare graph store height txs
  else
    let ordinary = P.prepare graph store height (List.filter (fun (tx : T.t) -> tx.op_type <> T.CircleCall) txs) in
    let receipts = K.Preverify_commit.receipts_of_strings ordinary |> ok in
    let prepared = run (A.prepared ~receipts ~max_fhe:8 graph store (K.Ledger.create store) members (Some parent) height stamp root txs)
      |> ok in
    K.Preverify_worker.receipt_json_for_hashes (N.Consensus_proposal.prepared_batch txs prepared).ready (List.map T.hash txs)

let profile_rows ?rate graph =
  let module Profile = N.Consensus_profile in
  let chain_id = K.Rule_graph.chain_id graph and none _ = None in
  let source = Profile.assigned_profile ?rate (Some graph) ~chain_id ~height:0L none |> ok in
  let _, _, rows = Profile.report source ~chain_id ~epoch:max_int none in
  rows

let preview graph store members parent height txs =
  let stamp = 0.25 *. float_of_int (height - 11) in
  let root = run (S.state_hash store) in
  let wire = prepare graph store members parent height stamp root txs in
  let gate = K.Preverify_commit.receipts_of_strings wire |> ok in
  let result = run (A.proposed ~receipts:gate ~max_fhe:8 graph store (K.Ledger.create store) members (Some parent) height stamp root
    txs) |> ok in
  stamp, root, wire, result, List.map (fun (row : X.tx_reject) -> row.tx, row.error_type, row.charged) result.artifacts.rejected

let shown found = String.concat " " (List.map (fun (_, kind, charged) -> kind ^ ":" ^ Bool.to_string charged) found)

let block_fee (tx : T.t) = match tx.op_type with
  | ProgramOwner | CircleOwner -> 1000
  | _ -> Z.to_int tx.ou

let block dir graph store members certify parent height (owner : Cipher_payment.wallet) txs kinds =
  let txs = T.consensus_order txs in
  rates graph store height txs;
  let stamp, root, wire, result, found = preview graph store members parent height txs in
  let fees = List.map block_fee txs in
  let total = List.fold_left ( + ) 0 fees in
  need ("author refusals differ found = " ^ shown found)
    (found = List.filter_map (fun tx -> Option.map (fun kind -> tx, kind, true) (List.assoc_opt tx kinds)) txs);
  need "author confirmations differ" (List.map fst result.artifacts.confirmed = List.filter (fun tx -> not (List.mem_assoc tx kinds)) txs
    && Z.equal result.artifacts.confirmed_fees (z total));
  let rows = outcome txs result.artifacts.rejected and epoch = Int64.of_int height in
  need "block checks refused the paid refusals" (K.Tx_envelope.check_outcome ~rules:graph ~chain_id:A.chain ~epoch
    ~receipts:(wire @ List.map K.Tx_outcome.encode_rejection rows) (List.map fst result.artifacts.confirmed) = Ok ()
    && K.Tx_envelope.check_signed_charges graph ~epoch (List.map (fun (row : K.Tx_outcome.rejection) ->
      {row with tx = T.Exact row.tx}) rows) = Ok ());
  let next = result.post_state_root in
  let cert = certify wire (fun (p : C.propose) -> p.header.proposed_state_root = A.raw next) stamp (Some parent) height root next txs in
  let leader = (C.leader_of members ~epoch_id:(Int64.of_int height) ~round:0).address in
  let account () = K.Ledger.find (K.Ledger.create store) owner.address in
  let supply () = run (S.get_meta store "total_supply") |> Option.get |> Z.of_string in
  let before = account () and supply_before = supply () in
  let refused = List.map (fun (row : X.tx_reject) -> row.tx, row.reason) result.artifacts.rejected in
  if List.mem height faults then begin
    let root = run (S.state_hash store) in
    let stopped = match fault height (fun () -> P.apply ~fees:(z total) ~refused dir ~commit:true graph store members parent cert txs wire (fun _ -> ())) with
      | () -> "applied"
      | exception error -> Printexc.to_string error in
    let blank rows = List.for_all Option.is_none rows in
    need "faulty apply wrote a row" (blank (receipts dir graph txs) && blank (rejected dir graph txs));
    need ("faulty apply differs result = " ^ stopped) (holds stopped "Commit_failed");
    need "faulty apply moved the state" (account () = before && supply () = supply_before && run (S.state_hash store) = root)
  end;
  P.apply ~fees:(z total) ~refused dir ~commit:true graph store members parent cert txs wire (fun _ -> ());
  let after = account () in
  let returned = if owner.address = leader then List.fold_left (fun sum fee -> sum + author fee) 0 fees else 0 in
  need ("Program block debit differs height = " ^ string_of_int height) (Z.equal (Z.sub before.balance after.balance) (z (total - returned))
    && after.nonce = before.nonce + List.length txs);
  need "Program block burn differs" (Z.equal (Z.sub supply_before (supply ())) (z (List.fold_left (fun sum fee -> sum + burn fee) 0 fees)));
  let path = Filename.concat dir (string_of_int height) in
  Opening_chain.save path cert txs;
  refusals (path ^ ".refused") refused;
  cert, refused

let halted graph store members (parent : C.parent_commit) height (sender : Cipher_payment.wallet) txs =
  let txs = T.consensus_order txs in
  let state () = K.Ledger.find (K.Ledger.create store) sender.address, run (S.get_meta store "total_supply"), run (S.state_hash store) in
  let before = state () in
  let wire = P.prepare graph store height txs in
  let receipts = K.Preverify_commit.receipts_of_strings wire |> ok in
  let built = fault height (fun () -> run (A.proposed ~receipts ~max_fhe:8 graph store (K.Ledger.create store) members (Some parent)
    height (0.25 *. float_of_int (height - 11)) (run (S.state_hash store)) txs)) in
  let found = Result.fold ~ok:(fun _ -> "built") ~error:Fun.id built in
  need ("faulty block built result = " ^ found) (holds found "Commit_failed");
  need "faulty block moved the state" (state () = before)

let unread graph store (opening : C.parent_commit) prices (env : X.env) (owner : Cipher_payment.wallet) loaded =
  let policy = N.Set_rule.policy graph env.epoch_id |> ok in
  let fold = N.Set_rule.bind graph ~chain_id:A.chain ~parent:(Some opening) ~epoch:env.epoch_id |> ok in
  List.iter (fun args -> Fee_store_case.batch store (fun () ->
    let ledger = K.Ledger.create store in
    let backend = {(X.make_live_backend ~rules:graph store ledger) with X.prices = Some prices; fold;
      proof_mode = policy.standard_mode; math = policy.math} in
    let before = K.Ledger.find ledger owner.address in
    let tx = body owner T.ProgramExec ~target:loaded (before.nonce + 1) 1000 (Some args) "ping" in
    let found = match run (N.Consensus_vm_transition.process_tx ~backend ~env:{env with X.chain_id = "other"}
        ~circle_mode:K.Rule_graph.Active ~wasm_compute_mode:K.Rule_graph.Active ~program_trust:V.Program_trust.empty
        ~object_cost:false tx) with
      | Ok (X.Confirmed _) -> "confirmed"
      | Ok (X.Rejected_after_fee row) -> row.error_type ^ ":paid reason = " ^ row.reason
      | Error (kind, why) -> kind ^ " reason = " ^ why
      | exception N.Consensus_vm_transition.Policy_unavailable why -> why in
    need ("unread call rate differs args = " ^ args ^ " found = " ^ found) (found = "transaction rule network differs"
      && K.Ledger.find ledger owner.address = before))) ["[]"; "["]

let faulted graph store (parent : C.parent_commit) (head : H.t) (owner : Cipher_payment.wallet) (tx : T.t) =
  let height = head.epoch_id + 1 in
  let prices = run (K.Fee_state.execution store ~rules:(Some graph) ~chain_id:A.chain ~epoch:(Int64.of_int height)
    ~root:head.state_root ~head:K.Head_manifest.get_cached [T.Exact tx]) |> ok in
  let policy = N.Set_rule.policy graph height |> ok in
  let fold = N.Set_rule.bind graph ~chain_id:A.chain ~parent:(Some parent) ~epoch:height |> ok in
  let env = {X.chain_id = A.chain; epoch_id = height; proposer_addr = owner.address; validator_addrs = [];
    validator_pubkeys = []; prev_state_root = head.state_root; epoch_ts = 0.25; ready_state_root_at = None; ready_max_lag = -1} in
  Fee_store_case.batch store (fun () ->
    let ledger = K.Ledger.create store and saved = ref [] in
    let backend = {(X.make_live_backend ~rules:graph store ledger) with X.prices; fold; proof_mode = policy.standard_mode;
      math = policy.math} in
    let object_cost = K.Rule_graph.object_cost graph ~epoch:height = Ok K.Rule_graph.Active in
    let execute () = run (N.Consensus_vm_transition.process_tx ~save_receipt_raw:(fun ~tx_hash ~json:_ -> saved := tx_hash :: !saved)
      ~backend ~env ~circle_mode:K.Rule_graph.Active ~wasm_compute_mode:K.Rule_graph.Active
      ~program_trust:V.Program_trust.empty ~object_cost tx) in
    let before = K.Ledger.find ledger owner.address in
    let found = match inject execute with
      | Ok (X.Confirmed _) -> "confirmed"
      | Ok (X.Rejected_after_fee row) -> row.error_type ^ ":paid"
      | Error (kind, _) -> kind
      | exception V.Tx_effects.Commit_failed _ -> "stopped" in
    need ("three row local fault differs found = " ^ found) (not (K.Fee_state.pays_refusal prices T.ProgramExec)
      && found = "stopped" && K.Ledger.find ledger owner.address = before && !saved = []);
    let repeat = match execute () with Ok (X.Confirmed _) -> true | _ -> false in
    need "three row repeat differs" (repeat && (K.Ledger.find ledger owner.address).nonce = before.nonce + 1 && !saved = [T.hash tx]))

let unpaid graph store members (parent : C.parent_commit) height (sender : Cipher_payment.wallet) tx =
  let head = P.point store (height - 1) parent.certificate.header.ts in
  First_wallet.with_head head (fun () ->
    let account () = K.Ledger.find (K.Ledger.create store) sender.address in
    let before = account () and supply () = run (S.get_meta store "total_supply") in
    let total = supply () in
    let _, _, _, result, found = preview graph store members parent height [tx] in
    need ("unpaid refusal differs found = " ^ shown found) (found = [tx, "insufficient_balance", false]
      && result.artifacts.confirmed = [] && Z.equal result.artifacts.confirmed_fees Z.zero
      && account () = before && supply () = total))

let replay graph store members copy path (parent : C.parent_commit) height =
  let file = path (string_of_int height) in
  let cert, txs = Opening_chain.read file in
  let head = P.point store (height - 1) parent.certificate.header.ts in
  First_wallet.with_head head (fun () ->
    let wire = prepare graph store members parent height cert.certificate.header.ts (run (S.state_hash store)) txs in
    let fees = List.fold_left (fun sum tx -> Z.add sum (z (block_fee tx))) Z.zero txs in
    P.apply ~fees ~refused:(refused_at (file ^ ".refused") txs) copy ~commit:true graph store members parent cert txs wire (fun _ -> ()));
  cert

let cold dir raw =
  let first = H.of_json raw and path = Filename.concat dir in
  let copy = path "replay" in
  let graph = Price_lock.rules (In_channel.with_open_bin (path "rules.json") In_channel.input_all) in
  Fee_store_case.open_store copy (fun store ->
    let profile = run (S.get_meta store K.Reward_profile.key) |> Option.get in
    let members = (K.Reward_profile.decode ~chain_id:A.chain profile |> ok).context.validators in
    let parent, txs = Opening_chain.read (path "11") in
    A.verify graph members None 11 first.state_root parent txs;
    need "replay needs the opening ledger" (txs = [] && parent.certificate.header.proposed_state_root = A.raw (run (S.state_hash store)));
    let rec heights height = if Sys.file_exists (path (string_of_int height)) then height :: heights (height + 1) else [] in
    ignore (List.fold_left (replay graph store members copy path) parent (heights 12)))

let circle_code = "Program CircleImage {\n  state { count: int }\n  constructor() { self.count = 0 }\n  fn ping(): int {\n    return 7\n  }\n" ^
  "  fn pad(): string {\n    return \"" ^ String.make 60_000 'x' ^ "\"\n  }\n}\n"

let circle_id = "oct" ^ String.make 44 '5'

let hidden = "oct" ^ String.make 44 '7'

let circle_pin = "bea2d74e91e246ac19bbe5778d3598aef60ae2099f3b92d699d966a3d23885b8"

let short_circle = "circle_call_failed:circle input effort exceeds limit"

let install store (owner : Cipher_payment.wallet) =
  let compiled = V.Oct_compile.compile circle_code in
  Option.iter failwith compiled.error;
  ignore (Circle_proposal.install store owner.address circle_id K.Circles.Octb compiled.bytecode)

let conceal store (owner : Cipher_payment.wallet) =
  let compiled = V.Oct_compile.compile circle_code in
  Option.iter failwith compiled.error;
  ignore (Circle_proposal.install store owner.address hidden K.Circles.Octb compiled.bytecode);
  let info = run (S.get_circle_info store hidden) |> Option.get in
  run (S.deploy_circle store {info with K.Circles.privacy_class = K.Circles.Scoped})

let circle_call (owner : Cipher_payment.wallet) nonce fee = body owner T.CircleCall ~target:circle_id nonce fee (Some "[]") "ping"

let circle_env (head : H.t) (owner : Cipher_payment.wallet) = {X.chain_id = A.chain; epoch_id = head.epoch_id + 1;
  proposer_addr = owner.address; validator_addrs = []; validator_pubkeys = []; prev_state_root = head.state_root; epoch_ts = 0.25;
  ready_state_root_at = None; ready_max_lag = -1}

let circle_backend graph store (parent : C.parent_commit) (head : H.t) prices ledger =
  let height = head.epoch_id + 1 in
  let policy = N.Set_rule.policy graph height |> ok in
  let fold = N.Set_rule.bind graph ~chain_id:A.chain ~parent:(Some parent) ~epoch:height |> ok in
  {(X.make_live_backend ~rules:graph store ledger) with X.prices; fold; proof_mode = policy.standard_mode; math = policy.math}

let kind = function
  | Ok (X.Confirmed paid) -> "confirmed", Z.to_int paid
  | Ok (X.Rejected_after_fee row) -> row.error_type ^ ":" ^ row.reason, Z.to_int row.fee
  | Error (kind, why) -> kind ^ ":" ^ why, 0

let circle_cost graph (head : H.t) = K.Rule_graph.object_cost graph ~epoch:(head.epoch_id + 1) = Ok K.Rule_graph.Active

let circle_run ?preverify ?(setup = ignore) graph store parent (head : H.t) prices (owner : Cipher_payment.wallet) (tx : T.t) =
  Fee_store_case.batch store (fun () ->
    setup ();
    let ledger = K.Ledger.create store and saved = ref "" in
    let backend = circle_backend graph store parent head prices ledger in
    let before = K.Ledger.find ledger owner.address in
    let result = run (N.Consensus_vm_transition.process_tx ?preverify ~save_receipt_raw:(fun ~tx_hash:_ ~json -> saved := json)
      ~backend ~env:(circle_env head owner) ~circle_mode:K.Rule_graph.Active ~wasm_compute_mode:K.Rule_graph.Active
      ~program_trust:V.Program_trust.empty ~object_cost:(circle_cost graph head) tx) in
    let after = K.Ledger.find ledger owner.address in
    let effort = if !saved = "" then -1 else J.Util.(member "effort" (J.from_string !saved) |> to_int) in
    kind result, Z.to_int (Z.sub before.balance after.balance), effort, !saved)

let circle_capture graph store parent (head : H.t) (owner : Cipher_payment.wallet) tx =
  Fee_store_case.batch store (fun () ->
    let backend = circle_backend graph store parent head None (K.Ledger.create store) in
    let result, binding = run (N.Consensus_vm_transition.capture_circle ~circle_mode:K.Rule_graph.Active
      ~wasm_compute_mode:K.Rule_graph.Active ~backend ~env:(circle_env head owner) ~program_trust:V.Program_trust.empty
      ~object_cost:(circle_cost graph head) tx) in
    let state = N.Consensus_circle_preverify.circle_state (K.Preverify_worker.state_hash head.state_root) (Option.get binding) in
    fst (kind result), state)

let circle_receipt tx state = match K.Preverify_worker.circle_receipt tx state with
  | K.Preverify_worker.Ready receipt -> receipt
  | Skip why | Defer why -> failwith why

let grow = "program Grow { state { s: string } constructor() { self.s = \"\" } " ^
  "public fn add(): int { self.s = concat(self.s, \"" ^ String.make 512 'g' ^ "\") return 1 } }"

let work_params ?(params = "[]") target method_name caller =
  `List [`String target; `String "call_work"; `String method_name; `String params; `String caller]

let program_info ?ledger ?(validator = false) graph store (head : H.t) params =
  let ledger = Option.fold ~none:(K.Ledger.create store) ~some:Fun.id ledger in
  N.Fee_read_rpc.program_info ~opening_fees:(fun () -> None) ~trust:V.Program_trust.empty ~validator:(fun () -> validator)
    ~head:(fun () -> Some head) ~rules:graph ~store ~ledger params

let program_read ?ledger ?validator graph store head params = Fee_quote.call (program_info ?ledger ?validator graph store head) params

let circle_read ?ledger ?(validator = false) ?heads graph store (head : H.t) params = Fee_quote.call (fun params ->
  let ledger = Option.fold ~none:(K.Ledger.create store) ~some:Fun.id ledger in
  N.Fee_read_rpc.circle_info ~opening_fees:(fun () -> None) ~trust:V.Program_trust.empty ~validator:(fun () -> validator)
    ~head:(Option.value heads ~default:(fun () -> Some head)) ~rules:graph ~store ~ledger
    ~prior:(N.Circle_read_rpc.info_public_params store) params) params

let moving (first : H.t) (later : H.t) =
  let seen = ref false in
  fun () -> if !seen then Some later else (seen := true; Some first)

let observed store ledger (owner : Cipher_payment.wallet) =
  let account = K.Ledger.find ledger owner.address in
  run (S.state_hash store), Z.to_string account.balance, account.nonce, List.length (Q.all ())

let unpriced graphs store (head : H.t) (owner : Cipher_payment.wallet) ~program ~circle =
  List.concat_map (fun rules ->
    let ask target = work_params target "ping" owner.address in
    (if program_read rules store head (ask program) = program_read rules store head (`List [`String program; `String "call_work"])
      then [] else ["program"])
    @ (if circle_read rules store head (ask circle) = Fee_quote.call (N.Circle_read_rpc.info_public_params store) (ask circle)
      then [] else ["circle"]))
    graphs

let batched graph store (head : H.t) requests =
  let body = J.to_string (`List (List.mapi (fun id (name, params) ->
    `Assoc ["jsonrpc", `String "2.0"; "id", `Int id; "method", `String name; "params", params]) requests)) in
  let meta = N.Rpc_http.{rpc_peer = "local"; rpc_user_agent = ""; rpc_body_bytes = String.length body} in
  let routes = ["octra_programInfo", (fun params () -> program_info graph store head params);
    "octra_circleView", (fun _ () -> Lwt.return_ok `Null)] in
  match run (N.Rpc_dispatch.process_body meta body () routes) with
  | `List items -> List.map (fun item -> match Fee_quote.field "error" item, Fee_quote.field "result" item with
      | `Assoc _ as error, _ -> J.to_string (Fee_quote.field "code" error)
      | _, `Null -> "null"
      | _, result -> if Fee_quote.field "work" result = `Null then "reply" else "work") items
  | json -> [J.to_string json]

let other_rules graph = [K.Rule_graph.create ~chain_id:"octra-devnet" ~root_at:(fun _ -> K.Rule_graph.Missing);
  K.Rule_graph.create ~chain_id:(K.Rule_graph.chain_id graph) ~root_at:(fun _ -> K.Rule_graph.Missing)]

let text name json = match Fee_quote.field name json with `String value -> value | value -> J.to_string value

let pool rules (head : H.t) ledger (tx : T.t) = Fun.protect ~finally:Q.clear (fun () ->
  Q.clear ();
  staged {(Table_block.runtime rules head) with R.proof_mode = K.Resource_lanes.queue_after (Some rules) ~chain_id:A.chain} ledger
    (K.Fee_opening.read rules |> ok |> Option.get) tx)

let staging graph store (head : H.t) (owner : Cipher_payment.wallet) (tx : T.t) =
  let module Wiring = N.Consensus_driver_wiring in
  let ledger = K.Ledger.create store in
  let account = K.Ledger.find ledger owner.address in
  let fees = run (K.Fee_state.block store (K.Fee_opening.read graph |> ok |> Option.get) ~parent:head) |> ok in
  let view = Wiring.node_standard_adapters ~rules:graph ~fees {Wiring.chain_id = A.chain; getenv = (fun _ -> None);
    get_meta = (fun _ -> None); duty_state = (fun _ -> failwith "unexpected duty read"); wallet_addr = owner.address;
    wallet_pub = owner.public; find_account = K.Ledger.find_opt ledger; cached_head = (fun () -> Some head);
    read_prev_ledger_root = (fun () -> Lwt.return_some head.state_root); next_txid = (fun () -> Int64.succ head.txid_hi);
    proposal_state = N.Consensus_proposal_state.create (); catchup_active = ref false; staging_epoch_capacity = Q.max_ou_per_epoch;
    save_drops = ignore; write_pending = (fun _ -> failwith "unexpected pending vote");
    validator_pubkeys_for_epoch = (fun ~wallet_addr:_ ~wallet_pub:_ ~epoch:_ -> [])} in
  Fun.protect ~finally:Q.clear (fun () ->
    Q.clear ();
    ignore (Q.add_smart ~lookup:(fun _ -> Some (tx.ou, account.nonce)) tx |> ok);
    view.staging_epoch_txs ())

let chosen graph store (head : H.t) (parent : C.parent_commit) (owner : Cipher_payment.wallet) (tx : T.t) =
  let module Author = N.Consensus_proposal in
  let module Worker = K.Preverify_worker in
  let fees = run (K.Fee_state.block store (K.Fee_opening.read graph |> ok |> Option.get) ~parent:head) |> ok in
  let epoch = Int64.of_int (head.epoch_id + 1) and seen = ref None in
  let header = {parent.certificate.header with C.epoch_id = epoch; creator_addr = owner.address} in
  let deps = {(Price_selection.round_deps ~parent_commit:parent head header (fun _ -> None) (fun _ -> Ok ())) with
    Author.current = (fun () -> Option.is_none !seen); admits_tx = (fun _ -> true);
    staging_txs = (fun ?(circles = true) () -> List.filter (fun item -> circles || not (Worker.snapshot_transition item)) [tx]);
    build_preverify_once = (fun ~state_root:_ ~tx_hashes:_ txs ->
      seen := Some txs;
      Lwt.return {Worker.ready = List.map (fun tx -> {Worker.tx; receipt = None}) txs; skipped = []})} in
  let plan = run (Author.make_proposal ~rules:graph ~fees deps ~chain_id:A.chain ~root_to_raw32:A.raw
    ~limits:(Author.limits ~max_txs:8 ~max_bytes:2_000_000 ~max_ou:Q.max_ou_per_epoch) ~epoch_id:epoch) in
  Option.is_none plan, !seen

let selected = Option.fold ~none:"unread" ~some:(fun txs -> string_of_int (List.length txs))

let circle_three graph store parent (head : H.t) (owner : Cipher_payment.wallet) =
  let book = K.Fee_opening.read graph |> ok |> Option.get in
  let prices = run (K.Fee_state.block store book ~parent:head) |> ok in
  let nonce = (K.Ledger.find (K.Ledger.create store) owner.address).nonce in
  let call fee = circle_run ~setup:(fun () -> install store owner) graph store parent head (Some prices) owner
    (circle_call owner (nonce + 1) fee) in
  let reference, _, work, _ = call capacity in
  need ("three row circle reference differs found = " ^ fst reference ^ " work = " ^ string_of_int work)
    (fst reference = "confirmed" && work > 1_000_000 && work < capacity);
  let fee = (work + 999) / 1000 in
  let found, debit, effort, receipt = call fee in
  let pin = Digestif.SHA256.(digest_string receipt |> to_hex) in
  Printf.printf "event = circle_three work = %d fee = %d found = %s paid = %d debit = %d effort = %d receipt = %s\n%!"
    work fee (fst found) (snd found) debit effort pin;
  need ("three row circle call differs found = " ^ fst found ^ " effort = " ^ string_of_int effort)
    (found = (short_circle, fee) && debit = fee && effort = 1_000_000 && pin = circle_pin);
  let whole, debit, used, _ = call work and under, spent, _, _ = call (work - 1) in
  need ("three row circle work differs found = " ^ fst whole ^ " " ^ fst under ^ " spent = " ^ string_of_int spent)
    (whole = ("confirmed", work) && debit = work && used = work
      && String.starts_with ~prefix:"circle_call_failed:" (fst under) && snd under = work - 1 && spent = work - 1);
  let reserve = lane_reserve graph head K.Resource_lanes.Circle_compute (circle_call owner (nonce + 1) fee) in
  need "three row circle reserve differs" (reserve = Ok (z 1_000_000));
  let asked = work_params circle_id "ping" owner.address in
  need "three row circle estimate differs" (circle_read graph store head asked
    = Fee_quote.call (N.Circle_read_rpc.info_public_params store) asked);
  let quoted = Fee_quote.quote (Fee_quote.reader graph store head) "circle_call" in
  need ("three row circle quote differs: " ^ J.to_string quoted) (Fee_quote.field "work_per_raw" quoted = `Null
    && Fee_quote.field "work_cap" quoted = `Null && Fee_quote.field "lane" quoted = `String "circle_compute");
  work

let signed_circle_work three_work =
  let key = K.Circle_hfhe_policy.require_live_key_policy_key and value = "false" in
  let raw = K.Circles.(yojson_of_stable_entry (make_stable_entry key (Inline value))) |> J.to_string in
  let words bytes = (bytes + 15) / 16 in
  let old_table = 17 + words (2 * String.length key + String.length value) in
  let prior = 16 + words (String.length raw) + 3 * old_table in
  let active = 4 * 640 + words (3 * String.length raw)
    + 3 * words (3 * (String.length key + String.length value)) in
  three_work + active - prior

let circles dir profile original members certify (owner : Cipher_payment.wallet) three three_work =
  let module L = K.Resource_lanes in
  let module Gate = K.Preverify_commit in
  let work = signed_circle_work three_work in
  let cap = 154_000_000 and short_reason = "circle storage effort exceeds limit" in
  let dir = Filename.concat dir "circle" in
  let copy = Filename.concat dir "replay" in
  List.iter (fun root -> Unix.mkdir root 0o700) [dir; copy];
  let expected_commit = run (S.get_commit_hash original) |> Option.get in
  let target = Filename.concat dir "irmin_store" in
  ignore (run (S.create_compact_store original ~expected_commit ~target) |> ok);
  Opening_cipher.copy original target;
  let first, kept, saved, refused, written = Fee_store_case.open_store dir (fun store ->
    ignore (record store owner);
    let grown = record ~body:grow store owner in
    install store owner;
    conceal store owner;
    let first = P.anchor store in
    let raw = packet ~rules:["circle_batch"] ~circle:true ~deploy:true store first profile in
    Out_channel.with_open_bin (Filename.concat dir "rules.json") (fun out -> output_string out raw);
    let graph = Price_lock.rules raw in
    let parent = P.first_block store graph members first 0.001 certify in
    Opening_chain.save (Filename.concat dir "11") parent [];
    let replay = Filename.concat copy "irmin_store" in
    ignore (run (S.create_compact_store store ~expected_commit:(run (S.get_commit_hash store) |> Option.get) ~target:replay) |> ok);
    Opening_cipher.copy store replay;
    let head = P.point store 11 parent.C.certificate.header.ts in
    let height = head.epoch_id + 1 in
    let epoch = Int64.of_int height in
    let fee, added = First_wallet.with_head head (fun () ->
      let book = K.Fee_opening.read graph |> ok |> Option.get in
      let prices = run (K.Fee_state.block store book ~parent:head) |> ok in
      let rate = K.Fee_opening.call_rate ~rules:graph ~chain_id:A.chain epoch |> ok in
      need "circle table rate differs" (rate = L.Signed {capacity = Some capacity}
        && K.Fee_state.call_rate ~rules:graph ~chain_id:A.chain epoch (Some prices) = Ok rate);
      let nonce = (K.Ledger.find (K.Ledger.create store) owner.address).nonce in
      let call ?(at = 1) fee = circle_call owner (nonce + at) fee in
      let reference, _, measured, _ = circle_run graph store parent head (Some prices) owner (call capacity) in
      need ("signed circle reference differs found = " ^ fst reference ^ " work = " ^ string_of_int measured)
        (fst reference = "confirmed" && measured = work);
      let fee = (work + 999) / 1000 in
      let exact = call fee and short = call (fee - 1) in
      Opening_ingress.roles ~fees:book (Table_block.runtime graph head) (K.Ledger.create store) exact;
      let captured = List.map (circle_capture graph store parent head owner) [exact; short] in
      let executed = List.map (fun tx -> let found, _, _, _ = circle_run graph store parent head (Some prices) owner tx in fst found)
        [exact; short] in
      let short_circle = "circle_call_failed:" ^ short_reason in
      let both = ["confirmed"; short_circle] in
      need ("circle capture differs capture = " ^ String.concat " " (List.map fst captured) ^ " execution = " ^ String.concat " " executed)
        (List.map fst captured = both && executed = both);
      let gate = Gate.create (List.map2 (fun tx (_, state) -> circle_receipt tx state) [exact; short] captured) in
      let passed, debit, used, _ = circle_run ~preverify:gate graph store parent head (Some prices) owner exact in
      need ("signed circle call differs found = " ^ fst passed ^ " effort = " ^ string_of_int used)
        (passed = ("confirmed", fee) && debit = fee && used = work);
      let refused, debit, limit, _ = circle_run ~preverify:gate graph store parent head (Some prices) owner short in
      need ("signed circle refusal differs found = " ^ fst refused ^ " effort = " ^ string_of_int limit)
        (refused = (short_circle, fee - 1) && debit = fee - 1 && limit = 1000 * (fee - 1));
      let reserve rules tx = lane_reserve rules head L.Circle_compute tx in
      need "signed circle reserve differs" (reserve graph exact = Ok (z (1000 * fee)) && reserve three exact = Ok (z 1_000_000));
      let terms = K.Fee_opening.gate_terms ~rules:graph ~chain_id:A.chain epoch |> ok in
      let calls, _, _, enhanced_update = terms in
      let checked = Gate.with_terms terms (Gate.create []) in
      let many fee count = List.init count (fun index -> call ~at:(index + 1) fee) in
      let room txs = Gate.check_room ~hash:T.hash ~work:Gate.check_work checked txs in
      let budget txs = Result.map ignore (List.fold_left (fun used tx -> Result.bind used (fun used -> Gate.check_budget checked used tx))
        (Ok []) txs) in
      let block txs = K.Tx_envelope.check_block_payments ~rules:graph ~chain_id:A.chain ~epoch:height txs in
      let show = Result.fold ~ok:(fun () -> "ok") ~error:Fun.id in
      let big = call 20_000_001 in
      let mode = L.queue_after (Some graph) ~chain_id:A.chain (Some (Int64.of_int head.epoch_id)) |> ok in
      let wire txs = List.map (fun tx -> J.to_string (K.Preverify_receipt.to_yojson (circle_receipt tx (snd (List.hd captured))))) txs in
      let demand = K.Fee_state.demand ~rules:graph ~height:epoch ~parent_root:head.state_root ~confirmed:[big] (wire [big]) in
      let policy txs = K.Preverify_receipt_policy.check ~rules:graph ~chain_id:A.chain ~rejections:[] ~epoch_id:height
        ~receipts:(wire txs) txs in
      let bundle txs =
        let txs = T.consensus_order txs in
        let hashes = List.map T.hash txs in
        let raw = List.map N.Consensus_epoch_apply_guard.raw32_of_pre_root hashes in
        let header = C.{proto_version = proto_version_current; chain_id = A.chain; epoch_id = epoch; prev_state_root = head.state_root;
          tx_list_hash = Octra_consensus.C_engine.tx_list_hash_for_header raw; receipt_root = Octra_consensus.C_hash.receipt_root (wire txs);
          proposed_state_root = ""; parent_commit_hash = ""; creator_addr = owner.address; txid_hi = Int64.of_int (List.length txs);
          ts = 0.25} in
        Result.map ignore (N.Consensus_bundle_validation.body ~rules:graph ~header
          (hashes, List.map (fun tx -> J.to_string (T.to_yojson tx)) txs, wire txs)) in
      need ("wide circle call differs demand = " ^ Result.fold ~ok:(fun _ -> "ok") ~error:Fun.id demand
        ^ " policy = " ^ show (policy [big]) ^ " bundle = " ^ show (bundle [big]))
        (calls = K.Rule_graph.Active && enhanced_update && reserve graph big = Ok (z cap)
          && room [big] = Ok () && budget [big] = Ok () && block [big] = Ok ()
          && L.queue_check ~enhanced_update ~mode ~rate big = Ok () && Result.is_ok demand && policy [big] = Ok () && bundle [big] = Ok ());
      let check_fits fee slots cause block_over =
        let fits = min 20 (cap / (1000 * fee)) in
        let inside = many fee fits and outside = many fee (fits + 1) in
        let why = "lane_budget:circle_compute:" ^ cause in
        need ("shared circle room differs: " ^ cause) (fits = slots
          && List.for_all (fun check -> check inside = Ok () && check outside = Error why) [room; budget; policy]
          && block inside = Ok () && block outside = block_over
          && bundle inside = Ok () && bundle outside = Error ("bundle preverify: " ^ why));
        fits in
      let fits = check_fits fee 20 "tx_count" (Ok ()) in
      ignore (check_fits (cap / (20 * 1000) + 1) 19 "ou" (Error "circle work exceeds block budget"));
      let balance = (K.Ledger.find (K.Ledger.create store) owner.address).balance in
      let pooled = pool graph head (K.Ledger.create store) big and ready = staging graph store head owner big in
      let quiet, seen = chosen graph store head parent owner big in
      need ("circle sites differ pool = " ^ Result.fold ~ok:(fun () -> "staged") ~error:Fun.id pooled ^ " staging = "
        ^ string_of_int (List.length ready) ^ " author = " ^ selected seen)
        (Z.lt balance big.ou && pooled = Error "insufficient balance (including pending)" && ready = [big] && quiet && seen = Some [big]);
      let quoted = Fee_quote.quote (Fee_quote.reader graph store head) "circle_call" in
      need ("signed circle quote differs: " ^ J.to_string quoted) (Fee_quote.field "work_per_raw" quoted = `String "1000"
        && Fee_quote.field "work_cap" quoted = `String (string_of_int cap));
      let least = Fee_quote.number "minimum" quoted in
      Printf.printf "event = table_circle work = %d exact = %d short = %d limit = %d fits = %d reserve = %d\n%!"
        work fee (fee - 1) limit fits (1000 * fee);
      let live = K.Ledger.create store in
      let before = observed store live owner in
      let quoted = circle_read ~ledger:live graph store head (work_params circle_id "ping" owner.address) in
      need "estimate changed state" (observed store live owner = before);
      let added = program_read ~ledger:live graph store head (work_params grown "add" owner.address) in
      need ("circle estimate differs: " ^ J.to_string quoted) (least > 0 && text "work" quoted = string_of_int work
        && text "ou_needed" quoted = string_of_int (max least fee) && Fee_quote.field "parent_epoch" quoted = `Int head.epoch_id
        && text "parent_root" quoted = head.state_root && text "work_per_raw" quoted = "1000"
        && text "work_cap" quoted = string_of_int cap && text "circle_id" quoted = circle_id && text "amount" quoted = "0"
        && Fee_quote.field "checks" quoted = `Int 0 && text "check_price" quoted <> "");
      need ("program estimate differs: " ^ J.to_string added) (Fee_quote.field "checks" added = `Int 0
        && text "parent_root" added = head.state_root && Option.fold ~none:false ~some:(fun work -> work > 0)
          (int_of_string_opt (text "work" added)));
      need "estimate changed state" (observed store live owner = before);
      let unpriced = unpriced (three :: other_rules graph) store head owner ~program:grown ~circle:circle_id in
      need ("unpriced estimate differs: " ^ String.concat " " unpriced) (unpriced = []);
      let held = [program_read ~validator:true graph store head (work_params grown "add" owner.address);
        circle_read ~validator:true graph store head (work_params circle_id "ping" owner.address)] in
      need ("validator estimate differs: " ^ String.concat " " (List.map J.to_string held)) (List.for_all (fun reply ->
        Fee_quote.field "code" reply = `Int 110
          && Fee_quote.field "data" reply = `String "work estimate needs a node outside the validator set") held);
      let concealed = work_params hidden "ping" owner.address in
      let private_reply = circle_read graph store head concealed in
      need ("private estimate differs: " ^ J.to_string private_reply)
        (private_reply = Fee_quote.call (N.Circle_read_rpc.info_public_params store) concealed
          && Fee_quote.field "code" private_reply = `Int (-32000));
      ok (K.Ledger.begin_journal live);
      let journaled = circle_read ~ledger:live graph store head (work_params circle_id "ping" owner.address) in
      ok (K.Ledger.abort_journal live);
      need ("journal estimate differs: " ^ J.to_string journaled) (Fee_quote.field "code" journaled = `Int 110
        && Fee_quote.field "data" journaled = `String "ledger clone requires no active journal");
      let estimate = "octra_programInfo", work_params grown "add" owner.address and view = "octra_circleView", `List [] in
      let five = batched graph store head (List.init 5 (fun _ -> estimate))
      and mixed = batched graph store head [view; view; view; estimate; estimate] in
      need ("batch estimate differs: " ^ String.concat " " five ^ " mixed = " ^ String.concat " " mixed)
        (five = ["work"; "work"; "work"; "work"; "107"] && mixed = ["null"; "null"; "null"; "work"; "107"]);
      need "estimate changed state" (observed store live owner = before);
      Printf.printf "event = circle_estimate work = %s ou = %s least = %d grow_work = %s grow_ou = %s\n%!" (text "work" quoted)
        (text "ou_needed" quoted) least (text "work" added) (text "ou_needed" added);
      fee, added) in
    let nonce = (K.Ledger.find (K.Ledger.create store) owner.address).nonce in
    let grow_work = int_of_string (text "work" added) and grow_ou = int_of_string (text "ou_needed" added) in
    let exact = circle_call owner (nonce + 1) fee and short = circle_call owner (nonce + 3) (fee - 1) in
    let adding = body owner T.ProgramExec ~target:grown (nonce + 2) grow_ou (Some "[]") "add" in
    let cert, _ = First_wallet.with_head head (fun () -> block dir graph store members certify parent height owner [exact; adding] []) in
    let next = P.point store height cert.C.certificate.header.ts in
    let moved, old, again = First_wallet.with_head next (fun () ->
      program_read graph store next (work_params grown "add" owner.address),
      circle_read ~heads:(fun () -> Some head) graph store next (work_params circle_id "ping" owner.address),
      program_read graph store head (work_params grown "add" owner.address)) in
    need ("moved estimate differs: " ^ J.to_string moved ^ " old = " ^ J.to_string old ^ " again = " ^ J.to_string again)
      (text "parent_epoch" moved = string_of_int next.epoch_id && text "parent_root" moved = next.state_root
        && int_of_string (text "work" moved) > grow_work && Fee_quote.field "code" old = `Int 110
        && Fee_quote.field "data" old = `String "preview_state_changed" && Fee_quote.field "code" again = `Int 110);
    let _, why = First_wallet.with_head next (fun () ->
      block dir graph store members certify cert (height + 1) owner [short] [short, "circle_call_failed"]) in
    need ("circle block refusal differs = " ^ List.assoc short why) (List.assoc short why = short_reason);
    let field name raw = J.Util.member name (J.from_string raw) in
    let kept = receipts dir graph [exact] in
    need "circle block work differs" (List.map (Option.map (field "effort")) kept = [Some (`Int work)]
      && List.map (Option.map (field "success")) kept = [Some (`Bool true)]);
    need "estimated program work differs" (List.map (Option.map (field "effort")) (receipts dir graph [adding])
      = [Some (`Int grow_work)]);
    Printf.printf "event = circle_moved grow_work = %d moved_work = %s old = %s\n%!" grow_work (text "work" moved) (text "data" old);
    first, [exact], kept, [short], rejected dir graph [short]) in
  let exe = Unix.realpath Sys.executable_name in
  need "circle cold replay failed" (run (Lwt_process.exec (exe, [|exe; "--read-table-program"; dir; H.to_json first|]))
    = Unix.WEXITED 0);
  let graph = Price_lock.rules (In_channel.with_open_bin (Filename.concat dir "rules.json") In_channel.input_all) in
  need "replayed circle rows differ" (receipts copy graph kept = saved && rejected copy graph refused = written
    && List.for_all Option.is_some saved && List.for_all Option.is_some written);
  Printf.printf "event = circle_blocks work = %d exact = %d short = %d cold = passed\n%!" work (Z.to_int (List.hd kept).T.ou)
    (Z.to_int (List.hd refused).T.ou)

let three_row dir profile original members certify (owner : Cipher_payment.wallet) =
  let dir = Filename.concat dir "three" in
  Unix.mkdir dir 0o700;
  let expected_commit = run (S.get_commit_hash original) |> Option.get in
  let target = Filename.concat dir "irmin_store" in
  ignore (run (S.create_compact_store original ~expected_commit ~target) |> ok);
  Opening_cipher.copy original target;
  Fee_store_case.open_store dir (fun store ->
    let recorded = record store owner in
    let loaded = record ~body:image store owner in
    let first = P.anchor store in
    let graph = Price_lock.rules (packet ~full:false ~deploy:false store first profile) in
    let parent = P.first_block store graph members first 0.001 certify in
    let head = P.point store 11 parent.C.certificate.header.ts in
    let nonce = (K.Ledger.find (K.Ledger.create store) owner.address).nonce in
    let txs = T.consensus_order [body owner T.ProgramExec ~target:recorded (nonce + 1) 1000 (Some "[true") "place";
      body owner T.ProgramExec ~target:recorded (nonce + 2) 1000 None "place"] in
    let image_calls = List.map (fun op -> body owner op ~target:loaded (nonce + 1) 1301 (Some "[]") "ping") [T.ProgramExec; T.LegacyCall] in
    let six = List.init 6 (fun index -> body owner T.ProgramExec ~target:recorded (nonce + 1 + index) 2000 (Some "[true]") "place") in
    let found = First_wallet.with_head head (fun () ->
      let wire = P.prepare graph store 12 txs in
      let receipts = K.Preverify_commit.receipts_of_strings wire |> ok in
      let result = run (A.proposed ~receipts ~max_fhe:8 graph store (K.Ledger.create store) members (Some parent) 12 0.25
        (run (S.state_hash store)) txs) |> ok in
      need "three row confirmations differ" (result.artifacts.confirmed = [] && List.map (fun (row : X.tx_reject) ->
        row.error_type, row.charged) result.artifacts.rejected = ["program_exec_exception", false; "malformed_transaction", false]
        && Z.equal result.artifacts.confirmed_fees (z 1000));
      List.iter (fun (image_call : T.t) ->
        let _, _, _, image, _ = preview graph store members parent 12 [image_call] in
        let kinds = List.map (fun (row : X.tx_reject) -> row.error_type, row.reason, row.charged) image.artifacts.rejected in
        need ("three row image call differs found = " ^ String.concat " " (List.map (fun (kind, why, _) -> kind ^ ":" ^ why) kinds))
          (image.artifacts.confirmed = [] && kinds = ["program_exec_failed", "program input effort exceeds limit", true]
            && Z.equal image.artifacts.confirmed_fees image_call.ou)) image_calls;
      rates graph store 12 txs;
      need "three row capture differs" (captured graph store members parent 12 six = Ok ());
      faulted graph store parent head owner (List.hd six);
      let unpriced = unpriced (graph :: other_rules graph) store head owner ~program:loaded ~circle:circle_id in
      need ("three row estimate differs: " ^ String.concat " " unpriced) (unpriced = []);
      rows txs result.artifacts.rejected) in
    need ("three row refusals differ rows = " ^ String.concat " " found) (found = three_rows);
    graph, First_wallet.with_head head (fun () -> circle_three graph store parent head owner))

let lanes graph three store (head : H.t) (owner : Cipher_payment.wallet) loaded (birth : T.t) (cheap : T.t) =
  let module L = K.Resource_lanes in
  let module Gate = K.Preverify_commit in
  let module Worker = K.Preverify_worker in
  let epoch = Int64.of_int (head.epoch_id + 1) in
  let terms rules = K.Fee_opening.gate_terms ~rules ~chain_id:A.chain epoch |> ok in
  let calls, private_work, rate, _ = terms graph in
  need "call rate differs" (rate = L.Signed {capacity = Some capacity}
    && K.Fee_opening.call_rate ~rules:three ~chain_id:A.chain epoch = Ok L.Declared);
  let before = List.filter (fun at -> not (K.Rule_graph.table_started graph ~epoch:at)) (List.init (head.epoch_id + 2) Int64.of_int) in
  need "rate before the table start differs" (before <> [] && K.Rule_graph.table_started graph ~epoch
    && List.for_all (fun at -> K.Fee_opening.call_rate ~rules:graph ~chain_id:A.chain at = Ok L.Declared
      && not (K.Fee_state.active (Some graph) at)) before);
  let book = K.Fee_opening.read graph |> ok |> Option.get in
  let prices = Some (run (K.Fee_state.block store book ~parent:head) |> ok) in
  let far = Int64.succ (Int64.of_int32 Int32.max_int) in
  let same chain_id at = let table = K.Fee_opening.call_rate ~rules:graph ~chain_id at in
    Result.is_error table && Result.map ignore (K.Fee_opening.gate_terms ~rules:graph ~chain_id at) = Result.map ignore table
    && K.Fee_state.call_rate ~rules:graph ~chain_id at prices = table in
  need "rate selection error differs" (same "other" epoch && same A.chain far);
  let ping nonce fee = body owner T.ProgramExec ~target:loaded nonce fee (Some "[]") "ping" in
  let stored nonce fee = body owner T.LegacyCall ~target:loaded nonce fee (Some "[]") "ping" in
  let reserved rules tx = lane_reserve rules head L.Program tx in
  need "call reserve differs" (reserved graph (ping 1 5000) = Ok (z 5_000_000));
  need "stored call target differs" (K.Tx_envelope.program_destination graph ~epoch:(head.epoch_id + 1) T.LegacyCall loaded
    = Ok K.Rule_graph.Active && K.Tx_envelope.permits_tx ~rules:graph ~chain_id:A.chain ~epoch (stored 1 5000));
  need "stored call reserve differs" (reserved graph (stored 1 5000) = Ok (z 5_000_000));
  need "creation reserve differs" (reserved graph birth = Ok (z capacity));
  need "cheap creation reserve differs" (reserved graph cheap = Ok (z 1_000_000));
  need "three row reserve differs" (reserved three (ping 1 5000) = Ok (z 1_000_000) && reserved three birth = Ok (z 1_000_000)
    && reserved three (stored 1 5000) = Ok (z 1_000_000));
  let minimal = List.init 11 (fun index -> ping (index + 1) 1000) in
  let ten = List.filteri (fun index _ -> index < 10) minimal and whole = [ping 1 10_000; ping 2 1000] in
  let ready members = Lwt.return {Worker.ready = List.map (fun tx -> {Worker.tx; receipt = None}) members; skipped = []} in
  let author members =
    let batch = run (N.Consensus_proposal.precheck ~calls ?private_work ~rate ~ordered:true ~run_many:ready members) in
    List.map (fun (item : Worker.ready) -> item.tx) batch.ready, List.map (fun (item : Worker.skip) -> item.reason) batch.skipped in
  let full = "lane_budget:program:ou" in
  need "author lane differs" (author minimal = (ten, [full]) && author whole = ([List.hd whole], [full]));
  let strings = Gate.gate_of_strings ~required:true [] |> ok |> Option.get |> Gate.with_terms (terms graph) in
  let room members = Gate.check_room ~hash:T.hash ~work:Gate.check_work strings members in
  need "checker lane differs" (room ten = Ok () && room minimal = Error full && room whole = Error full
    && room [List.hd whole] = Ok ())

let queues graph three store (head : H.t) (parent : C.parent_commit) (owner : Cipher_payment.wallet) loaded =
  let module L = K.Resource_lanes in
  let at = Some (Int64.of_int head.epoch_id) in
  let ledger = K.Ledger.create store in
  let account = K.Ledger.find ledger owner.address in
  let wide = body owner T.ProgramExec ~target:loaded (account.nonce + 1) 10_000_001 (Some "[]") "ping" in
  let mode rules = L.queue_after (Some rules) ~chain_id:A.chain in
  need "queue mode differs" (mode graph at = Ok K.Rule_graph.Active && mode three at = Ok K.Rule_graph.Active);
  let said = Result.fold ~ok:(fun () -> "staged") ~error:Fun.id in
  let plain = pool three head ledger wide and rated = pool graph head ledger wide in
  need ("pool call rate differs three = " ^ said plain ^ " signed = " ^ said rated) (Z.lt account.balance wide.ou
    && plain = Error "program resource limit: ou" && rated = Error "insufficient balance (including pending)");
  let ready = staging graph store head owner wide in
  need ("staging call rate differs ready = " ^ string_of_int (List.length ready)) (ready = [wide]);
  let quiet, seen = chosen graph store head parent owner wide in
  need ("author call rate differs selected = " ^ selected seen) (quiet && seen = Some [wide])

let rated dir profile original members certify (owner : Cipher_payment.wallet) three =
  let dir = Filename.concat dir "rated" in
  let copy = Filename.concat dir "replay" in
  List.iter (fun root -> Unix.mkdir root 0o700) [dir; copy];
  let expected_commit = run (S.get_commit_hash original) |> Option.get in
  let target = Filename.concat dir "irmin_store" in
  ignore (run (S.create_compact_store original ~expected_commit ~target) |> ok);
  Opening_cipher.copy original target;
  let first, work, kept, saved, refused, written = Fee_store_case.open_store dir (fun store ->
    let loaded = record ~body:image store owner and parent = record ~body:factory ~parent:true store owner in
    let first = P.anchor store in
    let raw = packet ~rules:["fhe_work"; "program_records"; "source_create"] ~deploy:true store first profile in
    Out_channel.with_open_bin (Filename.concat dir "rules.json") (fun out -> output_string out raw);
    let graph = Price_lock.rules raw in
    let module L = K.Resource_lanes in
    let signed = L.Signed {capacity = Some capacity} in
    need "rated profile rows differ" (profile_rows graph = profile_rows ~rate:signed graph
      && List.for_all (fun (start, _) -> start = 0
        || K.Fee_opening.call_rate ~rules:graph ~chain_id:A.chain (Int64.of_int start) = Ok signed) (profile_rows graph));
    need "profile component missing" (profile_rows graph <> profile_rows ~rate:L.Declared graph
      && profile_rows three <> profile_rows ~rate:signed three);
    need "three row profile differs" (profile_rows three = profile_rows ~rate:L.Declared three);
    let opening = P.first_block store graph members first 0.001 certify in
    Opening_chain.save (Filename.concat dir "11") opening [];
    let replay = Filename.concat copy "irmin_store" in
    ignore (run (S.create_compact_store store ~expected_commit:(run (S.get_commit_hash store) |> Option.get) ~target:replay) |> ok);
    Opening_cipher.copy store replay;
    let head = P.point store 11 opening.C.certificate.header.ts in
    let height = head.epoch_id + 1 in
    let nonce = (K.Ledger.find (K.Ledger.create store) owner.address).nonce in
    let ping at fee = body owner T.ProgramExec ~target:loaded at fee (Some "[]") "ping" in
    let stored at fee = body owner T.LegacyCall ~target:loaded at fee (Some "[]") "ping" in
    let create at pad =
      let package = compiled graph height (child pad) in
      let params = `List [`String (Base64.encode_exn package.envelope); `Int 7] in
      let message = J.to_string (`Assoc ["program_create", `String (Base64.encode_exn package.package); "params", params]) in
      package, body owner T.ProgramExec ~target:parent at 0 (Some message) "create" in
    let fit, born = create (nonce + 5) 14_000 and over, bulky = create (nonce + 6) 17_500 and _, cheap = create (nonce + 7) 14_000 in
    let policy = N.Set_rule.policy graph height |> ok in
    let admitted = Package.admit_base64 ~slots:policy.slots ~metered:policy.registered ~compiler:Package.Preview ~point_ops:true
      ~loops:true ~consts:true (Base64.encode_exn fit.package) |> Result.map_error Package.error_message |> ok in
    let born = sign owner born (Z.to_int (V.Program_record.fee (V.Program_record.of_package admitted)))
    and bulky = sign owner bulky 200_000 and cheap = sign owner cheap 1000 in
    let cost (package : Package.compiled) = Package.scalar_cost (Base64.encode_exn package.package) |> Option.get |> Z.to_int in
    need ("creation case differs fit = " ^ string_of_int (cost fit) ^ " over = " ^ string_of_int (cost over))
      (cost fit < capacity && capacity < cost over && cost over < 10_000_000);
    let book = K.Fee_opening.read graph |> ok |> Option.get in
    let saved = ref None in
    let six = List.init 6 (fun index -> ping (nonce + 1 + index) 2000) in
    let work = First_wallet.with_head head (fun () ->
      lanes graph three store head owner loaded born cheap;
      queues graph three store head opening owner loaded;
      let lane = "preverify_commit_gate:lane_budget:program:ou" in
      need "capture lane differs" (captured graph store members opening height six = Error lane
        && captured graph store members opening height (List.filteri (fun index _ -> index < 5) six) = Ok ());
      let prices = run (K.Fee_state.block store book ~parent:head) |> ok in
      let env = {X.chain_id = A.chain; epoch_id = height; proposer_addr = owner.address; validator_addrs = [];
        validator_pubkeys = []; prev_state_root = head.state_root; epoch_ts = 0.25; ready_state_root_at = None; ready_max_lag = -1} in
      let measure tx = Fee_store_case.batch store (fun () ->
        let fold = N.Set_rule.bind graph ~chain_id:A.chain ~parent:(Some opening) ~epoch:height |> ok in
        let backend = {(X.make_live_backend ~rules:graph store (K.Ledger.create store)) with X.prices = Some prices; fold;
          proof_mode = policy.standard_mode; math = policy.math} in
        let object_cost = K.Rule_graph.object_cost graph ~epoch:height = Ok K.Rule_graph.Active in
        let result = run (N.Consensus_vm_transition.process_tx ~save_receipt_raw:(fun ~tx_hash:_ ~json -> saved := Some json)
          ~backend ~env ~circle_mode:K.Rule_graph.Active ~wasm_compute_mode:K.Rule_graph.Active
          ~program_trust:V.Program_trust.empty ~object_cost tx) in
        need "reference call refused" (match result with Ok (X.Confirmed _) -> true | _ -> false);
        J.Util.(member "effort" (J.from_string (Option.get !saved)) |> to_int)) in
      let work = measure (ping (nonce + 1) capacity) in
      need "stored call work differs" (measure (stored (nonce + 1) capacity) = work);
      unread graph store opening prices env owner loaded;
      work) in
    let load = Z.to_int (V.Scalar_work.load (String.length (Base64.encode_exn (source image).envelope))) in
    let fee = (work + 999) / 1000 in
    need ("image case differs work = " ^ string_of_int work ^ " load = " ^ string_of_int load)
      (work > 1_000_000 && work < capacity && 1000 * (fee - 1) < load);
    let exact = ping (nonce + 1) fee and short = ping (nonce + 2) (fee - 1) in
    let called = stored (nonce + 3) fee and brief = stored (nonce + 4) (fee - 1) in
    let cert, why = First_wallet.with_head head (fun () ->
      block dir graph store members certify opening height owner [exact; short; called; brief]
        [short, "program_exec_failed"; brief, "program_exec_failed"]) in
    need ("short call refusal differs = " ^ List.assoc short why) (List.assoc short why = "program input effort exceeds limit");
    need ("short stored call refusal differs = " ^ List.assoc brief why) (List.assoc brief why = "program input effort exceeds limit");
    let field name raw = J.Util.member name (J.from_string raw) in
    let kept = receipts dir graph [exact; called] in
    need "exact call work differs" (List.map (Option.map (field "effort")) kept = [Some (`Int work); Some (`Int work)]
      && List.map (Option.map (field "success")) kept = [Some (`Bool true); Some (`Bool true)]);
    let next = P.point store height cert.C.certificate.header.ts in
    let _, why = First_wallet.with_head next (fun () ->
      block dir graph store members certify cert (height + 1) owner [born; bulky; cheap]
        [bulky, "program_exec_failed"; cheap, "program_exec_failed"]) in
    need ("creation refusal differs = " ^ List.assoc bulky why) (List.assoc bulky why = "program compilation work exceeds limit");
    need ("cheap creation refusal differs = " ^ List.assoc cheap why) (List.assoc cheap why = "program source fee below minimum");
    let spent = List.map (Option.map (field "effort")) (receipts dir graph [born]) in
    let used = match spent with [Some (`Int used)] -> used | _ -> 0 in
    need ("creation work differs = " ^ string_of_int used) (used > 1_000_000 && used <= capacity);
    need "created child missing" (Option.is_some (run (S.load_bytecode store (V.Program.addr_from_code fit.envelope parent 0))));
    let refused = [short; brief; bulky; cheap] in
    Printf.printf "event = table_rated work = %d load = %d exact = %d short = %d stored = %s created = %d signed = %s compile = %d over = %d cheap = %s three_profile = %s rated_profile = %s\n"
      work load fee (fee - 1) (Z.to_string called.ou) used (Z.to_string born.ou) (cost fit) (cost over) (Z.to_string cheap.ou)
      (Table_cover.profile three) (Table_cover.profile graph);
    first, work, [exact; called; born], receipts dir graph [exact; called; born], refused, rejected dir graph refused) in
  let exe = Unix.realpath Sys.executable_name in
  need "rated cold replay failed" (run (Lwt_process.exec (exe, [|exe; "--read-table-program"; dir; H.to_json first|]))
    = Unix.WEXITED 0);
  let graph = Price_lock.rules (In_channel.with_open_bin (Filename.concat dir "rules.json") In_channel.input_all) in
  need "replayed rated rows differ" (receipts copy graph kept = saved && rejected copy graph refused = written
    && List.for_all Option.is_some saved && List.for_all Option.is_some written);
  work

let owner_blocks dir profile original members certify =
  let dir = Filename.concat dir "upgrades" in
  let copy = Filename.concat dir "replay" in
  List.iter (fun path -> Unix.mkdir path 0o700) [dir; copy];
  let clone store path =
    let target = Filename.concat path "irmin_store" in
    ignore (run (S.create_compact_store store ~expected_commit:(Option.get (run (S.get_commit_hash store))) ~target) |> ok);
    Opening_cipher.copy store target in
  let owner, other = Opening_cipher.owners () in
  clone original dir;
  let first, rejected_txs, root = Fee_store_case.open_store dir (fun store ->
    let first = P.anchor store in
    let raw = packet ~owners:true ~rules:["tx_network"] ~domain:A.chain ~deploy:true store first profile in
    Out_channel.with_open_bin (Filename.concat dir "rules.json") (fun out -> output_string out raw);
    let graph = Price_lock.rules raw in
    let parent = P.first_block store graph members first 0.001 certify in
    Opening_chain.save (Filename.concat dir "11") parent [];
    clone store copy;
    let nonce (who : Cipher_payment.wallet) = (K.Ledger.find (K.Ledger.create store) who.address).nonce + 1 in
    let apply parent height payer txs kinds =
      let head = P.point store (height - 1) parent.C.certificate.header.ts in
      First_wallet.with_head head (fun () -> block dir graph store members certify parent height payer txs kinds) in
    let code = compiled graph 12 meter in
    let target = V.Program.addr_from_code code.envelope owner.address (nonce owner) in
    let tx = deployment owner ~target (nonce owner) code.package in
    let deployed, _ = apply parent 12 owner [tx] [] in
    let state () = run (S.get_program_meta store target), run (S.read store ["contracts"; target; "bytecode"]),
      S.sorted_storage_pairs (run (S.load_program_storage store target)),
      K.Ledger.find_opt (K.Ledger.create store) target in
    let initial = state () in
    let change signer n (before : Package.compiled) (after : Package.compiled) =
      let previous = Digestif.SHA256.(digest_string before.envelope |> to_hex) in
      let msg = J.to_string (`Assoc ["expected_code_hash", `String previous]) in
      body signer T.ProgramUpgrade ~target n 400_000 (Some msg) (Base64.encode_exn after.package) in
    let next = compiled graph 13 orders and final = compiled graph 14 grow in
    let foreign = change other (nonce other) code next in
    let middle, why = apply deployed 13 other [foreign] [foreign, "program_upgrade_rejected"] in
    need "foreign source upgrade changed state or reason"
      (why = [foreign, "only the program owner can upgrade"] && state () = initial);
    let n = nonce owner in
    let first_change = change owner n code next and second = change owner (n + 1) next final in
    need "two upgrades admitted to the deployment lane"
      (K.Tx_envelope.check_block_payments ~rules:graph ~chain_id:A.chain ~epoch:14 [first_change; second] =
       Error "program deployment lane full");
    let updated, _ = apply middle 14 owner [first_change] [] in
    let installed, why = apply updated 15 owner [second] [] in
    let meta, bytes, rows, balance = state () and _, _, old_rows, held = initial in
    need "successive upgrades changed state or installed a different image"
      (why = [] && (Option.get meta).owner = owner.address && (Option.get meta).check = "source" &&
       bytes = Some (Base64.encode_exn final.envelope) && rows = old_rows && balance = held);
    let renounce = sign other {foreign with T.op_type = ProgramOwner; nonce = nonce other;
      message = Some "{\"renounce\":true}"; encrypted_data = None} 2000 in
    let before = state () in
    let _, reasons = apply installed 16 other [renounce] [renounce, K.Code_owner.state_refusal] in
    need "refused owner change altered the target" (before = state () && reasons = [renounce, "only the owner can change ownership"]
      && run (S.read store ["contracts"; target; "pending_owner"]) = None);
    first, [foreign; renounce], run (S.state_hash store)) in
  let exe = Unix.realpath Sys.executable_name in
  need "owner cold replay failed" (run (Lwt_process.exec (exe, [|exe; "--read-table-program"; dir; H.to_json first|])) = Unix.WEXITED 0);
  let graph = Price_lock.rules (In_channel.with_open_bin (Filename.concat dir "rules.json") In_channel.input_all) in
  let refused = rejected dir graph rejected_txs in
  need "owner receipt or root differs on cold replay" (List.for_all Option.is_some refused &&
    rejected copy graph rejected_txs = refused && Fee_store_case.open_store copy (fun store -> run (S.state_hash store)) = root);
  Printf.printf "event = owner_blocks height = 16 cold = passed\n%!"

let check dir profile original members certify =
  let dir = Filename.concat dir "program" in
  let copy = Filename.concat dir "replay" in
  List.iter (fun root -> Unix.mkdir root 0o700) [dir; copy];
  let owner, other = Opening_cipher.owners () in
  let three, circle_work = three_row dir profile original members certify owner in
  circles dir profile original members certify owner three circle_work;
  let work = rated dir profile original members certify owner three in
  let expected_commit = run (S.get_commit_hash original) |> Option.get in
  let target = Filename.concat dir "irmin_store" in
  ignore (run (S.create_compact_store original ~expected_commit ~target) |> ok);
  Opening_cipher.copy original target;
  let plan, first, kept, saved, written = Fee_store_case.open_store dir (fun store ->
    let recorded = record store owner in
    let first = P.anchor store in
    let raw = packet ~deploy:true store first profile in
    Out_channel.with_open_bin (Filename.concat dir "rules.json") (fun out -> output_string out raw);
    let graph = Price_lock.rules raw and bare = Price_lock.rules (packet ~deploy:false store first profile) in
    let load (full, cap) = match Price_lock.rules (packet ~full ~cap ~deploy:true store first profile) with
      | rules -> if Table_cover.lane_room rules then "loaded" else "loaded above the lane"
      | exception Opening_chain.Refused why -> why in
    let loads = List.map load [true, 5_000_001; true, 5_000_000; false, 5_000_001; false, 5_000_000] in
    need ("capacity load check differs = " ^ String.concat ", " loads)
      (loads = ["program deployment capacity exceeds lane"; "loaded"; "loaded above the lane"; "loaded"]);
    let parent = P.first_block store graph members first 0.001 certify in
    Opening_chain.save (Filename.concat dir "11") parent [];
    let replay = Filename.concat copy "irmin_store" in
    ignore (run (S.create_compact_store store ~expected_commit:(run (S.get_commit_hash store) |> Option.get) ~target:replay) |> ok);
    Opening_cipher.copy store replay;
    let head = P.point store 11 parent.C.certificate.header.ts in
    let ledger = K.Ledger.create store in
    let nonce = (K.Ledger.find ledger owner.address).nonce and spare = K.Ledger.find ledger other.address in
    let height = head.epoch_id + 1 in
    let package = compiled graph height meter in
    let closed = compiled graph height shut and padded = compiled graph height heavy in
    let wider = compiled graph height (meter ^ String.make 17_500 ' ') in
    let born = V.Program.addr_from_code package.envelope owner.address (nonce + 3) in
    let call = body owner T.ProgramExec ~target:recorded (nonce + 1) 5000 (Some "[true]") "place"
    and refused = body owner T.LegacyCall ~target:recorded (nonce + 2) 3000 (Some "[false]") "place"
    and deploy = body owner T.ProgramDeploy ~target:born (nonce + 3) 0 (Some "[]") (Base64.encode_exn package.package)
    and blank = body owner T.ProgramExec ~target:recorded (nonce + 4) 1000 None "place"
    and garbled = body owner T.ProgramExec ~target:recorded (nonce + 5) 1000 (Some "[true") "place"
    and listless = body owner T.ProgramExec ~target:recorded (nonce + 6) 1000 (Some "{\"opened\":true}") "place"
    and ctor = deployment owner ~target:(V.Program.addr_from_code closed.envelope owner.address (nonce + 7)) (nonce + 7) closed.package
    and stray = deployment owner ~target:born (nonce + 8) package.package
    and wide = deployment owner ~target:(V.Program.addr_from_code padded.envelope owner.address (nonce + 9)) (nonce + 9) padded.package
    and rich = sign owner {(body owner T.ProgramExec ~target:recorded (nonce + 10) 0 (Some "[true]") "place") with amount = z 1_000_000_000} 1000
    and faulty = deployment owner ~target:(V.Program.addr_from_code package.envelope owner.address (nonce + 11)) (nonce + 11) package.package
    and poor = body other T.ProgramExec ~target:recorded (spare.nonce + 2) (Z.to_int spare.balance + 1) (Some "[true]") "place" in
    let work = Package.scalar_cost (Base64.encode_exn wider.package) |> Option.get |> Z.to_int in
    let over = sign other (deployment other ~target:(V.Program.addr_from_code wider.envelope other.address (spare.nonce + 1))
      (spare.nonce + 1) wider.package) work in
    need ("capacity case differs work = " ^ string_of_int work) (work > capacity && Z.lt (z work) spare.balance && work >= least (size over));
    let deploy = sign owner deploy (least (size deploy) + 7000) in
    let broken = body owner T.ProgramDeploy ~target:born (nonce + 3) 300_000 (Some "[]") "not a package" in
    First_wallet.with_head head (fun () ->
      gates graph store head owner [call, 1000; refused, 1000; deploy, least (size deploy)];
      let calls = J.to_string (`List [`Assoc ["to", `String recorded; "method", `String "place"; "params", `List [`Bool true]]]) in
      let batch = body owner T.MultiExec ~target:"multi_exec" (nonce + 1) 5000 (Some calls) "" in
      Opening_ingress.roles ~fees:(K.Fee_opening.read graph |> ok |> Option.get) (Table_block.runtime graph head) ledger batch;
      inputs graph store head [blank; garbled] listless broken;
      levels graph bare three store head deploy;
      routes graph bare three head deploy;
      outside graph three head owner;
      executed graph store head owner);
    let plan = [12, owner, [call; refused; deploy; blank; garbled; listless],
        [refused, "program_exec_failed"; blank, "malformed_transaction"; garbled, "program_exec_exception";
          listless, "program_exec_failed"];
      13, owner, [ctor], [ctor, "constructor_failed"];
      14, owner, [stray], [stray, "program_address_mismatch"];
      15, owner, [wide], [];
      16, owner, [rich], [rich, "insufficient_balance"];
      17, owner, [faulty], [];
      18, other, [over], [over, "program_deploy_rejected"]] in
    let last, why = List.fold_left (fun ((parent : C.parent_commit), why) (height, sender, txs, kinds) ->
      let head = P.point store (height - 1) parent.certificate.header.ts in
      let cert, refused = First_wallet.with_head head (fun () ->
        if List.mem height faults then halted graph store members parent height sender txs;
        block dir graph store members certify parent height sender txs kinds) in
      cert, why @ refused) (parent, []) plan in
    unpaid graph store members last 19 other poor;
    let limit = "Program compilation work exceeds limit" in
    need "paid refusal reasons differ" (List.assoc refused why = reason && List.assoc blank why = format
      && List.assoc stray why = "Program address does not match source package"
      && List.assoc over why = limit && List.assoc rich why = "insufficient balance for contract value");
    need "recorded Program state differs" (List.assoc "n" (run (S.load_program_storage store recorded) |> S.sorted_storage_pairs) = "8");
    need "deployed Program missing" (List.for_all (fun (tx : T.t) -> Option.is_some (run (S.load_bytecode store tx.to_)))
      [deploy; wide; faulty]);
    need "refused deployment stored" (List.for_all (fun (tx : T.t) -> Option.is_none (run (S.load_bytecode store tx.to_))) [ctor; over]);
    let field name raw = J.Util.member name (J.from_string raw) in
    let spent = match receipts dir graph [wide] with [Some raw] -> J.Util.to_int (field "effort" raw) | _ -> 0 in
    need ("minimum deployment work differs = " ^ string_of_int spent) (spent > 1_000_000 && spent <= capacity
      && Z.equal wide.ou (z (least (size wide))));
    Printf.printf "event = table_deploy signed = %s work = %d capacity = %d over = %d\n" (Z.to_string wide.ou) spent capacity work;
    let saved = receipts dir graph [call; deploy; refused; ctor; faulty] in
    need "Program receipts differ" (List.map (Option.map (field "method")) saved = [Some (`String "place"); Some (`String "constructor");
      Some (`String "place"); Some (`String "constructor"); Some (`String "constructor")]
      && List.map (Option.map (field "success")) saved
        = [Some (`Bool true); Some (`Bool true); Some (`Bool false); Some (`Bool false); Some (`Bool true)]);
    let expected = List.concat_map (fun (_, _, _, kinds) -> kinds) plan in
    let written = rejected dir graph (List.map fst expected) in
    need "rejected rows differ" (List.map (Option.map (fun (_, _, _, _, kind, _, _) -> kind)) written
      = List.map (fun (_, kind) -> Some kind) expected);
    let tip = P.point store 18 last.certificate.header.ts in
    First_wallet.with_head tip (fun () ->
      let book = K.Fee_opening.read graph |> ok |> Option.get in
      let state = Table_block.runtime graph tip and ledger = K.Ledger.create store in
      let late op = body owner op ~target:deploy.T.to_ (nonce + 12) 1000 (Some "[]") "read" in
      let epoch = Int64.of_int (tip.epoch_id + 1) and absent = "call target absent from opening" in
      let permitted op = K.Tx_envelope.permits_tx ~rules:graph ~chain_id:A.chain ~epoch (late op) in
      need "call to a later Program differs" (not (permitted T.LegacyCall) && permitted T.ProgramExec
        && state.check_ingress [late T.LegacyCall] = Error absent && Result.is_ok (state.check_ingress [late T.ProgramExec]));
      Fun.protect ~finally:Q.clear (fun () ->
        need "call to a later Program reached the pool" (staged state ledger book (late T.LegacyCall) = Error absent);
        List.iter (fun ((tx : T.t), refusal) ->
          let taken = staged state ledger book tx in
          need ("paid refusal taken again result = " ^ Result.fold ~ok:(fun () -> "staged") ~error:Fun.id taken)
            (taken = Error refusal))
          (List.map (fun tx -> tx, used) [refused; listless; ctor; stray; rich; over] @ [blank, input; garbled, input])));
    plan, first, [call; deploy; refused; ctor; faulty], saved, written) in
  let exe = Unix.realpath Sys.executable_name in
  need "Program block cold replay failed" (run (Lwt_process.exec (exe, [|exe; "--read-table-program"; dir; H.to_json first|]))
    = Unix.WEXITED 0);
  let graph = Price_lock.rules (In_channel.with_open_bin (Filename.concat dir "rules.json") In_channel.input_all) in
  let expected = List.concat_map (fun (_, _, _, kinds) -> kinds) plan in
  need "replayed Program receipts differ" (receipts copy graph kept = saved);
  need "replayed rejected rows differ" (rejected copy graph (List.map fst expected) = written
    && List.for_all Option.is_some written);
  let txs = List.concat_map (fun (_, _, txs, _) -> txs) plan in
  let count keep = List.length (List.filter keep txs) in
  Printf.printf "event = table_program blocks = %d calls = %d deploys = %d refused = %d paid = %d capacity = %d three = passed cold = passed rated = passed work = %d\n"
    (List.length plan) (count (fun (tx : T.t) -> K.Resource_lanes.direct_program tx.op_type))
    (count (fun (tx : T.t) -> tx.op_type = T.ProgramDeploy)) (List.length expected)
    (List.fold_left (fun sum (tx : T.t) -> sum + Z.to_int tx.ou) 0 txs) capacity work