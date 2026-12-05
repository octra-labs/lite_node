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
module J = Yojson.Safe
module X = K.Epoch_exec
module L = K.Resource_lanes
module G = Table_program

let run = Lwt_main.run
let ok = A.ok
let need = A.require
let z = Z.of_int

let heavy = "program Heavy { state { n: int } constructor() { self.n = 1 } public fn bump(): int { self.n += 1 return self.n } " ^
  "public fn pad(): string { return \"" ^ String.make 90_000 'x' ^ "\" } }"

let extra = "program Extra { state { n: int } constructor() { self.n = 1 } public fn ping(): int { return self.n } }"

let stored = "program Stored { state { n: int } constructor() { self.n = 100 } public fn bump(): int { self.n += 1 return self.n } }"

let kid = "program Kid { state { number: int } constructor(n: int) { require(n > 0, \"positive\") self.number = n } " ^
  "public fn bump(): int { self.number = self.number + 1 return self.number } }"

let tags = ["program_factory"; "archived_calls"; "program_bytes"]

let checked = "target has no checked Program profile"

let image store (owner : Cipher_payment.wallet) nonce source =
  let compiled = V.Oct_compile.compile source in
  Option.iter failwith compiled.error;
  let journal = V.Program_journal.create () in
  let address, made = V.Program.deploy ~journal store owner.address "CUSTOM" [||] compiled.bytecode nonce in
  need "test Program refused" made.success;
  address, journal

let install store owner source =
  let address, journal = image store owner 2000 source in
  Fee_store_case.batch store (fun () -> V.Program_store.stage store journal; run (S.commit_epoch_batch store "heavy Program"));
  address

let archive store owner =
  let address = install store owner stored in
  Fee_store_case.batch store (fun () ->
    let meta = run (S.get_program_meta store address) |> Option.get in
    let raw = Base64.decode_exn (run (S.load_bytecode store address) |> Option.get) ^ "\000" in
    run (S.deploy_program store ~address ~code_hash:Digestif.SHA256.(to_hex (digest_string raw)) ~version:meta.version
      ~owner:meta.owner ~ctype:meta.ctype ~check:meta.check ~bytecode_b64:(Base64.encode_exn raw));
    run (S.commit_epoch_batch store "archived image"));
  address

let short = "program input effort exceeds limit"

let absent = "call target absent from opening"

let message ?(wrap = false) calls =
  let list = `List (List.map (fun (target, name, params) ->
    `Assoc ["to", `String target; "method", `String name; "params", `List params]) calls) in
  J.to_string (if wrap then `Assoc ["calls", list] else list)

let batch ?wrap (owner : Cipher_payment.wallet) nonce fee calls =
  G.sign owner {(G.body owner T.MultiExec ~target:"multi_exec" nonce 0 (Some (message ?wrap calls)) "") with T.encrypted_data = None} fee

let field name = function `Assoc fields -> Option.value (List.assoc_opt name fields) ~default:`Null | _ -> `Null

let calls raw = J.Util.(to_list (member "calls" (J.from_string raw)))

let process ?(setup = ignore) rules store (opening : C.parent_commit) (head : H.t) prices read (tx : T.t) =
  let height = head.epoch_id + 1 in
  let env = {X.chain_id = A.chain; epoch_id = height; proposer_addr = tx.from; validator_addrs = [];
    validator_pubkeys = []; prev_state_root = head.state_root; epoch_ts = 0.25; ready_state_root_at = None; ready_max_lag = -1} in
  Fee_store_case.batch store (fun () ->
    setup ();
    let saved = ref None in
    let policy = N.Set_rule.policy rules height |> ok in
    let fold = N.Set_rule.bind rules ~chain_id:A.chain ~parent:(Some opening) ~epoch:height |> ok in
    let backend = {(X.make_live_backend ~rules store (K.Ledger.create store)) with X.prices; fold;
      proof_mode = policy.standard_mode; math = policy.math} in
    let object_cost = K.Rule_graph.object_cost rules ~epoch:height = Ok K.Rule_graph.Active in
    let result = run (N.Consensus_vm_transition.process_tx ~save_receipt_raw:(fun ~tx_hash:_ ~json -> saved := Some json)
      ~backend ~env ~circle_mode:K.Rule_graph.Active ~wasm_compute_mode:K.Rule_graph.Active
      ~program_trust:V.Program_trust.empty ~object_cost tx) in
    result, Option.value !saved ~default:"{}", read ())

let shown = function
  | Ok (X.Rejected_after_fee row) -> row.error_type ^ ":" ^ Z.to_string row.fee ^ ":" ^ row.reason
  | Ok (X.Confirmed _) -> "confirmed" | Error (kind, why) -> kind ^ ":" ^ why

let rated (head : H.t) value =
  let n = string_of_int value in
  match Fee_quote.answer head "program" [n; n; n; n; "signed"; n; "0"] with
  | `Assoc fields -> `Assoc (fields @ ["work_per_raw", `String "1000"; "work_cap", `String "10000000"])
  | json -> json

let gates rules epoch tx = K.Tx_envelope.permits_tx ~rules ~chain_id:A.chain ~epoch tx,
  Result.is_ok (N.Tx_view.bft_op_check ~at:(rules, epoch) ~bft_mode:true tx),
  N.Consensus_proposal.first_disabled_bft_tx ~rules ~chain_id:A.chain ~epoch [tx] = None

let pooled graph (head : H.t) txs =
  let epoch = Int64.of_int (head.epoch_id + 1) in
  let state = Table_block.runtime graph head in
  let refused = List.filter (fun tx -> gates graph epoch tx <> (true, true, true)
    || Result.is_error (state.check_ingress [tx])) txs in
  need ("tagged pool check differs refused = " ^ String.concat "," (List.map T.hash refused)) (refused = [])

let accepts graph three (head : H.t) (owner : Cipher_payment.wallet) nonce orders =
  let epoch = Int64.of_int (head.epoch_id + 1) in
  let fair = batch owner nonce 3000 [orders, "place", [`Bool true]; orders, "place", [`Bool true]] in
  let stray = batch owner nonce 3000 [orders, "place", [`Bool true]; owner.address, "place", [`Bool true]] in
  let wrapped = batch ~wrap:true owner nonce 3000 [orders, "place", [`Bool true]; owner.address, "place", [`Bool true]] in
  let open_to rules = gates rules epoch in
  need "signed table refuses multi_exec" (Sys.getenv_opt "OCTRA_BFT_RELEASE_PROFILE" = None
    && Sys.getenv_opt "OCTRA_BFT_ADMIT_OPS" = None && open_to graph fair = (true, true, true));
  need "batch target outside the catalog accepted" (open_to graph stray = (false, false, false)
    && open_to graph wrapped = (false, false, false));
  need "batch rule differs" (K.Tx_envelope.batch_rule graph ~epoch = Ok true && K.Tx_envelope.batch_rule three ~epoch = Ok false);
  need "three row table accepts multi_exec" (open_to three fair = (false, false, false)
    && N.Tx_view.bft_op_check ~at:(three, epoch) ~bft_mode:true fair = Error ("unsupported_operation", T.bft_reject_reason T.MultiExec));
  let state = Table_block.runtime graph head in
  need "pool batch check differs" (Result.is_ok (state.check_ingress [fair]) && state.check_ingress [stray] = Error absent
    && state.check_ingress [wrapped] = Error absent);
  let reserve rules tx = G.lane_reserve rules head L.Program tx in
  need "batch reserve differs" (reserve graph (batch owner 1 5000 [orders, "place", [`Bool true]]) = Ok (z 5_000_000));
  need "three row batch reserve differs" (reserve three (batch owner 1 5000 [orders, "place", [`Bool true]]) = Ok (z 1_000_000))

let work_reply rules store head orders =
  match run (N.Fee_read_rpc.program_info ~opening_fees:(fun () -> None) ~trust:V.Program_trust.empty ~validator:(fun () -> false)
    ~head:(fun () -> head) ~rules ~store ~ledger:(K.Ledger.create store)
    (`List [`String orders; `String "call_work"])) with
  | Ok json -> json
  | Error (e : K.Rpc.rpc_error) -> `String e.message

let folded (head : H.t) =
  let index = Fee_store_case.index in
  {head with H.state_root = K.Epoch_index_commitment.folded_state_root ~ledger_state_root:(H.ledger_state_root head)
    ~epoch_index_root:index; epoch_index_hash = Some index; epoch_index_root = Some index}

let field_text name json = match field name json with `String value -> value | value -> J.to_string value

let unavailable = `String "service unavailable"

let parents graph store (head : H.t) orders =
  let parent = folded head and ledger = run (S.state_hash store) in
  let reply = work_reply graph store (Some parent) orders in
  let quote = Fee_quote.quote (Fee_quote.reader graph store parent) "program_exec" in
  need ("work and quote parents differ work = " ^ J.to_string reply ^ " quote = " ^ J.to_string quote)
    (field_text "parent_epoch" reply = string_of_int head.epoch_id && field_text "parent_epoch" quote = field_text "parent_epoch" reply
      && field "parent_root" reply = `String parent.state_root && field "parent_root" quote = field "parent_root" reply
      && field "ledger_root" reply = `String ledger && String.length ledger = 128 && ledger <> parent.state_root);
  let other = String.make 128 'a' in
  let refused at = work_reply graph store at orders = unavailable in
  let cases = [
    "none", refused None;
    "epoch", refused (Some {parent with epoch_id = parent.epoch_id + 1});
    "ledger", refused (Some (folded {head with state_root = other; ledger_state_root = Some other}));
    "fold", refused (Some {parent with state_root = String.make 64 'c'})] in
  need ("work reply refusals differ cases = " ^ String.concat "," (Fee_quote.failed cases)) (Fee_quote.failed cases = []);
  Printf.printf "event = table_batch_parent epoch = %d parent_root = %s ledger_root = %s refused = %d\n%!"
    head.epoch_id parent.state_root ledger (List.length cases);
  reply

let moved graph store (head : H.t) (next : H.t) orders sent =
  let parent = folded next in
  let quote = Fee_quote.quote (Fee_quote.reader graph store parent) "program_exec" in
  let late = work_reply graph store (Some (folded head)) orders and reply = work_reply graph store (Some parent) orders in
  need ("moved head binding differs late = " ^ J.to_string late ^ " sent = " ^ J.to_string sent ^ " quote = "
    ^ J.to_string quote ^ " reply = " ^ J.to_string reply)
    (late = unavailable && next.epoch_id = head.epoch_id + 1 && field_text "parent_epoch" quote = string_of_int next.epoch_id
      && field_text "parent_epoch" sent <> field_text "parent_epoch" quote && field "parent_root" sent <> field "parent_root" quote
      && field_text "parent_epoch" reply = field_text "parent_epoch" quote && field "parent_root" reply = field "parent_root" quote
      && field "ledger_root" reply <> field "ledger_root" sent);
  Printf.printf "event = table_batch_moved before = %d after = %d late = unavailable sent_root = %s quote_root = %s\n%!"
    head.epoch_id next.epoch_id (field_text "parent_root" sent) (field_text "parent_root" quote)

let quotes graph three store (head : H.t) orders =
  let read = Fee_quote.reader graph store head in
  let ask form ?wrap count = Fee_quote.call read (`List [`String "multi_exec";
    form (message ?wrap (List.init count (fun _ -> orders, "place", [`Bool true])))]) in
  let asked form = List.concat_map (fun wrap -> List.map (fun count -> ask form ~wrap count) [1; 2; 5]) [false; true] in
  let found = asked (fun raw -> `Assoc ["message", `String raw]) and text = asked (fun raw -> `String raw) in
  let expected = List.concat_map (fun _ -> List.map (rated head) [2000; 3000; 6000]) [false; true] in
  need ("batch quote differs: " ^ String.concat " " (List.map J.to_string found)) (found = expected);
  need ("batch string quote differs: " ^ String.concat " " (List.map J.to_string text)) (text = expected);
  let blank = Fee_quote.call read (`List [`String "multi_exec"]) in
  need ("batch quote without a message differs: " ^ J.to_string blank)
    (Fee_quote.failure (-32602) (`String "expected a multi_exec call message") blank);
  let call = Fee_quote.quote read "program_exec" and stored = Fee_quote.quote read "call" in
  need ("call rate fields differ: " ^ J.to_string call) (call = rated head 1000 && stored = rated head 1000);
  let prior params = N.Rest_read_rpc.recommended_fee_from_env ~params in
  let plain = Fee_quote.quote (Fee_quote.reader ~prior three store head) "program_exec" in
  need ("three row rate fields differ: " ^ J.to_string plain) (field "work_per_raw" plain = `String "1"
    && field "work_cap" plain = `Null && field "minimum" plain = `String "1000");
  let work rules = work_reply rules store (Some head) orders in
  let signed = work graph and plain = work three in
  need ("call work rate fields differ signed = " ^ J.to_string signed ^ " three = " ^ J.to_string plain)
    (field "work_per_raw" signed = `String "1000" && field "work_cap" signed = `String "10000000"
      && field "work_per_raw" plain = `String "1" && field "work_cap" plain = `Null
      && field "parent_epoch" signed = field "parent_epoch" plain && field "image_work" signed = field "image_work" plain);
  parents graph store head orders

let executor graph three store (opening : C.parent_commit) (head : H.t) (owner : Cipher_payment.wallet) orders bulk =
  let height = head.epoch_id + 1 in
  let state target = List.assoc "n" (run (S.load_program_storage store target) |> S.sorted_storage_pairs) in
  let book = K.Fee_opening.read graph |> ok |> Option.get in
  let block = Some (run (K.Fee_state.block store book ~parent:head) |> ok) in
  let execute ?setup ?(prices = block) rules tx = process ?setup rules store opening head prices (fun () -> state orders) tx in
  let nonce = (K.Ledger.find (K.Ledger.create store) owner.address).nonce + 1 in
  let before = state orders in
  let result, saved, after = execute graph (batch owner nonce 3000 [orders, "place", [`Bool true]; owner.address, "place", [`Bool true]]) in
  let found = shown result in
  need ("outside target ran found = " ^ found ^ " receipt = " ^ saved)
    (found = "multi_exec_failed:3000:call 1 failed: " ^ absent && calls saved = [] && after = before);
  let outside, _ = image store owner 3000 extra in
  let setup () = V.Program_store.stage store (snd (image store owner 3000 extra)) in
  let loose = batch owner nonce 3000 [orders, "place", [`Bool true]; outside, "ping", []] in
  let epoch = Int64.of_int height in
  need "three row table is not started with a declared rate" (K.Rule_graph.table_started three ~epoch
    && K.Fee_opening.call_rate ~rules:three ~chain_id:A.chain epoch = Ok L.Declared
    && K.Rule_graph.stored_program three ~epoch:height outside = Ok K.Rule_graph.Prior
    && K.Tx_envelope.check_balance ~rules:three ~chain_id:A.chain ~epoch:height [loose] = Ok ());
  let result, saved, after = execute ~setup ~prices:None three loose in
  let success row = J.Util.(to_bool (member "success" row)) in
  need ("three row batch route differs found = " ^ shown result ^ " receipt = " ^ saved)
    (shown result = "confirmed" && List.map success (calls saved) = [true; true]
      && after = string_of_int (int_of_string before + 1));
  let result, saved, after = execute ~setup graph loose in
  need ("outside Program ran found = " ^ shown result ^ " receipt = " ^ saved)
    (shown result = "multi_exec_failed:3000:call 1 failed: " ^ absent && calls saved = [] && after = before);
  let measured, saved, _ = execute graph (batch owner nonce 10_000 [bulk, "bump", []]) in
  need ("reference batch refused receipt = " ^ saved) (match measured with Ok (X.Confirmed _) -> true | _ -> false);
  J.Util.to_int (field "effort" (J.from_string saved))

let readable graph store height address =
  let reader = K.Rule_graph.archived_reader graph ~epoch:height |> Result.map_error K.Rule_graph.fault_message |> ok |> Option.get in
  let encoded = run (S.load_bytecode store address) |> Option.get in
  let raw = Base64.decode_exn encoded in
  let load archived = V.Program.priced_load ~decoded:true ?archived ~slots:true ~active:true ~limit:max_int ~spent:0 ~trusted:[]
    ~point_ops:true (Some ("binary", encoded)) in
  let refusal = Result.fold ~ok:(fun _ -> "") ~error:V.Code_check.error_message (V.Code_check.decode_deploy ~point_ops:true raw) in
  need ("archived image differs refusal = " ^ refusal) (refusal = "OCTB trailing bytes: 1"
    && Result.is_ok (V.Code_check.decode_archive ~view:false ~point_ops:true raw)
    && (match load None with Some (_, None) -> true | _ -> false)
    && (match load (Some (reader ~address)) with Some (_, Some _) -> true | _ -> false))

let compared joined direct charge =
  let shape json = List.map (fun name -> field name json) ["program"; "method"; "success"; "error"] in
  let effort json = J.Util.to_int (field "effort" json) in
  match joined, List.map J.from_string direct with
  | Some raw, ([first; second] as alone) ->
    let rows = calls raw in
    let spent = List.map effort rows in
    let efforts = Printf.sprintf "batch = %d calls = %s direct = %d,%d" (effort (J.from_string raw))
      (String.concat "," (List.map string_of_int spent)) (effort first) (effort second) in
    need ("tagged batch receipts differ " ^ efforts) (field "success" (J.from_string raw) = `Bool true
      && List.map shape rows = List.map shape alone && List.map (field "return") rows = [`String "101"; `String "101"]
      && spent = [effort first; effort second + charge] && effort (J.from_string raw) = List.fold_left ( + ) 0 spent);
    efforts
  | _ -> failwith "tagged receipts missing"

let opened dir name original =
  let dir = Filename.concat dir name in
  let copy = Filename.concat dir "replay" in
  List.iter (fun root -> Unix.mkdir root 0o700) [dir; copy];
  let expected_commit = run (S.get_commit_hash original) |> Option.get in
  let target = Filename.concat dir "irmin_store" in
  ignore (run (S.create_compact_store original ~expected_commit ~target) |> ok);
  Opening_cipher.copy original target;
  dir, copy

let started dir copy store members certify first raw =
  Out_channel.with_open_bin (Filename.concat dir "rules.json") (fun out -> output_string out raw);
  let graph = Price_lock.rules raw in
  let opening = P.first_block store graph members first 0.001 certify in
  Opening_chain.save (Filename.concat dir "11") opening [];
  let replay = Filename.concat copy "irmin_store" in
  ignore (run (S.create_compact_store store ~expected_commit:(run (S.get_commit_hash store) |> Option.get) ~target:replay) |> ok);
  Opening_cipher.copy store replay;
  graph, opening, P.point store 11 opening.C.certificate.header.ts

let replayed name dir (first : H.t) =
  let exe = Unix.realpath Sys.executable_name in
  need (name ^ " cold replay failed") (run (Lwt_process.exec (exe, [|exe; "--read-table-program"; dir; H.to_json first|]))
    = Unix.WEXITED 0);
  Price_lock.rules (In_channel.with_open_bin (Filename.concat dir "rules.json") In_channel.input_all)

let foreign graph store parent (head : H.t) (owner : Cipher_payment.wallet) old cells =
  let book = K.Fee_opening.read graph |> ok |> Option.get in
  let prices = Some (run (K.Fee_state.block store book ~parent:head) |> ok) in
  let outside, _ = image store owner 3000 extra in
  let setup () = V.Program_store.stage store (snd (image store owner 3000 extra)) in
  let at = (K.Ledger.find (K.Ledger.create store) owner.address).nonce + 1 in
  let direct = G.body owner T.LegacyCall ~target:outside at 1000 (Some "[]") "ping" in
  let loose = batch owner at 3000 [old, "bump", []; outside, "ping", []] in
  First_wallet.with_head head (fun () ->
    pooled graph head [direct; loose];
    let execute tx = process ~setup graph store parent head prices cells tx in
    let single, _, _ = execute direct in
    let result, receipt, state = execute loose in
    need ("tagged outside route differs batch = " ^ shown result ^ " direct = " ^ shown single ^ " receipt = " ^ receipt)
      (shown single = "program_exec_failed:1000:" ^ checked && shown result = "multi_exec_failed:3000:call 1 failed: " ^ checked
        && List.map (field "success") (calls receipt) = [`Bool true; `Bool false] && state = (Some "102", Some "102")))

let tagged dir profile original members certify =
  let dir, copy = opened dir "tagged" original in
  let owner, _ = Opening_cipher.owners () in
  let first, kept, saved, line = Fee_store_case.open_store dir (fun store ->
    let old = archive store owner in
    let parent = G.record ~body:G.factory ~parent:true store owner in
    let first = P.anchor store in
    let raw = G.packet ~rules:["fhe_work"; "program_records"] ~stamp:V.Source_stamp.id ~tags ~deploy:true store first profile in
    let graph, opening, head = started dir copy store members certify first raw in
    let height = head.epoch_id + 1 in
    let some = function Ok (Some _) -> true | _ -> false in
    need "tagged table rules differ" (K.Rule_graph.program_bytes graph ~epoch:height = Ok K.Rule_graph.Active
      && K.Rule_graph.program_slots graph ~epoch:height ~stamp:V.Source_stamp.id = Ok K.Rule_graph.Active
      && some (K.Rule_graph.factory_key graph ~epoch:height) && some (K.Rule_graph.archived_reader graph ~epoch:height)
      && K.Fee_opening.call_rate ~rules:graph ~chain_id:A.chain (Int64.of_int height) = Ok (L.Signed {capacity = Some G.capacity})
      && K.Tx_envelope.program_destination graph ~epoch:height T.LegacyCall old = Ok K.Rule_graph.Active);
    readable graph store height old;
    let nonce = (K.Ledger.find (K.Ledger.create store) owner.address).nonce in
    let made = V.Oct_compile.compile_program kid in
    need ("child compile differs = " ^ Option.value made.error ~default:"") (made.error = None);
    let code = made.V.Oct_compile.bytecode in
    let create = G.body owner T.ProgramExec ~target:parent (nonce + 1) 2000
      (Some (J.to_string (`List [`String (Base64.encode_exn code); `Int 100]))) "create" in
    let born, _ = First_wallet.with_head head (fun () -> G.block dir graph store members certify opening height owner [create] []) in
    let child = V.Program.addr_from_code code parent 0 in
    let cell name target = List.assoc_opt name (run (S.load_program_storage store target) |> S.sorted_storage_pairs) in
    let cells () = cell "n" old, cell "number" child in
    need "tagged child differs" (run (S.program_exists store child) && cells () = (Some "100", Some "100")
      && K.Tx_envelope.program_destination graph ~epoch:(height + 1) T.LegacyCall child = Ok K.Rule_graph.Prior);
    let pair = batch owner (nonce + 2) 3000 [old, "bump", []; child, "bump", []] in
    let before = run (S.load_program_storage store old) |> S.sorted_storage_pairs in
    let next = P.point store height born.C.certificate.header.ts in
    let batched, _ = First_wallet.with_head next (fun () ->
      pooled graph next [pair];
      G.block dir graph store members certify born (height + 1) owner [pair] []) in
    let written = run (S.load_program_storage store old) |> S.sorted_storage_pairs
      |> List.filter (fun cell -> not (List.mem cell before)) |> List.length in
    let charge = 32 * (1 + written) in
    need "tagged batch effects differ" (cells () = (Some "101", Some "101"));
    let call at target = G.body owner T.LegacyCall ~target at 1000 (Some "[]") "bump" in
    let alone = [call (nonce + 3) old; call (nonce + 4) child] in
    let after = P.point store (height + 1) batched.C.certificate.header.ts in
    let direct, _ = First_wallet.with_head after (fun () ->
      pooled graph after alone;
      G.block dir graph store members certify batched (height + 2) owner alone []) in
    need "tagged direct effects differ" (cells () = (Some "102", Some "102"));
    let kept = pair :: alone in
    let saved = G.receipts dir graph kept in
    let efforts = compared (List.hd saved) (List.filter_map Fun.id (List.tl saved)) charge in
    foreign graph store direct (P.point store (height + 2) direct.C.certificate.header.ts) owner old cells;
    let line = Printf.sprintf "event = table_batch_tagged image = %s child = %s copy = %d %s" old child charge efforts in
    first, kept, saved, line) in
  let graph = replayed "tagged" dir first in
  need "replayed tagged rows differ" (G.receipts copy graph kept = saved && List.for_all Option.is_some saved);
  print_endline (line ^ " cold = passed")

let check dir profile original members certify =
  let dir, copy = opened dir "batch" original in
  tagged dir profile original members certify;
  let owner, _ = Opening_cipher.owners () in
  let first, work, kept, saved, refused, written = Fee_store_case.open_store dir (fun store ->
    let orders = G.record store owner in
    let bulk = install store owner heavy in
    let first = P.anchor store in
    let three = Price_lock.rules (G.packet ~full:false ~deploy:false store first profile) in
    let graph, opening, head = started dir copy store members certify first (G.packet ~deploy:true store first profile) in
    let height = head.epoch_id + 1 in
    let nonce = (K.Ledger.find (K.Ledger.create store) owner.address).nonce in
    let work, sent = First_wallet.with_head head (fun () ->
      accepts graph three head owner (nonce + 1) orders;
      let sent = quotes graph three store head orders in
      executor graph three store opening head owner orders bulk, sent) in
    need ("batch work case differs work = " ^ string_of_int work) (work > 1_500_000 && work <= 2_000_000);
    let three_calls = batch owner (nonce + 1) 4000 (List.init 3 (fun _ -> orders, "place", [`Bool true])) in
    let single = batch owner (nonce + 2) 2000 [bulk, "bump", []] in
    let pair = batch owner (nonce + 3) 3000 [bulk, "bump", []; bulk, "bump", []] in
    let applied, why = First_wallet.with_head head (fun () ->
      G.block dir graph store members certify opening height owner [three_calls; single; pair] [pair, "multi_exec_failed"]) in
    need ("pair refusal differs = " ^ List.assoc pair why) (List.assoc pair why = "call 1 failed: " ^ short);
    moved graph store head (P.point store height applied.C.certificate.header.ts) orders sent;
    let kept = G.receipts dir graph [three_calls; single; pair] in
    let shown = List.map (Option.value ~default:"none") kept in
    let success raw = J.Util.to_bool (field "success" (J.from_string raw)) in
    let call_rows raw = List.map (fun row -> J.Util.(to_bool (member "success" row), member "error" row)) (calls raw) in
    need ("batch receipts differ = " ^ String.concat " " shown) (match shown with
      | [three_raw; single_raw; pair_raw] -> success three_raw && List.length (calls three_raw) = 3 && success single_raw
        && not (success pair_raw) && call_rows pair_raw = [true, `Null; false, `String short]
      | _ -> false);
    let state target = List.assoc "n" (run (S.load_program_storage store target) |> S.sorted_storage_pairs) in
    need ("batch effects differ orders = " ^ state orders ^ " heavy = " ^ state bulk) (state orders = "10" && state bulk = "2");
    Printf.printf "event = table_batch work = %d three = %s single = %s pair = %s\n" work
      (Z.to_string three_calls.ou) (Z.to_string single.ou) (Z.to_string pair.ou);
    first, work, [three_calls; single; pair], kept, [pair], G.rejected dir graph [pair]) in
  let graph = replayed "batch" dir first in
  need "replayed batch rows differ" (G.receipts copy graph kept = saved && G.rejected copy graph refused = written
    && List.for_all Option.is_some saved && List.for_all Option.is_some written);
  Printf.printf "event = table_batch status = passed cold = passed work = %d\n" work