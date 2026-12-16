(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module S = K.Store_irmin
module H = K.Head_record
module T = K.Transaction
module C = Octra_consensus.C_types
module V = Octra_vm
module N = Octra_node_runtime
module L = K.Resource_lanes
module R = K.Rule_graph
module P = Price_payment
module A = Opening_payment
module J = Yojson.Safe
module X = K.Epoch_exec
module G = Table_program
module Package = V.Program_package

let run = Lwt_main.run
let ok = A.ok
let need = A.require
let z = Z.of_int

let capacity = 5_000_000

let domain = "table.link"

let tags = ["program_factory"; "archived_calls"; "program_bytes"; "program_xcalls"]

let counter = "program Counter { state { n: int } constructor() { self.n = 0 } " ^
  "public fn bump(): int { self.n = self.n + 1 return self.n } }"

let pull pad = "program Pull { public fn pull(target: address): int { let first = call(target, \"bump\") " ^
  "return to_int(first) } }" ^ String.make pad ' '

let image = "program Image { state { n: int } constructor() { self.n = 1 } public fn ping(): int { return self.n } " ^
  "public fn pad(): string { return \"" ^ String.make 64_500 'x' ^ "\" } }"

let child = "program Child { state { number: int } constructor(n: int) { require(n > 0, \"positive\") self.number = n } " ^
  "public fn ping(): int { return self.number } public fn pad(): string { return \"" ^ String.make 64_500 'y' ^ "\" } }"

let install store (owner : Cipher_payment.wallet) body =
  let package = Source_case.compile body in
  let admitted = Package.admit_base64 ~compiler:Package.Preview ~point_ops:true ~metered:true ~loops:true ~consts:true
    (Base64.encode_exn package.package) |> Result.map_error Package.error_message |> ok in
  let journal = V.Program_journal.create () in
  let target, made = V.Program.deploy ~journal ~admitted:admitted.program store owner.address "CUSTOM" [||]
    package.envelope 1000 in
  need "linked target refused" made.success;
  Fee_store_case.batch store (fun () -> V.Program_store.stage store journal; run (S.commit_epoch_batch store "linked target"));
  target, package

let signed scope (owner : Cipher_payment.wallet) op_type ~target nonce fee message data =
  K.Tx_signature.sign scope T.{from = owner.address; to_ = target; public_key = Some owner.public; amount = Z.zero; nonce;
    ou = z fee; timestamp = 0.25; signature = ""; op_type; message; encrypted_data = Some data} owner.signing

let measure graph store (parent : C.parent_commit) (head : H.t) (tx : T.t) =
  let height = head.epoch_id + 1 in
  let book = K.Fee_opening.read graph |> ok |> Option.get in
  let prices = run (K.Fee_state.block store book ~parent:head) |> ok in
  let policy = N.Set_rule.policy graph height |> ok in
  let env = {X.chain_id = A.chain; epoch_id = height; proposer_addr = tx.from; validator_addrs = []; validator_pubkeys = [];
    prev_state_root = head.state_root; epoch_ts = 0.25; ready_state_root_at = None; ready_max_lag = -1} in
  let saved = ref None in
  Fee_store_case.batch store (fun () ->
    let fold = N.Set_rule.bind graph ~chain_id:A.chain ~parent:(Some parent) ~epoch:height |> ok in
    let backend = {(X.make_live_backend ~rules:graph store (K.Ledger.create store)) with X.prices = Some prices; fold;
      proof_mode = policy.standard_mode; math = policy.math} in
    let object_cost = R.object_cost graph ~epoch:height = Ok R.Active in
    let result = run (N.Consensus_vm_transition.process_tx ~save_receipt_raw:(fun ~tx_hash:_ ~json -> saved := Some json)
      ~backend ~env ~circle_mode:R.Active ~wasm_compute_mode:R.Active ~program_trust:V.Program_trust.empty ~object_cost tx) in
    match result with
    | Ok (X.Confirmed _) -> J.Util.(member "effort" (J.from_string (Option.get !saved)) |> to_int)
    | Ok (X.Rejected_after_fee row) -> failwith ("measured call refused = " ^ row.reason)
    | Error (_, why) -> failwith ("measured call refused = " ^ why))

let tagged graph height =
  let active rule = rule graph ~epoch:height = Ok R.Active in
  let some = function Ok (Some _) -> true | _ -> false in
  active R.program_xcalls && active R.program_bytes && R.program_slots graph ~epoch:height ~stamp:V.Source_stamp.id = Ok R.Active
  && some (R.factory_key graph ~epoch:height) && some (R.archived_reader graph ~epoch:height)

let linked graph store members certify (opening : C.parent_commit) (head : H.t) scope owner nonce target
    (package : Package.compiled) dir =
  let height = head.epoch_id + 1 in
  let build pad =
    let request = `Assoc ["address", `String target; "method", `String "bump";
      "target_package", `String (Base64.encode_exn package.package); "source", `String (pull pad)] in
    match run (N.Program_read_rpc.compile_params_at ~rules:graph ~store ~chain_id:A.chain ~epoch:height (`List [request])) with
    | Ok built ->
      let field name = J.Util.(member name built |> to_string) in
      field "deploy_payload", Base64.decode_exn (field "program_envelope")
    | Error e -> failwith ("linked build refused = " ^ e.K.Rpc.message) in
  let bare, _ = build 0 in
  let payload, caller = build (63_000 - String.length (Base64.decode_exn bare)) in
  let least = G.least (String.length payload) in
  let to_ = V.Program.addr_from_code caller owner.Cipher_payment.address (nonce + 1) in
  let deploy fee = signed scope owner T.ProgramDeploy ~target:to_ (nonce + 1) fee (Some "[]") payload in
  let tx = deploy least and under = deploy (least - 1) in
  let book = K.Fee_opening.read graph |> ok |> Option.get in
  let prices = run (K.Fee_state.block store book ~parent:head) |> ok in
  let rate = K.Fee_state.call_rate ~rules:graph ~chain_id:A.chain (Int64.of_int height) (Some prices) |> ok in
  let cap = R.deploy_capacity ~rules:graph ~chain_id:A.chain height |> ok in
  let limit (tx : T.t) = N.Program_work.deployment_limit ?capacity:cap ~rate true tx in
  let load = N.Program_link.image_load payload in
  need ("linked load differs load = " ^ Z.to_string load) (Z.gt load (z L.vm_floor) && least < L.vm_floor);
  need "linked limits differ" (limit tx = capacity && limit under = max L.vm_floor (least - 1));
  let quote = Fee_quote.quote ~size:(String.length payload) (Fee_quote.reader graph store head) "program_deploy" in
  need ("linked deployment quote differs quote = " ^ J.to_string quote)
    (Fee_quote.field "work_cap" quote = `String (string_of_int capacity) && Fee_quote.number "work_cap" quote = limit tx
      && Fee_quote.number "minimum" quote = least);
  Printf.printf "event = table_link_quote work_cap = %d minimum = %d limit = %d\n%!"
    (Fee_quote.number "work_cap" quote) least (limit tx);
  let reserve = G.lane_reserve graph head L.Program_deploy in
  need "linked lane reserve differs" (reserve tx = Ok (z capacity) && reserve under = Ok (z L.vm_floor));
  let check ?(scalar = true) (tx : T.t) = N.Program_link_input.check_signed ~rules:graph ~epoch:height ~store
    ~journal:(V.Program_journal.create ()) ~scalar ~limit:(z (limit tx)) tx in
  let checked = match check tx with
    | Ok (checked : N.Program_link_input.checked) -> checked
    | Error why -> failwith ("linked check differs = " ^ why) in
  need "linked check differs" (Z.gt checked.N.Program_link_input.spent load && Z.lt checked.N.Program_link_input.spent (z capacity));
  need "linked check took the short limit" (check under = Error "linked input exceeds requested work");
  need "linked check ignored the executor scalar mode" (check ~scalar:false tx = Error "Program scalar work is not active");
  let pool tx = run (N.Tx_view.payload_check ~at:(graph, Int64.of_int height) ~limits:N.Tx_view.payload_limits tx) in
  need "pool refused the linked payload" (pool tx = Ok ());
  need "pool took the short linked payload" (pool under = Error ("malformed_transaction", "malformed or oversized encrypted_data"));
  let file = `Assoc ["path", `String "main.aml"; "source", `String G.meter] in
  let base = ["main", `String "main.aml"; "files", `List [file]; "program", `Bool true] in
  let compile fields = match run (N.Program_read_rpc.compile_files_at ~rules:graph ~chain_id:A.chain ~epoch:height
    (`List [`Assoc fields])) with
    | Ok value -> value
    | Error e -> failwith ("compile refused = " ^ e.K.Rpc.message) in
  let plain = J.Util.(member "deploy_payload" (compile base) |> to_string) in
  let shown fee = J.Util.(compile (("deploy_work", `Assoc ["ou", `String (string_of_int fee); "params", `List []]) :: base)
    |> member "deploy_work" |> member "allowance") in
  let floor = G.least (String.length plain) in
  need ("report allowance differs = " ^ J.to_string (shown floor))
    (shown floor = `String (string_of_int capacity) && shown (floor - 1) = `String (string_of_int L.vm_floor));
  let cert, _ = First_wallet.with_head head (fun () ->
    G.block dir graph store members certify opening height owner [tx] []) in
  let spent = match G.receipts dir graph [tx] with
    | [Some raw] -> J.Util.(member "effort" (J.from_string raw) |> to_int)
    | _ -> 0 in
  need ("linked deployment work differs = " ^ string_of_int spent)
    (run (S.program_exists store to_) && spent > L.vm_floor && spent <= capacity);
  cert, tx, Z.to_string load, least, spent, floor

let paid graph store members certify (parent : C.parent_commit) (head : H.t) owner nonce make dir =
  let height = head.epoch_id + 1 in
  let work = First_wallet.with_head head (fun () -> measure graph store parent head (make nonce 10_000)) in
  let fee = (work + 999) / 1000 in
  let exact : T.t = make nonce fee and short = make (nonce + 1) (fee - 1) in
  need ("paid call reserve differs work = " ^ string_of_int work)
    (work > L.vm_floor && G.lane_reserve graph head L.Program exact = Ok (L.granted L.Program exact.ou)
    && Z.equal (L.granted L.Program exact.ou) (z (1000 * fee)));
  let cert, why = First_wallet.with_head head (fun () ->
    G.block dir graph store members certify parent height owner [exact; short] [short, "program_exec_failed"]) in
  cert, exact, short, work, List.assoc short why

let check dir profile original members certify =
  let dir = Filename.concat dir "link" in
  let copy = Filename.concat dir "replay" in
  List.iter (fun root -> Unix.mkdir root 0o700) [dir; copy];
  let expected_commit = run (S.get_commit_hash original) |> Option.get in
  let target = Filename.concat dir "irmin_store" in
  ignore (run (S.create_compact_store original ~expected_commit ~target) |> ok);
  Opening_cipher.copy original target;
  let owner, _ = Opening_cipher.owners () in
  let first, kept, saved, refused, written, line = Fee_store_case.open_store dir (fun store ->
    let linked_target, package = install store owner counter in
    let loaded = G.record ~body:image store owner and parent = G.record ~body:G.factory ~parent:true store owner in
    let first = P.anchor store in
    let raw = G.packet ~rules:["fhe_work"; "program_records"; "tx_network"] ~cap:capacity ~stamp:V.Source_stamp.id ~tags ~domain ~deploy:true
      store first profile in
    Out_channel.with_open_bin (Filename.concat dir "rules.json") (fun out -> output_string out raw);
    let graph = Price_lock.rules raw in
    let opening = P.first_block store graph members first 0.001 certify in
    Opening_chain.save (Filename.concat dir "11") opening [];
    let replay = Filename.concat copy "irmin_store" in
    ignore (run (S.create_compact_store store ~expected_commit:(run (S.get_commit_hash store) |> Option.get) ~target:replay) |> ok);
    Opening_cipher.copy store replay;
    let head = P.point store 11 opening.C.certificate.header.ts in
    let height = head.epoch_id + 1 in
    need "link table rate differs" (K.Fee_opening.call_rate ~rules:graph ~chain_id:A.chain (Int64.of_int height)
      = Ok (L.Signed {capacity = Some capacity}));
    need "link table tags differ" (tagged graph height);
    let scope = K.Tx_signature.assigned (Some graph) ~chain_id:A.chain ~epoch:(Int64.of_int height) |> ok in
    need "link table signature is not scoped" (match scope with Scoped _ -> true | Network _ -> false);
    let nonce = (K.Ledger.find (K.Ledger.create store) owner.address).nonce in
    let deployed, deploy, load, least, spent, floor =
      linked graph store members certify opening head scope owner nonce linked_target package dir in
    let next = P.point store height deployed.C.certificate.header.ts in
    let ping at fee = signed scope owner T.ProgramExec ~target:loaded at fee (Some "[]") "ping" in
    let direct, exact, short, work, refusal = paid graph store members certify deployed next owner (nonce + 2) ping dir in
    let envelope = (G.source image).envelope in
    need ("direct call measure differs work = " ^ string_of_int work)
      (work >= 16 * String.length envelope && work < 16 * String.length (Base64.encode_exn envelope));
    let made = V.Oct_compile.compile_program child in
    need ("child compile differs = " ^ Option.value made.error ~default:"") (made.error = None);
    let code = made.V.Oct_compile.bytecode in
    let create = signed scope owner T.ProgramExec ~target:parent (nonce + 4) 2000
      (Some (J.to_string (`List [`String (Base64.encode_exn code); `Int 7]))) "create" in
    let before = P.point store (height + 1) direct.C.certificate.header.ts in
    let born, _ = First_wallet.with_head before (fun () ->
      G.block dir graph store members certify direct (height + 2) owner [create] []) in
    let kid = V.Program.addr_from_code code parent 0 in
    need "factory child missing" (run (S.program_exists store kid));
    let after = P.point store (height + 2) born.C.certificate.header.ts in
    let epoch = Int64.of_int (height + 3) in
    let order at fee = signed scope owner T.LegacyCall ~target:kid at fee (Some "[]") "ping" in
    let probe = order (nonce + 5) 1000 in
    need "child call not permitted" (K.Tx_envelope.permits_tx ~rules:graph ~chain_id:A.chain ~epoch probe
      && Result.is_ok (N.Tx_view.bft_op_check ~at:(graph, epoch) ~bft_mode:true probe)
      && N.Consensus_proposal.first_disabled_bft_tx ~rules:graph ~chain_id:A.chain ~epoch [probe] = None
      && K.Tx_envelope.program_destination graph ~epoch:(height + 3) T.LegacyCall kid = Ok R.Prior);
    let _, called, brief, child_work, child_refusal = paid graph store members certify born after owner (nonce + 5) order dir in
    let input = "program input effort exceeds limit" in
    need ("paid refusal reasons differ direct = " ^ refusal ^ " child = " ^ child_refusal)
      (refusal = input && child_refusal = input);
    let kept = [deploy; exact; create; called] and refused = [short; brief] in
    let line = Printf.sprintf "event = table_link capacity = %d load = %s signed = %d linked_work = %d report_floor = %d direct_work = %d child = %s child_work = %d"
      capacity load least spent floor work kid child_work in
    first, kept, G.receipts dir graph kept, refused, G.rejected dir graph refused, line) in
  let exe = Unix.realpath Sys.executable_name in
  need "link cold replay failed" (run (Lwt_process.exec (exe, [|exe; "--read-table-program"; dir; H.to_json first|]))
    = Unix.WEXITED 0);
  let graph = Price_lock.rules (In_channel.with_open_bin (Filename.concat dir "rules.json") In_channel.input_all) in
  need "replayed link rows differ" (G.receipts copy graph kept = saved && G.rejected copy graph refused = written
    && List.for_all Option.is_some saved && List.for_all Option.is_some written);
  print_endline (line ^ " cold = passed")