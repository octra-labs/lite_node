(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module P = Result_payment
module A = Opening_payment
module C = Octra_core
module V = Octra_vm
module N = Octra_node_runtime
module S = C.Store_irmin
module T = C.Transaction
module L = C.Ledger

let run = P.run
let need = P.need
let ok = P.ok

let factory = "program Factory { state { made: bool } constructor() { self.made = false } " ^
  "public fn create(code: string, n: int): address { self.made = true return deploy(code, n) } }"

let deployment_table profile first =
  let module W = Octra_net.Oce1 in
  let circle, pvac, fhe, rows = Price_opening.terms "1" in
  let strings = List.map (fun x -> `String x) in
  let price = `List ([`String "program_work"; `List (strings ["10000"; "40000"; "8"; "2"; "9"])]
    @ strings ["2000000"; "300000"; "41"]) in
  let wire head = Opening_pair.table ~extra:["program_result"; "program_source"; "tx_envelope"; "vm_bytes";
    "proof_exec"; "scalar_work"; "private_payload"; "tx_network"; "circle"; "wasm_compute"] head
    ^ W.encode (fun buf ->
      W.put_string buf "deploy_capacity"; W.put_u64 buf (Int64.of_int C.Rule_graph.vm_floor);
      List.iter (W.put_string buf) ["program_calls"; "private_work"]; W.put_u64 buf 8123L;
      List.iter (W.put_string buf) ["verification_prices"; rows [circle; pvac "17"; fhe; price]; "tx_domain"; "rehearsal.deploy"]) in
  Price_opening.assigned ~ready:Opening_pair.ready ~profile wire first

let ordered _dir profile store members certify =
  let module Package = V.Program_package in
  let first = Price_payment.anchor store in
  let rules = deployment_table profile first in
  let seal = Price_payment.first_block store rules members first 0.001 certify in
  let head = Price_payment.point store (first.epoch_id + 1) seal.certificate.header.ts in
  let book = C.Fee_opening.read rules |> ok |> Option.get in
  let block = run (C.Fee_state.input_block store book head) |> ok in
  let owner, _ = Opening_cipher.owners () in
  let policy = N.Set_rule.policy rules (head.epoch_id + 1) |> ok in
  let compiler = Package.compiler_mode ~preview:policy.fhe_work policy.program_mode in
  let metered = policy.registered and loops = policy.proof_exec = Active and point_ops = policy.standard_mode = Active in
  let package = Package.compile_source_fields ~slots:policy.slots ~view:false ~metered ~loops ~compiler ~point_ops
    ~main:"main.aml" ~sources:[Package.{path = "main.aml"; body = "program Meter { state { n: int } constructor() { self.n = 17 } }"}]
    |> Result.map_error Package.error_message |> ok in
  let order = T.{from = owner.address; to_ = V.Program.addr_from_code package.envelope owner.address 1;
    amount = Z.zero; nonce = 1; timestamp = 0.25; op_type = ProgramDeploy;
    encrypted_data = Some (Base64.encode_exn package.package); message = Some "[]";
    public_key = Some owner.public; signature = ""; ou = {vm_budget = Z.of_int 120000; max_fee = Z.of_int 600000}} in
  let module E = Mirage_crypto_ec.Ed25519 in
  let key = E.priv_of_octets (Base64.decode_exn owner.signing) |> Result.get_ok in
  let sign scope = T.Budgeted {order with signature = Base64.encode_exn (E.sign ~key (C.Tx_signature.order_bytes scope order |> ok))} in
  let request = sign (Scoped (A.chain, "rehearsal.deploy")) in
  let pool tx = run (C.Fee_state.pool_order store block ~rules ~head:(fun () -> Some head) (T.request_wire tx)) in
  need "constructor accepted another signing domain"
    (pool (sign (Scoped (A.chain, "rehearsal.other"))) = Error "fee order signature differs");
  let checked, reserve = pool request |> ok in
  need "constructor reservation differs" (T.Budgeted checked = request && reserve.work = order.ou.vm_budget
    && Z.leq reserve.held order.ou.max_fee);
  let observe () = run (S.get_commit_hash store), run (S.state_hash store), run (S.get_account store order.from),
    run (S.get_account store order.to_), run (S.load_bytecode store order.to_) in
  let saved = observe () in
  let encoded = Option.get checked.encrypted_data in
  let source = Package.admit_base64 ~slots:policy.slots ~metered ~loops ~compiler ~point_ops
    ~consts:(policy.program_records = Active) encoded |> Result.map_error Package.error_message |> ok in
  let spent = Package.scalar_cost encoded |> Option.get |> Z.to_int in
  let journal = V.Program_journal.create () in
  let address, result = run (V.Program.deploy_async ~journal ~spent ~limit:(Z.to_int reserve.work)
    ~ctx:{V.Program_vm.default_ctx with scalar_work = policy.scalar_work} ~admitted:source.program
    ~params:(V.Call_plan.parse_deploy_params checked.message) store checked.from "CUSTOM"
    (V.Code_check.code source.program) source.envelope checked.nonce) in
  need "test constructor did not write state" (result.success && result.effort_used > spent && address = checked.to_
    && V.Program_journal.has_deploy journal address && observe () = saved);
  let due = Z.max reserve.minimum (Z.mul reserve.price (Z.of_int result.effort_used)) in
  let _, pass, _, _ = Price_method.preview rules store members (Some seal) head order.timestamp in
  let preview capture =
    let result = pass capture (C.Preverify_commit.create []) [request] in
    need "deployment preview wrote its parent" (saved = observe ());
    result in
  let author = preview true in
  let verifier = preview false in
  let status = function Ok _ -> "accepted" | Error why -> why in
  Printf.printf "event = signed_deploy held = %s work = %d expected = %s author = %s verifier = %s\n%!"
    (Z.to_string reserve.held) result.effort_used (Z.to_string due) (status author) (status verifier);
  let a, _ = ok author and v, _ = ok verifier in
  need "signed constructor not confirmed" (List.map fst a.artifacts.confirmed = [request] && a.artifacts.rejected = []);
  need "signed constructor payment differs" (a.artifacts = v.artifacts && a.post_state_root = v.post_state_root
    && Z.equal a.artifacts.confirmed_fees due)

let host graph store ledger target raw =
  let module VM = V.Program_vm in
  let module Shell = N.Consensus_epoch_vm_shell in
  List.iter (fun epoch -> List.iter (fun async ->
    let effects = V.Tx_effects.create ~ledger ~store in
    let journal = V.Tx_effects.program effects in
    let ctx = Shell.make_live_program_ctx ~rules:(Some graph) {
      value_journal = V.Tx_effects.value effects; program_journal = journal; store; get_fhe_pubkey = (fun _ -> None);
      trusted_program_keys = V.Program_trust.empty; proof_mode = Prior; fhe_work = Prior; proof_exec = Prior;
      proof_key = Prior; vm_bytes = Prior; wasm_float = Prior; math = true; object_cost = false;
      current_epoch = epoch; epoch_time_ms = 8000L; tree_hash = ""; node_id = target; tx_hash = ""} in
    let scope = VM.{site = None; depth = 1; limit = Some 1_000_000; memory = None; bytes = None} in
    let params = [VM.VInt (Z.of_int 7)] in
    let result = if async then run (ctx.deploy_async target raw 0 scope params) else ctx.deploy_contract target raw 0 scope params in
    let child = V.Program.addr_from_code raw target 0 in
    need "factory host permission differs" (if epoch = 7 then Result.is_ok result else result = Error "program child requires checked source");
    need "factory host journal differs" (V.Program_journal.has_deploy journal child = (epoch = 7));
    V.Tx_effects.discard effects) [false; true]) [7; 8]

let apply validators dir name =
  let path = Filename.concat dir in
  let graph = P.rules (In_channel.with_open_bin (path "opening") In_channel.input_all) in
  let proof, _ = Opening_chain.read (path "parent") and cert, confirmed = Opening_chain.read (path "block") in
  let receipts = Yojson.Safe.from_file (path "receipts") |> Yojson.Safe.Util.to_list |> List.map Yojson.Safe.Util.to_string in
  let rejected = (C.Tx_outcome.decode ~confirmed receipts |> ok).rejections in
  let tx = match C.Tx_outcome.executed ~confirmed rejected with [tx] -> tx | _ -> failwith "factory input differs" in
  C.Tx_signature.check (Network A.chain) tx |> ok;
  let args = match C.Json_tree.read (Option.get tx.message) with
    | `Assoc fields -> List.assoc "params" fields | json -> json in
  let bytes = match args with `List [`String code; `Int 7] -> Base64.decode_exn code | _ -> failwith "factory parameters differ" in
  let born = V.Program.addr_from_code bytes tx.to_ 0 in
  let refused = List.map (fun (r : C.Tx_outcome.rejection) -> r.tx, r.reason) rejected in
  P.opened (path name) (fun store ->
    let root = run (S.state_hash store) and ledger = L.create store in
    let anchor = P.parent_root root and parent = Some proof in
    A.verify graph validators None 7 anchor proof [];
    A.verify ~receipts graph validators parent 8 anchor cert confirmed;
    let backend, env = A.context ~index_root:C.Epoch_index_commitment.genesis_root graph store validators parent 8 8. anchor store ledger in
    let env = {env with ready_state_root_at = Some (fun _ -> Lwt.return_none)} in
    let reward = N.Consensus_reward_attribution.resolve_for_epoch ~rules:graph ~chain_id:A.chain ~epoch_id:8L
      ~proposer_addr:env.proposer_addr ~validator_pubkeys:env.validator_pubkeys parent |> ok in
    let data = C.Store_chaindata.open_chaindata ~rules:graph (path (name ^ "-journal")) in
    Fun.protect ~finally:(fun () -> C.Store_chaindata.close data) (fun () ->
      let actual, fees, _ = run (Reward_journal.apply_body ~refused ~rules:graph ~store ~ledger ~data ~reward ~parent
        ~closing_source:(Option.get backend.closing_source) ~gate:(C.Preverify_commit.create []) ~max_fhe:0
        ~ledger_root:root ~parent_root:anchor ~env ~set:validators [tx]) in
      need "factory fee or confirmation differs" (actual = confirmed && fees = tx.ou);
      run (L.flush_dirty_lwt ledger);
      run (S.commit_epoch_batch store "factory block");
      L.commit_journal ledger |> ok;
      C.Store_chaindata.commit_batch data);
    let state = run (S.state_hash store) and accepted = confirmed = [tx] in
    need "factory result root differs" (A.raw (P.block_root confirmed state) = cert.certificate.header.proposed_state_root);
    need "factory parent write differs" (List.assoc "made" (run (S.load_program_storage store tx.to_) |> S.sorted_storage_pairs)
      = string_of_bool accepted);
    let meta = run (S.get_program_meta store born) and record = run (S.read store (V.Program_record.key born)) in
    match meta, record with
    | Some m, Some r when accepted ->
      need "child source or owner differs" (m.owner = tx.to_ && m.check = "source"
        && m.code_hash = Digestif.SHA256.(to_hex (digest_string bytes))
        && Result.is_ok (C.Store_chaindata.matching_program_record m.code_hash r)
        && List.assoc "n" (run (S.load_program_storage store born) |> S.sorted_storage_pairs) = "7")
    | None, None when not accepted -> ()
    | _ -> failwith "child publication differs")

let check ~validators ~key ~address ~certify =
  let child = V.Program_package.compile_sources_at ~metered:true ~loops:true ~compiler:V.Program_package.Preview
    ~point_ops:true ~main:"main.aml" ~sources:[{path = "main.aml";
      body = "program Child { state { n: int } constructor(n: int) { self.n = n } }"}]
    |> Result.map_error V.Program_package.error_message |> ok in
  let raw = (V.Program_envelope.decode child.envelope |> Result.map_error V.Program_envelope.error_message |> ok).code in
  let owner = address 8 and secret = key 8 in
  let nonce envelope =
    let rec choose n = if n > 512 then failwith "factory address search exhausted"
      else if N.Program_spawn.non_key (V.Program.addr_from_code envelope owner n) then n else choose (n + 1) in
    choose 1 in
  let one enabled packet =
    Test_workspace.with_dir "program-birth" (fun dir ->
      let path = Filename.concat dir in
      P.opened (path "live") (fun store ->
        let base, _ = P.seed ~body:factory ~nonce store secret owner in
        let root = run (S.state_hash store) and ledger = L.create store in
        let anchor = P.parent_root root in
        let rows = P.call_rows @ ["program_records"; "fhe_work"] @ (if enabled then ["source_create"] else []) in
        let opening = P.opening validators store root true rows ["program_calls"] in
        Out_channel.with_open_bin (path "opening") (fun ch -> output_string ch opening);
        let graph = P.rules opening in
        run (S.begin_epoch_batch store);
        Fun.protect ~finally:(fun () -> S.abort_epoch_batch store) (fun () -> host graph store ledger base.to_ raw);
        let previous = certify [] 7. (fun _ -> true) None 7 validators anchor anchor [] in
        let parent = Some previous in
        let args = `List [`String (Base64.encode_exn (if packet then child.envelope else raw)); `Int 7] in
        let msg = if packet then `Assoc ["program_create", `String (Base64.encode_exn child.package); "params", args] else args in
        let tx = C.Tx_signature.sign (Network A.chain) {base with T.encrypted_data = Some "create"; ou = Z.of_int 4_000_000;
          message = Some (C.Json_tree.write msg); signature = ""} (Mirage_crypto_ec.Ed25519.priv_to_octets secret |> Base64.encode_exn) in
        let preview () = run (A.proposed ~parent_root:anchor graph store ledger validators parent 8 8. root [tx]) |> ok in
        let result = preview () and accepted = enabled && packet in
        let confirmed = List.map fst result.artifacts.confirmed in
        let receipts = match result.artifacts.rejected with
          | [] when accepted && confirmed = [tx] -> []
          | [row] when not accepted && confirmed = [] && row.charged && row.tx = tx ->
            if packet then need "unassigned creation reason differs" (row.reason = "program creation not assigned");
            [C.Tx_outcome.encode_rejection {position = 0; tx; reason = row.reason; error_type = row.error_type; charged = true}]
          | rows -> failwith (Printf.sprintf "factory preview differs: enabled = %b package = %b refused = %s" enabled packet
              (String.concat ", " (List.map (fun (row : C.Epoch_exec.tx_reject) -> row.reason) rows))) in
        let after = P.block_root confirmed result.post_state_root in
        let commit (p : Octra_consensus.C_types.propose) =
          let repeated = preview () in
          let rows = (C.Tx_outcome.decode ~confirmed receipts |> ok).rejections in
          p.header.proposed_state_root = A.raw (P.block_root confirmed repeated.post_state_root)
          && p.header.receipt_root = Octra_consensus.C_hash.receipt_root receipts
          && N.Consensus_proposal.verify_preview_partition ~inputs:[tx] ~confirmed ~rejections:rows (Ok repeated) = Ok () in
        let cert = certify receipts 8. commit parent 8 validators anchor after confirmed in
        Opening_chain.save (path "parent") previous [];
        Opening_chain.save (path "block") cert confirmed;
        Yojson.Safe.to_file (path "receipts") (`List (List.map (fun s -> `String s) receipts));
        need "factory preview wrote to its parent" (run (S.state_hash store) = root);
        let expected_commit = Option.get (run (S.get_commit_hash store)) in
        ignore (run (S.create_compact_store store ~expected_commit ~target:(path "sender")) |> ok);
        P.opened (path "sender") (fun copy ->
          let ledger = L.create copy in
          let fold = N.Set_rule.bind graph ~chain_id:A.chain ~parent ~epoch:8 |> ok in
          let backend, env = A.context graph copy validators parent 8 8. anchor copy ledger in
          run (S.begin_epoch_batch copy);
          let work = path "sender-rows" in
          Unix.mkdir work 0o700;
          let (succeeded, why), _ = Source_case.sender ~rules:graph work {backend with fold} env tx in
          need ("factory sender differs: " ^ why) (succeeded = accepted);
          let born = V.Program.addr_from_code (if packet then child.envelope else raw) tx.to_ 0 in
          let exists = run (S.read copy (V.Program_record.key born)) in
          let payer = L.find ledger owner in
          need "factory sender effects differ" (Option.is_some exists = accepted && payer.nonce = tx.nonce
            && payer.balance = Z.sub P.initial tx.ou);
          S.abort_epoch_batch copy);
        ignore (run (S.create_compact_store store ~expected_commit ~target:(path "cold")) |> ok));
      apply validators dir "live";
      let image = Unix.realpath Sys.executable_name in
      need "cold factory result differs" (run (Lwt_process.exec (image, [|image; "--read-birth"; dir|])) = Unix.WEXITED 0)) in
  List.iter (fun enabled -> List.iter (one enabled) [true; false]) [true; false];
  print_endline "event = program_birth tables = 2 packages = 2 cold = 4 status = passed"