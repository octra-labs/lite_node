(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Source_case

module Link = Program_link
module Vm = V.Program_vm
module P = V.Program_journal
module Shell = Consensus_epoch_vm_shell

let collection = {|
program Collection {
  state { holder: address delegate: address }
  event Moved(to: address)
  constructor() { self.holder = caller self.delegate = caller }
  public fn approve(who: address): bool {
    if self.holder != caller { return false }
    self.delegate = who
    return true
  }
  public fn transfer_from(from: address, to: address, id: int): bool {
    if id != 1 || self.holder != from || self.delegate != caller { return false }
    self.holder = to
    emit Moved(to)
    self.delegate = to
    return true
  }
  view fn owner(): address { return self.holder }
}
|}

let escrow = {|
program Escrow {
  state { held: bool depositor: address }
  constructor() { self.held = false self.depositor = caller }
  private fn move(target: address, from: address, to: address, entering: bool): bool {
    require(self.held != entering, "wrong custody")
    self.held = entering
    let moved = call(target, "transfer_from", from, to, 1)
    require(to_string(moved) == "true", "transfer refused")
    return true
  }
  public fn take(target: address, refuse: bool): bool {
    self.depositor = caller
    let ok = move(target, caller, self_addr, true)
    require(!refuse, "after transfer")
    return ok
  }
  public fn release(target: address): bool {
    require(caller == self.depositor, "not depositor")
    return move(target, self_addr, self.depositor, false)
  }
  view fn holding(): bool { return self.held }
}
|}

let get = function Ok v -> v | Error e -> failwith e
let max_work = Z.of_int 1_000_000

let check_compiler () =
  let module K = V.Program_package in
  let _, _, target = identity 181 in
  let build compiler = K.compile_sources_at ~metered:true ~loops:true ~compiler ~point_ops:true
    ~main:"main.aml" ~sources:[K.{path = "main.aml"; body = collection}] |> unwrap in
  let source = build Source and preview = build Preview in
  let read compiler (row : K.compiled) = Link.installed ~sites:false ~compiler ~target ~name:"transfer_from"
    ~limit:max_work ~package:(Base64.encode_exn row.package) ~image:(Base64.encode_exn row.envelope) in
  need "collection compiler images should differ" (source.envelope <> preview.envelope);
  need "source collection refused under Source" (Result.is_ok (read Source source));
  need "preview collection refused under Preview" (Result.is_ok (read Preview preview));
  need "preview collection admitted under Source" (Result.is_error (read Source preview))

let parsed text =
  let cells = (String.length text + 31) / 32 in
  cells * (cells + 1)

let check_work checked package image =
  let target = 16 * String.length (Base64.decode_exn package) + 4 * parsed collection in
  let both = Z.of_int (target + parsed escrow) in
  let total = Z.add both (Z.of_int (16 * String.length image)) in
  let compile limit = Link.compile_caller [checked] ~limit escrow in
  let admit limit = Link.admit_caller [checked] ~limit ~source:escrow ~image in
  need "exact linked source work refused" (compile both = Ok image);
  need "target package work was reused" (compile (Z.pred both) = Error "linked sources exceed requested work");
  need "exact caller image work refused" (Result.is_ok (admit total));
  need "caller image work was reused" (admit (Z.pred total) = Error "linked sources exceed requested work")

let rpc_compile store request =
  run (Program_read_rpc.compile_params_at ~rules:(rules ()) ~store ~chain_id:chain ~epoch:0 (`List [request]))

let independent ?(mode = "--compile-parent") ?(extra = []) path request =
  let bin = Sys.executable_name in
  let args = Array.of_list (bin :: mode :: path :: Yojson.Safe.to_string request :: extra) in
  let channel = Unix.open_process_args_in bin args in
  let bytes = In_channel.input_all channel in
  need "independent compiler failed" (Unix.close_process_in channel = Unix.WEXITED 0);
  bytes

let check_public store request expected missing =
  run (S.set_meta store "last_epoch" (string_of_int (epoch - 1)));
  let root = run (S.state_hash store) in
  let compile = rpc_compile store in
  let linked = match compile request with Ok compiled -> compiled | Error e -> failwith e.C.Rpc.message in
  need "public compiler did not reproduce the signed input"
    (Yojson.Safe.Util.member "linked_program" linked = expected &&
     Yojson.Safe.Util.member "ledger_root" linked = `String root);
  let absent = `Assoc (("address", `String missing) :: List.remove_assoc "address" (Yojson.Safe.Util.to_assoc request)) in
  need "public compiler linked an absent target"
    (compile absent = Error (C.Rpc.invalid_params "source Program missing at target"));
  let a = independent store.store_path request and b = independent store.store_path request in
  need "independent compilers produced different package bytes" (a = b && a = Yojson.Safe.to_string expected);
  Printf.printf "event = independent_packages bytes = %d sha256 = %s\n%!" (String.length a) (sha a);
  need "public compiler changed the parent" (run (S.state_hash store) = root)

let check_deploy_parent dir store rules target tx expected =
  let verify db journal = Program_link_input.check_signed ~rules ~epoch:8 ~store:db ~journal ~scalar:true ~limit:(link_limit rules ~epoch:8 tx) tx in
  let differs = Error "installed image differs from source package" in
  let inspect db =
    let journal = P.create () in
    let before = run (S.state_hash db) in
    need "caller already present at deployment parent" (run (S.get_program_meta db tx.to_) = None);
    let verified = verify db journal |> get in
    need "signed deployment rebuilt another caller" (verified.image = expected);
    let prior = Option.get (run (S.get_program_meta db target)) in
    P.add_upgrade journal P.{address = target; expected_code_hash = prior.code_hash; code_hash = sha expected;
      bytecode_b64 = Base64.encode_exn expected; owner = prior.owner; ctype = prior.ctype; check = "source"; version = prior.version};
    need "signed deployment ignored the pending target replacement" (verify db journal = differs);
    need "checking signed deployment changed the store" (run (S.state_hash db) = before);
    journal in
  let change = inspect store in
  let commit = Option.get (run (S.get_commit_hash store)) in
  let path = Filename.concat dir "deploy-parent" in
  ignore (run (S.create_compact_store store ~expected_commit:commit ~target:path) |> get);
  let opened readonly f =
    let copy = run (S.open_store ~readonly path) in
    Fun.protect ~finally:(fun () -> run (S.close copy)) (fun () -> f copy) in
  opened true (fun copy ->
    need "compact parent differs" (run (S.get_commit_hash copy) = Some commit
      && run (S.state_hash copy) = run (S.state_hash store));
    ignore (inspect copy));
  let changed = opened false (fun copy ->
    run (S.begin_epoch_batch copy);
    V.Program_store.stage copy change;
    run (S.commit_epoch_batch copy "target replacement");
    run (S.state_hash copy)) in
  opened true (fun copy ->
    need "committed replacement was lost" (changed <> run (S.state_hash store) && run (S.state_hash copy) = changed);
    need "cold deployment accepted the prior target" (verify copy (P.create ()) = differs);
    need "cold refusal changed the parent" (run (S.state_hash copy) = changed && run (S.get_program_meta copy tx.to_) = None));
  Printf.printf "event = signed_link_parent parent = %s changed = %s\n%!" (run (S.state_hash store)) changed

let check_constructor ~store ~ctx ~rules ~lookup ~request ~package ~sign (tx : T.t) =
  let source = escrow ^ String.make 28000 ' ' in
  let request = `Assoc (("source", `String source) :: List.remove_assoc "source" (Yojson.Safe.Util.to_assoc request)) in
  let built = Program_link_input.build ~compiler:V.Program_package.Preview ~lookup ~limit:(Z.of_int 3_000_000)
    (Yojson.Safe.to_string request) |> get in
  let json = Yojson.Safe.to_string built in
  let text name = Yojson.Safe.Util.(member name built |> to_string) in
  let image = Base64.decode_exn (text "caller_image") in
  let program = V.Code_check.decode_program_source ~point_ops:true image |> Result.map_error V.Code_check.error_message |> get in
  let target_image = lookup (text "address") |> get |> Base64.decode_exn in
  let prep = 16 * (String.length json + String.length target_image + String.length (Base64.decode_exn package)
    + String.length image) + 4 * parsed collection + parsed source in
  let address, base = V.Program.deploy ~ctx ~journal:(P.create ()) ~admitted:program store tx.from "CUSTOM" [||] image tx.nonce in
  let total = prep + base.effort_used in
  need "constructor control did not cross the signed work floor"
    (base.success && 1_000_000 < total - 1 && total < 3_000_000);
  let attempt amount =
    let signed = sign {tx with to_ = address; ou = Z.of_int amount; encrypted_data = Some (Base64.encode_exn json)} in
    let j = P.create () in
    let checked, receipt = run (Program_link_input.deploy_signed ~rules ~epoch:8 ~ctx ~store ~journal:j
      ~limit:(link_limit rules ~epoch:8 signed) signed) |> get in
    need "decoded preparation work or signed allowance differs" (checked.spent = Z.of_int prep && checked.limit = signed.ou);
    receipt, P.has_deploy j address in
  let before = run (S.state_hash store) in
  let exact, created = attempt total in
  need "constructor did not share exact signed work" (exact.success && exact.effort_used = total && created);
  let short, created = attempt (total - 1) in
  need "short signed work created the Program" (not short.success && not created);
  need "uncommitted constructor changed store" (run (S.state_hash store) = before);
  Printf.printf "event = signed_constructor preparation = %d constructor = %d exact = %d refused = %d\n%!"
    prep base.effort_used total (total - 1)

let exercise async =
  let key, public, owner = identity 181 and other_key, other_public, other = identity 182 in
  let file = `Assoc ["path", `String "main.aml"; "source", `String collection] in
  let request = `List [`Assoc ["program", `Bool true; "files", `List [file]]] in
  let built = match run (Program_read_rpc.compile_files_at ~rules:(rules ()) ~chain_id:chain ~epoch request) with
    | Ok value -> value | Error error -> failwith error.C.Rpc.message in
  let package = Yojson.Safe.Util.(member "deploy_payload" built |> to_string) in
  let raw = Base64.decode_exn Yojson.Safe.Util.(member "program_envelope" built |> to_string) in
  let nft = V.Program.addr_from_code raw owner 1 in
  let compiler = V.Program_package.Preview in
  let link addr = Link.prepare ~compiler ~target:addr ~name:"transfer_from"
    ~inputs:["address"; "address"; "int"] ~output:"bool" ~allowed:["storage_read"; "storage_write"; "emit"]
    ~limit:max_work ~package |> get in
  let checked = link nft in
  let reply = V.Program.{success = true; return_value = Some (Vm.VBool false);
    effort_used = 4; events = []; error = None; storage_writes = 1} in
  let delivered r = Link.result checked ~spent:3 ~limit:7 r in
  let accepted = delivered reply |> get in
  need "false result was not a successful return" (accepted.return_value = Vm.VBool false && accepted.effort_used = 7);
  need "wrong return kind accepted"
    (delivered {reply with return_value = Some (Vm.VInt Z.one)} = Error "external result differs");
  need "missing return accepted" (delivered {reply with return_value = None} = Error "external result differs");
  need "return effort exceeded" (delivered {reply with effort_used = 5} = Error "external call effort exceeded");
  let build addr = Link.compile_caller [link addr] ~limit:max_work escrow |> get in
  let bare = {|program Bare { public fn take(target: address) {
    let value = call(target, "transfer_from", caller, self_addr, 1)
  }
  public fn notice(ok: bool) { require(ok, "other method") }
  }|} in
  need "callee emission hidden from caller effects"
    (Link.compile_caller [checked] ~limit:max_work bare = Error "caller method does not cover target effects");
  let image = build nft in
  check_work checked package image;
  let admit = Link.admit_caller [checked] ~limit:max_work ~source:escrow in
  need "caller does not commit to target address" (image <> build other);
  need "caller accepted another target's package" (admit ~image:(build other) = Error "caller differs from linked sources");
  need "linked build is not deterministic" (image = build nft);
  need "ordinary compiler accepted unlinked call" ((V.Oct_compile.compile_program escrow).error <> None);
  let vault = V.Program.addr_from_code image owner 2 in
  Test_workspace.with_dir "linked-escrow" (fun dir ->
    let path = Filename.concat dir "store" in
    let opened f = let store = run (S.open_store path) in
      Fun.protect ~finally:(fun () -> run (S.close store)) (fun () -> f store) in
    let simple = Vm.{default_ctx with proof_exec = R.Active; scalar_work = true; point_ops = true} in
    let view store addr name =
      let r = V.Program.execute_view_call ~ctx:simple store addr name [] owner in
      need "linked view refused" r.success; Option.get r.return_value in
    let commit store j =
      run (S.begin_epoch_batch store); V.Program_store.stage store j;
      run (S.commit_epoch_batch store "linked programs") in
    let context parent store j = Shell.make_live_program_ctx ~rules:None ~linked:(vault, parent) ~scalar_work:true
      Shell.{value_journal = V.Value_journal.create ~balance:(fun _ -> Z.zero); program_journal = j;
        trusted_program_keys = V.Program_trust.empty; store; get_fhe_pubkey = (fun _ -> None);
        proof_mode = R.Active; fhe_work = R.Active; proof_exec = R.Active; proof_key = R.Active;
        vm_bytes = R.Active; wasm_float = R.Active; math = true; object_cost = true;
        current_epoch = epoch; epoch_time_ms = 10L; tree_hash = ""; node_id = vault; tx_hash = ""} in
    let root = opened (fun store ->
      let j = P.create () in
      let deploy j admitted raw n expected =
        let actual, r = V.Program.deploy ~ctx:simple ~journal:j ~admitted store owner "CUSTOM" [||] raw n in
        need "checked escrow setup refused" (r.success && actual = expected) in
      let target = V.Program_package.admit_base64 ~compiler:V.Program_package.Preview ~point_ops:true
        ~metered:true ~loops:true ~consts:true package
        |> Result.map_error V.Program_package.error_message |> get in
      deploy j target.program raw 1 nft;
      let lookup addr = match V.Program.encoded_with_overlay j store addr with
        | Some ("source", raw) -> Ok raw | _ -> Error "source Program missing at target" in
      let request = `Assoc ["address", `String nft; "method", `String "transfer_from";
        "target_package", `String package; "source", `String escrow] in
      let built = Program_link_input.build ~compiler ~lookup ~limit:max_work (Yojson.Safe.to_string request) |> get in
      let payload = Base64.encode_exn (Yojson.Safe.to_string built) in
      let domain = "rehearsal.link" and chain_id = "octra-mainnet" in
      let scope = C.Tx_signature.for_domain ~chain_id ~domain in
      let sign key tx = C.Tx_signature.sign scope tx key in
      let graph ?deploy_capacity preview =
        let extra = ["program_source"; "tx_envelope"; "proof_exec"; "scalar_work"; "circle"; "wasm_compute"] in
        let extra = if Option.is_some deploy_capacity then "program_result" :: extra else extra in
        Compute_table_case.rules ~chain_id ~root:(sha (run (S.state_hash store))) ~tx_domain:domain ?deploy_capacity
          ~extra:(if preview then "fhe_work" :: extra else extra) false in
      let policy = graph true in
      let tx = transaction ~timestamp:10. ~public ~sender:owner ~target:vault ~nonce:2 ~fee:400_000
        ~operation:T.ProgramDeploy ~payload ~params:(`List []) |> sign key in
      let read tx = Program_link_input.check_signed ~rules:policy ~epoch:8 ~store ~journal:j ~scalar:true ~limit:(link_limit policy ~epoch:8 tx) tx in
      need "linked deployment accepted an unscoped signature"
        (read (C.Transaction.sign_with_privkey tx key) = Error "transaction network signature is invalid");
      let elsewhere = C.Tx_signature.for_domain ~chain_id ~domain:"rehearsal.other" in
      need "linked deployment accepted another rehearsal signature"
        (read (C.Tx_signature.sign elsewhere tx key) = Error "transaction network signature is invalid");
      let early = Program_link_input.check_signed ~rules:policy ~epoch:7 ~store ~journal:j ~scalar:true
        ~limit:(link_limit policy ~epoch:7 tx) tx in
      need ("linked deployment before opening: " ^ Result.fold ~ok:(fun _ -> "accepted") ~error:Fun.id early)
        (early = Error "checked source calls are not active");
      need "signed package selected its compiler"
        (Program_link_input.check_signed ~rules:(graph false) ~epoch:8 ~store ~journal:j ~scalar:true ~limit:(link_limit (graph false) ~epoch:8 tx) tx
          = Error "Program source and envelope mismatch");
      need "signature ignored linked payload" (read
        {tx with encrypted_data = Some (Base64.encode_exn (Yojson.Safe.to_string request))}
        = Error "transaction network signature is invalid");
      need "signed deployment address was ignored" (read (sign key {tx with to_ = other})
        = Error "linked deployment address differs");
      need "signed deployment type was ignored" (read (sign key {tx with op_type = T.ProgramExec})
        = Error "linked deployment payload required");
      let signed = Option.get tx.encrypted_data in
      need "historical package reader accepted linked input" (Result.is_error (V.Program_package.validate_base64 signed));
      let verified = read tx |> get in
      need "checked caller address differs"
        (V.Program.addr_from_code verified.image tx.from tx.nonce = tx.to_ && verified.image = image);
      commit store j;
      let upgrade ?(signer = key, public, owner) ?(data = tx.encrypted_data) header =
        let key, public, from = signer in
        let change = sign key {tx with op_type = T.ProgramUpgrade; to_ = nft; from; public_key = Some public;
          encrypted_data = data; message = Some header} in
        Program_link_input.check_signed ~upgrade:true ~rules:policy ~epoch:8 ~store ~journal:(P.create ()) ~scalar:true
          ~limit:(link_limit policy ~epoch:8 change) change in
      let header pin = Yojson.Safe.to_string (`Assoc ["expected_code_hash", `String pin]) in
      need "linked input was inspected before ownership"
        (upgrade ~signer:(other_key, other_public, other) ~data:(Some "bad") (header (sha raw)) = Error "only the program owner can upgrade");
      let upgraded = upgrade (header (sha raw)) in
      need ("linked source upgrade refused: " ^ Result.fold ~ok:(fun _ -> "") ~error:Fun.id upgraded)
        (Result.map (fun (v : Program_link_input.checked) -> v.image) upgraded = Ok image);
      need "linked source upgrade ignored previous image"
        (upgrade (header (sha image)) = Error "program upgrade code hash mismatch");
      need "linked source upgrade used binary header"
        (Result.is_error (upgrade (V.Program_upgrade.message ~expected_code_hash:(sha raw))));
      check_deploy_parent dir store policy nft tx image;
      let j = P.create () in
      if not async then check_constructor ~store ~ctx:simple ~rules:(graph ~deploy_capacity:3_000_000 true)
        ~lookup ~request ~package ~sign:(sign key) tx;
      let verified, receipt = run (Program_link_input.deploy_signed ~rules:policy ~epoch:8 ~ctx:simple ~store ~journal:j
        ~limit:(link_limit policy ~epoch:8 tx) tx) |> get in
      need "signed constructor refused" (receipt.success && P.has_deploy j tx.to_);
      let context = context verified.caller in
      let child j ~budget target args =
        let ctx = context store j in
        let site = match V.Oct_compile.external_pcs (V.Code_check.code verified.program) with
          | [pc] -> Some pc | _ -> failwith "singleton call site differs" in
        let scope = Vm.{site; depth = 1; limit = Some budget; memory = None; bytes = None} in
        if async then run (ctx.call_async vault target "transfer_from" args scope)
        else ctx.call_contract vault target "transfer_from" args scope in
      let args = [Vm.VAddr owner; Vm.VAddr vault; Vm.VInt Z.one] in
      let pending = child j ~budget:1_000_000 nft args |> get in
      need "pending deploy was not used" (pending.return_value = Vm.VBool false);
      commit store j;
      check_public store request built other;
      let send addr name args =
        let j = P.create () in
        let ctx = context store j in
        let r = if async then run (V.Program.execute_call_async ~ctx ~journal:j store addr name args owner Z.zero)
          else V.Program.execute_call ~ctx ~journal:j store addr name args owner Z.zero in
        commit store j; r in
      let idle () = need "refusal changed either program"
        (view store vault "holding" = Vm.VBool false && view store nft "owner" = Vm.VAddr owner) in
      let refuse name arg =
        let before = fields store vault, fields store nft in
        let r = send vault "take" [`String nft; `Bool arg] in
        need ("external refusal differs: " ^ name)
          (not r.success && V.Receipt_view.revert_reason r.events = Some name);
        need "refusal retained a storage write" (before = (fields store vault, fields store nft)); idle () in
      refuse "transfer refused" false;
      need "collection approval refused" (send nft "approve" [`String vault]).success;
      refuse "after transfer" true;
      let j = P.create () in
      need "target address not checked" (child j ~budget:1_000_000 other args = Error "external call identity differs");
      need "argument tag not checked"
        (child j ~budget:1_000_000 nft [Vm.VString owner; Vm.VAddr vault; Vm.VInt Z.one] = Error "external argument differs");
      need "work charged too late" (child j ~budget:0 nft args = Error "external call effort exceeded");
      let stage addr raw = P.add_upgrade j P.{address = addr; expected_code_hash = ""; code_hash = sha raw;
        bytecode_b64 = Base64.encode_exn raw; owner; ctype = "CUSTOM"; check = "source"; version = ""} in
      stage nft image;
      need "staged target change ignored" (child j ~budget:1_000_000 nft args = Error "external image changed");
      stage vault raw;
      need "staged caller change ignored" (child j ~budget:1_000_000 nft args = Error "caller image changed");
      let result = send vault "take" [`String nft; `Bool false] in
      need "escrow transfer refused" (result.return_value = Some (Vm.VBool true));
      need "transfer event absent"
        (List.exists (fun (event : Vm.event_record) -> event.event = "Moved" && event.values = [Vm.VAddr vault]) result.events);
      need "funds not held after entry" (view store nft "owner" = Vm.VAddr vault && view store vault "holding" = Vm.VBool true);
      let released = send vault "release" [`String nft] in
      need "shared external call did not return custody" (released.return_value = Some (Vm.VBool true));
      idle ();
      run (S.state_hash store)) in
    opened (fun store ->
      need "escrow root changed on reopen" (run (S.state_hash store) = root);
      need "released custody changed on reopen" (view store nft "owner" = Vm.VAddr owner && view store vault "holding" = Vm.VBool false));
    root)

let () =
  let check_input raw reason =
    let lookup _ = failwith "unexpected linked target lookup" in
    let result = Program_link_input.build ~compiler:V.Program_package.Preview ~lookup
      ~limit:(Z.of_int 5_000_000) raw in
    need "linked input rejection differs" (result = Error reason) in
  let nested depth = String.make depth '[' ^ "0" ^ String.make depth ']' in
  check_input (nested 64) "linked input fields differ";
  check_input (nested 65) "invalid linked input";
  check_input (Yojson.Safe.to_string (`String (String.make 100_000 '['))) "linked input fields differ";
  match Array.to_list Sys.argv with
  | [_; "--stored-site"; archive; address; head; roster; before; prior; after; digest] ->
    let tables = Program_sites.packets head roster before prior after digest in
    List.iter (fun wrong ->
      let check author = Stored_site.check ~wrong ~author tables archive address in
      need "archived caller roots differ" (check true = check false)) [false;true]
  | [_; "--archive-sites"; head; roster; before; prior; after; digest] ->
    let tables = Program_sites.packets head roster before prior after digest in
    let independent = independent ~mode:"--compile-archive" ~extra:[head; roster; before; prior; after; digest] in
    need "archive call roots differ" (Program_sites.check ~tables ~independent false = Program_sites.check ~tables ~independent true)
  | [_; "--compile-archive"; path; input; head; roster; before; prior; after; digest] ->
    let _, rules, _, _ = Program_sites.packets head roster before prior after digest in
    let store = run (S.open_store ~readonly:true path) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      match Program_sites.compile_at ~rules store (Yojson.Safe.from_string input) with
      | Ok row -> print_string (Yojson.Safe.to_string (Yojson.Safe.Util.member "linked_program" row))
      | Error e -> failwith e.C.Rpc.message)
  | [_; ("--compile-parent" | "--compile-sites" as mode); path; input] ->
    let store = run (S.open_store ~readonly:true path) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      let compile = if mode = "--compile-sites" then Program_sites.compile_at ?rules:None else rpc_compile in
      match compile store (Yojson.Safe.from_string input) with
      | Ok row -> print_string (Yojson.Safe.to_string (Yojson.Safe.Util.member "linked_program" row))
      | Error e -> failwith e.C.Rpc.message)
  | [_; "--swapped-sites"] ->
    ignore (Program_sites.check ~swap:true ~independent:(independent ~mode:"--compile-sites") true)
  | [_] ->
  Program_nested_call.exact_effects ();
  need "nested interpreter roots differ" (Program_nested_call.run_chain true = Program_nested_call.run_chain false);
  need "linked payment roots differ" (Program_value_call.check false = Program_value_call.check true);
  need "call sites differ across interpreters"
    (Program_sites.check ~independent:(independent ~mode:"--compile-sites") false =
     Program_sites.check ~independent:(independent ~mode:"--compile-sites") true);
  check_compiler ();
  let sync = exercise false in
  let async = exercise true in
  need "linked execution roots differ" (sync = async);
  print_endline "event = linked_escrow status = passed"
  | _ -> invalid_arg "unexpected arguments"