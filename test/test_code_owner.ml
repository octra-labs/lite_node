(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Source_case

module O = C.Code_owner
module Circle = C.Circles

let exercise live root =
  let path = Filename.concat root "state" in
  let store = run (S.open_store path) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let ledger = C.Ledger.create store in
    let owner = identity 31 and buyer = identity 32 and third = identity 33 in
    let addr (_, _, address) = address in
    let legacy = addr (identity 34) and circle = addr (identity 35) in
    let body i = Printf.sprintf
      "program Owned { state { n: int } constructor() { self.n = 9 } view fn read(): int { return self.n + %d } }" i in
    let component i = compile (body i) in
    let first = component 1 and second = component 2 and last = component 3 in
    let target = V.Program.addr_from_code first.envelope (addr owner) 1 in
    let image = Base64.encode_exn first.envelope in
    let stored_programs = [legacy], (fun address -> if address = legacy then
      Some (fun ~mode bytes -> mode = "source" && bytes = image) else None) in
    let chain_id = "octra-mainnet" and domain = "owner.test" in
    let rules = Compute_table_case.rules ~chain_id ~root:(sha "owner root") ~tx_domain:domain
      ~call_stamp:V.Source_stamp.id ~deploy_capacity:5_000_000 ~stored_programs ~circle_code:true ~factory:true
      ~extra:["program_source"; "program_result"; "tx_envelope"; "proof_exec"; "scalar_work"; "circle";
        "wasm_compute"; "fhe_work"; "program_records"; "source_create"] false in
    let signing = C.Tx_signature.for_domain ~chain_id ~domain in
    List.iter (fun who -> C.Ledger.add_account ledger (addr who) (Z.of_int 80_000_000) |> unwrap) [owner; buyer; third];
    run (S.deploy_program store ~address:legacy ~owner:(addr owner) ~code_hash:(sha first.envelope)
      ~version:first.result.version ~ctype:"CUSTOM" ~check:"source" ~bytecode_b64:image);
    let saved = Hashtbl.create 1 in
    Hashtbl.add saved "n" "37";
    run (S.save_program_storage store legacy saved);
    C.Ledger.credit ledger target (Z.of_int 1717) |> unwrap;
    run (S.deploy_circle store Circle.{circle_id = circle; runtime = Octb; version = 1L; owner = addr owner;
      code_hash = sha first.envelope; stable_root = zero_hash_hex; assets_root = zero_hash_hex; privacy_class = Scoped;
      browser_mode = Native_sealed; resource_mode = Public_resources; policy_hash = None; members_root = None;
      export_policy = None; limits = default_limits});
    run (S.save_circle_program_code_b64 store circle image);
    let height = ref 8 and roots = ref [] in
    let sign ~fee (key, public, from) to_ op_type message encrypted_data =
      let before = C.Ledger.find ledger from in
      C.Tx_signature.sign signing T.{from; to_; amount = Z.zero; nonce = before.nonce + 1;
        ou = Z.of_int fee; timestamp = 90.; signature = ""; public_key = Some public; message = Some message; op_type; encrypted_data} key in
    let stage_with_submit f =
      let fold = Octra_node_runtime.Set_rule.bind rules ~chain_id ~parent:None ~epoch:!height |> Result.get_ok in
      let backend = E.make_live_backend ~rules ~fold ~math:true store ledger in
      let env = {(environment 90. (addr third)) with E.chain_id; epoch_id = !height; prev_state_root = run (S.state_hash store)} in
      run (S.begin_epoch_batch store);
      let submit tx = fst (if live then sender ~rules root backend env tx else validator backend env tx) in
      let send ?(fee = 2_000_000) ((key, _, from) as who) to_ op_type message encrypted_data expected paid =
        let before = C.Ledger.find ledger from in
        let tx = sign ~fee who to_ op_type message encrypted_data in
        if O.operation op_type && paid then begin
          let wrong = C.Tx_signature.sign (Network "other") tx key in
          need "invalid owner signature changed payer" (submit wrong = (false, "transaction network signature is invalid")
            && C.Ledger.find ledger from = before)
        end;
        let actual = submit tx in
        need (T.op_type_to_string op_type ^ ": " ^ snd actual ^ ", expected " ^ snd expected) (actual = expected);
        let after = C.Ledger.find ledger from in
        need "payer debit or nonce differs" (if paid then after.nonce = tx.nonce && after.balance = Z.sub before.balance tx.ou
          else after = before);
        if O.operation op_type && paid && not (fst actual) then begin
          need "settled owner request accepted twice" (not (fst (submit tx)) && C.Ledger.find ledger from = after)
        end in
      f send submit;
      run (C.Ledger.flush_dirty_lwt ledger);
      run (S.commit_epoch_batch store "owner changes");
      roots := run (S.state_hash store) :: !roots;
      incr height in
    let stage f = stage_with_submit (fun send _ -> f send) in
    let yes = true, "confirmed" and no why = false, why in
    let spent (tx : T.t) = no (if live then Printf.sprintf "expected_nonce = %d got_nonce = %d"
      ((C.Ledger.find ledger tx.from).nonce + 1) tx.nonce else "Invalid nonce") in
    let payload (p : V.Program_package.compiled) = Some (Base64.encode_exn p.package) in
    let header (p : V.Program_package.compiled) = Yojson.Safe.to_string (`Assoc ["expected_code_hash", `String (sha p.envelope)]) in
    let offer who = Yojson.Safe.to_string (`Assoc ["offer", `String (addr who)]) in
    let accept = "{\"accept\":true}" and renounce = "{\"renounce\":true}" in
    let meta who = Option.get (run (S.get_program_meta store who)) in
    let info () = Option.get (run (S.get_circle_info store circle)) in
    let image_readable () =
      let module Image = Octra_circle_runtime.Circle_program in
      let current = info () in
      match run (Image.describe ~table_mode:Active store circle),
        run (Image.load ~point_ops:true ~table_mode:Active store circle) with
      | Ok description, Ok loaded -> description.info = current && loaded.info = current && description.has_code
      | _ -> false in
    let pending kind address = run (S.read store [kind; address; "pending_owner"]) in
    let circle_code p = Yojson.Safe.to_string (Circle.yojson_of_program_update_payload {code_b64 = Option.get (payload p)}) in
    stage (fun send -> send owner target T.ProgramDeploy "[]" (payload first) yes true);
    let state = fields store target and holdings = C.Ledger.find_opt ledger target in
    need "funded program missing" (Z.equal (Option.get holdings).balance (Z.of_int 1717));
    let held () = need "program storage or balance changed" (fields store target = state && C.Ledger.find_opt ledger target = holdings) in
    stage (fun send ->
      let prior = meta target in
      send buyer target ProgramUpgrade (header first) (payload second) (no "only the program owner can upgrade") true;
      need "foreign update changed metadata" (meta target = prior);
      send owner target ProgramUpgrade (header first) (payload second) yes true;
      send owner target ProgramUpgrade (header second) (payload last) yes true;
      need "second update not visible" ((meta target).code_hash = sha last.envelope); held ());
    List.iter (fun (op, id, kind, current) ->
      stage_with_submit (fun send submit ->
        let action who msg result paid = send ~fee:1000 who id op msg None result paid in
        let previous = current (), pending kind id in
        action third renounce (no "only the owner can change ownership") true;
        action third (offer buyer) (no "only the owner can change ownership") true;
        action third accept (no "only the pending owner can accept") true;
        action third "{}" (no "owner change message differs") false;
        send ~fee:999 third id op renounce None (no "owner fee is insufficient") false;
        send ~fee:100_000_000 owner id op renounce None (no "Insufficient balance") false;
        need "refused action changed owner or offer" ((current (), pending kind id) = previous);
        let early = sign ~fee:1000 buyer id op accept None in
        action buyer accept (no "only the pending owner can accept") true;
        action owner (offer buyer) yes true;
        let payer = C.Ledger.find ledger (addr buyer) in
        need "spent acceptance changed the new offer" (submit early = spent early &&
          C.Ledger.find ledger (addr buyer) = payer && current () = addr owner && pending kind id = Some (addr buyer));
        need "offer changed ownership" (current () = addr owner && pending kind id = Some (addr buyer));
        action owner (offer third) yes true;
        action buyer accept (no "only the pending owner can accept") true;
        action owner (offer owner) yes true;
        need "withdrawn offer remained" (pending kind id = None);
        action owner (offer buyer) yes true;
        action buyer accept yes true;
        need "accept did not transfer ownership" (current () = addr buyer && pending kind id = None));
      stage_with_submit (fun send submit ->
        if op = T.ProgramOwner then begin
          send owner id ProgramUpgrade (header last) (payload first) (no "only the program owner can upgrade") true;
          send buyer id ProgramUpgrade (header last) (payload first) yes true; held ()
        end else begin
          send owner id CircleProgramUpdate (circle_code second) None (no "only the owner can update circle code") false;
          send buyer id CircleProgramUpdate (circle_code second) None yes true;
          need "new Circle code not installed" ((info ()).code_hash = sha second.envelope);
          let mark () = run (S.read store (C.Circle_deploy.receipt_path id)) in
          let attested = mark () in
          let readable () = need "Circle source lost after change of owner" (Option.is_some attested &&
            mark () = attested && run (C.Circle_deploy.source_slots store (info ())) = Ok (Some true) && image_readable ()) in
          send ~fee:1000 buyer id op (offer third) None yes true;
          send ~fee:1000 third id op accept None yes true;
          readable ();
          send ~fee:1000 third id op (offer buyer) None yes true;
          send ~fee:1000 buyer id op accept None yes true;
          readable ()
        end;
        let next = identity (if op = T.ProgramOwner then 36 else 37) in
        let account () = C.Ledger.find ledger (addr next) in
        let fund () = C.Ledger.credit ledger (addr next) (Z.of_int 1000) |> unwrap in
        fund ();
        send ~fee:1000 buyer id op (offer next) None yes true;
        send ~fee:1000 next id op accept None yes true;
        let unfunded () =
          let order = sign ~fee:1000 next id op renounce None and prior = account () in
          need "unfunded renunciation changed state" (Z.equal prior.balance Z.zero &&
            submit order = no "Insufficient balance" && account () = prior && current () = addr next);
          order in
        let cancelled = unfunded () in
        fund ();
        send ~fee:1000 next id op (offer third) None yes true;
        let retained = unfunded () in
        fund ();
        let prior = account () in
        need "replaced renunciation consumed a second fee" (submit cancelled = spent cancelled &&
          account () = prior && current () = addr next && pending kind id = Some (addr third));
        need "funded renunciation did not settle its original nonce" (submit retained = yes &&
          (account ()).nonce = retained.nonce && Z.equal (account ()).balance Z.zero);
        need "renounce left an owner or an offer" (current () = O.renounced && pending kind id = None);
        send ~fee:1000 third id op accept None (no "ownership has been renounced") true;
        send ~fee:1000 buyer id op (offer owner) None (no "ownership has been renounced") true;
        if op = T.ProgramOwner then
          send buyer id ProgramUpgrade (header first) (payload second) (no "only the program owner can upgrade") true
        else begin
          send buyer id CircleProgramUpdate (circle_code last) None (no "only the owner can update circle code") false;
          need "Circle source lost after renunciation" (run (C.Circle_deploy.source_slots store (info ())) = Ok (Some true) && image_readable ())
        end))
      [T.ProgramOwner, target, "contracts", (fun () -> (meta target).owner);
       T.CircleOwner, circle, "circles", (fun () -> (info ()).owner)];
    stage (fun send ->
      let prior = meta legacy and data = fields store legacy in
      send owner legacy T.ProgramUpgrade (header first) (payload second) (no C.Program_message.stopped) true;
      send owner legacy T.LegacyUpgrade (V.Program_upgrade.message ~expected_code_hash:(sha first.envelope))
        (Some image) (no C.Program_message.stopped) true;
      List.iter (fun msg -> send ~fee:1000 owner legacy ProgramOwner msg None (no C.Program_message.stopped) true)
        [offer buyer; accept; renounce];
      let sources = V.Program_record.{main = "main.aml"; compiler = "package_preview"; loops = true;
        files = [V.Program_package.{path = "main.aml"; body = body 1}]} in
      let msg = V.Program_upgrade.source_message ~expected_code_hash:(sha first.envelope) in
      let source = Some (Base64.encode_exn (V.Program_record.encode_sources sources)) in
      send buyer legacy LegacyUpgrade msg source (no "only the program owner can publish source") true;
      send owner legacy LegacyUpgrade msg source yes true;
      need "opening program changed or source not recorded" (meta legacy = prior && fields store legacy = data &&
        List.assoc "n" data = "37" && run (S.read store ["contracts"; legacy; "bytecode"]) = Some image &&
        Option.is_some (run (S.read store (V.Program_record.key legacy))) && pending "contracts" legacy = None));
    let maker = compile "program Maker { state { made: bool } constructor() { self.made = false } public fn create(code: string): address { self.made = true return deploy(code) } }" in
    let rec find i =
      need "factory signer search exhausted" (i < 256);
      let who = identity i in
      let parent = V.Program.addr_from_code maker.envelope (addr who) 1 in
      let child = V.Program.addr_from_code maker.envelope parent 0 in
      let non_key = Octra_node_runtime.Program_spawn.non_key in
      if non_key parent && non_key child then who, parent, child else find (i + 1) in
    let maker_owner, parent, child = find 40 in
    C.Ledger.add_account ledger (addr maker_owner) (Z.of_int 20_000_000) |> unwrap;
    let spawn send parent (p : V.Program_package.compiled) =
      let args = Yojson.Safe.to_string (`Assoc ["program_create", `String (Option.get (payload p));
        "params", `List [`String (Base64.encode_exn p.envelope)]]) in
      send maker_owner parent T.ProgramExec args (Some "create") yes true in
    stage (fun send -> send maker_owner parent ProgramDeploy "[]" (payload maker) yes true);
    stage (fun send -> spawn (fun who -> send who) parent maker);
    stage (fun send -> spawn (fun who -> send who) child first);
    let grandchild = V.Program.addr_from_code first.envelope child 0 in
    stage (fun send -> List.iter (fun (id, creator, code) ->
      let initial = meta id in
      need "factory authority did not stay with the creating program" (initial.owner = creator);
      send ~fee:1000 maker_owner id ProgramOwner (offer buyer) None (no "only the owner can change ownership") true;
      send maker_owner id ProgramUpgrade (header code) (payload second) (no "only the program owner can upgrade") true;
      need "factory authority changed" (meta id = initial && pending "contracts" id = None))
      [child, parent, maker; grandchild, child, first]);
    let module Link = Octra_node_runtime.Program_link_input in
    let existing = V.Program.encoded_with_overlay (V.Program_journal.create ()) store in
    let stored = Link.stored_target ~rules ~epoch:!height existing in
    let read id = match existing id with Some ("source", encoded) -> Ok encoded | _ -> Error "source absent" in
    let source = "program Reader { public fn value(who: address): string { let n = call(who, \"read\") return to_string(n) } }" in
    let request = `Assoc ["source", `String source; "calls", `List [`Assoc ["address", `String legacy;
      "method", `String "read"; "inputs", `List []; "output", `String "int"]]] in
    let linked = Link.build ~stored ~sites:true ~compiler:V.Program_package.Preview ~lookup:read ~limit:(Z.of_int 2_000_000)
      (Yojson.Safe.to_string request) |> Result.fold ~ok:Fun.id ~error:failwith in
    let change = Some (Base64.encode_exn (Yojson.Safe.to_string linked)) in
    let expected = Yojson.Safe.Util.(member "caller_image" linked |> to_string) in
    stage (fun send ->
      let before = fields store parent in
      send third parent ProgramUpgrade (header maker) change (no "only the program owner can upgrade") true;
      send maker_owner parent ProgramUpgrade (header first) change (no "program upgrade code hash mismatch") true;
      send maker_owner parent ProgramUpgrade (header maker) change yes true;
      need "linked upgrade changed the address or its storage" ((meta parent).address = parent && fields store parent = before &&
        run (S.read store ["contracts"; parent; "bytecode"]) = Some expected));
    List.rev !roots)

let () =
  Test_workspace.with_dir "owner-sender" (fun left -> Test_workspace.with_dir "owner-replay" (fun right ->
    let applied = exercise true left in
    need "owner roots differ on replay" (applied = exercise false right)));
  print_endline "status = pass test = code_owner"