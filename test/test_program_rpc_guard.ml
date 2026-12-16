(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

let record_rules chain_id =
  let module R = Octra_core.Rule_graph in
  R.create ~chain_id ~root_at:(fun _ -> R.Missing)

let fail msg =
  failwith ("test_program_rpc_guard: " ^ msg)

let rec remove_tree path =
  if Sys.file_exists path then
    if Sys.is_directory path then begin
      Sys.readdir path
      |> Array.iter (fun name -> remove_tree (Filename.concat path name));
      Unix.rmdir path
    end else
      Sys.remove path

let rec make_dir path =
  if not (Sys.file_exists path) then begin
    let parent = Filename.dirname path in
    if not (String.equal parent path) then make_dir parent;
    Unix.mkdir path 0o755
  end

let with_store run =
  let root =
    Filename.concat
      (Sys.getcwd ())
      (Printf.sprintf "runtime_data/program_rpc_guard_%d" (Unix.getpid ()))
  in
  remove_tree root;
  make_dir root;
  let store =
    Lwt_main.run
      (Octra_core.Store_irmin.open_store (Filename.concat root "irmin"))
  in
  Lwt_main.run (Octra_core.Store_irmin.set_meta store "last_epoch" "0");
  Fun.protect
    ~finally:(fun () ->
      ignore (Lwt_main.run (Octra_core.Store_irmin.close store));
      remove_tree root)
    (fun () -> run store)

let with_chaindata run =
  let root =
    Filename.concat
      (Sys.getcwd ())
      (Printf.sprintf "runtime_data/program_rpc_receipt_%d" (Unix.getpid ()))
  in
  remove_tree root;
  make_dir root;
  let chaindata = Octra_core.Store_chaindata.open_chaindata root in
  Fun.protect
    ~finally:(fun () ->
      Octra_core.Store_chaindata.close chaindata;
      remove_tree root)
    (fun () -> run chaindata)

let store_source ~main ~files_json store address source =
  let meta = Lwt_main.run (Octra_core.Store_irmin.get_program_meta store address) in
  let stored = Lwt_main.run (Octra_core.Store_irmin.read store
    ["contracts"; address; "bytecode"]) |> Option.get |> Base64.decode_exn in
  match Octra_vm.Program_rpc.compile_record ~slots:false ~main ~meta ~source ~files_json ~stored with
  | Error reason -> fail reason
  | Ok record -> Lwt_main.run (Octra_vm.Program_record.stage store (address, record))

let test_view_effort_limit () =
  let expected = Z.to_int (Octra_core.Resource_lanes.default_budget Program).max_ou in
  if Octra_vm.Program_rpc.view_effort_limit <> expected then
    fail "view effort exceeds program budget";
  if Octra_vm.Call_plan.effort_limit Z.zero <> 1_000_000 then
    fail "view policy changed transaction effort"

let test_compile_limit () =
  let source = String.make 1_048_577 'x' in
  match Lwt_main.run (Octra_vm.Program_rpc.compile_aml ~source) with
  | Error error when error.Octra_core.Rpc.code = -32602 -> ()
  | Error _ -> fail "compile limit returned wrong error"
  | Ok _ -> fail "compile limit accepted oversized source"

let test_storage_dump_disabled () =
  match
    Lwt_main.run
      (Octra_vm.Program_rpc.program_storage_dump_params
         ~store:()
         (`List []))
  with
  | Error error when error.Octra_core.Rpc.code = -32601 -> ()
  | Error _ -> fail "storage dump returned wrong error"
  | Ok _ -> fail "storage dump remained public"

let test_receipt_hash_gate () =
  with_chaindata (fun chaindata ->
    begin
      match
        Lwt_main.run
          (Octra_vm.Program_rpc.receipt_params
             ~chaindata
             (`List [`String ""]))
      with
      | Error error when error.Octra_core.Rpc.code = -32602 -> ()
      | Error _ -> fail "empty receipt hash returned wrong error"
      | Ok _ -> fail "empty receipt hash accepted"
    end;
    match
      Lwt_main.run
        (Octra_vm.Program_rpc.receipt_params
           ~chaindata
           (`List [`String (String.make 64 '0')]))
    with
    | Error error when error.Octra_core.Rpc.code = 112 -> ()
    | Error _ -> fail "well-formed receipt hash returned wrong error"
    | Ok _ -> fail "missing receipt returned success")

let test_view_fhe_capability_gate () =
  let open Octra_vm.Program_vm in
  let gate = Octra_vm.Program_rpc.view_fhe_capability_gate () in
  if not (gate Fhe_cipher_arithmetic_cap) then
    fail "view arithmetic capability rejected";
  if not (gate Fhe_verify_zero_cap) then
    fail "first view verifier rejected";
  if gate Fhe_verify_bound_cap then
    fail "second view verifier admitted";
  if not (gate Fhe_cipher_arithmetic_cap) then
    fail "view arithmetic capability consumed"

let test_view_lane () =
  let first =
    Octra_vm.Program_rpc.run_view (fun () ->
      Lwt.map (fun () -> 7) (Lwt_unix.sleep 0.05))
  in
  let second =
    Octra_vm.Program_rpc.run_view (fun () -> Lwt.return 8)
  in
  let pulse =
    let open Lwt.Syntax in
    let* () = Lwt_unix.sleep 0.005 in
    Lwt.return true
  in
  let (first_result, second_result), responsive =
    Lwt_main.run (Lwt.both (Lwt.both first second) pulse)
  in
  begin
    match first_result with
    | Ok 7 -> ()
    | _ -> fail "first view lane execution failed"
  end;
  begin
    match second_result with
    | Error error when error.Octra_core.Rpc.code = -32005 -> ()
    | _ -> fail "concurrent view lane execution admitted"
  end;
  if not responsive then fail "view lane blocked Lwt";
  match Lwt_main.run (Octra_vm.Program_rpc.run_view (fun () -> Lwt.return 9)) with
  | Ok 9 -> ()
  | _ -> fail "view lane did not reset"

let test_view_work () =
  let run elapsed =
    let now = ref 0. in
    Lwt_main.run (Octra_vm.Program_rpc.run_view ~seconds:1.
      ~clock:(fun () -> !now) (fun () -> now := elapsed; Lwt.return 7)) in
  begin match run 0.2 with
  | Ok 7 -> ()
  | _ -> fail "view inherited selection limit"
  end;
  begin match run 1.1 with
  | Error error when error.Octra_core.Rpc.code = -32005 -> ()
  | _ -> fail "view work exceeded explicit limit"
  end;
  if !(Octra_vm.Program_rpc.view_active) then fail "view work retained slot";
  match run 0.2 with
  | Ok 7 -> ()
  | _ -> fail "view work did not recover"

let test_view_timeout () =
  let busy seconds value () =
    let work = Lwt.map (fun () -> value) (Lwt_unix.sleep seconds) in
    Lwt.finalize (fun () -> Lwt.protected work)
      (fun () -> Lwt.map (fun _ -> ()) (Lwt.protected work)) in
  let stopped = ref false in
  let work =
    Octra_vm.Program_rpc.run_view ~seconds:0.01
      ~stop:(fun () -> stopped := true)
      (busy 0.1 7)
  in
  begin match Lwt_main.run work with
  | Error error when error.Octra_core.Rpc.message = "Program view time limit exceeded" -> ()
  | _ -> fail "view time limit missing"
  end;
  if not !stopped then fail "view stop not requested";
  begin match Lwt_main.run (Octra_vm.Program_rpc.run_view (fun () -> Lwt.return 8)) with
  | Error error when error.Octra_core.Rpc.code = -32005 -> ()
  | _ -> fail "view released before worker exit"
  end;
  Lwt_main.run (Lwt_unix.sleep 0.15);
  begin match Lwt_main.run (Octra_vm.Program_rpc.run_view (fun () -> Lwt.return 9)) with
  | Ok 9 -> ()
  | _ -> fail "view did not release after worker exit"
  end;
  stopped := false;
  let work =
    Octra_vm.Program_rpc.run_view
      ~stop:(fun () -> stopped := true)
      (busy 0.05 0)
  in
  Lwt.cancel work;
  if not !stopped then fail "cancel did not request stop";
  begin match Lwt_main.run (Octra_vm.Program_rpc.run_view (fun () -> Lwt.return 1)) with
  | Error error when error.Octra_core.Rpc.code = -32005 -> ()
  | _ -> fail "cancel released active worker"
  end;
  Lwt_main.run (Lwt_unix.sleep 0.1);
  let cancelled = ref false in
  let pending, _ = Lwt.task () in
  Lwt.on_cancel pending (fun () -> cancelled := true);
  let result = Lwt_main.run (Octra_vm.Program_rpc.run_view ~seconds:0.01
    (fun () -> pending)) in
  if not !cancelled then fail "view timeout did not cancel execution";
  begin match result with
  | Error error when error.Octra_core.Rpc.code = -32005 -> ()
  | _ -> fail "view timeout returned late value"
  end;
  if Octra_vm.Program_rpc.view_active.contents then fail "cancelled view retained slot"

let test_view_steps () =
  let open Octra_vm.Program_vm in
  let state () =
    create_state ~caller:"a" ~origin:"a" ~address:"b" ~value:Z.zero
      ~storage:(Hashtbl.create 1) ()
  in
  let fixed = [|LDI (0, VInt (Z.of_int 7)); STOP|] in
  let direct = Octra_vm.Program.run_fixed_from_dispatcher (state ()) fixed in
  let stepped = Octra_vm.Program.run_fixed_from_dispatcher ~running:(fun () -> true) (state ()) fixed in
  if direct <> stepped then fail "view step result differs";
  let count = ref 0 in
  let running () = incr count; !count <= 8 in
  let state = state () in
  let result = Octra_vm.Program.run_fixed_from_dispatcher ~running state [|JMP 0|] in
  if result.success || not state.reverted || !count <> 9 then
    fail "view step stop missing"

let test_source_paths () =
  let main = "My-Program.aml" in
  let interface_path = "interfaces/Chosen-Reader.aml" in
  let source =
    "import Reader from \"interfaces/Chosen-Reader.aml\"\n"
    ^ "program Verify implements Reader { view fn value(): int { return 7 } }"
  in
  let interface = "interface Reader { fn value(): int }" in
  let sources = Octra_vm.Program_package.[
    {path = main; body = source};
    {path = interface_path; body = interface};
  ] in
  let files = List.map (fun (file : Octra_vm.Program_package.source) ->
    `Assoc ["path", `String file.path; "source", `String file.body]) sources in
  let owner = "oct" ^ String.make 44 '1' in
  let check compiler version =
  let compiled =
    match Octra_vm.Program_package.compile_with ~compiler ~point_ops:true ~main ~sources with
    | Ok value -> value
    | Error error -> fail (Octra_vm.Program_package.error_message error)
  in
  if not (String.equal compiled.result.version version) then
    fail "Program compiler version differs";
  let certificate = Yojson.Safe.from_string compiled.result.certificate_json in
  if Yojson.Safe.Util.member "compiler_version" certificate <> `String version then
    fail "Program certificate compiler version differs";
  let code_hash = Digestif.SHA256.(digest_string compiled.envelope |> to_hex) in
  with_store (fun store ->
    let package =
      match Octra_vm.Program_package.admit_base64 ~compiler ~point_ops:true
        (Base64.encode_exn compiled.package) with
      | Ok value -> value
      | Error error -> fail (Octra_vm.Program_package.error_message error)
    in
    let journal = Octra_vm.Program_journal.create () in
    let ctx = Octra_vm.Program_vm.{default_ctx with point_ops = true} in
    let address, result = Octra_vm.Program.deploy ~journal ~admitted:package.program
      ~ctx store owner "CUSTOM" [||] compiled.envelope 0 in
    if not result.success then fail "Program constructor failed";
    if Lwt_main.run (Octra_core.Store_irmin.program_exists store address) then
      fail "Program persisted before staging";
    Octra_vm.Program_store.stage store journal;
    begin match Lwt_main.run (Octra_core.Store_irmin.get_program_info store address) with
    | Some (_, _, stored_version, _) when String.equal stored_version version -> ()
    | _ -> fail "Program persisted compiler version differs"
    end;
    begin match Lwt_main.run (Octra_core.Store_irmin.get_program_abi store address) with
    | Some abi when Yojson.Safe.Util.member "version" (Yojson.Safe.from_string abi)
        = `String version -> ()
    | _ -> fail "Program ABI compiler version differs"
    end;
    let ledger = Octra_core.Ledger.create store in
    begin match Lwt_main.run (Octra_vm.Program_rpc.program_info ~store ~ledger ~addr:address) with
    | Ok json when Yojson.Safe.Util.member "version" json = `String version -> ()
    | _ -> fail "Program RPC compiler version differs"
    end;
    let call = Octra_vm.Program.execute_call ~journal ~ctx store address "value" [] owner Z.zero in
    if not call.success || call.return_value <> Some (Octra_vm.Program_vm.VInt (Z.of_int 7)) then
      fail "Multi-file Program execution differs";
    with_chaindata (fun chaindata ->
      let verify main files =
        Lwt_main.run (Octra_vm.Program_rpc.verify_params ~rules:(record_rules "record-test") ~store ~chaindata
          (`List [`String address; `Assoc ["main", main; "files", `List files]]))
      in
      let read () = Lwt_main.run (Octra_vm.Program_rpc.source
        ~store ~chaindata ~addr:address) in
      let expect_error result =
        match result with
        | Error _ -> ()
        | Ok _ -> fail "different source package was accepted"
      in
      expect_error (Lwt_main.run (Octra_vm.Program_rpc.verify ~rules:(record_rules "record-test") ~store ~chaindata
        ~addr:address ~source ~files_json:(Some [List.nth files 1])));
      begin
        match verify (`String main) files with
        | Ok (`Assoc fields)
          when List.assoc_opt "verified" fields = Some (`Bool true)
            && List.assoc_opt "published" fields = Some (`Bool true)
            && List.assoc_opt "committed" fields = Some (`Bool false)
            && List.assoc_opt "code_hash" fields = Some (`String code_hash)
            && List.mem_assoc "verification" fields
            && List.mem_assoc "certificate" fields -> ()
        | Ok _ -> fail "named source verification result differs"
        | Error error -> fail ("named source verification: " ^ error.Octra_core.Rpc.message)
      end;
      if Lwt_main.run (Octra_core.Store_irmin.read store
          (Octra_vm.Program_record.key address)) <> None then
        fail "RPC verification wrote chain state";
      store_source ~main ~files_json:(Some [List.nth files 1]) store address source;
      let published = read () in
      begin
        match published with
        | Ok (`Assoc fields)
          when List.assoc_opt "source" fields = Some (`String source)
            && List.assoc_opt "committed" fields = Some (`Bool true)
            && List.assoc_opt "main" fields = Some (`String main) ->
          begin
            match List.assoc_opt "files" fields with
            | Some (`Assoc published_files)
              when List.sort compare published_files = List.sort compare
                [main, `String source; interface_path, `String interface] -> ()
            | _ -> fail "published source file names differ"
          end
        | _ -> fail "named source read differs"
      end;
      begin
        match verify (`String main) (List.rev files) with
        | Ok _ when read () = published -> ()
        | Ok _ -> fail "source order changed published record"
        | Error error -> fail error.Octra_core.Rpc.message
      end;
      List.iter (fun path ->
        expect_error (verify (`String path) files))
        [""; "missing.aml"; "/My-Program.aml"; "../My-Program.aml"];
      expect_error (verify (`Int 7) files);
      expect_error (verify (`String main) (files @ [List.hd files]));
      expect_error (verify (`String main)
        [`Assoc ["path", `String main; "source", `Int 7]; List.nth files 1]);
      expect_error (verify (`String main)
        (`Assoc ["path", `String main; "source", `String (source ^ "\n")]
          :: List.tl files));
      expect_error (verify (`String main)
        (files @ [`Assoc ["path", `String "unused.aml"; "source", `String ""]]));
      if read () <> published then fail "refused source changed published record"))
  in
  check Octra_vm.Program_package.Protocol "1.0 Rehovot";
  check Octra_vm.Program_package.Source "1.0 Rehovot";
  check Octra_vm.Program_package.Preview "2.0 AML-preview"

let test_source_program_verify () =
  with_store (fun store ->
    let source =
      "program Verify { fn value(): int { return 7 } }"
    in
    let compiled =
      match
        Octra_vm.Program_package.compile
          ~main:"main.aml"
          ~sources:[
            Octra_vm.Program_package.{
              path = "main.aml";
              body = source;
            };
          ]
      with
      | Ok value -> value
      | Error error ->
        fail (Octra_vm.Program_package.error_message error)
    in
    let address = "oct" ^ String.make 44 '1' in
    let code_hash = Digestif.SHA256.(digest_string compiled.envelope |> to_hex) in
    ignore
      (Lwt_main.run
         (Octra_core.Store_irmin.deploy_program
           store
           ~address
           ~code_hash
            ~version:"1"
            ~owner:address
            ~ctype:"CUSTOM"
            ~check:"source"
           ~bytecode_b64:(Base64.encode_exn compiled.envelope)));
    with_chaindata (fun chaindata ->
      let verify value =
        Lwt_main.run
          (Octra_vm.Program_rpc.verify ~rules:(record_rules "record-test")
             ~store
             ~chaindata
             ~addr:address
             ~source:value
             ~files_json:None)
      in
      let verify_exact committed =
        match verify source with
        | Ok (`Assoc fields) ->
          if List.assoc_opt "published" fields <> Some (`Bool true) then
            fail "source Program publication flag differs";
          if List.assoc_opt "committed" fields <> Some (`Bool committed) then
            fail "source Program commitment flag differs";
          if List.assoc_opt "code_hash" fields <> Some (`String code_hash) then
            fail "source Program verification hash differs"
        | Ok _ -> fail "source Program verification response is invalid"
        | Error error -> fail error.Octra_core.Rpc.message
      in
      verify_exact false;
      store_source ~main:"main.aml" ~files_json:None store address source;
      verify_exact true;
      verify_exact true;
      begin
        match verify (source ^ "\n") with
        | Error error when error.Octra_core.Rpc.code = -32000 -> ()
        | Error _ -> fail "source Program variation returned wrong error"
        | Ok _ -> fail "source Program variation matched deployed package"
      end;
      begin
        match
          Octra_core.Store_chaindata.get_program_record
            chaindata
            ~address
            ~code_hash
        with
        | Ok (Some _) -> ()
        | Ok None -> fail "source Program local publication missing"
        | Error reason -> fail reason
      end;
      match
        Lwt_main.run
          (Octra_vm.Program_rpc.source ~store ~chaindata ~addr:address)
      with
      | Ok (`Assoc fields)
        when List.assoc_opt "source" fields = Some (`String source)
          && List.assoc_opt "committed" fields = Some (`Bool true) -> ()
      | Ok _ -> fail "source Program metadata response differs"
      | Error error -> fail error.Octra_core.Rpc.message);
    let ledger = Octra_core.Ledger.create store in
    match
      Lwt_main.run
        (Octra_vm.Program_rpc.call
           ~trusted:[]
           ~profile:(fun ~epoch:_ -> Ok {epoch = 0; math = false; slots = false; archived_image = None; program_bytes = false; program_xcalls = false; point_ops = false; wallet_keys = false;
                     object_cost = false; int_work = Octra_vm.Int_work.Active;
                     fhe_work = Octra_core.Rule_graph.Prior;
                     proof_exec = Octra_core.Rule_graph.Prior;
                     proof_key = Octra_core.Rule_graph.Prior;
                     wasm_float = Octra_core.Rule_graph.Prior})
           ~store
           ~ledger
           ~get_fhe_pubkey:(fun _ -> None)
           ~storage_json:(fun _ -> `Assoc [])
           ~addr:address
           ~method_name:"value"
           ~call_params:[]
           ~caller_addr:address
           ~include_storage:false)
    with
    | Ok _ -> ()
    | Error error -> fail error.Octra_core.Rpc.message)

let test_balance_dispatch () =
  with_store (fun store ->
    let module V = Octra_vm in
    let address = "oct" ^ String.make 44 '2' in
    let holder = "oct" ^ String.make 44 '1' in
    let ledger = Octra_core.Ledger.create store in
    let read method_name params =
      Lwt_main.run (V.Program_rpc.call ~trusted:[]
        ~profile:(fun ~epoch:_ -> Ok {epoch = 0; math = false; slots = false; archived_image = None; program_bytes = false; program_xcalls = false; wallet_keys = false; point_ops = true;
          object_cost = false; int_work = V.Int_work.Active;
          fhe_work = Octra_core.Rule_graph.Prior;
          proof_exec = Octra_core.Rule_graph.Prior;
          proof_key = Octra_core.Rule_graph.Prior;
          wasm_float = Octra_core.Rule_graph.Prior})
        ~store ~ledger ~get_fhe_pubkey:(fun _ -> None)
        ~storage_json:(fun pairs -> `Assoc (List.map (fun (k, v) -> k, `String v) pairs))
        ~addr:address ~method_name ~call_params:params ~caller_addr:holder
        ~include_storage:false) in
    if Result.is_ok (read "balance_of" [`String holder]) then
      fail "balance_of fabricated a missing Program";
    let source = {|
program Balance {
  state { balances: map[address]int }
  fn balance_of(holder: address): int { return self.balances[holder] + 7 }
  fn read(holder: address): int { return self.balances[holder] + 7 }
}
|} in
    let compiled = match V.Program_package.compile_with
        ~compiler:V.Program_package.Source ~point_ops:true ~main:"main.aml"
        ~sources:[V.Program_package.{path = "main.aml"; body = source}] with
      | Ok value -> value
      | Error error -> fail (V.Program_package.error_message error) in
    let hash = Digestif.SHA256.(digest_string compiled.envelope |> to_hex) in
    ignore (Lwt_main.run (Octra_core.Store_irmin.deploy_program store
      ~address ~code_hash:hash ~version:"1" ~owner:holder ~ctype:"CUSTOM"
      ~check:"source" ~bytecode_b64:(Base64.encode_exn compiled.envelope)));
    let storage = Hashtbl.create 2 in
    Hashtbl.replace storage ("@aml/map/balances/47#" ^ holder) "41";
    Hashtbl.replace storage ("balances:" ^ holder) "999";
    Lwt_main.run (Octra_core.Store_irmin.save_program_storage store address storage);
    let expected = read "read" [`String holder] in
    begin match expected with
    | Ok (`Assoc fields) when List.assoc_opt "result" fields = Some (`String "48") -> ()
    | Error error -> fail error.Octra_core.Rpc.message
    | Ok json -> fail ("AML map control differs: " ^ Yojson.Safe.to_string json)
    end;
    if read "balance_of" [`String holder] <> expected then
      fail "balance_of skipped Program execution";
    if Result.is_ok (read "balance_of" []) then
      fail "balance_of ignored arity";
    if Result.is_ok (read "missing" [`String holder]) then
      fail "missing method accepted")

let token_address digit =
  "oct" ^ String.make 44 digit

let indexed_address index =
  let alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz" in
  let body = Bytes.make 44 '1' in
  Bytes.set body 42 alphabet.[index mod String.length alphabet];
  Bytes.set body 43 alphabet.[(index / String.length alphabet) mod String.length alphabet];
  "oct" ^ Bytes.to_string body

let install_token store ~address ~owner fields =
  ignore
    (Lwt_main.run
       (Octra_core.Store_irmin.deploy_program
          store
          ~address
          ~code_hash:(String.make 64 '0')
          ~version:"1"
          ~owner
          ~ctype:"OCS01"
          ~check:"source"
          ~bytecode_b64:""));
  let storage = Hashtbl.create 8 in
  List.iter (fun (key, value) -> Hashtbl.replace storage key value) fields;
  Lwt_main.run (Octra_core.Store_irmin.save_program_storage store address storage)

let token_meta ~decimals ~total_supply =
  Octra_vm.Token_rpc_policy.meta
    ~address:(token_address '2')
    ~owner:(token_address '1')
    ~symbol:"TOK"
    ~name:(Some "Token")
    ~decimals:(Some decimals)
    ~total_supply:(Some total_supply)

let test_token_value_policy () =
  let max_u128 = "340282366920938463463374607431768211455" in
  let overflow = "340282366920938463463374607431768211456" in
  begin
    match token_meta ~decimals:"18" ~total_supply:max_u128 with
    | Some token ->
      begin
        match Octra_vm.Token_rpc_policy.row token ~balance:max_u128 with
        | Some _ -> ()
        | None -> fail "maximum u128 token value rejected"
      end;
      begin
        match
          Octra_vm.Token_rpc_policy.row
            token
            ~balance:(Base64.encode_exn "encrypted-token-balance")
        with
        | Some row ->
          if not Yojson.Safe.Util.(row |> member "balance_is_encrypted" |> to_bool)
          then fail "encoded token balance lost encryption marker"
        | None -> fail "encoded token balance rejected"
      end
    | None -> fail "valid token metadata rejected"
  end;
  if Option.is_some (token_meta ~decimals:"19" ~total_supply:"1") then
    fail "invalid decimal places accepted";
  if Option.is_some (token_meta ~decimals:"18" ~total_supply:overflow) then
    fail "overflowing token supply accepted";
  match token_meta ~decimals:"18" ~total_supply:"1" with
  | None -> fail "token sample rejected"
  | Some token ->
    if Option.is_some
      (Octra_vm.Token_rpc_policy.row
         token
         ~balance:(String.make Octra_vm.Program_vm.max_storage_value_len '9'))
    then
      fail "storage-sized token balance accepted"

let test_token_page_policy () =
  let token =
    match token_meta ~decimals:"18" ~total_supply:"10" with
    | Some token -> token
    | None -> fail "token page sample rejected"
  in
  let row =
    match Octra_vm.Token_rpc_policy.row token ~balance:"1" with
    | Some row -> row
    | None -> fail "token page row rejected"
  in
  let page =
    Octra_vm.Token_rpc_policy.empty_page
      ~address:(token_address '1')
      ~offset:0
      ~limit:1
  in
  let page =
    match Octra_vm.Token_rpc_policy.add page row with
    | Octra_vm.Token_rpc_policy.Continue page -> page
    | Octra_vm.Token_rpc_policy.Complete _ -> fail "token page filled early"
  in
  let page =
    match Octra_vm.Token_rpc_policy.add page row with
    | Octra_vm.Token_rpc_policy.Complete page -> page
    | Octra_vm.Token_rpc_policy.Continue _ -> fail "token page exceeded row limit"
  in
  let payload = Octra_vm.Token_rpc_policy.finish ~limited:false page in
  if not Yojson.Safe.Util.(payload |> member "limited" |> to_bool) then
    fail "token page continuation missing";
  if Yojson.Safe.Util.(payload |> member "next_offset" |> to_int) <> 1 then
    fail "token page continuation offset changed"

let test_token_actor_limits () =
  with_store (fun store ->
    let holder = token_address '1' in
    let huge = String.make Octra_vm.Program_vm.max_storage_value_len '9' in
    let max_u128 = "340282366920938463463374607431768211455" in
    install_token
      store
      ~address:(token_address '2')
      ~owner:holder
      [
        "symbol", "TOK";
        "name", "Token";
        "decimals", "18";
        "total_supply", max_u128;
        "balances:" ^ holder, "7";
      ];
    install_token
      store
      ~address:(token_address '3')
      ~owner:holder
      [
        "symbol", "BAD";
        "name", "Bad metadata";
        "decimals", huge;
        "total_supply", huge;
        "balances:" ^ holder, huge;
      ];
    install_token
      store
      ~address:(token_address '4')
      ~owner:holder
      [
        "symbol", "BIG";
        "name", "Bad balance";
        "decimals", "18";
        "total_supply", "1";
        "balances:" ^ holder, huge;
      ];
    let actor = Octra_vm.Token_rpc_actor.create ~store () in
    let payload =
      match
        Lwt_main.run
          (Octra_vm.Token_rpc_actor.query
             actor
             ~holder
             ~offset:0
             ~limit:Octra_vm.Token_rpc_policy.max_page_rows)
      with
      | Ok payload -> payload
      | Error _ -> fail "token actor query failed"
    in
    let tokens = Yojson.Safe.Util.(payload |> member "tokens" |> to_list) in
    if List.length tokens <> 1 then
      fail "invalid token storage reached response";
    if
      Octra_vm.Token_rpc_policy.page_bytes payload
      > Octra_vm.Token_rpc_policy.max_page_bytes
    then
      fail "token response exceeded byte limit";
    for index = 0 to 160 do
      let holder = indexed_address index in
      match
        Lwt_main.run
          (Octra_vm.Token_rpc_actor.query actor ~holder ~offset:0 ~limit:1)
      with
      | Ok _ -> ()
      | Error _ -> fail "token cache fill query failed"
    done;
    let stats = Lwt_main.run (Octra_vm.Token_rpc_actor.stats actor) in
    if stats.cache_entries > Octra_vm.Token_rpc_actor.cache_entry_limit then
      fail "token cache exceeded entry limit";
    if stats.cache_bytes > Octra_vm.Token_rpc_actor.cache_byte_limit then
      fail "token cache exceeded byte limit";
    Lwt_main.run (Octra_vm.Token_rpc_actor.shutdown actor))

let test_nested_view_stop () =
  with_store (fun store ->
    let address = token_address '3' in
    let compiled = Octra_vm.Oct_compile.compile
      "contract ViewCase { view fn echo(): int { return 7 } }" in
    if compiled.error <> None then fail "nested view compile";
    let module V = Octra_vm in
    let number = Z.of_string ("0x" ^ String.make 300_000 'a') in
    let prefix = V.Bytecode.decode_exn compiled.bytecode in
    let code = Array.concat [prefix;
      [|V.Program_vm.LDI (0, V.Program_vm.VInt number);
        V.Program_vm.LDI (1, V.Program_vm.VString (String.make (15 * 1024 * 1024) 'v'));
        V.Program_vm.STOP|];
      Array.make 60_000 (V.Program_vm.ADD (2, 0, 0))] in
    let raw = V.Bytecode.encode code in
    let constant () = match V.Program.decode_loaded raw with
      | Some loaded ->
        (match loaded.code.(Array.length prefix) with
         | V.Program_vm.LDI (_, V.Program_vm.VInt value) -> value
         | _ -> fail "nested integer missing")
      | None -> fail "nested code refused" in
    let first = constant () in
    Lwt_main.run
      (Octra_core.Store_irmin.deploy_program store
        ~address
        ~code_hash:Digestif.SHA256.(digest_string raw |> to_hex)
        ~version:"1" ~owner:address ~ctype:"CUSTOM" ~check:"bytecode"
        ~bytecode_b64:(Base64.encode_exn raw));
    let ledger = Octra_core.Ledger.create store in
    let run running =
      let ctx = Octra_vm.Program_rpc.make_view_ctx ~trusted:[] ~running ~store ~ledger
        ~profile:{epoch = 0; math = false; slots = false; archived_image = None; program_bytes = false; program_xcalls = false; wallet_keys = false; point_ops = false;
                  object_cost = false; int_work = Octra_vm.Int_work.Active;
                  fhe_work = Octra_core.Rule_graph.Prior;
                  proof_exec = Octra_core.Rule_graph.Prior;
                  proof_key = Octra_core.Rule_graph.Prior;
                  wasm_float = Octra_core.Rule_graph.Prior}
        ~get_fhe_pubkey:(fun _ -> None) () in
      Lwt_main.run (Lwt_preemptive.detach
        (fun () -> ctx.call_contract address address "echo" [] {site = None; depth = 0; limit = None; memory = ctx.fhe_memory; bytes = None}) ())
    in
    begin match run (fun () -> true) with
    | Error _ -> ()
    | Ok _ -> fail "oversized nested image accepted"
    end;
    let small = V.Bytecode.encode (Array.concat [prefix;
      [|V.Program_vm.LDI (0, V.Program_vm.VInt (Z.of_int 7)); V.Program_vm.STOP|];
      Array.make 6000 (V.Program_vm.ADD (2, 0, 0))]) in
    Lwt_main.run (Octra_core.Store_irmin.deploy_program store ~address
      ~code_hash:Digestif.SHA256.(digest_string small |> to_hex)
      ~version:"1" ~owner:address ~ctype:"CUSTOM" ~check:"bytecode"
      ~bytecode_b64:(Base64.encode_exn small));
    begin match run (fun () -> true) with
    | Ok value when value.Octra_vm.Program_vm.return_value = Octra_vm.Program_vm.VInt (Z.of_int 7) -> ()
    | _ -> fail "nested view control"
    end;
    if constant () != first then fail "nested view decoded large integer again";
    let steps = ref 0 in
    let result = run (fun () -> incr steps; !steps <= 1) in
    if !steps <> 2 then fail "nested stop not reached";
    match result with
    | Error _ -> ()
    | Ok _ -> fail "nested view ignored stop")

let test_token_actor_overload () =
  let limit = Octra_vm.Token_rpc_actor.data_channel_limit in
  if not (Octra_vm.Token_rpc_actor.data_admitted ~queued:(limit - 1)) then
    fail "token actor refused available channel";
  if Octra_vm.Token_rpc_actor.data_admitted ~queued:limit then
    fail "token actor admitted full channel";
  if Octra_vm.Token_rpc_actor.data_admitted ~queued:(-1) then
    fail "token actor admitted invalid channel state"

let test_view_profile () =
  let module R = Octra_core.Rule_graph in
  let module V = Octra_vm.Program_rpc in
  let chain_id = "octra-devnet-9871-cluster" in
  let plan = Option.get (R.program_source_activation_for_chain chain_id) in
  let rules = R.create ~chain_id ~root_at:(fun epoch ->
    match R.root_after_floor ~chain_id ~floor_epoch:plan.anchor_epoch ~epoch with
    | Some root -> R.Root root | None -> R.Missing) in
  with_store (fun store ->
    let ledger = Octra_core.Ledger.create store in
    let profile = match V.view_profile rules ~epoch:plan.activation_epoch with
      | Ok profile -> profile | Error fault -> fail (R.fault_message fault) in
    let ctx = V.make_view_ctx ~trusted:[] ~profile ~store ~ledger ~get_fhe_pubkey:(fun _ -> None) () in
    if not (ctx.point_ops && ctx.object_cost && ctx.math) then fail "active view modes absent";
    if ctx.int_work <> Octra_vm.Int_work.Active then fail "view integer mode differs";
    if ctx.current_epoch <> plan.activation_epoch then fail "view epoch differs";
    let missing = R.create ~chain_id ~root_at:(fun _ -> R.Missing) in
    if Result.is_ok (V.view_profile missing ~epoch:plan.activation_epoch) then
      fail "view profile ignored anchor")

let test_view_source () =
  let module V = Octra_vm in
  let module P = V.Program_package in
  let get = function Ok value -> value | Error why -> fail (P.error_message why) in
  let main = "main.aml" in
  let body = "program Reader { public view fn echo(): int { return 7 } public view fn identity(): bytes { return pedersen_identity() } }" in
  let built = get (P.compile_with ~compiler:P.Protocol ~point_ops:true ~main ~sources:[{path = main; body}]) in
  let package = get (P.admit_base64 ~point_ops:true (Base64.encode_exn built.package)) in
  with_store (fun store ->
    let owner = token_address '3' in
    let journal = V.Program_journal.create () in
    let ctx = V.Program_vm.{default_ctx with point_ops = true} in
    let address, receipt = V.Program.deploy ~journal ~admitted:package.program ~ctx store owner
      "CUSTOM" [||] package.envelope 0 in
    if not receipt.success then fail "source view deployment failed";
    V.Program_store.stage store journal;
    let signed = V.Oct_compile.attest_program ~key_id:"read-key" ~private_key:(String.make 32 '\042') built.result in
    let raw = match signed.program_envelope with
      | Some raw when signed.error = None -> raw | _ -> fail "signed control unavailable" in
    let binary = V.Program.addr_from_code raw owner 1 in
    Lwt_main.run (Octra_core.Store_irmin.deploy_program store ~address:binary
      ~code_hash:Digestif.SHA256.(digest_string raw |> to_hex)
      ~version:built.result.version ~owner ~ctype:"CUSTOM" ~check:"binary"
      ~bytecode_b64:(Base64.encode_exn raw));
    let ledger = Octra_core.Ledger.create store in
    let profile = V.Program_rpc.{epoch = 0; math = false; slots = false; archived_image = None; program_bytes = false; program_xcalls = false; wallet_keys = false; point_ops = true;
      object_cost = false; int_work = V.Int_work.Active;
      fhe_work = Octra_core.Rule_graph.Prior;
      proof_exec = Octra_core.Rule_graph.Prior;
      proof_key = Octra_core.Rule_graph.Prior;
      wasm_float = Octra_core.Rule_graph.Prior} in
    let read address =
      V.Program_rpc.call_params ~trusted:[] ~profile:(fun ~epoch:_ -> Ok profile) ~store ~ledger
        ~get_fhe_pubkey:(fun _ -> None) ~storage_json:(fun _ -> `Assoc [])
        (`List [`String address; `String "echo"; `List []]) |> Lwt_main.run in
    let nested address =
      let ctx = V.Program_rpc.make_view_ctx ~trusted:[] ~profile ~store ~ledger
        ~get_fhe_pubkey:(fun _ -> None) () in
      Lwt_main.run (Lwt_preemptive.detach
        (fun () -> ctx.call_contract address address "echo" [] {site = None; depth = 0; limit = None; memory = ctx.fhe_memory; bytes = None}) ()) in
    with_chaindata (fun chaindata ->
      let abi ?(point_ops = true) ?(trusted = []) address = Lwt_main.run
        (V.Program_rpc.abi_params ~trusted ~profile:(fun ~epoch -> Ok {profile with epoch; point_ops}) ~store ~chaindata
          (`List [`String address])) in
      begin match abi ~point_ops:false address with
      | Error error when error.Octra_core.Rpc.code = 112 -> ()
      | _ -> fail "source ABI ignored opcode profile"
      end;
      let wrong = [V.Program_attestation.{id = "read-key";
        public_key = String.make 32 'x'}] in
      List.iter (fun keys ->
        match abi ~trusted:keys binary with
        | Error error when error.Octra_core.Rpc.code = 112 -> ()
        | _ -> fail "signed ABI accepted wrong trust") [[]; wrong];
      match abi address with
      | Ok (`Assoc fields) when
          List.assoc_opt "methods" fields =
            Some (`List [`Assoc ["name", `String "echo"; "view", `Bool true];
              `Assoc ["name", `String "identity"; "view", `Bool true]]) -> ()
      | Error error -> fail ("source ABI refused: " ^ error.Octra_core.Rpc.message)
      | Ok _ -> fail "source ABI methods differ");
    if Result.is_ok (read binary) || Result.is_ok (nested binary) then
      fail "signed control admitted without trust";
    begin match read address with
    | Ok (`Assoc fields) when List.assoc_opt "result" fields = Some (`String "7") -> ()
    | Error error -> fail ("source read refused: " ^ error.Octra_core.Rpc.message)
    | Ok _ -> fail "source read result differs"
    end;
    match nested address with
    | Ok value when value.V.Program_vm.return_value = V.Program_vm.VInt (Z.of_int 7) -> ()
    | Error reason -> fail ("source nested read refused: " ^ reason)
    | Ok _ -> fail "source nested result differs")

let test_view_cache_upgrade () =
  let module V = Octra_vm in
  let compile value =
    let result = V.Oct_compile.compile
      (Printf.sprintf "contract CacheRead { public view fn read(): int { return %d } }" value) in
    match result.error with
    | None -> Base64.encode_exn result.bytecode
    | Some reason -> fail reason in
  let first = compile 7 in
  let second = compile 8 in
  let third = compile 9 in
  with_store (fun store ->
    let address = token_address '4' in
    Lwt_main.run (Octra_core.Store_irmin.deploy_program store ~address
      ~code_hash:"stored-code" ~version:"1" ~owner:address ~ctype:"CUSTOM"
      ~check:"binary" ~bytecode_b64:first);
    let journal = V.Program_journal.create () in
    let call value =
      let run () = V.Program.execute_call ~journal store address "read" [] address Z.zero in
      let result = run () in
      if not result.success || result.return_value <> Some (V.Program_vm.VInt (Z.of_int value)) then
        fail "program journal selected wrong code";
      if run () <> result then fail "cached execution changed receipt" in
    call 7;
    V.Program_journal.add_deploy journal {
      address; code_hash = "stored-code"; bytecode_b64 = second;
      owner = address; ctype = "CUSTOM"; check = "binary"; version = "1";
      storage = Hashtbl.create 0;
    };
    call 8;
    let saved = V.Program_journal.snapshot journal in
    V.Program_journal.add_upgrade journal {
      address; expected_code_hash = "stored-code"; code_hash = "next-code";
      bytecode_b64 = third; owner = address; ctype = "CUSTOM";
      check = "binary"; version = "1";
    };
    call 9;
    V.Program_journal.restore journal saved;
    call 8;
    V.Program_journal.discard journal;
    call 7)

let test_view_overlap () =
  let module V = Octra_vm in
  with_store (fun store ->
    let profile = V.Program_rpc.{epoch = 0; math = false; slots = false; archived_image = None; program_bytes = false; program_xcalls = false; wallet_keys = false; point_ops = false;
      object_cost = false; int_work = V.Int_work.Prior;
      fhe_work = Octra_core.Rule_graph.Prior;
      proof_exec = Octra_core.Rule_graph.Prior;
      proof_key = Octra_core.Rule_graph.Prior;
      wasm_float = Octra_core.Rule_graph.Prior} in
    let ctx = V.Program_rpc.make_view_ctx ~trusted:[] ~profile ~store
      ~ledger:(Octra_core.Ledger.create store) ~get_fhe_pubkey:(fun _ -> None) () in
    let state = V.Program_vm.create_state ~ctx ~limit:1000
      ~caller:"" ~origin:"" ~address:"" ~value:Z.zero ~storage:(Hashtbl.create 0) () in
    List.iteri (fun index value -> Hashtbl.add state.memory.data index
      (V.Program_vm.VInt (Z.of_int value))) [1; 2; 3];
    state.regs.(0) <- V.Program_vm.VInt Z.one;
    state.regs.(1) <- V.Program_vm.VInt Z.zero;
    state.regs.(2) <- V.Program_vm.VInt (Z.of_int 2);
    if not (V.Program_vm.run state [|V.Program_vm.RESIDUAL_ADD (0, 1, 2)|]) then
      fail "overlap control refused";
    if Hashtbl.find state.memory.data 2 <> V.Program_vm.VInt (Z.of_int 6) then
      fail "view changed prior overlap result")

let test_view_memory () =
  let module V = Octra_vm in
  with_store (fun store ->
    List.iter (fun mode ->
      let run space text =
        let profile = V.Program_rpc.{epoch = 0; math = false; slots = false; archived_image = None; program_bytes = false; program_xcalls = false; wallet_keys = false; point_ops = false;
          object_cost = false; int_work = mode;
          fhe_work = Octra_core.Rule_graph.Prior;
          proof_exec = Octra_core.Rule_graph.Prior;
          proof_key = Octra_core.Rule_graph.Prior;
          wasm_float = Octra_core.Rule_graph.Prior} in
        let ctx = V.Program_rpc.make_view_ctx ~trusted:[] ~profile ~store
          ~ledger:(Octra_core.Ledger.create store) ~get_fhe_pubkey:(fun _ -> None) () in
        let budget = Option.get ctx.byte_work in
        if V.Byte_work.charge budget ~used:0 ~limit:max_int ~base:0
          [V.Byte_work.Allocate (V.Byte_work.available budget - space)] = None then
          fail "memory reservation failed";
        let state = V.Program_vm.create_state ~ctx ~limit:1000
          ~caller:"" ~origin:"" ~address:"" ~value:Z.zero ~storage:(Hashtbl.create 0) () in
        let value = V.Program_vm.VString text in
        Hashtbl.add state.memory.data 0 value;
        Hashtbl.add state.memory.data 1 value;
        state.regs.(0) <- V.Program_vm.VInt Z.zero;
        state.regs.(1) <- V.Program_vm.VInt (Z.of_int 2);
        V.Program_vm.run state [|V.Program_vm.VECDOT (2, 0, 0, 1)|] in
      if not (run 512 "0") then fail "memory parsing control refused";
      if run 24 (String.make 1_048_576 '0') then
        fail "memory parsing escaped byte work") [V.Int_work.Prior; V.Int_work.Active])

let test_view_bytes () =
  let module V = Octra_vm in
  let source = {|
program WorkRead {
  public view fn copy(text: string, count: int): int {
    let index = 0
    while index < count {
      text = concat(text, text)
      index += 1
    }
    return len(text)
  }
  public view fn square(count: int): int {
    let number = 2
    let index = 0
    while index < count {
      number = number * number
      index += 1
    }
    return 7
  }
}
|} in
  let compiled = V.Oct_compile.compile source in
  if compiled.error <> None then fail "work view compile failed";
  with_store (fun store ->
    let address = token_address '5' in
    Lwt_main.run (Octra_core.Store_irmin.deploy_program store ~address
      ~code_hash:Digestif.SHA256.(digest_string compiled.bytecode |> to_hex)
      ~version:"1" ~owner:address ~ctype:"CUSTOM" ~check:"binary"
      ~bytecode_b64:(Base64.encode_exn compiled.bytecode));
    let ledger = Octra_core.Ledger.create store in
    let profile = V.Program_rpc.{epoch = 0; math = false; slots = false; archived_image = None; program_bytes = false; program_xcalls = false; wallet_keys = false; point_ops = false;
      object_cost = false; int_work = V.Int_work.Prior;
      fhe_work = Octra_core.Rule_graph.Prior;
      proof_exec = Octra_core.Rule_graph.Prior;
      proof_key = Octra_core.Rule_graph.Prior;
      wasm_float = Octra_core.Rule_graph.Prior} in
    let read name params =
      Lwt_main.run (V.Program_rpc.call_params ~trusted:[]
        ~profile:(fun ~epoch:_ -> Ok profile) ~store ~ledger
        ~get_fhe_pubkey:(fun _ -> None) ~storage_json:(fun _ -> `Assoc [])
        (`List [`String address; `String name; `List params])) in
    let answer expected = function
      | Ok (`Assoc fields) when List.assoc_opt "result" fields = Some (`String expected) -> ()
      | Error error -> fail ("work view refused: " ^ error.Octra_core.Rpc.message)
      | Ok _ -> fail "work view result differs" in
    answer "1024" (read "copy" [`String "abcd"; `Int 8]);
    answer "7" (read "square" [`Int 4]);
    let overhead = String.length (Yojson.Safe.to_string (`List [`String ""; `Int 0])) in
    let maximum = V.Program_rpc.view_params_limit - overhead in
    answer (string_of_int maximum) (read "copy" [`String (String.make maximum 'a'); `Int 0]);
    begin match read "copy" [`String (String.make (maximum + 1) 'a'); `Int 0] with
    | Error error when error.Octra_core.Rpc.code = -32602
        && error.data = Some (`String "program view params exceed limit") -> ()
    | Error error -> fail ("view params refusal differs: " ^ error.message)
    | _ -> fail "oversized view params accepted"
    end;
    answer "4" (read "copy" [`String "abcd"; `Int 0]);
    let refused reason = function
      | Error error when error.Octra_core.Rpc.code = -32000 -> ()
      | Error error -> fail ("work view technical error: " ^ error.Octra_core.Rpc.message)
      | Ok _ -> fail reason in
    refused "unpriced concat reached RPC result"
      (read "copy" [`String (String.make 128 'a'); `Int 18]);
    refused "unpriced multiply reached RPC result" (read "square" [`Int 20]);
    let ctx () = V.Program_rpc.make_view_ctx ~trusted:[] ~profile ~store ~ledger
      ~get_fhe_pubkey:(fun _ -> None) () in
    let first = ctx () in
    if first.int_work <> profile.int_work then fail "view changed integer semantics";
    let budget = match first.byte_work with
      | Some value -> value | None -> fail "view byte work unarmed" in
    let second = ctx () in
    if second.byte_work = None || second.byte_work == first.byte_work then
      fail "top level view reused byte owner";
    let invoke (async, shared) =
      let ctx = ctx () in
      let budget = Option.get ctx.byte_work in
      let space = V.Byte_work.available budget in
      if V.Byte_work.charge budget ~used:0 ~limit:max_int ~base:0
        [V.Byte_work.Allocate (space - 256 - 26)] = None then fail "view reservation failed";
      let scope = V.Program_vm.{site = None; depth = 0; limit = Some 1_000_000;
        memory = ctx.fhe_memory; bytes = if shared then ctx.byte_work else None} in
      let args = V.Program_vm.[VString (String.make 128 'a'); VInt Z.one] in
      let call () =
        if async then Lwt_main.run (ctx.call_async address address "copy" args scope)
        else Lwt_main.run (Lwt_preemptive.detach
          (fun () -> ctx.call_contract address address "copy" args scope) ()) in
      begin match call () with
      | Ok value when value.V.Program_vm.return_value = V.Program_vm.VInt (Z.of_int 256) -> ()
      | _ -> fail "nested view copy refused"
      end;
      if V.Byte_work.available budget <> 0 then fail "nested view changed byte owner";
      if Result.is_ok (call ()) then fail "nested view refilled byte budget" in
    List.iter invoke [false, false; false, true; true, false; true, true];
    if V.Byte_work.available budget = 0 then fail "view changed unrelated owner";
    answer "1024" (read "copy" [`String "abcd"; `Int 8]))

let () =
  if Array.exists (String.equal "--work") Sys.argv then begin
    test_view_work ();
    exit 0
  end;
  if Array.exists (String.equal "--overlap") Sys.argv then begin
    test_view_overlap ();
    exit 0
  end;
  if Array.exists (String.equal "--memory") Sys.argv then begin
    test_view_memory ();
    exit 0
  end;
  if Array.exists (String.equal "--bytes") Sys.argv then begin
    test_view_bytes ();
    test_view_overlap ();
    test_view_memory ();
    print_endline "status = pass test = program_view_bytes";
    exit 0
  end;
  test_view_bytes ();
  test_view_overlap ();
  test_view_memory ();
  test_view_cache_upgrade ();
  test_view_source ();
  test_view_profile ();
  test_view_effort_limit ();
  test_compile_limit ();
  test_storage_dump_disabled ();
  test_receipt_hash_gate ();
  test_view_fhe_capability_gate ();
  test_view_lane ();
  test_view_work ();
  test_view_timeout ();
  test_view_steps ();
  test_nested_view_stop ();
  test_source_program_verify ();
  test_source_paths ();
  test_balance_dispatch ();
  test_token_value_policy ();
  test_token_page_policy ();
  test_token_actor_limits ();
  test_token_actor_overload ();
  print_endline "status = pass test = program_rpc"