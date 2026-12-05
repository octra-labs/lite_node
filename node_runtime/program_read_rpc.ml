(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type rpc_result = (Yojson.Safe.t, Octra_core.Rpc.rpc_error) result Lwt.t

type 'handler dispatch_adapters = {
  store_label_read :
    (store:Octra_core.Store_irmin.t -> Yojson.Safe.t -> rpc_result) ->
    'handler;
  store_chaindata_read :
    (store:Octra_core.Store_irmin.t ->
     chaindata:Octra_core.Store_chaindata.t ->
     Yojson.Safe.t ->
     rpc_result) ->
    'handler;
  chaindata_read :
    (chaindata:Octra_core.Store_chaindata.t -> Yojson.Safe.t -> rpc_result) ->
    'handler;
  no_ctx :
    (Yojson.Safe.t -> rpc_result) ->
    'handler;
  json0_read :
    (json:Yojson.Safe.t option -> rpc_result) ->
    'handler;
  compile_read : 'handler;
  compile_files_read : 'handler;
  program_info : 'handler;
  program_list : 'handler;
  program_call : 'handler;
  program_abi : 'handler;
  program_verify : 'handler;
  program_save_abi : 'handler;
  program_tokens_by_address : 'handler;
}

let compile_active = ref false

let compile_at ?rules ~chain_id ~epoch handler params =
  let module R = Octra_core.Rule_graph in
  let send standard source preview proof slots =
    let compiler = Octra_vm.Program_package.compiler_mode ~preview source in
    handler ~compiler ~point_ops:(standard = R.Active) ~loops:(proof = R.Active)
      ~slots:(slots = R.Active) params in
  match rules with
  | Some rules when R.chain_id rules <> chain_id ->
    Lwt.return_error (Octra_core.Rpc.err (-32000) "Program rule network differs" None)
  | Some rules when R.has_table rules ->
    let gather () =
      let ( let* ) = Result.bind in
      let* standard = R.standard rules ~epoch in
      let* source = R.program_source rules ~epoch in
      let* preview = R.fhe_work rules ~epoch in
      let* proof = R.proof_exec rules ~epoch in
      let* slots = R.program_slots rules ~epoch ~stamp:Octra_vm.Source_stamp.id in
      Ok (standard, source, preview, proof, slots) in
    begin match gather () with
    | Ok (standard, source, preview, proof, slots) -> send standard source preview proof slots
    | Error fault -> Lwt.return_error (Octra_core.Rpc.err (-32000) (R.fault_message fault) None)
    end
  | _ -> send (R.standard_at ~chain_id ~epoch) (R.program_source_at ~chain_id ~epoch)
    (R.fhe_work_at ~chain_id ~epoch) (R.proof_exec_at ~chain_id ~epoch) R.Prior

let immediate task =
  match Lwt.state task with
  | Lwt.Return value -> value
  | Lwt.Fail error -> raise error
  | Lwt.Sleep -> failwith "Program compiler returned a pending task"

let compile_rpc handler input =
  if !compile_active then
    Lwt.return_error
      (Octra_core.Rpc.err (-32005) "Program compiler busy" None)
  else begin
    compile_active := true;
    Lwt.catch
      (fun () ->
        Lwt.finalize
          (fun () -> Octra_core.Rpc_work.run
            ~busy:(fun () -> Lwt.return_error
              (Octra_core.Rpc.err (-32005) "Program compiler busy" None))
            (fun () -> Octra_core.Exec_resource.detach
              (fun () -> immediate (handler input)) ()))
          (fun () ->
            compile_active := false;
            Lwt.return_unit)
        |> Lwt.protected)
      (function
        | Octra_core.Exec_resource.Unavailable Memory ->
          Lwt.return_error (Octra_core.Rpc.err (-32005) "Program compiler resources unavailable" None)
        | Lwt.Canceled as error -> Lwt.fail error
        | Octra_core.Exec_resource.Unavailable Stack ->
          Lwt.return_error
            (Octra_core.Rpc.err
               (-32000)
               "Program compiler complexity limit exceeded"
               None)
        | _ ->
          Lwt.return_error
            (Octra_core.Rpc.err (-32000) "Program compiler failed" None))
  end

let compile_params_at ?rules ?store ~chain_id ~epoch params =
  let module C = Octra_core in
  let module V = Octra_vm in
  match params with
  | `List [(`Assoc _ as request)] ->
    let open Lwt.Syntax in
    let* saved = match store with
      | None -> Lwt.return_error "Program store unavailable"
      | Some store -> Lwt.map (Result.map (fun snapshot -> store, snapshot)) (C.Store_irmin.capture_read_snapshot store) in
    begin match saved with
    | Error reason -> Lwt.return_error (C.Rpc.err (-32000) reason None)
    | Ok (store, snapshot) ->
      match V.Program_rpc.snapshot_profile (fun ~epoch -> Ok epoch) snapshot with
      | Error reason -> Lwt.return_error reason
      | Ok epoch -> compile_at ?rules ~chain_id ~epoch (fun ~compiler ~point_ops ~loops ~slots:_ input ->
        match Program_work.policy ?rules ~chain_id epoch with
        | Error reason -> Lwt.return_error (C.Rpc.err (-32000) reason None)
        | Ok _ when compiler = V.Program_package.Protocol || not (point_ops && loops) ->
          Lwt.return_error (C.Rpc.invalid_params "Checked source calls are not active")
        | Ok capacity ->
          let lookup addr = match V.Program.load_encoded ~snapshot store addr with
            | Some ("source", image) -> Ok image
            | _ -> Error "source Program missing at target" in
          compile_rpc (fun input ->
            let sites = Option.fold ~none:(Ok C.Rule_graph.Prior)
              ~some:(fun graph -> C.Rule_graph.program_xcalls graph ~epoch) rules in
            let built = Result.bind (Result.map_error C.Rule_graph.fault_message sites) (fun mode ->
              let stored = Option.map (fun rules -> Program_link_input.stored_target ~rules ~epoch
                (V.Program.load_encoded ~snapshot store)) rules in
              Result.map (fun body -> mode, body) (Program_link_input.build ?stored ~sites:(mode = C.Rule_graph.Active) ~compiler ~lookup
                ~limit:(Z.of_int capacity) (Yojson.Safe.to_string input))) in
            match built with
            | Error reason -> Lwt.return_error (C.Rpc.invalid_params reason)
            | Ok (mode, compiled) ->
              let fields = ["linked_program", compiled; "ledger_root", `String snapshot.state_root;
                "parent_epoch", `Intlit (Int64.to_string snapshot.epoch_id)] in
              let fields = if mode = C.Rule_graph.Prior then fields else
                ("deploy_payload", `String (Base64.encode_exn (Yojson.Safe.to_string compiled))) ::
                ("program_envelope", Yojson.Safe.Util.member "caller_image" compiled) :: fields in
              Lwt.return_ok (`Assoc fields)) input) request
    end
  | _ -> compile_at ?rules ~chain_id ~epoch (fun ~compiler ~point_ops ~loops ~slots ->
    compile_rpc (V.Program_rpc.compile_aml_params ~slots ~compiler ~point_ops ~loops)) params

let compile_files_at ?rules ~chain_id ~epoch params =
  compile_at ?rules ~chain_id ~epoch (fun ~compiler ~point_ops ~loops ~slots value ->
    compile_rpc (fun value ->
      let json = Octra_core.Rpc.param_json value 0 in
      Program_work.with_report ?rules ~chain_id ~epoch ~json (fun () ->
        Octra_vm.Program_rpc.compile_aml_files ~slots ~compiler ~point_ops ~loops ~json)) value) params

let dispatch adapters =
  let store_label_read = adapters.store_label_read in
  let store_chaindata_read = adapters.store_chaindata_read in
  let chaindata_read = adapters.chaindata_read in
  let no_ctx = adapters.no_ctx in
  Rpc_dispatch.program_routes Rpc_dispatch.{
    program_info = adapters.program_info;
    program_receipt =
      chaindata_read Octra_vm.Program_rpc.receipt_params;
    program_call = adapters.program_call;
    program_compute_address =
      no_ctx Octra_vm.Program_rpc.compute_address_params;
    program_list = adapters.program_list;
    program_storage =
      store_label_read Octra_vm.Program_rpc.program_storage_params;
    program_storage_dump =
      store_label_read Octra_vm.Program_rpc.program_storage_dump_params;
    program_abi = adapters.program_abi;
    program_verify = adapters.program_verify;
    program_save_abi = adapters.program_save_abi;
    program_source =
      store_chaindata_read Octra_vm.Program_rpc.source_params;
    program_bytecode =
      store_label_read Octra_vm.Program_rpc.program_bytecode_params;
    program_compile_assembly =
      no_ctx (compile_rpc Octra_vm.Program_rpc.compile_assembly_params);
    program_compile_aml = adapters.compile_read;
    program_compile_aml_multi = adapters.compile_files_read;
    program_tokens_by_address = adapters.program_tokens_by_address;
  }