(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module V = Octra_vm
module VM = V.Program_vm
module C = Octra_core
module J = V.Program_journal

let key rules ~epoch =
  match rules with
  | None -> None
  | Some graph -> Local_fault.rule (C.Rule_graph.factory_key graph ~epoch)

let created ~key ~journal store address =
  match J.find_upgrade journal address with
  | Some row -> Lwt.return (row.check = key)
  | None ->
    match J.find_deploy journal address with
    | Some row -> Lwt.return (row.check = key)
    | None ->
      let open Lwt.Syntax in
      let+ meta = C.Store_irmin.get_program_meta store address in
      Option.fold ~none:false ~some:(fun (row : C.Store_irmin.program_meta) -> row.check = key) meta

let constructor ~ctx ~depth ~limit ~spent ~deployer ~address ~values program =
  let profile = V.Code_check.profile program in
  let storage = Hashtbl.create 100 in
  let state = VM.create_state ~ctx:{ctx with async_exec = true} ~depth ~limit
    ~strict_values:(V.Program.strict_values profile) ~storage_kinds:(V.Program.storage_kinds profile)
    ~caller:deployer ~origin:deployer ~address ~value:Z.zero ~storage () in
  state.effort_used <- spent;
  Hashtbl.replace state.memory.data 999 (VM.VString "constructor");
  Hashtbl.replace state.memory.data 1000 (VM.VString "constructor");
  List.iteri (fun index value -> Hashtbl.replace state.memory.data (1001 + index) value) values;
  let ( let* ) = C.Exec_resource.bind in
  let* ok = VM.run_async state (V.Program.fix_jumps (V.Code_check.code program)) in
  if not ok || state.reverted then Lwt.return_error state.effort_used
  else Lwt.return_ok (storage, {VM.spawned_addr = address; effort_used = state.effort_used; events = List.rev !(state.logs)})

let spawn ~key ~trusted ~journal ~(ctx : VM.exec_ctx) ~depth ~limit ~params store ~deployer ~bytecode_raw ~nonce =
  let ( let* ) = C.Exec_resource.bind in
  if nonce < 0 || depth < 1 || not ctx.scalar_work || not (List.for_all VM.scalar_valid params) then
    Lwt.return_error "program child parameters differ"
  else
    let json = List.map (V.Receipt_view.nested_call_arg_json ~typed:true) params in
    let work = Option.bind (V.Scalar_work.json_cost json) (fun input ->
      Option.bind (V.Cost.charge_z ~used:0 ~cost:(Z.add input (V.Scalar_work.load (String.length bytecode_raw))) ~limit)
        (fun used -> Option.bind (V.Code_check.scalar_cost bytecode_raw) (fun cost -> V.Cost.charge_z ~used ~cost ~limit))) in
    match work with
    | None -> Lwt.return_error "program creation work refused"
    | Some spent ->
      let address = V.Program.addr_from_code bytecode_raw deployer nonce in
      let* exists = C.Store_irmin.program_exists store address in
      if exists || J.has_deploy journal address then Lwt.return_error "program child address exists"
      else
        let* admitted = C.Exec_resource.joined (fun () -> V.Code_check.decode_deploy ~trusted ~point_ops:ctx.point_ops bytecode_raw) () in
        match admitted with
        | Error why -> Lwt.return_error (V.Code_check.error_message why)
        | Ok image ->
          match V.Program.runtime_values (V.Code_check.profile image) 0 params with
          | Error why -> Lwt.return_error (V.Program_input.error_message why)
          | Ok values ->
            let* result = constructor ~ctx ~depth ~limit ~spent ~deployer ~address ~values image in
            match result with
            | Error _ -> Lwt.return_error "program child constructor failed"
            | Ok (storage, receipt) ->
              J.add_deploy journal {address; owner = deployer; ctype = "CUSTOM"; check = key;
                version = V.Oct_compile.lang_version; storage; bytecode_b64 = Base64.encode_exn bytecode_raw;
                code_hash = Digestif.SHA256.(to_hex (digest_string bytecode_raw))};
              Lwt.return_ok receipt