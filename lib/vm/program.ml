(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

include Contract

let upgrade_owner ~journal store ~address ~caller ~expected_code_hash =
  if Program_journal.has_upgrade journal address then Error "program upgrade already staged"
  else if Program_journal.has_deploy journal address then Error "staged program cannot be upgraded"
  else match run_s (Octra_core.Store_irmin.get_program_meta store address) with
    | None -> Error "program not found"
    | Some meta when meta.owner <> caller -> Error "only the program owner can upgrade"
    | Some meta when meta.code_hash <> expected_code_hash -> Error "program upgrade code hash mismatch"
    | Some meta -> Ok meta

let upgrade ~journal ?(trusted = []) ?admitted ~(ctx : Program_vm.exec_ctx) store
    ~address ~caller ~expected_code_hash ~bytecode_raw =
  match admitted with
  | None when ctx.scalar_work -> Error "ProgramUpgrade is required"
  | None -> Contract.upgrade ~journal ~trusted ~ctx store ~address ~caller ~expected_code_hash ~bytecode_raw
  | Some _ when not ctx.scalar_work -> Error "ProgramUpgrade is not active"
  | Some (package : Program_package.admitted) ->
    let ( let* ) = Result.bind in
    let* meta = upgrade_owner ~journal store ~address ~caller ~expected_code_hash in
    let* () = if String.equal bytecode_raw package.envelope then Ok ()
      else Error "Program source and envelope mismatch" in
    let* () = Code_check.check_standard ~point_ops:ctx.point_ops package.program
      |> Result.map_error Code_check.error_message in
    let code_hash = Digestif.SHA256.(digest_string package.envelope |> to_hex) in
    if code_hash = meta.code_hash then Error "program upgrade bytecode unchanged"
    else begin
      Program_journal.add_upgrade journal {
        address; expected_code_hash; code_hash; bytecode_b64 = Base64.encode_exn package.envelope;
        owner = meta.owner; ctype = meta.ctype; check = "source";
        version = Option.value (Code_check.compiler_version package.program) ~default:Oct_compile.lang_version;
      };
      Ok {old_code_hash = meta.code_hash; new_code_hash = code_hash}
    end

let refused effort reason : exec_result = {
  success = false; return_value = None; effort_used = effort; events = [];
  error = Some reason; storage_writes = 0;
}

let checked_image ~return use = function
  | Some (spent, Some {profile = Code_check.Legacy; _}) ->
    return (refused spent "target has no checked Program profile")
  | loaded -> use loaded

let checked_call = call_with ~return:Fun.id ~load:(fun read -> read ())
  ~bind:(fun loaded use -> checked_image ~return:Fun.id use loaded)
  ~run:(fun ~journal ~ctx ~spent prepare ->
    let result = run_checked ~journal ~ctx (fun () ->
      let state, code = prepare () in run_fixed_from_dispatcher state code) in
    {result with effort_used = result.effort_used + spent})

let checked_call_async =
  let module E = Octra_core.Exec_resource in
  let bind work use = E.bind work (checked_image ~return:Lwt.return use) in
  call_with ~return:Lwt.return ~bind ~load:(fun read -> E.joined read ())
    ~run:(fun ~journal ~ctx:_ ~spent prepare ->
      let saved = Program_journal.snapshot journal in
      E.catch (fun () ->
        let state, code = prepare () in
        let state = {state with Program_vm.ctx = {state.Program_vm.ctx with async_exec = true}} in
        E.bind (run_fixed_async state code) (fun result ->
          if not result.success then Program_journal.restore journal saved;
          Lwt.return {result with effort_used = result.effort_used + spent}))
        (fun error -> Program_journal.restore journal saved; Lwt.fail error))