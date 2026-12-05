(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

include Contract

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