(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module M = Octra_vm.Check_meter
module B = Fee_store_case

let exercise store ~warm ~retry = B.batch store (fun () ->
  let ledger = K.Ledger.create store in
  let slots = lazy (ref 2) and calls = ref 0 in
  if warm then decr (Lazy.force slots);
  let save left = let before = !left in fun () -> left := before in
  let wait _ =
    let open Lwt.Syntax in
    B.need "failed check retained a slot" (!(Lazy.force slots) = (if warm then 1 else 2));
    let+ count = K.Fee_state.block_checks store in
    B.need "failed check reached block total" (count = Ok 0) in
  let result = K.Private_ledger.worker_retry ~wait (fun () ->
    let state, checkpoint = K.Tx_savepoint.on_use slots save in
    K.Reward_payout.with_deposit ~timed:false ~ledger ~store ~checkpoint (fun () ->
      incr calls;
      let slot () = let left = Lazy.force state in
        if !left = 0 then false else (decr left; true) in
      let meter = M.create ~work:K.Resource_lanes.check_work ~price:(Z.of_int 3)
        ~ou:(Z.of_int 10) ~grant:Z.to_int ~slot in
      let _, start = Octra_circle_runtime.Circle_checks.budget meter in
      B.need "Circle charge differs" (start 10 = Ok 3);
      let open Lwt.Syntax in
      let* recorded = K.Fee_state.note_checks store (M.count meter) in
      B.ok recorded;
      if retry && !calls = 1 then Lwt.fail (K.Exec_resource.Unavailable Memory)
      else Lwt.return_ok (M.count meter, M.cut meter))) |> B.run |> B.ok in
  B.need "attempt count differs" (!calls = if retry then 2 else 1);
  result, !(Lazy.force slots), (B.run (K.Fee_state.block_checks store) |> B.ok))

let unused store = B.batch store (fun () ->
  let ledger = K.Ledger.create store in
  let slots = lazy (failwith "unused slot state opened") in
  let _, checkpoint = K.Tx_savepoint.on_use slots (fun _ -> failwith "unused slot state saved") in
  let result = K.Reward_payout.with_deposit ~timed:false ~ledger ~store ~checkpoint
    (fun () -> Lwt.return_error "no change") |> B.run in
  B.need "unused slot state changed on rollback" (result = Error "no change" && not (Lazy.is_val slots)))

let () = Test_workspace.with_dir "circle-budget-retry" (fun dir ->
  B.open_store dir (fun store ->
    unused store;
    List.iter (fun warm ->
      let clean = exercise store ~warm ~retry:false in
      B.need "single-pass budget differs" (clean = ((1, 3), (if warm then 0 else 1), 1));
      B.need "retried budget differs" (exercise store ~warm ~retry:true = clean)) [false; true]));
  print_endline "status = pass test = circle_budget_retry"