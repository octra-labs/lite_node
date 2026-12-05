(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module V = Octra_node_runtime.Epoch_visibility

let expect name value = if not value then failwith name

let test_busy () =
  let state = V.create () in
  expect "begin failed" (V.begin_apply state = Ok ());
  let calls = ref 0 in
  let result = V.read state (fun () -> incr calls; Lwt.return 7) in
  expect "read waited for writer" (Lwt.state result = Lwt.Return None);
  expect "read reached applying state" (!calls = 0);
  expect "read released writer" (V.is_applying state);
  expect "finish failed" (V.finish_apply state = Ok ());
  expect "read did not reopen" (Lwt_main.run (V.read state (fun () -> Lwt.return 9)) = Some 9)

let test_overlap () =
  let state = V.create () in
  let pending, finish = Lwt.wait () in
  let calls = ref 0 in
  let result = V.read state (fun () -> incr calls; pending) in
  expect "begin failed" (V.begin_apply state = Ok ());
  Lwt.wakeup finish 7;
  expect "overlap waited for writer" (Lwt.state result = Lwt.Return None);
  expect "overlap reread applying state" (!calls = 1);
  expect "finish failed" (V.finish_apply state = Ok ())

let test_generation () =
  let state = V.create () in
  let calls = ref 0 in
  let read () =
    incr calls;
    expect "begin failed" (V.begin_apply state = Ok ());
    expect "finish failed" (V.finish_apply state = Ok ());
    Lwt.return !calls in
  expect "changed generation served" (Lwt_main.run (V.read state read) = None);
  expect "retry count changed" (!calls = 3)

let test_cancel () =
  let state = V.create () in
  let pending, _ = Lwt.task () in
  let result = V.read state (fun () -> pending) in
  Lwt.cancel result;
  expect "read cancellation lost" (Lwt.state pending = Lwt.Fail Lwt.Canceled);
  expect "read cancellation changed writer" (not (V.is_applying state))

let term writing =
  let state = V.create () in
  V.with_term state (fun wait ->
    let open Lwt.Syntax in
    Lwt_main.run (Lwt_unix.with_timeout 3. (fun () ->
      let closed = wait () in
      let pending, finish = Lwt.wait () in
      let apply = if writing then V.try_apply state (fun () -> pending)
        else Lwt.return (V.Applied ()) in
      let send signum =
        let sent, wake = Lwt.wait () in
        let id = Lwt_unix.on_signal signum (fun _ -> Lwt.wakeup_later wake ()) in
        Lwt.finalize (fun () -> Unix.kill (Unix.getpid ()) signum;
          let* () = sent in Lwt.pause ())
          (fun () -> Lwt_unix.disable_signal_handler id; Lwt.return_unit) in
      let* () = send Sys.sigterm in
      let* visible = V.read state (fun () -> Lwt.return_unit) in
      expect "signal reopened operator reads" (visible = None);
      let* () = if writing then begin
        expect "signal cancelled an active writer" (Lwt.is_sleeping apply);
        expect "signal left before writer finished" (Lwt.is_sleeping closed);
        let+ () = send Sys.sigint in Lwt.wakeup finish ()
      end else Lwt.return_unit in
      let* result = apply in
      expect "writer failed while stopping" (result = V.Applied ());
      let* () = closed in
      expect "writer reopened after stop" (V.stopped state && Result.is_error (V.begin_apply state));
      let* another = V.try_apply state (fun () -> Lwt.fail_with "new writer ran after stop") in
      expect "new writer entered after stop" (another = V.Busy);
      Lwt.return_unit)))

let () =
  test_busy ();
  test_overlap ();
  test_generation ();
  test_cancel ();
  term false;
  term true;
  print_endline "event = epoch_reads status = passed"