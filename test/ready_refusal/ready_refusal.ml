(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module A = Octra_node_runtime.Ready_actor
let need why ok = if not ok then failwith why
let rec turn n = if n = 0 then Lwt.return_unit else Lwt.bind (Lwt.pause ()) (fun () -> turn (n - 1))
let pump () = Lwt_main.run (turn 8)

let check result =
  let receipt, refuse = Lwt.task () and witness, observed = Lwt.task () in
  let write, written = Lwt.task () in
  let held = ref (Some "signed") and reads = ref 0 and sends = ref [] and loads = ref 0 in
  let pauses = ref [] and warnings = ref [] in
  let actor = A.create {
    restore = (fun () -> Lwt.return_ok !held);
    load = (fun () -> incr loads; need "load before durable retire" (!held = None); Lwt.return_ok None);
    save = (fun item -> need "unexpected rewrite" (item = None);
      Lwt.map (fun () -> held := None) write);
    send = (fun item -> sends := item :: !sends; if List.length !sends = 1 then receipt else Lwt.return_ok ());
    status = (fun item -> need "checked different bytes" (!held = Some item); incr reads;
      if !reads = 2 then witness else Lwt.return A.Current);
    wait = (fun seconds -> let job, release = Lwt.task () in
      if seconds <> 5. then pauses := (seconds, release, job) :: !pauses;
      job);
    warn = (fun why -> warnings := why :: !warnings)
  } in
  Fun.protect ~finally:(fun () -> Lwt_main.run (A.shutdown actor)) (fun () ->
    pump ();
    need "witness before send refusal" (!reads = 1 && !sends = ["signed"]);
    Lwt.wakeup_later refuse (Error "validator ready head has expired"); pump ();
    need "refusal skipped fresh local witness" (!reads = 2 && !pauses = []);
    need "outbox changed before witness" (!held = Some "signed" && !loads = 0);
    (match result with
     | Some value -> Lwt.wakeup_later observed value
     | None -> Lwt.wakeup_later_exn observed (Failure "local state unavailable"));
    pump ();
    match result with
    | Some (A.Expired | A.Consumed) ->
      need "retirement took retry delay" (!pauses = [] && !loads = 0);
      Lwt.wakeup_later written (); pump ();
      need "retired item was retried or new work was delayed"
        (!held = None && !loads = 1 && !reads = 2 && !sends = ["signed"] && A.activity actor = A.Waiting)
    | Some (A.Current | A.Occupied) | None ->
      for _ = 1 to 16 do ignore (A.wake actor); pump () done;
      need "refusal bypassed backoff" (A.activity actor = A.Retrying && !reads = 2
        && !sends = ["signed"] && !held = Some "signed" && !loads = 0 && List.length !warnings = 1);
      match !pauses with
      | [3., release, job] when Lwt.is_sleeping job ->
        Lwt.wakeup_later release (); pump ();
        need "backoff did not retry identical item" (!sends = ["signed"; "signed"] && !reads = 3 && !loads = 0)
      | _ -> failwith "first retry delay differs")

let () =
  List.iter check [Some A.Expired; Some A.Consumed; Some A.Current; Some A.Occupied; None];
  print_endline "status = pass test = ready_refusal cases = 5"