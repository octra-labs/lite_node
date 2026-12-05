(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Octra_net
module O = P2p_outbox
module B = P2p_frame_budget
module N = P2p_conn
module F = P2p_frame

let check ok why = if not ok then failwith why
let observe = B.observer_consensus_limit
let item route final bytes = O.{route; final; bytes}

let counts () =
  let box = O.create () in
  let send now limit charge =
    if O.reserve box ~now limit charge then begin O.sent box ~now charge; true end else false in
  let rx = B.create ~now:0. ~peer_class:B.Observer in
  Relay_schedule.epochs (fun _ msg ->
    let direct = msg = Relay_schedule.Query and final = msg = Finalize in
    let bytes = if final then 8192 else 256 in
    send 1. observe (item (if direct then Original else Copy) final bytes)
    && B.admit rx ~now:1. ~msg_type:(if final then F.msg_cons_finalize else F.msg_cons_vote) ~bytes = Accept);
  check (box.used.copies.frames = 120 && box.used.all.frames = 160) "mixed traffic count";
  check (not (send 1. observe (item Copy true 1))) "copy share exceeded";
  check (send 1. observe (item Original true 1)) "copies displaced direct finalize";
  check (not (send 60. observe (item Copy true 1)) && send 61. observe (item Copy true 1)) "window recovery";
  let box = O.create () and q = item Original true (observe.max_bytes / 32 * 15) in
  check (O.reserve box ~now:0. observe q && not (O.reserve box ~now:70. observe q)) "waiting bytes expired";
  O.sent box ~now:70. q;
  check (not (O.reserve box ~now:129. observe q) && O.reserve box ~now:130. observe q) "write time";
  O.cancel box q;
  let copy = {q with route = Copy} in
  check (O.reserve box ~now:130. observe q && O.reserve box ~now:130. observe copy) "route byte independence";
  check (not (O.reserve box ~now:130. observe (item Original true 1))) "original byte excess";
  check (not (O.reserve box ~now:130. observe (item Copy true 1))) "copy byte excess";
  List.iter (fun route ->
    let box = O.create () in
    let ordinary = item route false (observe.max_bytes / 32 * 12) in
    check (O.reserve box ~now:0. observe ordinary
      && not (O.reserve box ~now:0. observe (item route false 1))
      && O.reserve box ~now:0. observe (item route true F.finalize_payload_max)) "finalize byte reserve")
    [O.Original; Copy];
  List.iter (fun (a, b) -> check (O.limit a b = observe) "stricter role")
    [B.Observer, B.Observer; Validator, Observer; Observer, Validator];
  check (O.limit Validator Validator = B.validator_consensus_limit) "validator capacity";
  List.iter (fun (n, bytes) ->
    let box = O.create () and direct = item Original true bytes and copy = item Copy true 1 in
    for _ = 1 to n do
      check (O.reserve box ~now:1. B.validator_consensus_limit direct) "validator original";
      O.sent box ~now:1. direct
    done;
    check (not (O.may_write box ~now:2. observe copy) && not (O.reserve box ~now:2. observe copy)
      && O.reserve box ~now:61. observe copy) "downgrade lost aggregate usage") [241, 1; 16, 1024 * 1024];
  let box = O.create () and vote = item Copy false 1 in
  for _ = 1 to 8 do O.sent box ~now:1. vote done;
  let delay = O.write_delay box ~now:1.01 observe vote in
  check (delay > 0. && delay <= O.burst_s && O.write_delay box ~now:1.06 observe vote = 0.) "write pacing";
  check (O.report box ~now:0. && not (O.report box ~now:9.) && O.report box ~now:10.) "log interval"

let queue () =
  let run = Lwt_main.run in
  let input, output = Lwt_unix.pipe () in
  let c = N.create ~peer_class:B.Validator output ~peer_id:"test" ~addr:"pipe" ~direction:N.Outbound in
  Fun.protect ~finally:(fun () -> run (N.close c); run (Lwt_unix.close input)) (fun () ->
    let vote = F.{msg_type = msg_cons_vote; payload = "vote"} in
    let final = F.{msg_type = msg_cons_finalize; payload = "final"} in
    let first = N.enqueue ~route:Copy c vote in
    check (run first) "first copy";
    let direct = N.enqueue ~route:Copy c vote in
    check (Lwt.is_sleeping direct && c.waiting.copies.frames = 2) "identical packets";
    Lwt.cancel direct;
    check (c.waiting.copies.frames = 1 && c.waiting.all.frames = 1) "cancel released earlier copy";
    let pending = List.init 23 (fun _ -> N.enqueue ~route:Copy c vote) in
    check (List.for_all Lwt.is_sleeping pending && not (run (N.enqueue ~route:Copy c vote))) "waiting slots";
    List.iter Lwt.cancel pending;
    check (c.pending_writes = 1 && c.waiting.all.bytes = 4 && c.outbox.used.all.frames = 1
      && c.outbox.relay_skips = 25 && c.outbox.finalize_skips = 0) "cancelled puts";
    let packet = F.{msg_type = msg_bundle_response; payload = String.make F.bundle_payload_max 'b'} in
    let bulk = N.enqueue c packet in
    check (Lwt.is_sleeping bulk && not (run (N.enqueue c packet))) "waiting payload cap";
    Lwt.cancel bulk;
    let now = N.monotonic_seconds () in
    let copy = item Copy false 4 in
    for _ = 1 to 96 do
      check (O.reserve c.outbox ~now B.validator_consensus_limit copy) "validator prefill";
      O.sent c.outbox ~now copy
    done;
    N.set_peer_class ~local:Observer c Validator;
    let local = N.enqueue c final in
    let writer = N.write_loop c in
    let read = run (F.read_frame ~timeout_s:1. input) in
    check (run local && read = final && c.msg_count_out = 1 && c.outbox.relay_skips = 26) "role change at writer";
    let direct = item Original true 5 in
    while O.reserve c.outbox ~now:(N.monotonic_seconds ()) observe direct do
      O.sent c.outbox ~now:(N.monotonic_seconds ()) direct
    done;
    check (run (N.enqueue c final) && run (F.read_frame ~timeout_s:1. input) = final
      && c.outbox.finalize_skips = 0) "direct finalize missing at route limit";
    run (N.close c); run writer;
    check (c.pending_writes = 0 && c.waiting.all.bytes = 0 && c.writes = [] && c.skip_timer = None) "close cleanup")

let in_flight () =
  let run = Lwt_main.run in
  let input, output = Lwt_unix.pipe () in
  let c = N.create ~peer_class:B.Observer output ~peer_id:"test" ~addr:"writer" ~direction:N.Outbound in
  Fun.protect ~finally:(fun () -> run (N.close c); run (Lwt_unix.close input)) (fun () ->
    let frame = F.{msg_type = msg_bundle_response; payload = String.make F.bundle_payload_max 'b'} in
    check (run (N.enqueue c frame)) "bulk enqueue";
    let writer = N.write_loop c in
    run (Lwt.pause ());
    check (c.writing && c.pending_writes = 1 && c.waiting.all.bytes = F.bundle_payload_max
      && not (run (N.enqueue c frame))) "writer was not charged";
    c.outbox.next_log <- N.monotonic_seconds () +. 0.02;
    N.skip_write c (item Original true 1) "queue";
    let flush = Option.get c.skip_timer in
    N.skip_write c (item Copy true 1) "queue";
    check (Option.get c.skip_timer == flush) "more than one log timer";
    run (Lwt_unix.with_timeout 1. (fun () -> flush));
    check (c.skip_timer = None && c.outbox.finalize_skips = 2 && c.outbox.relay_skips = 1) "idle skip summary";
    run (N.close c); run writer;
    check (c.pending_writes = 0 && c.waiting.all.bytes = 0) "writer retained on close")

let () = counts (); queue (); in_flight (); print_endline "status = pass test = relay_counts epochs = 40"