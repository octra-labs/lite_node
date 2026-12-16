(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_core
module E = C.Exec_resource
module F = C.Proof_frame
module K = C.Proof_keeper
module P = C.Pvac_verify_protocol
module V = C.Pvac_verify_worker
open Lwt.Syntax

let need reason value = if not value then failwith reason

let alive pid =
  try Unix.kill pid 0; true with Unix.Unix_error (Unix.ESRCH, _, _) -> false

let empty parent =
  try F.children parent = [] with
  | Unix.Unix_error (Unix.ENOENT, _, _) when not (alive parent) -> true

let input path =
  let fields = Circle_proposal.range_inputs path in
  let get name = List.assoc name fields in
  let pubkey = get "key" in
  let cipher = C.Crypto.FheBalance.prefix ^ Base64.encode_exn (get "cipher") in
  let commitment = Base64.encode_exn (get "point") in
  fun ?(refuse = false) math ->
    let raw = get "proof" in
    let raw = if refuse then Circle_proposal.change_inner raw else raw in
    let proof = C.Crypto.FheBalance.range_proof_prefix ^ Base64.encode_exn raw in
    V.with_rules ~keyed:true ~math (P.Range_keyed {pubkey; cipher; proof; commitment; strict = true})

let rec until reason deadline check =
  if check () then Lwt.return_unit else begin
    need reason (F.now () < deadline);
    let* () = Lwt_unix.sleep 0.01 in
    until reason deadline check
  end

let offer ?(caller = "proof caller") clock request =
  let memory = C.Compute_memory.create ~slots:1 ~limit:P.max_request_bytes ~speculative_limit:0 in
  let reservation = C.Compute_pool.reserve ~memory ~bytes:P.max_request_bytes V.proof_channel |> Option.get in
  Lwt.finalize (fun () ->
    E.select ~clock ~limit:1. ~running:(fun () -> true) (fun () ->
      let* result, _ = E.preview ~accept:(fun () -> true) ~defer:(fun _ _ -> ()) (fun () ->
        E.run ~hash:caller (fun () -> E.interrupt (fun () -> V.run_joined ~reservation request))) in
      Lwt.return result)) (fun () -> C.Compute_pool.close_reservation reservation; Lwt.return_unit)

let late_result owner =
  let open V.Reply in
  let answer hash accepted = P.{request_hash = hash; accepted;
    reason = if accepted then "" else "proof rejected"} in
  let pairs = ["first", answer "first sum" true; "second", answer "second sum" false;
    "first", answer "first point" false; "second", answer "second point" true] in
  let check (rows, count) (caller, response) =
    let hash = response.P.request_hash in
    match find owner caller hash rows with
    | Some saved -> need "verdict changed on retry" (saved = response); rows, count
    | None -> record ~slots:1 owner caller hash (V.Completed response) rows, count + 1 in
  let rows, checks = List.fold_left check (empty, 0) pairs in
  let _, after = List.fold_left check (rows, checks) (pairs @ pairs) in
  need "two calls repeated their completed checks" (checks = 4 && after = checks);
  need "another call received verdict" (find owner "second" "first sum" rows = None);
  let replaced, _ = check (rows, checks) ("third", answer "third point" true) in
  need "oldest call retained half its replies" (find owner "first" "first sum" replaced = None
    && find owner "first" "first point" replaced = None
    && find owner "second" "second point" replaced <> None);
  List.iter (fun outcome ->
    need "non-verdict or different digest retained"
      (record ~slots:1 owner "first" "first sum" outcome rows == rows))
    [V.Busy; V.Timed_out; V.Memory_exceeded; V.Unavailable "worker missing";
     V.Completed (answer "other proof" true)]

let cold_round cold request =
  let caller = "lent proof" and clock = ref 0. in
  let first = offer ~caller (fun () -> !clock) request in
  let* () = until "cold proof did not start" (F.now () +. 10.) (fun () -> cold () <> []) in
  let pid = match cold () with [pid] -> pid | _ -> failwith "unexpected cold processes" in
  Unix.kill pid Sys.sigstop;
  let* next = Lwt.finalize (fun () ->
    clock := 2.;
    let* () = Lwt.catch (fun () -> let* _ = first in Lwt.fail_with "expired proof returned")
      (function E.Exhausted (hash, E.Time) when hash = caller -> Lwt.return_unit | e -> Lwt.fail e) in
    need "expiry discarded the cold proof" (cold () = [pid] && (V.channel_stats ()).active = 1);
    let next = offer ~caller (fun () -> 0.) request in
    need "retry did not join the cold proof" (Lwt.is_sleeping next && cold () = [pid]);
    Lwt.return next) (fun () ->
      if List.mem pid (cold ()) then Unix.kill pid Sys.sigcont;
      Lwt.return_unit) in
  let* result = next in
  need "cold proof verdict differs" (match result with V.Completed r ->
    r.accepted && r.reason = "" && r.request_hash = P.request_hash request | _ -> false);
  let replay = offer ~caller (fun () -> 0.) request in
  need "cold proof ran twice" (Lwt.state replay = Lwt.Return result && cold () = []
    && (V.channel_stats ()).active = 0);
  Lwt.return_unit

let lent_round owner parent request =
  let paused = Atomic.make V.Continue in
  Unix.kill parent Sys.sigstop;
  let held = Lwt_preemptive.detach (fun () ->
    K.run owner ~control:paused ~deadline:(F.now () +. 120.) P.Ping) () in
  Lwt.finalize (fun () ->
    let* () = until "worker was not lent" (F.now () +. 10.) (fun () ->
      match K.phase owner with C.Proof_warm.Lent _ -> true | _ -> false) in
    cold_round (fun () -> List.filter ((<>) parent) (F.children (Unix.getpid ()))) request) (fun () ->
      Unix.kill parent Sys.sigcont;
      Lwt.map ignore held)

let run path =
  let sample = input path in
  let wanted = sample true and other = sample false in
  need "profiles share a request digest" (P.request_hash wanted <> P.request_hash other);
  let worker = V.worker_path () |> Option.get in
  let* () = cold_round (fun () -> F.children (Unix.getpid ())) wanted in
  let owner = K.shared ~memory:(V.max_rss_mb ()) worker |> Option.get in
  late_result owner;
  let* () = until "worker did not start" (F.now () +. 120.) (fun () ->
    match K.phase owner with C.Proof_warm.Ready _ -> true | _ -> false) in
  let parent = Option.get (K.stats owner).parent in
  let* () = lent_round owner parent wanted in
  let memory = C.Compute_memory.stats C.Compute_memory.shared in
  let child reason = until reason (F.now () +. 10.) (fun () -> F.children parent <> []) in
  let steady () = 0. in
  let time = ref 0. in
  let first = offer (fun () -> !time) wanted in
  let* () = child "first proof did not start" in
  let pid = List.hd (F.children parent) in
  time := 2.;
  let* () = Lwt.catch (fun () -> let* _ = first in Lwt.fail_with "expired caller received proof")
    (function E.Exhausted ("proof caller", E.Time) -> Lwt.return_unit | error -> Lwt.fail error) in
  need "proposal expiry stopped the running proof" (F.children parent = [pid] && (V.channel_stats ()).active = 1);
  let* different = offer steady other in
  need "different profile joined the running proof" (different = V.Busy && (K.stats owner).prepared = 0);
  let next = offer steady wanted in
  need "unfinished proof delivered" (Lwt.is_sleeping next);
  let* result = next in
  let accepted = function V.Completed response -> response.accepted && response.request_hash = P.request_hash wanted
    | _ -> false in
  need "next caller did not receive the checked proof" (accepted result && (K.stats owner).prepared = 1);
  let* replay = offer ~caller:"independent call" steady wanted in
  need "completed proof was repeated" (accepted replay && (K.stats owner).reused = 1 && (K.stats owner).prepared = 1);
  need "completed proof retained resources" (F.children parent = [] && (V.channel_stats ()).active = 0
    && C.Compute_memory.stats C.Compute_memory.shared = memory);
  let pool = C.Compute_memory.shared in
  let size = C.Compute_memory.limit_of_getenv Sys.getenv_opt - memory.bytes in
  let held = C.Compute_memory.reserve pool ~speculative:false size |> Option.get in
  let* reserved = Lwt.finalize (fun () -> offer ~caller:"independent call" steady wanted)
    (fun () -> C.Compute_memory.release held; Lwt.return_unit) in
  need "reserved call lost its slot" (accepted reserved && (K.stats owner).reused = 2);
  time := 0.;
  let refused = sample ~refuse:true true in
  let checks = (K.stats owner).refused in
  let late = offer (fun () -> !time) refused in
  let* () = child "missed proof did not start" in
  time := 2.;
  let* () = Lwt.catch (fun () -> let* _ = late in Lwt.fail_with "late verdict escaped expiry")
    (function E.Exhausted ("proof caller", E.Time) -> Lwt.return_unit | error -> Lwt.fail error) in
  let* () = until "missed proof did not finish" (F.now () +. 120.)
    (fun () -> (K.stats owner).refused = checks + 1 && (V.channel_stats ()).active = 0) in
  let before = K.stats owner in
  need "late check missed its equation" (before.refused = checks + 1);
  let* verdict = offer steady refused in
  need "late refusal was not delivered" (match verdict with
    | V.Completed response -> not response.accepted && response.reason <> ""
        && response.request_hash = P.request_hash refused
    | _ -> false);
  let* again = offer steady refused in
  need "retry repeated a completed check" (again = verdict && K.stats owner = before && empty parent);
  let stopped = offer steady other in
  let* () = child "explicitly cancelled proof did not start" in
  let cancelled = match F.children parent with
    | [pid] when alive pid -> pid
    | _ -> failwith "expected a running child before cancellation" in
  Lwt.cancel stopped;
  let* () = Lwt.catch (fun () -> let* _ = stopped in Lwt.fail_with "cancelled caller received proof")
    (function Lwt.Canceled -> Lwt.return_unit | error -> Lwt.fail error) in
  need "explicit cancellation kept proof resources"
    (not (alive cancelled) && empty parent && (V.channel_stats ()).active = 0 && C.Compute_memory.stats pool = memory);
  print_endline "event = proof_round prepared = 1 reused = 2 other = busy";
  Lwt.return_unit

let () = Printexc.record_backtrace true; Lwt_main.run (run Sys.argv.(1))