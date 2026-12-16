(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type peer_id = string

type direction =
  | Inbound
  | Outbound

type loop =
  | Again
  | Done

type tx_write = {
  frame : P2p_frame.frame;
  on_sent : unit -> unit;
  written : unit Lwt.t;
  wake : unit Lwt.u;
}

type tx_input = {
  packet : P2p_frame.frame;
  expires : float;
  digest : string;
}

type write_entry = {
  packet_out : P2p_frame.frame;
  charge : P2p_outbox.charge;
  reliable : bool;
  proof : string option;
  mutable retained : bool;
  mutable taken : bool;
}

type publication = { packet : P2p_frame.frame; item : P2p_outbox.charge; pid : string option; since : float }

type t = {
  fd : Lwt_unix.file_descr;
  peer_id : peer_id;
  addr : string;
  direction : direction;
  mutable connected : bool;
  write_queue : P2p_frame.frame Lwt_mvar.t;
  mutable service_write : (P2p_frame.frame * unit Lwt.u) option;
  mutable service_pending : bool;
  mutable credit_wait : bool;
  credit_changed : unit Lwt_condition.t;
  write_changed : unit Lwt_condition.t;
  mutable pending_writes : int;
  mutable writing : bool;
  mutable tx_writes : tx_write list;
  mutable tx_bytes : int;
  mutable tx_batches : int;
  tx_gate : Lwt_mutex.t;
  mutable tx_read : unit Lwt.t option;
  mutable tx_inputs : tx_input list;
  mutable tx_input_bytes : int;
  mutable tx_digest : string option;
  mutable tx_refused : int;
  closed : unit Lwt.t;
  wake_close : unit Lwt.u;
  mutable msg_count_in : int;
  mutable msg_count_out : int;
  mutable last_seen : float;
  frame_budget : P2p_frame_budget.t;
  outbox : P2p_outbox.t;
  window_clock : unit -> float;
  waiting : P2p_outbox.usage;
  mutable local_class : P2p_frame_budget.peer_class;
  lease : P2p_credit.t;
  mutable revoking : bool;
  mutable writes : write_entry list;
  mutable publications : publication list;
  mutable publication_bytes : int;
  mutable pending_publication : (publication * unit Lwt.t) option;
  mutable on_slow : unit -> unit;
  mutable peak_publications : int;
  mutable peak_publication_bytes : int;
  mutable oldest_publication_ms : int;
  mutable cap_waits : int;
  mutable cap_wait_ms : int;
  mutable skip_timer : unit Lwt.t option;
}

let send_deadline = 2.
let read_idle_timeout_s = 60.0
let tx_input_limit = 8 * 1024 * 1024
let tx_input_count = 8

external socket_codes : unit -> int list = "octra_accept_codes"

let accept_codes = socket_codes ()

let accept_delay attempt error =
  let delay = min 1.0 (0.01 *. Float.of_int (1 lsl min 7 (max 0 attempt))) in
  match error with
  | Unix.Unix_error (Unix.EUNKNOWNERR code, _, _)
      when List.mem code accept_codes -> Some delay
  | Unix.Unix_error ((Unix.EINTR | Unix.EAGAIN | Unix.EWOULDBLOCK
      | Unix.ECONNABORTED | Unix.ENETDOWN | Unix.ENETUNREACH
      | Unix.EHOSTDOWN | Unix.EHOSTUNREACH
      | Unix.ENOPROTOOPT | Unix.EOPNOTSUPP | Unix.EMFILE | Unix.ENFILE
      | Unix.ENOBUFS | Unix.ENOMEM), _, _) ->
    Some delay
  | _ -> None

let monotonic_seconds () =
  Int64.to_float (Mtime_clock.elapsed_ns ()) /. 1_000_000_000.0

let create ?(window_clock = monotonic_seconds) ~peer_class fd ~peer_id ~addr ~direction =
  let closed, wake_close = Lwt.wait () in
  {
    fd;
    peer_id;
    addr;
    direction;
    connected = true;
    lease = P2p_credit.create (); revoking = false;
    write_queue = Lwt_mvar.create_empty ();
    service_write = None;
    service_pending = false;
    credit_wait = false;
    credit_changed = Lwt_condition.create ();
    write_changed = Lwt_condition.create ();
    pending_writes = 0;
    writing = false;
    tx_writes = [];
    tx_bytes = 0;
    tx_batches = 0;
    tx_gate = Lwt_mutex.create ();
    tx_read = None;
    tx_inputs = [];
    tx_input_bytes = 0;
    tx_digest = None;
    tx_refused = 0;
    closed;
    wake_close;
    msg_count_in = 0;
    msg_count_out = 0;
    last_seen = Unix.gettimeofday ();
    frame_budget = P2p_frame_budget.create ~now:(monotonic_seconds ()) ~peer_class;
    outbox = P2p_outbox.create ();
    window_clock;
    waiting = P2p_outbox.usage ();
    local_class = Validator;
    writes = [];
    publications = [];
    publication_bytes = 0;
    pending_publication = None;
    on_slow = ignore;
    peak_publications = 0;
    peak_publication_bytes = 0;
    oldest_publication_ms = 0;
    cap_waits = 0;
    cap_wait_ms = 0;
    skip_timer = None;
  }

let set_peer_class ?local t peer_class =
  Option.iter (fun role -> t.local_class <- role) local;
  P2p_frame_budget.set_peer_class t.frame_budget peer_class;
  Lwt_condition.broadcast t.credit_changed ();
  Lwt_condition.broadcast t.write_changed ()

let peer_class t =
  P2p_frame_budget.peer_class t.frame_budget

let is_connected t = t.connected

let write_idle t = t.connected && t.pending_writes = 0 && t.publications = [] && not t.writing
  && t.pending_publication = None && t.service_write = None && Lwt_mvar.is_empty t.write_queue

let log_conn addr fmt =
  Printf.ksprintf
    (fun msg -> Octra_log.info "p2p" "conn = %s %s" addr msg)
    fmt

let trace_conn addr fmt =
  Printf.ksprintf
    (fun msg -> Octra_log.trace "p2p" "conn = %s %s" addr msg)
    fmt

let err_conn addr fmt =
  Printf.ksprintf
    (fun msg -> Octra_log.warn "p2p" "conn = %s %s" addr msg)
    fmt

let expected_disconnect = function
  | End_of_file
  | Unix.Unix_error (Unix.EBADF, _, _)
  | Unix.Unix_error (Unix.ECONNRESET, _, _)
  | Unix.Unix_error (Unix.EPIPE, _, _)
  | Unix.Unix_error (Unix.ENOTCONN, _, _) -> true
  | Failure reason when String.equal reason "connection_closed" -> true
  | _ -> false

let charge route (frame : P2p_frame.frame) =
  let route = if P2p_frame_budget.lane frame.msg_type = Consensus then route else P2p_outbox.Original in
  P2p_outbox.{route; final = frame.msg_type = P2p_frame.msg_cons_finalize; bytes = String.length frame.payload}

let publication_stats t =
  (match t.publications with [] -> () | p :: _ ->
    t.oldest_publication_ms <- max t.oldest_publication_ms
      (int_of_float (1000. *. (monotonic_seconds () -. p.since))));
  Printf.sprintf "owned = %d owned_bytes = %d peak = %d peak_bytes = %d oldest_ms = %d cap_waits = %d cap_wait_ms = %d"
    (List.length t.publications) t.publication_bytes t.peak_publications t.peak_publication_bytes
    t.oldest_publication_ms t.cap_waits t.cap_wait_ms

let report_skips t reason =
  err_conn t.addr "event = relay_skip reason = %s copies = %d finalizes = %d queued = %d bytes = %d %s"
    reason t.outbox.relay_skips t.outbox.finalize_skips t.waiting.all.frames t.waiting.all.bytes (publication_stats t)

let skip_write t (item : P2p_outbox.charge) reason =
  if item.route = Copy || item.final then begin
    P2p_outbox.note_skip t.outbox item;
    let now = monotonic_seconds () in
    if P2p_outbox.report t.outbox ~now then begin
      Option.iter Lwt.cancel t.skip_timer;
      t.skip_timer <- None;
      report_skips t reason
    end else if Option.is_none t.skip_timer then begin
      let open Lwt.Syntax in
      let rec flush at =
        let* () = Lwt_unix.sleep (max 0. (t.outbox.next_log -. at)) in
        let now = monotonic_seconds () in
        if not (P2p_outbox.report t.outbox ~now) then flush now else begin
          t.skip_timer <- None;
          report_skips t "interval";
          Lwt.return_unit
        end in
      t.skip_timer <- Some (flush now)
    end
  end

let release_pending t =
  Option.iter (fun (p, timer) ->
    t.pending_publication <- None;
    t.cap_wait_ms <- max t.cap_wait_ms (int_of_float (1000. *. (monotonic_seconds () -. p.since)));
    Lwt.cancel timer) t.pending_publication

let close t =
  if t.connected then begin
    t.connected <- false;
    t.credit_wait <- false;
    Option.iter Lwt.cancel t.skip_timer;
    t.skip_timer <- None;
    Option.iter (fun (p, _) -> P2p_outbox.note_skip t.outbox p.item) t.pending_publication;
    release_pending t;
    if t.peak_publications <> 0 then log_conn t.addr "event = fanout_summary %s" (publication_stats t);
    if t.publications <> [] then begin
      log_conn t.addr "event = fanout_close unwritten = %d bytes = %d"
        (List.length t.publications) t.publication_bytes;
      List.iter (fun p -> P2p_outbox.note_skip t.outbox p.item) t.publications;
      t.publications <- [];
      t.publication_bytes <- 0
    end;
    List.iter (fun entry ->
      entry.retained <- false;
      P2p_outbox.note_skip t.outbox entry.charge) t.writes;
    if t.outbox.finalize_skips > 0 || t.outbox.relay_skips > 0 then
      log_conn t.addr "event = send_close copies_skipped = %d finalizes_skipped = %d"
        t.outbox.relay_skips t.outbox.finalize_skips;
    let tx_read = t.tx_read in
    t.tx_read <- None;
    t.tx_inputs <- [];
    t.tx_input_bytes <- 0;
    t.tx_digest <- None;
    Option.iter Lwt.cancel tx_read;
    Lwt.wakeup_later t.wake_close ();
    t.tx_writes <- [];
    t.tx_bytes <- 0;
    (try Lwt_unix.shutdown t.fd Lwt_unix.SHUTDOWN_ALL with _ -> ());
    Lwt.finalize (fun () -> Lwt.catch
      (fun () -> Lwt_unix.close t.fd)
      (fun _ -> Lwt.return_unit)) (fun () ->
        let rec drain () = match Lwt_mvar.take_available t.write_queue with
          | None -> () | Some _ -> drain () in
        drain ();
        t.writes <- [];
        Queue.clear t.outbox.recent;
        Hashtbl.clear t.outbox.firsts;
        P2p_outbox.clear t.outbox.used;
        P2p_outbox.clear t.outbox.written;
        P2p_outbox.clear t.waiting;
        t.pending_writes <- 0;
        Lwt_condition.broadcast t.write_changed ();
        Lwt.return_unit)
  end else
    Lwt.return_unit

let until_closed t wait =
  Lwt.pick [
    Lwt.map Option.some wait;
    Lwt.map (fun () -> None) (Lwt.protected t.closed);
  ]

let queue_frames = 64
let queue_bytes = 3 * P2p_frame.catchup_payload_max
let regular_frames = queue_frames - 1
let regular_bytes = queue_bytes - P2p_frame.bundle_payload_max

let send_limit t =
  P2p_outbox.limit t.local_class
    (if monotonic_seconds () < t.lease.deadline then Validator else Observer)

let release_write t ~sent entry =
  if entry.retained then begin
    entry.retained <- false;
    let item = entry.charge in
    t.writes <- List.filter (fun row -> row != entry) t.writes;
    t.pending_writes <- t.pending_writes - 1;
    P2p_outbox.change t.waiting item (-1);
    if P2p_frame_budget.lane entry.packet_out.msg_type = Consensus then
      if sent then P2p_outbox.sent ?proof:entry.proof t.outbox ~now:(t.window_clock ()) item
      else P2p_outbox.cancel t.outbox item
  end

let reliable route (frame : P2p_frame.frame) =
  let open P2p_frame in
  frame.msg_type = msg_cons_finalize ||
  (route = P2p_outbox.Original &&
   List.mem frame.msg_type [msg_cons_propose; msg_cons_vote; msg_cons_timeout;
     msg_cons_round_sync; msg_vote_evidence])

let write_room t ~consensus ~keep ~proof (item : P2p_outbox.charge) limit =
  let fits usage frames bytes = P2p_outbox.fits ~reliable:keep usage item ~frames ~bytes in
  let passes = not consensus || (keep && P2p_outbox.count_room t.outbox limit proof
    && fits t.outbox.written limit.max_frames limit.max_bytes) in
  let extra = t.credit_wait && passes && t.waiting.all.frames < queue_frames
    && item.bytes <= queue_bytes - t.waiting.all.bytes in
  (not consensus || fits t.waiting queue_frames queue_bytes) &&
  (extra || (t.waiting.all.frames < regular_frames && item.bytes <= regular_bytes - t.waiting.all.bytes
    && (consensus || fits t.waiting queue_frames queue_bytes)))

let queue_write t ~keep ~proof item frame =
  if keep then P2p_outbox.change t.outbox.used item 1;
  let entry = {packet_out = frame; charge = item; retained = true; reliable = keep; taken = false; proof} in
  P2p_outbox.change t.waiting item 1;
  t.writes <- t.writes @ [entry];
  t.pending_writes <- t.pending_writes + 1;
  let transferred = ref false in
  let put = Lwt.finalize (fun () ->
    until_closed t (Lwt.map (fun () -> transferred := true; Lwt_condition.signal t.credit_changed ())
      (Lwt_mvar.put t.write_queue frame)) |> Lwt.map Option.is_some)
    (fun () ->
      if not !transferred then begin
        if t.connected then skip_write t item "enqueue_cancelled";
        release_write t ~sent:false entry;
        Lwt_condition.broadcast t.write_changed ()
      end;
      Lwt.return_unit) in
  if keep then begin Lwt.async (fun () -> Lwt.map ignore put); Lwt.return_true end
  else put

let publication_frames = queue_frames
let publication_limit = 2 * P2p_frame.finalize_payload_max

let publication_kind t (limit : P2p_frame_budget.limit) (item : P2p_outbox.charge) pid =
  item.route, item.final, (limit.max_frames <= P2p_frame_budget.observer_consensus_limit.max_frames
    && P2p_outbox.fresh t.outbox pid)

let offer ?(take = ignore) t limit p =
  let kind = publication_kind t limit p.item p.pid in
  if write_room t ~consensus:true ~keep:true ~proof:p.pid p.item limit &&
      not (List.exists (fun q -> publication_kind t limit q.item q.pid = kind) t.publications) then begin
    take ();
    ignore (queue_write t ~keep:true ~proof:p.pid p.item p.packet : bool Lwt.t);
    true
  end else if List.length t.publications >= publication_frames || p.item.bytes > publication_limit - t.publication_bytes
  then false else begin
    take ();
    t.publications <- t.publications @ [p];
    t.publication_bytes <- t.publication_bytes + p.item.bytes;
    t.peak_publications <- max t.peak_publications (List.length t.publications);
    t.peak_publication_bytes <- max t.peak_publication_bytes t.publication_bytes;
    Lwt_condition.signal t.credit_changed ();
    true
  end

let promote t limit =
  match t.pending_publication with
  | Some (p, _) ->
    if offer ~take:(fun () -> release_pending t) t limit p then Lwt_condition.broadcast t.write_changed ()
  | None -> ()

let pump_publications t =
  let limit = send_limit t and now = monotonic_seconds () in
  P2p_outbox.expire t.outbox ~now:(t.window_clock ()) limit.window_s;
  if t.publications = [] then (promote t limit; false) else
  let before = t.publication_bytes in
  let rec scan blocked held = function
    | [] -> List.rev held
    | p :: rest ->
      let kind = publication_kind t limit p.item p.pid in
      if List.mem kind blocked then scan blocked (p :: held) rest
      else if not (write_room t ~consensus:true ~keep:true ~proof:p.pid p.item limit)
      then scan (kind :: blocked) (p :: held) rest
      else begin
        ignore (queue_write t ~keep:true ~proof:p.pid p.item p.packet : bool Lwt.t);
        t.publication_bytes <- t.publication_bytes - p.item.bytes;
        scan blocked held rest
      end in
  let n = List.length t.publications in
  let oldest = (List.hd t.publications).since in
  t.oldest_publication_ms <- max t.oldest_publication_ms (int_of_float (1000. *. (now -. oldest)));
  t.publications <- scan [] [] t.publications;
  let advanced = List.length t.publications < n in
  promote t limit;
  if advanced then begin
    Lwt_condition.broadcast t.write_changed ();
    if t.publications = [] && now -. oldest >= 1. then
      log_conn t.addr "event = fanout_admitted frames = %d bytes = %d %s" n before (publication_stats t)
  end;
  advanced

let publish ?proof ?(sleep = Lwt_unix.sleep) ~caller ~height ~route t frame =
  if not t.connected then Lwt.return_false else
  let item = charge route frame in
  let now = monotonic_seconds () and limit = send_limit t in
  let pid = if item.final then proof else None in
  let p = {packet = frame; item; pid; since = now} in
  let retire reason =
    err_conn t.addr "event = %s caller = %s height = %Ld type = %d action = close" reason caller height frame.msg_type;
    t.on_slow ();
    Lwt.async (fun () -> close t) in
  P2p_outbox.expire t.outbox ~now:(t.window_clock ()) limit.window_s;
  promote t limit;
  let ahead = Option.fold ~none:false ~some:(fun (q, _) ->
    publication_kind t limit q.item q.pid = publication_kind t limit item pid) t.pending_publication in
  if not ahead && offer t limit p then Lwt.return_true else
  match t.pending_publication with
  | Some _ ->
    P2p_outbox.note_skip t.outbox item;
    retire "send_overflow";
    Lwt.return_false
  | None ->
    let timer = sleep send_deadline in
    t.cap_waits <- t.cap_waits + 1;
    t.pending_publication <- Some (p, timer);
    Lwt.on_success timer (fun () -> if t.connected then retire "send_deadline");
    Lwt.return t.connected

let enqueue ?proof ?(route = P2p_outbox.Original) t frame =
  if reliable route frame then publish ?proof ~caller:"direct" ~height:(-1L) ~route t frame
  else if not t.connected then Lwt.return_false else
  let consensus = P2p_frame_budget.lane frame.msg_type = Consensus in
  let item = charge route frame and limit = send_limit t and now = t.window_clock () in
  let room = write_room t ~consensus ~keep:false ~proof:None item limit in
  if not room || (consensus && not (P2p_outbox.reserve t.outbox ~now limit item)) then begin
    skip_write t item (if room then "window" else "queue");
    Lwt.return_false
  end else queue_write t ~keep:false ~proof:None item frame

let send t (frame : P2p_frame.frame) =
  let open Lwt.Syntax in
  let* accepted = enqueue t frame in
  match t.pending_publication with
  | Some (p, _) when accepted && p.packet == frame ->
    let rec ready () = match t.pending_publication with
      | Some (current, _) when current == p && t.connected ->
        let* _ = until_closed t (Lwt_condition.wait t.write_changed) in ready ()
      | _ -> Lwt.return_unit in
    ready ()
  | _ -> Lwt.return_unit

let revoke_credit t frame =
  if not t.revoking then begin
    t.revoking <- true;
    let open Lwt.Syntax in
    let rec put () =
      if not t.connected then Lwt.return_unit else
      let changed = Lwt_condition.wait t.write_changed in
      let operation = enqueue t frame in
      if Lwt.state operation <> Lwt.Return false then Lwt.cancel changed;
      let* accepted = operation in
      if accepted || not t.connected then Lwt.return_unit
      else let* _ = until_closed t changed in put () in
    Lwt.async (fun () -> Lwt.finalize put (fun () -> t.revoking <- false; Lwt.return_unit))
  end

let await_service ?(during_credit = false) ?(wait = fun () -> Lwt_unix.sleep 10.) t =
  let open Lwt.Syntax in
  let available_now () = write_idle t || (during_credit && t.connected && t.credit_wait
    && t.waiting.all.frames < queue_frames) in
  if t.service_pending || t.service_write <> None then Lwt.return_false
  else if available_now () then Lwt.return_true
  else begin
    t.service_pending <- true;
    let rec available () =
      if not t.connected then Lwt.return_false
      else if available_now () then Lwt.return_true
      else let* _ = until_closed t (Lwt_condition.wait t.write_changed) in available () in
    Lwt.finalize (fun () -> Lwt.pick [available (); (let* () = wait () in Lwt.return_false)])
      (fun () -> t.service_pending <- false; Lwt.return_unit)
  end

let send_service ?wait t frame =
  let open Lwt.Syntax in
  let during_credit =
    let open P2p_frame in
    if frame.msg_type = msg_bundle_response then String.length frame.payload <= bundle_payload_max
    else (frame.msg_type = msg_catchup_range_response || frame.msg_type = msg_catchup_range_response_full)
      && String.length frame.payload <= catchup_payload_max in
  let* available = await_service ~during_credit ?wait t in
  if not available then Lwt.return_unit
  else
    let frame = {frame with P2p_frame.payload = frame.P2p_frame.payload} in
    let written, wake = Lwt.wait () in
    t.service_write <- Some (frame, wake);
    Lwt.finalize (fun () ->
      let* queued = enqueue t frame in
      if queued then Lwt.map (fun _ -> ()) (until_closed t (Lwt.protected written))
      else Lwt.return_unit)
      (fun () ->
        t.service_write <- None;
        Lwt_condition.broadcast t.write_changed ();
        Lwt.return_unit)

let tx_limit = 8 * 1024 * 1024

let release_tx ?(sent = false) t frame =
  let retained, released = List.partition (fun item -> item.frame != frame) t.tx_writes in
  t.tx_writes <- retained;
  List.iter (fun item ->
    t.tx_bytes <- t.tx_bytes - String.length item.frame.payload;
    if sent then item.on_sent ();
    if Lwt.is_sleeping item.written then Lwt.wakeup_later item.wake ()) released

let send_tx ?(on_sent = Fun.id) ?(wait = fun () -> Lwt_unix.sleep 10.) t frame =
  let open Lwt.Syntax in
  let size = String.length frame.P2p_frame.payload in
  if not t.connected || List.length t.tx_writes >= 64 || size > tx_limit - t.tx_bytes
  then Lwt.return_unit else
  let frame = {frame with P2p_frame.payload = frame.P2p_frame.payload} in
  let written, wake = Lwt.wait () in
  t.tx_writes <- {frame; written; wake; on_sent} :: t.tx_writes;
  t.tx_bytes <- t.tx_bytes + size;
  let transferred = ref false in
  Lwt.finalize (fun () ->
    let* queued = Lwt.pick [
      (let* queued = enqueue t frame in transferred := queued; Lwt.return queued);
      (let* () = wait () in Lwt.return_false)] in
    if queued then Lwt.map (fun _ -> ()) (until_closed t (Lwt.protected written))
    else begin
      err_conn t.addr "event = tx_queue_deadline action = skip";
      Lwt.return_unit
    end)
    (fun () -> if not !transferred then release_tx t frame; Lwt.return_unit)

let send_batch ?(on_sent = ignore) ?(wait = fun () -> Lwt_unix.sleep 10.) t ~msg_type builders =
  let open Lwt.Syntax in
  if not t.connected || t.tx_batches >= 4 || List.length builders > 64 then Lwt.return_unit
  else begin
    t.tx_batches <- t.tx_batches + 1;
    let rec drain () =
      if not t.connected || t.tx_writes = [] then Lwt.return_unit else
      let* _ = until_closed t
        (Lwt.join (List.map (fun item -> Lwt.protected item.written) t.tx_writes)) in
      drain () in
    Lwt.finalize (fun () -> Lwt_mutex.with_lock t.tx_gate (fun () ->
      Lwt.catch (fun () ->
      Lwt_list.iter_s (fun build ->
        let* () = if t.tx_writes = [] then Lwt.return_unit else
          Lwt.pick [
            drain ();
            (let* () = wait () in Lwt.fail Lwt_unix.Timeout)] in
        if not t.connected then Lwt.return_unit else
        match (try build () with Invalid_argument reason ->
          err_conn t.addr "event = tx_build_refused reason = %s action = skip" reason;
          None) with
        | None -> Lwt.return_unit
        | Some (hash, payload) -> send_tx ~wait ~on_sent:(fun () -> on_sent hash) t P2p_frame.{msg_type; payload}) builders)
      (function
        | Lwt_unix.Timeout ->
          err_conn t.addr "event = tx_batch_deadline action = skip";
          Lwt.return_unit
        | error -> Lwt.fail error)))
      (fun () -> t.tx_batches <- t.tx_batches - 1; Lwt.return_unit)
  end

let rec repeat step =
  let open Lwt.Syntax in
  let* state = step () in
  match state with
  | Done -> Lwt.return_unit
  | Again ->
    let* () = Lwt.pause () in
    repeat step

let write_action t ~now limit lane entry =
  match lane, entry with
  | P2p_frame_budget.Consensus, None -> `Skip
  | Consensus, Some e ->
    let delay = P2p_outbox.write_delay t.outbox ~now limit e.charge in
    if delay > 0. then `Wait delay
    else if not e.reliable && not (P2p_outbox.may_write t.outbox ~now limit e.charge) then `Skip
    else if P2p_outbox.fits ~reliable:e.reliable t.outbox.written e.charge
      ~frames:limit.max_frames ~bytes:limit.max_bytes && P2p_outbox.count_room t.outbox limit e.proof then `Send
    else (match Queue.peek_opt t.outbox.recent with
      | Some (at, _, _) -> `Wait (max 0. (at +. limit.window_s -. now))
      | None -> failwith "consensus frame exceeds link capacity")
  | _ -> `Send

let write_loop ?idle_s t =
  let open Lwt.Syntax in
  let pending = ref [] in
  let take frame =
    let entry = List.find_opt (fun e -> not e.taken && e.packet_out == frame) t.writes in
    Option.iter (fun e -> e.taken <- true) entry;
    frame, entry in
  let rec drain left =
    if left > 0 then match Lwt_mvar.take_available t.write_queue with
      | None -> ()
      | Some frame -> pending := !pending @ [take frame]; drain (left - 1) in
  let rec choose () =
    if not t.connected then Lwt.return_none else begin
      ignore (pump_publications t);
      drain (queue_frames - List.length !pending);
      let now = t.window_clock () and limit = send_limit t in
      P2p_outbox.expire t.outbox ~now limit.window_s;
      let rec scan classes prior wait = function
        | [] -> `Wait wait
        | ((frame, entry) as row) :: rest ->
          let lane = P2p_frame_budget.lane frame.P2p_frame.msg_type in
          let kind = lane, Option.map (fun e -> e.charge.route, e.charge.final,
            P2p_outbox.fresh t.outbox e.proof && limit.max_frames <= P2p_frame_budget.observer_consensus_limit.max_frames) entry in
          if List.mem kind classes then scan classes (row :: prior) wait rest
          else match write_action t ~now limit lane entry with
            | `Wait seconds -> scan (kind :: classes) (row :: prior) (min wait seconds) rest
            | (`Send | `Skip) as action ->
              pending := List.rev_append prior rest;
              `Take (frame, entry, action) in
      match scan [] [] infinity !pending with
      | `Take row -> t.credit_wait <- false; Lwt.return_some row
      | `Wait _ when !pending = [] ->
        t.credit_wait <- false;
        let* frame = until_closed t (Lwt_mvar.take t.write_queue) in
        (match frame with None -> Lwt.return_none | Some f -> pending := [take f]; choose ())
      | `Wait delay ->
        let changed = Lwt_condition.wait t.credit_changed in
        t.credit_wait <- true;
        Lwt_condition.broadcast t.write_changed ();
        ignore (pump_publications t);
        let* _ = until_closed t (Lwt.pick [changed; Lwt_unix.sleep delay]) in
        choose ()
    end in
  let step () =
    let* item = choose () in
    match item with
    | None -> Lwt.return Done
    | Some _ when not t.connected -> Lwt.return Done
    | Some (frame, entry, action) ->
      let sent = ref false in
      t.writing <- true;
      Lwt.finalize (fun () ->
        let* () = match action with
          | `Skip -> Option.iter (fun e -> skip_write t e.charge "role") entry; Lwt.return_unit
          | `Send ->
            let+ () = P2p_frame.write_frame ?idle_s t.fd frame in
            sent := true; t.msg_count_out <- t.msg_count_out + 1;
            (match t.service_write with
             | Some (packet, wake) when packet == frame -> Lwt.wakeup_later wake ()
             | _ -> ()) in
        Lwt.return Again) (fun () ->
          t.writing <- false;
          if action = `Send && not !sent && t.connected then
            Option.iter (fun e -> P2p_outbox.note_skip t.outbox e.charge) entry;
          Option.iter (release_write t ~sent:!sent) entry;
          release_tx ~sent:!sent t frame;
          Lwt_condition.broadcast t.write_changed ();
          Lwt.return_unit) in
  Lwt.catch (fun () -> repeat step) (fun exn ->
    let error = Printexc.to_string exn in
    (match exn with
     | Lwt_unix.Timeout ->
       err_conn t.addr "event = write_idle seconds = %.3f action = close"
         (Option.value idle_s ~default:P2p_frame.default_write_idle_s)
     | _ when expected_disconnect exn -> trace_conn t.addr "event = disconnected reason = %s" error
     | _ -> err_conn t.addr "event = write_loop_error error = %s" error);
    close t)

let receive_tx ?(idle_s = read_idle_timeout_s) t handle frame =
  if not t.connected then false else
  let digest = Digestif.SHA256.(digest_string frame.P2p_frame.payload |> to_raw_string) in
  let input = {packet = frame; digest; expires = monotonic_seconds () +. idle_s} in
  if t.tx_digest = Some digest || List.exists (fun item -> item.digest = digest) t.tx_inputs then true
  else if t.tx_read <> None then
    let bytes = String.length frame.payload in
    if List.length t.tx_inputs >= tx_input_count || bytes > tx_input_limit - t.tx_input_bytes then begin
      t.tx_refused <- min max_int (t.tx_refused + (if t.tx_refused = max_int then 0 else 1));
      if t.tx_refused = 1 || t.tx_refused land (t.tx_refused - 1) = 0 then
        err_conn t.addr "event = tx_input_full refused = %d queued = %d bytes = %d"
          t.tx_refused (List.length t.tx_inputs) t.tx_input_bytes;
      false
    end else begin
      t.tx_inputs <- t.tx_inputs @ [input];
      t.tx_input_bytes <- t.tx_input_bytes + bytes;
      true
    end
  else
    let rec consume input =
      let open Lwt.Syntax in
      t.tx_digest <- Some input.digest;
      let remaining = input.expires -. monotonic_seconds () in
      let* () = if not t.connected then Lwt.return_unit
        else if remaining <= 0. then begin
          err_conn t.addr "event = tx_read_refused reason = queue_expired";
          Lwt.return_unit
        end else Lwt.catch
          (fun () -> Lwt_unix.with_timeout remaining (fun () -> handle t input.packet))
          (function
            | Lwt.Canceled as error -> Lwt.fail error
            | error ->
              err_conn t.addr "event = tx_read_refused reason = %s" (Printexc.to_string error);
              Lwt.return_unit) in
      match t.tx_inputs with
      | next :: rest when t.connected ->
        t.tx_inputs <- rest;
        t.tx_input_bytes <- t.tx_input_bytes - String.length next.packet.payload;
        consume next
      | _ -> Lwt.return_unit in
    let work = Lwt.finalize
      (fun () -> Lwt.catch (fun () -> consume input)
        (function Lwt.Canceled -> Lwt.return_unit | error -> Lwt.fail error))
      (fun () -> t.tx_read <- None; t.tx_inputs <- []; t.tx_input_bytes <- 0;
        t.tx_digest <- None; Lwt.return_unit) in
    if Lwt.is_sleeping work then t.tx_read <- Some work;
    true

let read_loop ?tx_idle_s t ~on_message =
  let open Lwt.Syntax in
  let step () =
    if not t.connected then Lwt.return Done
    else
      Lwt.catch
        (fun () ->
          let* frame = P2p_frame.read_frame ~timeout_s:read_idle_timeout_s t.fd in
          let budget_now = monotonic_seconds () in
          match P2p_frame_budget.admit t.frame_budget ~now:budget_now
            ~msg_type:frame.msg_type ~bytes:(String.length frame.payload) with
          | P2p_frame_budget.Drop rejection ->
            err_conn t.addr
              "event = frame_budget_rejected reason = %s action = %s lane = %s peer_class = %s frames = %d bytes = %d frame_bytes = %d max_frames = %d max_bytes = %d"
              rejection.reason
              (P2p_frame_budget.rejection_action_name rejection.action)
              (P2p_frame_budget.lane_name rejection.lane)
              (P2p_frame_budget.peer_class_name rejection.peer_class)
              rejection.frames
              rejection.bytes
              rejection.frame_bytes
              rejection.max_frames
              rejection.max_bytes;
            if rejection.lane = P2p_frame_budget.Consensus then
              err_conn t.addr "event = consensus_frame_counts accepted = %d types = %s"
                rejection.frames (P2p_frame_budget.consensus_mix t.frame_budget);
            (match rejection.action with
             | P2p_frame_budget.Close ->
               let* () = close t in
               Lwt.return Done
             | P2p_frame_budget.Discard -> Lwt.return Again)
          | P2p_frame_budget.Accept ->
            t.msg_count_in <- t.msg_count_in + 1;
            t.last_seen <- Unix.gettimeofday ();
            if frame.msg_type = P2p_frame.msg_tx_gossip
               && not (P2p_tx_gossip.is_control frame.payload || P2p_tx_gossip.is_light frame.payload) then begin
              ignore (receive_tx ?idle_s:tx_idle_s t on_message frame);
              Lwt.return Again
            end else
              let* () = on_message t frame in
              Lwt.return Again)
        (fun exn ->
          let error = Printexc.to_string exn in
          if expected_disconnect exn then
            trace_conn t.addr "event = disconnected reason = %s" error
          else
            err_conn t.addr "event = read_loop_error error = %s" error;
          let* () = close t in
          Lwt.return Done)
  in
  repeat step

let start t ~on_message =
  log_conn t.addr "event = start_loops";
  Lwt.async (fun () -> write_loop t);
  read_loop t ~on_message