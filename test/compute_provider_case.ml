(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Engine = Octra_node_runtime.Resource_compute_provider_engine
module Rpc = Octra_node_runtime.Resource_compute_provider_rpc
module Protocol = Octra_consensus.Resource_compute_protocol
module Cert = Octra_consensus.Resource_compute_certificate
module Text = Octra_node_runtime.Text

type route = Local | Cells of string | Send | Withdraw of bool | Receive of Protocol.result | Refuse of Protocol.result
exception Sent

let ok = function Ok value -> value | Error reason -> failwith reason

let withdraw provider req ask returned late =
  let open Lwt.Syntax in
  let signal, notify = Lwt.wait () in
  let handler = Lwt_unix.on_signal Sys.sigusr1 (fun _ ->
    if Lwt.is_sleeping signal then Lwt.wakeup_later notify ()) in
  Lwt.finalize (fun () ->
    let running = Engine.execute provider req in
    let* () = signal in
    Lwt.cancel running;
    begin match Lwt.state running with
    | Lwt.Fail Lwt.Canceled -> ()
    | _ -> failwith "provider caller was not cancelled"
    end;
    let stopping = Engine.stop provider in
    let* closed = Engine.prepare provider ask in
    if closed <> Error "resource compute provider stopped"
      || not (Lwt.is_sleeping stopping) || !returned <> None then
      failwith "provider did not retain active work";
    print_endline "state = held";
    let* () = stopping in
    if !returned <> Some late then failwith "late device outcome differs";
    print_endline "state = released";
    Lwt.fail Sent)
    (fun () -> Lwt_unix.disable_signal_handler handler; Lwt.return_unit)

let deliver ?cancel ~deps ~limits ~call ~node ~sign output =
  let run = Lwt_main.run in
  let returned = ref None in
  let deps = match cancel with None -> deps | Some _ ->
    Engine.{deps with execute = (fun ~model ~program ~storage req ->
      let open Lwt.Syntax in
      let+ reply = deps.execute ~model ~program ~storage req in
      returned := Some (Result.is_ok reply);
      reply)} in
  let provider = Engine.create ~deps ~limits in
  let req = Octra_node_runtime.Compute_settle.request call in
  let ask = Rpc.{model_epoch = req.model_epoch; model_state_root = req.model_state_root;
    circle_id = req.circle_id; graph_root = req.graph_root; model_root = req.model_root;
    program_root = req.program_root; executor_root = req.executor_root} in
  let reply = Fun.protect ~finally:(fun () -> run (Engine.stop provider)) (fun () ->
    let prepared = run (Engine.prepare provider ask) |> ok in
    if prepared.graph_root <> ask.graph_root || prepared.program_root <> ask.program_root
      || prepared.model_root <> ask.model_root || prepared.executor_root <> ask.executor_root
      then failwith "provider prepared different work";
    match cancel with
    | None -> run (Engine.execute provider req) |> ok
    | Some late -> run (withdraw provider req ask returned late)) in
  if reply.output_hash <> Text.raw_to_hex (Protocol.output_hash reply.output_json)
    || reply.steps <> Int64.of_int reply.effort_used then failwith "provider measurement differs";
  let json = Option.value output ~default:reply.output_json in
  let vote = Cert.{request_id = Cert.request_id call.request; node_id = node;
    output_hash = Protocol.output_hash json; output_bytes = String.length json;
    trace_root = Text.hex_to_string reply.trace_root; steps = reply.steps;
    operations = reply.operations; signature = String.make 64 '\000'} in
  Protocol.{output_json = json; vote = {vote with signature = sign (Cert.vote_sign_bytes vote)}}

let send value =
  print_endline (Base64.encode_exn (Protocol.encode (Protocol.Result value)));
  raise Sent

let read raw = match Protocol.decode (Base64.decode_exn raw) with
  | Protocol.Result result -> result
  | _ -> failwith "provider result expected"