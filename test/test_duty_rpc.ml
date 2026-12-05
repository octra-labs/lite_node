(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Lwt.Syntax

let no_services =
  let resolver = Resolver_lwt.init ~service:(fun _ -> Lwt.return_none) () in
  Cohttp_lwt_unix.Client.custom_ctx ~resolver ()

let post uri =
  Octra_node_runtime.Duty_rpc.post ~ctx:no_services ~headers:(Cohttp.Header.init ())
    ~body:(Cohttp_lwt.Body.of_string "duty") uri

let service_error uri =
  Lwt.catch (fun () -> let* _, body = post uri in
    let* () = Cohttp_lwt.Body.drain_body body in Lwt.fail_with "unexpected RPC reply")
    (function Failure why when why = "resolution failed: unknown scheme" -> Lwt.return_unit
      | exn -> Lwt.fail exn)

let check () =
  let socket = Lwt_unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  let* () = Lwt_unix.bind socket (Unix.ADDR_INET (Unix.inet_addr_loopback, 0)) in
  let port = match Lwt_unix.getsockname socket with
    | Unix.ADDR_INET (_, port) -> port | _ -> failwith "not a TCP socket" in
  Lwt_unix.listen socket 1;
  let stop, finish = Lwt.wait () in
  let callback _ request body =
    let* raw = Cohttp_lwt.Body.to_string body in
    if Cohttp.Request.meth request <> `POST || Uri.path (Cohttp.Request.uri request) <> "/rpc"
      || raw <> "duty" then Cohttp_lwt_unix.Server.respond_string ~status:`Bad_request ~body:"wrong request" ()
    else Cohttp_lwt_unix.Server.respond_string ~status:`OK ~body:"received" () in
  let server = Cohttp_lwt_unix.Server.create ~stop ~mode:(`TCP (`Socket socket))
    (Cohttp_lwt_unix.Server.make ~callback ()) in
  let uri = Uri.make ~scheme:"http" ~host:"127.0.0.1" ~port ~path:"/rpc" () in
  Lwt.finalize (fun () ->
    let* () = service_error (Uri.with_scheme uri (Some "https")) in
    let* () = service_error (Uri.with_host uri (Some "localhost")) in
    let* () = service_error (Uri.with_port uri None) in
    let* response, body = post uri in
    let+ raw = Cohttp_lwt.Body.to_string body in
    if Cohttp.Response.status response <> `OK || raw <> "received" then failwith "local RPC reply differs")
    (fun () -> Lwt.wakeup_later finish (); server)

let () = Lwt_main.run (Lwt_unix.with_timeout 5.0 check)