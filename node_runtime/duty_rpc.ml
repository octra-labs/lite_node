(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

let local = lazy (
  let resolver = Resolver_lwt.init ~service:Resolver_lwt_unix.static_service
    ~rewrites:["", Resolver_lwt_unix.system_resolver] () in
  Cohttp_lwt_unix.Client.custom_ctx ~resolver ())

let post ?ctx ~headers ~body uri =
  let ctx = match Uri.scheme uri, Uri.host uri, Uri.port uri with
    | Some "http", Some "127.0.0.1", Some port when port > 0 && port <= 65535 -> Some (Lazy.force local)
    | _ -> ctx in
  Cohttp_lwt_unix.Client.post ?ctx ~headers ~body uri