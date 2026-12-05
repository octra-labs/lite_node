(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type t = P2p_endpoint.t

let endpoint t = t

external local_ipv4 : string -> bool = "octra_local_ipv4"

let config ~env ~listen_port =
  let port = string_of_int listen_port in
  let pair = match env "OCTRA_ADVERTISE_ENDPOINT", env "OCTRA_ADVERTISE_HOST", env "OCTRA_ADVERTISE_PORT" with
    | Some raw, None, None -> String.split_on_char ':' raw
    | None, Some host, p -> [host; Option.value p ~default:port]
    | _ -> [] in
  match pair with
  | [host; p] when host <> "" && p = port && listen_port > 0 && listen_port <= 65535 -> Ok host
  | _ -> Error "mainnet requires an explicit advertised host and listener port"

let dotted host =
  match Unix.inet_addr_of_string host with
  | addr when Unix.string_of_inet_addr addr = host && String.contains host '.' &&
      not (String.contains host ':') -> Some host
  | _ | exception (Failure _ | Invalid_argument _) -> None

let loopback = String.starts_with ~prefix:"127."

let local_peers env =
  let entries key = match env key with
    | None | Some "" -> []
    | Some value -> String.split_on_char ',' value in
  let peers = List.concat_map entries ["OCTRA_PEERS"; "OCTRA_BOOTSTRAP_PEERS"; "OCTRA_BOOTSTRAP_PEERS_EXTRA"] in
  peers <> [] && List.for_all (fun raw -> match P2p_endpoint.of_string raw with
    | Some peer -> Option.fold ~none:false ~some:loopback (dotted peer.host)
    | None -> false) peers

let hostname host =
  let digit = function '0'..'9' -> true | _ -> false in
  let alnum = function 'a'..'z' | 'A'..'Z' -> true | c -> digit c in
  let label s =
    let n = String.length s in
    n > 0 && n <= 63 && alnum s.[0] && alnum s.[n - 1] &&
      String.for_all (fun c -> alnum c || c = '-') s in
  let name = if String.ends_with ~suffix:"." host then String.sub host 0 (String.length host - 1) else host in
  let parts = String.split_on_char '.' name in
  let number s = String.for_all digit s || String.starts_with ~prefix:"0x" (String.lowercase_ascii s) in
  String.length name <= 253 && List.for_all label parts && not (List.for_all number parts)

let read ~env ~listen_port =
  let select hosts =
    let local host =
      match dotted host with
      | None -> false
      | Some ip ->
        let first = int_of_string (List.hd (String.split_on_char '.' ip)) in
        first > 0 && first < 224 && (not (loopback ip) || local_peers env) && local_ipv4 ip in
    match List.sort_uniq String.compare hosts with
    | host :: rest when List.for_all local (host :: rest) -> Ok P2p_endpoint.{ host; port = listen_port }
    | _ -> Error "advertised address is not on a local IPv4 interface" in
  match config ~env ~listen_port with
  | Error reason -> Lwt.return (Error reason)
  | Ok host when Option.is_some (dotted host) -> Lwt.return (select [host])
  | Ok host when hostname host ->
    Lwt.catch (fun () ->
      let open Lwt.Syntax in
      let* rows = Lwt_unix.with_timeout 2. (fun () -> Lwt_unix.getaddrinfo host ""
        [Unix.AI_FAMILY Unix.PF_INET; Unix.AI_SOCKTYPE Unix.SOCK_STREAM]) in
      let addresses = List.filter_map (fun row -> match row.Unix.ai_addr with
        | Unix.ADDR_INET (ip, _) -> Some (Unix.string_of_inet_addr ip)
        | Unix.ADDR_UNIX _ -> None) rows in
      Lwt.return (select addresses))
      (function Lwt.Canceled -> Lwt.fail Lwt.Canceled
        | _ -> Lwt.return (Error "advertised address lookup failed"))
  | Ok _ -> Lwt.return (Error "invalid advertised IPv4 address or host name")