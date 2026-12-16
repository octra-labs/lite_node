(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type t =
  | Detached
  | Transport_linked
  | Relay_witnessed

let string_of_t = function
  | Detached -> "detached"
  | Transport_linked -> "transport_bound"
  | Relay_witnessed -> "relay_witnessed"

let of_string = function
  | "detached" -> Ok Detached
  | "transport_bound" -> Ok Transport_linked
  | "relay_witnessed" -> Ok Relay_witnessed
  | other -> Error ("unknown hfhe receipt class: " ^ other)