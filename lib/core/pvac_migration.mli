(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type cipher_class =
  | Empty
  | Proven_cipher
  | Legacy_hfhe
  | Foreign
  | Malformed of string

type key_class =
  | Current
  | Historical
  | Missing
  | Malformed_key of string

type material = Without_source of key_class | Historical_commitment

type route =
  | Direct_key_switch
  | Keyed_migration
  | History_migration
  | Blocked

type status = {
  cipher_class : cipher_class;
  key_class : key_class;
  route : route;
  reason : string;
  source_commitment : bool;
  source_shape : bool;
}

val classify_cipher : ?cap:bool -> string -> cipher_class

val classify_key : string option -> key_class
val inspect_key : string option -> material
val inspect_cipher : cap:bool -> string -> material -> status
val status_of_material : cipher_class -> material -> status

val status_of_classes :
  cipher_class ->
  key_class ->
  status

val status_of_state :
  cap:bool ->
  cipher:string ->
  pubkey:string option ->
  status

val cipher_class_to_string : cipher_class -> string

val key_class_to_string : key_class -> string

val route_to_string : route -> string

val can_key_switch : status -> bool

val can_keyed_migrate : status -> bool

val needs_history_migration : status -> bool

val history_route : active:bool -> status -> bool
val format_name : cipher_class -> string