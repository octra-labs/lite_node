(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

val table_limit : int
val change : ?circles:(int * string) -> Rule_graph.t -> directory:(int * string) option -> chain_id:string -> domain:string ->
  packet:string -> height:int -> prior:string -> next:string -> string -> (Rule_graph.t, string) result

val read_catalogs : circles:(int * string) option -> directory:(int * string) option -> chain_id:string -> head:string -> profile:string -> table:string ->
  ready_config_hash:string -> encrypt:bool -> decrypt:bool -> renew:bool -> continuation_hash:string ->
  (Rule_graph.t, string) result

val read_with_directory : directory:(int * string) option -> chain_id:string -> head:string -> profile:string -> table:string ->
  ready_config_hash:string -> encrypt:bool -> decrypt:bool -> renew:bool -> continuation_hash:string ->
  (Rule_graph.t, string) result

val read : chain_id:string -> head:string -> profile:string -> table:string ->
  ready_config_hash:string -> encrypt:bool -> decrypt:bool -> renew:bool -> continuation_hash:string ->
  (Rule_graph.t, string) result