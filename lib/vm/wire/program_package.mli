(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type source = {
  path : string;
  body : string;
}

type compiled = {
  package : string;
  envelope : string;
  result : Oct_compile.compile_result;
}

type admitted = {
  envelope : string;
  program : Code_check.t;
  main : string;
  sources : source list;
  result : Oct_compile.compile_result;
}

type error

type compiler = Protocol | Source | Preview

val compiler_mode : ?preview:Octra_core.Rule_graph.mode -> Octra_core.Rule_graph.mode -> compiler
val source_id : string
val preview_id : string
val admit_transition : ?slots:bool -> ?metered:bool -> ?loops:bool -> ?consts:bool -> point_ops:bool -> string -> (admitted, error) result

val error_message : error -> string
val normalize : main:string -> source list -> (source list, error) result

val compiler_profile_id : string
val standard_id : string

val compile_for :
  point_ops:bool ->
  main:string ->
  sources:source list ->
  (compiled, error) result

val compile_with :
  compiler:compiler ->
  point_ops:bool ->
  main:string ->
  sources:source list ->
  (compiled, error) result

val compile_at :
  loops:bool ->
  compiler:compiler ->
  point_ops:bool ->
  main:string ->
  sources:source list ->
  (compiled, error) result

val compile_sources_at :
  metered:bool ->
  loops:bool ->
  compiler:compiler ->
  point_ops:bool ->
  main:string ->
  sources:source list ->
  (compiled, error) result

val compile_source_fields :
  slots:bool -> view:bool -> metered:bool -> loops:bool -> compiler:compiler ->
  point_ops:bool -> main:string -> sources:source list -> (compiled, error) result

val compile_sources_in :
  view:bool -> metered:bool -> loops:bool -> compiler:compiler ->
  point_ops:bool -> main:string -> sources:source list -> (compiled, error) result

val compile :
  main:string ->
  sources:source list ->
  (compiled, error) result

val validate_base64 :
  string ->
  (unit, error) result

val scalar_check : limit:Z.t -> string -> bool
val scalar_cost : string -> Z.t option
val source_cost : source list -> Z.t option

val admit_base64 :
  ?slots:bool ->
  ?metered:bool ->
  ?compiler:compiler ->
  ?point_ops:bool ->
  ?loops:bool ->
  ?consts:bool ->
  string ->
  (admitted, error) result