(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type images

val requires_record : string * Store_irmin.Store.tree -> bool Lwt.t

val verify : limit:int -> epoch:int -> root:string -> string -> (string list, string) result
val produce : Store_irmin.t -> limit:int -> epoch:int -> commit:string -> root:string ->
  (string * string list, string) result Lwt.t
val images : ?source_names:Opening_labels.t -> limit:int -> epoch:int -> root:string -> string -> (images, string) result
val addresses : images -> string list
val find : images -> string -> (mode:string -> string -> bool) option
val matches : images -> address:string -> mode:string -> string -> bool