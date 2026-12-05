(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type t

val root : t -> string
val prices : t -> Octra_core.Fee_state.block option
val wallet_tree : t -> rules:Octra_core.Rule_graph.t -> head:(unit -> Octra_core.Head_record.t option) ->
  Octra_core.Store_irmin.t -> Octra_core.Store_irmin.Store.tree option Lwt.t
val reward : t -> rules:Octra_core.Rule_graph.t -> head:(unit -> Octra_core.Head_record.t option) ->
  Octra_core.Store_irmin.t -> (Reward_pool.parent option, string) result Lwt.t

val prepare :
  ?public_keys:Octra_core.Opening_keys.t -> rules:Octra_core.Rule_graph.t -> Octra_core.Store_irmin.t -> registry:string option ->
  head:string -> record:string -> profile:string -> amounts:string -> (t, string) result Lwt.t

val enter :
  t -> rules:Octra_core.Rule_graph.t -> epoch:int -> head:(unit -> Octra_core.Head_record.t option) ->
  Octra_core.Store_irmin.t -> (unit, string) result Lwt.t

val preview :
  t option -> rules:Octra_core.Rule_graph.t -> epoch:int -> Octra_core.Epoch_exec.backend ->
  (Octra_core.Epoch_exec.backend -> ('a, string) result Lwt.t) -> ('a, string) result Lwt.t

val inspect :
  t -> rules:Octra_core.Rule_graph.t -> epoch:int -> head:(unit -> Octra_core.Head_record.t option) ->
  Octra_core.Store_irmin.t -> (Octra_core.Store_irmin.t -> ('a, string) result Lwt.t) -> ('a, string) result Lwt.t