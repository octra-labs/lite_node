(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type t
type proof
type range = private {head : Head_record.t; epochs : int; tx : int * int; epoch_prefix : Disk_read.Prefix.t; tx_prefix : Disk_read.Prefix.t}

val read : last:int -> Yojson.Safe.t -> t
val check_epoch : Unix.file_descr -> end_at:int -> t -> (unit, string) result
val range : t -> Head_record.t -> Epochlog.t -> Txlog.t -> (range, string) result
val verify : dir:string -> head_hash:string -> epoch_end:int64 -> tx_end:int64 -> t -> proof
val matches : proof -> dir:string -> head:string -> bool