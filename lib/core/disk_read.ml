(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

external read : Unix.file_descr -> int -> bytes -> int -> int -> int
  = "octra_disk_read_at"

let exact fd at buffer offset length =
  let rec loop at offset remaining =
    if remaining = 0 then true
    else
      let count = read fd at buffer offset remaining in
      count > 0 && loop (at + count) (offset + count) (remaining - count)
  in
  loop at offset length

module Prefix : sig
  type t
  val check : bytes -> Unix.file_descr -> end_at:int -> expected:string -> label:string -> (t, string) result
  val matches : t -> Unix.file_descr -> int -> bool
end = struct
  module Stat = Unix.LargeFile
  module Hash = Digestif.SHA256
  type t = {stat : Stat.stats; end_at : int}

  let matches proof fd offset =
    let s = Stat.fstat fd and p = proof.stat in
    offset = proof.end_at && s.st_kind = Unix.S_REG && s.st_dev = p.st_dev && s.st_ino = p.st_ino
    && s.st_size = p.st_size && s.st_ctime = p.st_ctime && s.st_mtime = p.st_mtime

  let check buffer fd ~end_at ~expected ~label =
    let stat = Stat.fstat fd in
    if end_at < 0 || Bytes.length buffer = 0 || stat.st_kind <> Unix.S_REG || Int64.of_int end_at > stat.st_size
    then Error ("stopped " ^ label ^ " prefix cursor differs") else
    let proof = {stat; end_at} in
    let rec loop offset ctx =
      let len = min (Bytes.length buffer) (end_at - offset) in
      if len = 0 then
        if Hash.(to_hex (get ctx)) <> expected then Error ("stopped " ^ label ^ " prefix digest differs")
        else if not (matches proof fd end_at) then Error ("stopped " ^ label ^ " journal changed")
        else Ok proof
      else if exact fd offset buffer 0 len then loop (offset + len) (Hash.feed_bytes ctx ~len buffer)
      else Error ("stopped " ^ label ^ " prefix is truncated") in
    loop 0 Hash.empty
end