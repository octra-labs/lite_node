(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

exception Backend_unavailable of string

val groth16_verify_bn254 : bytes -> bytes -> bytes -> bool
val initialize : unit -> unit
val verify_guest_receipt : program:string -> public:string -> receipt:string -> bool
val verify_owner_receipt : public:string -> receipt:string -> bool