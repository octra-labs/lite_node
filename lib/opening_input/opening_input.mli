(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

val data : string
val archive : (string * [ `Certified of string | `Stopped of string ]) option
val changes : (int * string * string * [ `Paid_marks | `Table of string ]) list