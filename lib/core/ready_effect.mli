(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

val same : (string option * string) list -> bool
val check : (string option * string) list -> (unit, string) result