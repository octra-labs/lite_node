(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

let same writes = List.for_all (fun (stored, next) -> stored = Some next) writes

let check writes = if same writes then Error "validator ready changes nothing" else Ok ()