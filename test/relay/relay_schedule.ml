(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type message = Query | Prevote | Precommit | Finalize

let epochs offer =
  for epoch = 1 to 40 do
    List.iter (fun msg ->
      if not (offer epoch msg) then
        failwith (Printf.sprintf "relay schedule: epoch %d missing %s" epoch
          (match msg with Query -> "query" | Prevote -> "prevote"
           | Precommit -> "precommit" | Finalize -> "finalize")))
      [Query; Prevote; Precommit; Finalize]
  done