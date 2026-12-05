(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Transaction = Octra_core.Transaction

type runner =
  string -> Transaction.t list -> Octra_core.Preverify_worker.batch Lwt.t

type build = Build of runner
type validate = Validate of runner

let build runner = Build runner
let validate runner = Validate runner

let run_build (Build runner) = runner
let run_validate (Validate runner) = runner

let for_pools ~private_pool ~key_pool run =
  let select payments keys tx =
    let open Lwt.Syntax in
    let* result = payments private_pool tx in
    match result with
    | Octra_core.Preverify_availability.Unmanaged -> keys key_pool tx
    | Pending | Ready _ | Invalid _ -> Lwt.return result in
  let proposal = select Consensus_private_preverify.observe Consensus_key_switch_preverify.observe in
  let check = select Consensus_private_preverify.await Consensus_key_switch_preverify.await in
  Build (run proposal), Validate (run check)