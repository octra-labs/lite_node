(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

let () =
  let module N = Octra_node_runtime in
  N.Snapshot_inputs.main N.Opening_release.assigned