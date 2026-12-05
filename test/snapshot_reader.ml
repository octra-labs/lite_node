(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

let () =
  let module N = Octra_node_runtime in
  match Array.to_list Sys.argv with
  | [_; "--print-opening"] -> print_string Snapshot_package.data
  | _ -> N.Snapshot_inputs.main (lazy (N.Opening_release.read Snapshot_package.data))