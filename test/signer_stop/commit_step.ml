(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

let stop = match input_line stdin with
  | ("after_prepare" | "before_head_write" | "after_head_write" | "after_chaindata_committed" | "after_opening_cut" | "parent_restored") as phase -> phase
  | _ -> failwith "expected commit step"

let reach phase =
  if phase = stop then begin
    Printf.eprintf "event = interrupted_write phase = %s\n%!" phase;
    Unix._exit 137
  end