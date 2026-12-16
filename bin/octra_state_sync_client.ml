(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module N = Octra_node_runtime

let policy value =
  try
    let epoch = int_of_string value in
    if epoch < 1 || epoch > Int32.to_int Int32.max_int || string_of_int epoch <> value then
      failwith "invalid membership height";
    if not (N.Join_context.present Sys.getenv_opt) then failwith "missing join context";
    let trust = N.Join_rules.get (Lazy.force N.Opening_release.assigned) in
    N.Join_policy.describe trust epoch |> Yojson.Safe.to_string |> print_endline
  with
  | Failure reason | Invalid_argument reason -> prerr_endline reason; exit 1
  | Yojson.Json_error _ | Yojson.Safe.Util.Type_error _ -> prerr_endline "invalid membership input"; exit 1

let () =
  match Array.to_list Sys.argv with
  | [_; "--join-policy"; value] -> policy value
  | _ -> N.Snapshot_inputs.main N.Opening_release.assigned