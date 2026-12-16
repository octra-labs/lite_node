(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

let stopped = "program from the stopped network is immutable"

let hash value = String.length value = 64 && String.for_all (function '0'..'9' | 'a'..'f' -> true | _ -> false) value

let expected raw =
  try match Json_tree.read raw with
    | `Assoc ["expected_code_hash", `String value] when hash value -> Ok value
    | _ -> Error "program upgrade expected code hash invalid"
  with Yojson.Json_error _ -> Error "program upgrade payload invalid"

let publishes = function
  | None -> false
  | Some raw ->
    try match Json_tree.read raw with
      | `Assoc fields when List.length fields = 2 && List.assoc_opt "schema" fields = Some (`String "octra_program_source") ->
        (match List.assoc_opt "expected_code_hash" fields with
         | Some (`String value) -> hash value
         | _ -> false)
      | _ -> false
    with Yojson.Json_error _ -> false