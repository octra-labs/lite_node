(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

let limit = 64

let refused = Printf.sprintf "json depth exceeds limit = %d" limit

let rec outside raw pos depth =
  if pos >= String.length raw then true
  else match raw.[pos] with
    | '[' | '{' -> depth < limit && outside raw (pos + 1) (depth + 1)
    | ']' | '}' -> outside raw (pos + 1) (depth - 1)
    | '"' -> quoted raw (pos + 1) depth
    | '/' when pos + 1 < String.length raw && raw.[pos + 1] = '/' -> line raw (pos + 2) depth
    | '/' when pos + 1 < String.length raw && raw.[pos + 1] = '*' -> block raw (pos + 2) depth
    | _ -> outside raw (pos + 1) depth

and quoted raw pos depth =
  if pos >= String.length raw then true
  else match raw.[pos] with
    | '"' -> outside raw (pos + 1) depth
    | '\\' -> quoted raw (pos + 2) depth
    | _ -> quoted raw (pos + 1) depth

and line raw pos depth =
  if pos >= String.length raw then true
  else if raw.[pos] = '\n' then outside raw (pos + 1) depth
  else line raw (pos + 1) depth

and block raw pos depth =
  if pos + 1 >= String.length raw then true
  else if raw.[pos] = '*' && raw.[pos + 1] = '/' then outside raw (pos + 2) depth
  else block raw (pos + 1) depth

let check raw = if outside raw 0 0 then Ok () else Error refused

let read raw =
  match check raw with
  | Ok () -> Yojson.Safe.from_string raw
  | Error why -> Yojson.json_error why