(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module W = Octra_net.Oce1

type t = {program : string; delivery : string; policy : string; output : string; root : string}

let digest s = Digestif.SHA256.(to_hex (digest_string s))

let decode raw =
  let read c =
    let get n =
      let s = W.get_string_limited ~max:n c in
      if String.length s <> n || not (String.for_all (function '0'..'9' | 'a'..'f' -> true | _ -> false) s)
      then failwith "opening name digest differs";
      s in
    let program = get 64 in
    let delivery = get 64 in
    let policy = get 64 in
    let output = get 64 in
    let root = get 128 in
    {program; delivery; policy; output; root} in
  try Ok (W.decode read raw) with Failure why | Invalid_argument why -> Error why

let encode t = W.encode (fun buf -> List.iter (W.put_string buf)
  [t.program; t.delivery; t.policy; t.output; t.root])

let find digest_text pairs =
  List.find_opt (fun (name, _) -> digest name = digest_text) pairs