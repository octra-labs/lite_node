(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

let left = [3; -3; 5; -5; 1; -1; 0; 7]
let right = [8388608; 8388608; -8388608; -8388608; 8388607; 8388609; -16777216; 0]

let response cells =
  if List.length cells <> List.length left then failwith "tensor lane count differs";
  let digits = List.map (fun n ->
    if n < -4 || n > 5 then failwith "tensor cell exceeds digit range";
    Char.chr (52 + n)) cells in
  Yojson.Safe.to_string (`String (String.of_seq (List.to_seq digits)))

let expected = response [2; -2; -3; 3; 0; -1; 0; 0]

let input = `Assoc [
  "left", `List (List.map (fun i -> `Int i) left);
  "right", `List (List.map (fun i -> `Int i) right)]

let read path =
  let row = Yojson.Safe.from_file path in
  let open Yojson.Safe.Util in
  let cells k = row |> member k |> to_list |> List.map to_int in
  if cells "left" <> left || cells "right" <> right then failwith "tensor device operands differ";
  if row |> member "device" |> to_string = "" then failwith "tensor device name missing";
  let seconds = row |> member "gpuSeconds" |> to_float in
  if not (Float.is_finite seconds && seconds > 0.) then failwith "tensor dispatch time missing";
  response (cells "result")

let program =
  let byte x = String.make 1 (Char.chr x) in
  let rec leb limit x = if x < limit then byte x else
    byte ((x land 127) lor 128) ^ leb limit (x lsr 7) in
  let size = leb 128 and offset n = "\065" ^ leb 64 n in
  let text s = size (String.length s) ^ s in
  let section n s = byte n ^ text s in
  let data addr s = "\000" ^ offset addr ^ "\011" ^ text s in
  let words xs = List.map (fun x ->
    let bytes = Bytes.create 8 in Bytes.set_int64_le bytes 0 (Int64.of_int x); Bytes.to_string bytes) xs
    |> String.concat "" in
  let count = List.length left in
  let digit i = offset (266 + i) ^ offset (512 + 8 * i) ^ "\041\003\000\167"
    ^ offset 52 ^ "\106\058\000\000" in
  let frame = "OCWS1\004" ^ "\000\000\000" ^ byte count ^ String.make count '?' in
  let body = "\000" ^ offset 512 ^ offset 640 ^ offset count ^ "\016\001\026"
    ^ String.concat "" (List.init count digit) ^ offset 256 ^ offset (String.length frame)
    ^ "\016\000\026\065\000\011" in
  "\000asm\001\000\000\000"
  ^ section 1 "\003\096\002\127\127\001\127\096\003\127\127\127\001\127\096\001\127\001\127"
  ^ section 2 ("\002" ^ text "octra" ^ text "host_response_write" ^ "\000\000"
    ^ text "octra" ^ text "host_tensor_elemwise_mul_q24" ^ "\000\001")
  ^ section 3 "\002\002\000" ^ section 5 "\001\000\001"
  ^ section 7 ("\003" ^ text "memory" ^ "\002\000" ^ text "octra_alloc" ^ "\000\002"
    ^ text "octra_query" ^ "\000\003")
  ^ section 10 ("\002" ^ text "\000\065\000\011" ^ text body)
  ^ section 11 ("\003" ^ data 256 frame ^ data 512 (words left) ^ data 640 (words right))