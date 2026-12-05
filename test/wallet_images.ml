(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_core.Fhe_calc
module W = Octra_core.Pvac_verify_worker
module P = Pvac_ffi

let read path = In_channel.with_open_bin path In_channel.input_all
let require reason value = if not value then failwith reason
let deadline () = W.monotonic_seconds () +. 45.

let response raw reply =
  match C.response_of_bytes (C.hash raw) reply with Ok value -> value | Error why -> failwith why

let once worker request =
  let raw = C.request_bytes request in
  match W.exchange ~arguments:["--fhe"] ~deadline:(deadline ()) ~limit:C.max_bytes worker raw with
  | Ok (reply, _, Unix.WEXITED 0) -> response raw reply
  | _ -> failwith "wallet worker unavailable"

let repeat session request =
  let raw = C.request_bytes request in
  match W.session_exchange ~control:(Atomic.make W.Continue) ~deadline:(deadline ()) session raw with
  | Ok reply -> response raw reply
  | Error _ -> failwith "wallet session unavailable"

let check route run packed raw other expected =
  let need reason = require (route ^ ": " ^ reason) in
  let valid bytes = run (C.Read_wallet bytes) = Ok (C.Key expected) in
  let generic () = match run (C.Read_key (false, other)) with
    | Ok (C.Key key) -> key.data = other | _ -> false in
  need "generic key refused" (generic ());
  need "different wallet profile accepted" (run (C.Read_wallet other) = Error C.Invalid);
  need "packed wallet image differs" (valid packed);
  need "raw wallet image differs" (valid raw);
  need "wallet reference used as full bytes" (run (C.Read_wallet (C.key_ref raw)) = Error C.Invalid);
  need "wallet refusal changed ordinary import" (generic ());
  Printf.printf "event = wallet_image route = %s status = pass\n%!" route

let main worker packed raw other =
  let packed = read packed and raw = read raw and other = read other in
  let native = P.deserialize_pubkey (Bytes.of_string packed) in
  require "positive key not monetary" (P.balance_key native);
  require "alternate key monetary" (not (P.balance_key (P.deserialize_pubkey (Bytes.of_string other))));
  let expected = Octra_core.Fhe_image.of_key native in
  require "reference bytes differ" (expected.data = packed && packed <> raw && String.length raw = P.balance_key_size ());
  require "key command lost its scope" (C.request_bytes (C.Read_wallet packed) <> C.request_bytes (C.Read_key (false, packed)));
  let missing _ = failwith "wallet image unavailable" in
  let unavailable run = match run (C.Read_wallet packed) with
    | exception Octra_core.Exec_resource.Unavailable Host -> true | _ -> false in
  require "local conversion failure refused key" (unavailable (C.eval ~of_key:missing));
  require "session conversion failure refused key" (unavailable (C.session_eval ~encode:missing ()));
  List.iter (fun (error, reason) ->
    let encode _ = raise error in
    require "local wallet resource failure classified as data" (C.eval ~of_key:encode (C.Read_wallet packed) = Error reason);
    require "session wallet resource failure classified as data" (C.session_eval ~encode () (C.Read_wallet packed) = Error reason))
    [Out_of_memory, C.Memory; Stack_overflow, C.Stack];
  check "local" (fun item -> C.eval item) packed raw other expected;
  check "process" (once worker) packed raw other expected;
  let session = W.open_session worker in
  Fun.protect ~finally:(fun () -> W.close_session session) (fun () -> check "session" (repeat session) packed raw other expected)

let () = match Array.to_list Sys.argv with
  | [_; worker; packed; raw; other] -> main (Unix.realpath worker) packed raw other
  | _ -> invalid_arg "expected worker and three public inputs"