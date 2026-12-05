(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module S = K.Store_irmin
module P = Circle_proposal
module B = K.Crypto.FheBalance

let run = Lwt_main.run
let need = Opening_payment.require
let pair_id = "oct" ^ String.make 44 '7'
let single_id = "oct" ^ String.make 44 '8'

let requests path = In_channel.with_open_bin path (fun ic ->
  let fields = Array.init 17 (fun _ ->
    let size = input_binary_int ic in
    need "invalid proof field size" (size > 0 && size <= in_channel_length ic - pos_in ic);
    really_input_string ic size) in
  need "proof sample has extra bytes" (pos_in ic = in_channel_length ic);
  let field index = Base64.encode_exn fields.(index) in
  let key = field 0 and cipher = B.prefix ^ field 3 in
  let encode name args =
    let args = List.map (fun value -> `String value) (key :: cipher :: args) in
    name, Opening_payment.ok (K.Circle_wasm_codec.encode_request ~method_name:name args) in
  encode "fhe_verify_zero" [B.zero_proof_prefix ^ field 11],
  encode "fhe_verify_bound" [B.zero_proof_prefix ^ field 12; field 4])

let install store owner target (_, first) following =
  let wasm = P.host_code ~request:first ~following ~checked:true ~stored:true () in
  ignore (P.install store owner target K.Circles.Wasm wasm);
  let storage = run (S.load_circle_stable_storage store target) |> Opening_payment.ok in
  let policy = K.Circle_hfhe_policy.[verify_zero_mode_key; verify_keyed_mode_key;
    cipher_serde_mode_key; pubkey_serde_mode_key] in
  List.iter (fun key -> Hashtbl.replace storage key "any_registered") policy;
  List.iter (fun (key, value) -> Hashtbl.replace storage key value)
    (P.host_inputs (String.concat "" (first :: following)));
  ignore (K.Circles.validate_stable_storage K.Circles.default_limits storage |> Opening_payment.ok);
  ignore (run (S.save_circle_stable_storage store target storage));
  run (K.Circle_deploy.allow_calls store (run (S.get_circle_info store target) |> Option.get))

let expected (method_name, raw) =
  let sha value = Digestif.SHA256.(to_hex (digest_string value)) in
  K.Circle_hfhe_transcript.{method_name;
    request_hash = sha ("octra:circle_hfhe_request:proof_key\000" ^ raw);
    response_hash = sha "octra:circle_hfhe_response:standard:v1\000OCWS1\002\000\000\000\000";
    result = Some true}