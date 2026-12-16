(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

let check label b = if not b then failwith label

let flip s pos =
  let b = Bytes.of_string s in
  Bytes.set_uint8 b pos (Bytes.get_uint8 b pos lxor 1);
  Bytes.to_string b

let bytes hex =
  let n = String.length hex in
  if n mod 2 <> 0 then failwith "odd hex length";
  String.init (n / 2) (fun i -> Char.chr (int_of_string ("0x" ^ String.sub hex (2 * i) 2)))

let read_case path =
  let input = In_channel.with_open_bin path In_channel.input_all |> Yojson.Safe.from_string in
  let field name =
    let hex = Yojson.Safe.Util.(member name input |> to_string) in
    bytes hex in
  field "program", field "public", field "proof"

let receiver ?(wire = false) image receipt expect =
  let module P = Pvac_ffi in
  let stored = "hfhe_v1|" ^ Base64.encode_exn (In_channel.with_open_bin image In_channel.input_all) in
  let signer = bytes "43046bfe4092b3e94994eada15dcc20d8aaa07b658fd3954eb8e0efb8bdca5de" in
  let key, secret = P.keygen_from_seed (P.default_params ()) (Bytes.make 32 's') in
  let cipher = P.enc_value_seeded key secret 7L (Bytes.make 32 'c') in
  let blind = Bytes.make 32 '\x00' in
  Bytes.set_uint8 blind 0 63;
  let point = P.pedersen_commit_amount 7L blind in
  let range = P.make_zero_proof_amount_range ~math:true ~keyed:true key secret cipher 7L blind
    |> P.serialize_amount_range_proof in
  let public = signer ^ Digestif.SHA256.(digest_string stored |> to_raw_string) ^ Bytes.to_string point ^
    bytes "fb650ccfe01b06a6a35d9c4afd3f846abd53a542a662a4fc1b0b84050904adbfaf38f1bdd122de19" in
  check "successor key and ciphertext" (P.balance_key key && P.pubkey_supports_alias_rejection key &&
    P.cipher_is_wrapped_scalar cipher && P.cipher_matches_key key cipher);
  let range_ok = P.verify_range_amount ~math:true ~keyed:true key cipher range in
  check "successor value" (range_ok point && not (range_ok (P.pedersen_commit_amount 8L blind)));
  let accepts signer stored public range = P.verify_owner_switch ~signer ~stored ~public ~receipt key cipher range in
  check "owner and successor" (accepts signer stored public range = expect);
  if wire then begin
    let enc s = `String (Base64.encode_exn s) in
    let wire prefix value = `String (prefix ^ Base64.encode_exn (Bytes.to_string value)) in
    print_endline (Yojson.Safe.to_string (`Assoc [
      "schema", `String "octra_pvac_verify"; "op", `String "owner_switch";
      "pubkey", enc (Bytes.to_string (P.serialize_pubkey key)); "signer", enc signer;
      "stored", `String stored; "public", enc public; "receipt", enc receipt;
      "cipher", wire "hfhe_v1|" (P.serialize_cipher_public cipher);
      "range", wire "rp_v1|" range; "math", `Bool true; "proof_key", `Bool true]))
  end;
  if expect then begin
    check "different signer" (not (accepts (flip signer 0) stored public range));
    check "different stored bytes" (not (accepts signer (stored ^ " ") public range));
    check "different range" (not (accepts signer stored public Bytes.empty))
  end

let () =
  let program, public, receipt = read_case Sys.argv.(1) in
  let verify = Zk_ffi.verify_guest_receipt in
  check "reference receipt" (verify ~program ~public ~receipt);
  check "different program" (not (verify ~program:(flip program 31) ~public ~receipt));
  check "different output" (not (verify ~program ~public:(flip public 0) ~receipt));
  List.iter (fun pos ->
    check (Printf.sprintf "receipt field at %d" pos)
      (not (verify ~program ~public ~receipt:(flip receipt pos))))
    [0; 35; 36; 99; 105; 178; 240; 355];
  List.iter (fun size ->
    check "receipt length" (not (verify ~program ~public ~receipt:(String.sub receipt 0 size))))
    [0; 99; 355];
  check "trailing byte" (not (verify ~program ~public ~receipt:(receipt ^ "\x00")));
  check "oversized scalar" (not (verify ~program:(String.make 32 '\xff') ~public ~receipt));
  let owner_program = "\x00\x07\x37\x33\xe2\x52\x68\x40\x1b\x01\x09\x30\x8c\x5a\x3c\xc7\x06\x28\x73\xb6\xf9\xeb\x1a\x95\x4f\x84\x23\x3f\x93\x7b\x64\xa6" in
  check "owner program rejects other receipt" (not (verify ~program:owner_program ~public ~receipt));
  let owner = Zk_ffi.verify_owner_receipt in
  check "wrong owner output size" (not (owner ~public ~receipt));
  check "wrong owner proof" (not (owner ~public:(String.sub public 0 136) ~receipt));
  match Array.length Sys.argv with
  | 3 -> receiver Sys.argv.(2) receipt false
  | 4 when Sys.argv.(3) = "--worker-example" -> receiver ~wire:true Sys.argv.(2) receipt false
  | 4 -> receiver Sys.argv.(2) (In_channel.with_open_bin Sys.argv.(3) In_channel.input_all) true
  | _ -> failwith "expected reference, historical image and optional owner receipt"