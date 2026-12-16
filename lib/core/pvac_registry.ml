(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module FB = Crypto.FheBalance

type status = {
  has_pvac_pubkey : bool;
  pubkey_size : int option;
  key_linked : bool;
  pubkey_format : string option;
}

type register_decision =
  | Already_registered
  | Existing_key_requires_key_switch
  | Key_switch_required

type kat_check =
  | Kat_ok
  | Kat_mismatch of {
      got : string;
      expected : string;
    }

let max_pubkey_bytes = 5_000_000

let stored_key_limit () = max (Pvac_ffi.balance_key_size ()) Pvac_verify_protocol.max_pubkey_bytes

let read_wallet_key bytes =
  if String.length bytes > stored_key_limit () then None else
  try Pvac_ffi.read_wallet_key bytes with Failure _ -> raise (Exec_resource.Unavailable Host)

let wallet_wire bytes =
  String.length bytes <= max_pubkey_bytes &&
  (try Pvac_ffi.wallet_key_wire bytes with Failure _ -> raise (Exec_resource.Unavailable Host))

let wallet_work input =
  let image = Pvac_ffi.balance_key_size () in
  Compute_memory.add (Compute_memory.add image image) (Compute_memory.add input input)

let expected_kat () = FB.aes_kat_hex ()

let key_hash blob =
  let hex = Digestif.SHA256.(digest_string blob |> to_hex) in
  String.sub hex 0 16

let full_key_hash blob =
  Digestif.SHA256.digest_string blob
  |> Digestif.SHA256.to_hex

let owner_blinding addr =
  Digestif.SHA256.digest_string ("octra:pvac:key_owner\000" ^ addr)
  |> Digestif.SHA256.to_raw_string
  |> Bytes.of_string

let decode_b64 s =
  try Ok (Base64.decode_exn s)
  with (Out_of_memory | Stack_overflow) as error -> raise error | e -> Error (Printexc.to_string e)

let validate_size raw =
  if String.length raw > max_pubkey_bytes then
    Error "pvac pubkey too large (max 5MB)"
  else
    Ok raw

let register_blob_of_b64 s =
  match decode_b64 s with
  | Error e -> Error e
  | Ok raw -> validate_size raw

let kat_check = function
  | Some got ->
    let expected = expected_kat () in
    if got <> expected then Kat_mismatch { got; expected } else Kat_ok
  | None -> Kat_ok

let byte raw i =
  Char.code (String.get raw i)

let raw_header_ok raw =
  String.length raw >= 6
  && String.sub raw 0 4 = "PVAC"
  && byte raw 4 >= 0x01
  && byte raw 4 <= 0x05
  && byte raw 5 = 0x01

let packed_header_ok raw =
  String.length raw >= 5 && byte raw 0 = 0xEC

let validate_shape raw =
  match validate_size raw with
  | Error e -> Error e
  | Ok raw when raw_header_ok raw || packed_header_ok raw -> Ok raw
  | Ok _ -> Error "pvac pubkey has invalid envelope"

let load_pubkey raw =
  match validate_shape raw with
  | Error e -> Error e
  | Ok raw ->
    match FB.load_pubkey_result raw with
    | Error e -> Error e
    | Ok pk -> Ok pk

let check_key ~keyed raw =
  match FB.load_pubkey_result raw with
  | Error e -> Error e
  | Ok pk ->
    if not (FB.pubkey_supports_alias_rejection pk) then
      Error "pvac pubkey proof circuit lacks alias rejection"
    else if keyed && not (Pvac_ffi.pubkey_powers_ok pk) then
      Error "pvac public key powers are not cyclic"
    else if keyed && not (Key_profile.verdict ~profile:Key_profile.wallet raw (fun () ->
        try Pvac_ffi.balance_key pk with Failure _ -> raise (Exec_resource.Unavailable Host))) then
      Error "wallet public key profile differs"
    else Ok pk

let key_blob ~keyed raw =
  Result.bind (validate_shape raw) (check_key ~keyed)
  |> Result.map (fun pk -> Bytes.to_string (Pvac_ffi.serialize_pubkey pk))

let status_of_blob ~key_linked = function
  | None ->
    {
      has_pvac_pubkey = false;
      pubkey_size = None;
      key_linked = false;
      pubkey_format = None;
    }
  | Some blob ->
    let pubkey_format =
      if String.length blob > 0 && Char.code (String.get blob 0) = 0xEC then
        Some "compressed"
      else
        Some "raw"
    in
    {
      has_pvac_pubkey = true;
      pubkey_size = Some (String.length blob);
      key_linked;
      pubkey_format;
    }

let register_decision ~existing ~incoming =
  match existing with
  | Some blob when blob = incoming -> Already_registered
  | Some _ -> Existing_key_requires_key_switch
  | None -> Key_switch_required