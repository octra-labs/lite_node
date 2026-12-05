(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_core.Crypto
module S = C.StealthAddress
module E = Mirage_crypto_ec.Ed25519
module X = Mirage_crypto_ec.X25519

let require name value = if not value then failwith name
let get value = Result.get_ok value
let seed byte = String.make 32 byte
let b64 = Base64.encode_exn
let hex = S.stealth_tag_to_hex

let changed value at =
  let bytes = Bytes.of_string value in
  Bytes.set_uint8 bytes at (Bytes.get_uint8 bytes at lxor 1);
  Bytes.to_string bytes

let test_signatures () =
  let key = E.priv_of_octets (seed '\011') |> get in
  let pub = E.pub_of_priv key |> E.pub_to_octets in
  let msg = "mainnet test message" in
  let signature = E.sign ~key msg in
  require "signature refused" (Octra_ed25519.verify ~pub ~msg signature);
  require "changed message accepted"
    (not (Octra_ed25519.verify ~pub ~msg:(msg ^ "x") signature));
  String.iteri (fun at _ ->
    require "changed signature accepted"
      (not (Octra_ed25519.verify ~pub ~msg (changed signature at)))) signature;
  List.iter (fun pub ->
    require "invalid public key accepted" (not (Octra_ed25519.safe pub));
    require "invalid signer accepted" (not (Octra_ed25519.verify ~pub ~msg signature)))
    [""; String.make 31 '\000'; seed '\000'; "\001" ^ String.make 31 '\000'];
  let view_sk, view_pub = S.derive_view_keypair (b64 (seed '\011')) in
  require "view public conversion differs" (S.ed25519_pub_to_x25519 pub = Ok view_pub);
  require "view secret conversion differs" (S.ed25519_sk_to_x25519 (seed '\011') = Ok view_sk)

let test_amount_packets () =
  let shared = String.init 32 Char.chr and amount = Z.of_int 2718 in
  let decimal = "AAECAwQFBgcICQoLdTXnI1cWtSrjhydjGpeWiww3uOo=" in
  let masked = "DA0ODxAREhMUFRYXBvRp2H92/FMXC2r2ta4AwH0qx8XaUBWFq5PI09CV9s0UzlAe3fgYXiOizmnVafDqC1VkdJCW5Hc=" in
  require "decimal packet amount differs" (S.decrypt_stealth_amount shared decimal = Ok amount);
  require "masked packet accepted as decimal" (Result.is_error (S.decrypt_stealth_amount shared masked));
  let wire = Base64.decode_exn decimal in
  require "changed decimal packet accepted"
    (Result.is_error (S.decrypt_stealth_amount shared (b64 (changed wire (String.length wire - 1)))));
  require "four-digit decimal packet width differs"
    (String.length (Base64.decode_exn (S.encrypt_stealth_amount shared amount)) = 32)

let test_stealth () =
  let left, left_pub = X.secret_of_octets (seed '\012') |> get in
  let right, right_pub = X.secret_of_octets (seed '\013') |> get in
  let left = X.secret_to_octets left and right = X.secret_to_octets right in
  let shared = S.ecdh_shared_secret left right_pub |> get in
  require "shared secrets differ" (S.ecdh_shared_secret right left_pub = Ok shared);
  require "zero peer accepted" (Result.is_error (S.ecdh_shared_secret left (seed '\000')));
  require "short peer accepted" (Result.is_error (S.ecdh_shared_secret left ""));
  List.iter (fun amount ->
    let encrypted = S.encrypt_stealth_amount shared amount in
    require "amount decrypt differs" (S.decrypt_stealth_amount shared encrypted = Ok amount);
    require "wrong amount key accepted"
      (Result.is_error (S.decrypt_stealth_amount (changed shared 0) encrypted));
    let raw = Base64.decode_exn encrypted in
    String.iteri (fun at _ ->
      require "changed encrypted amount accepted"
        (Result.is_error (S.decrypt_stealth_amount shared (b64 (changed raw at))))) raw;
    List.iter (fun length ->
      require "truncated amount accepted" (Result.is_error
        (S.decrypt_stealth_amount shared (b64 (String.sub raw 0 length)))))
      [0; 11; 12; String.length raw - 1]) [Z.zero; Z.one; Z.of_int64 Int64.max_int];
  let secret = S.compute_claim_secret shared in
  let claimer_addr = "oct-test-recipient" in
  let stored_claim_pub_hex = hex (S.compute_claim_pub secret claimer_addr) in
  let verify secret address = S.verify_claim_secret ~claim_secret_hex:secret
    ~claimer_addr:address ~stored_claim_pub_hex in
  require "claim secret refused" (verify (hex secret) claimer_addr);
  require "another recipient accepted" (not (verify (hex secret) "oct-test-other-key"));
  require "another claim secret accepted" (not (verify (hex (changed secret 0)) claimer_addr));
  require "short claim secret accepted" (not (verify "00" claimer_addr));
  require "invalid claim encoding accepted" (not (verify (String.make 64 'z') claimer_addr));
  require "tag and claim secret coincide"
    (S.compute_stealth_tag shared <> String.sub secret 0 16)

let () =
  Mirage_crypto_rng_unix.use_default ();
  test_signatures ();
  test_amount_packets ();
  test_stealth ();
  print_endline "event = test name = private_crypto status = passed"