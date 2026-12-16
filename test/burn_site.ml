(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module T = Octra_core.Transaction
module E = Mirage_crypto_ec.Ed25519

let signer = lazy (
  let private_key, public_key = E.generate () in
  let public = Base64.encode_exn (E.pub_to_octets public_key) in
  let address = Octra_core.Crypto.Address.address_from_pubkey public in
  address, public, Base64.encode_exn (E.priv_to_octets private_key))

module Ledger = struct
  include Octra_core.Ledger

  let check_burn (tx : T.t) =
    let address, _, _ = Lazy.force signer in
    let role a =
      if a = address then op01_burn_authority
      else if a = op01_burn_authority then address
      else a in
    Octra_core.Ledger.check_burn {tx with from = role tx.from; to_ = role tx.to_}
end