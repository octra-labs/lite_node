// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

use super::Owner;
use base64::{engine::general_purpose::STANDARD, Engine};
use curve25519_dalek::{
    edwards::EdwardsPoint,
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
};
use sha2::{Digest, Sha256, Sha512};

const H: [u8; 32] = [
    0xc8, 0xbb, 0xb3, 0xf6, 0xed, 0xab, 0xb3, 0xbd, 0x7b, 0xeb, 0x0e, 0x03, 0xc1, 0x63, 0x0b, 0xcb,
    0xff, 0xc7, 0x7d, 0x27, 0xde, 0xfb, 0xc1, 0xcc, 0xe4, 0x16, 0xd6, 0xf7, 0xf9, 0x40, 0x89, 0x61,
];

pub fn statement(
    seed: &[u8; 32],
    blind: &[u8; 32],
    matrix: &[u8; 32],
    image: &[u8],
) -> Option<[u8; 136]> {
    let owner = Owner::from_seed(seed);
    let raw = owner.read_source(image, matrix)?;
    let signer = EdwardsPoint::mul_base_clamped(Sha512::digest(seed)[..32].try_into().ok()?);
    let point = RistrettoPoint::mul_base(&Scalar::from(u64::try_from(raw).ok()?))
        + Scalar::from_bytes_mod_order(*blind) * CompressedRistretto(H).decompress()?;
    let mut source = Sha256::new();
    source.update(b"hfhe_v1|");
    let mut encoded = [0u8; 4096];
    for chunk in image.chunks(3072) {
        let used = STANDARD.encode_slice(chunk, &mut encoded).ok()?;
        source.update(&encoded[..used]);
    }
    let mut public = [0; 136];
    public[..32].copy_from_slice(signer.compress().as_bytes());
    public[32..64].copy_from_slice(&source.finalize());
    public[64..96].copy_from_slice(point.compress().as_bytes());
    public[96..104].copy_from_slice(&owner.tag.to_le_bytes());
    public[104..].copy_from_slice(matrix);
    Some(public)
}