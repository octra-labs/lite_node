// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

use super::{field_mul, hash, low, Stream, PRIME};
use sha2::{Digest, Sha256};

pub(super) const POWERS: usize = 337;
pub(super) const COLUMN_BITS: usize = 8192;

pub(super) fn power(mut x: u128, mut exponent: u128) -> u128 {
    let mut product = 1;
    while exponent != 0 {
        if exponent & 1 != 0 {
            product = field_mul(product, x);
        }
        x = field_mul(x, x);
        exponent >>= 1;
    }
    product
}

pub(super) fn generator(master: &[u8; 32]) -> u128 {
    let mut rng = Stream::new(&hash(&[b"OCTRA_PVAC_GEN", master]), 0);
    loop {
        let x = (u128::from(rng.word()) | (u128::from(rng.word()) << 64)) & PRIME;
        if x != 0 && x != PRIME {
            let g = power(x, (PRIME - 1) / POWERS as u128);
            if g != 1 {
                return g;
            }
        }
    }
}

pub(super) fn matrix(tag: u64) -> [u8; 32] {
    const M: u64 = COLUMN_BITS as u64;
    const N: u64 = 16384;
    const WEIGHT: u64 = 192;
    let mut digest = Sha256::new();
    digest.update(b"H|v2");
    let mut column_prefix = Sha256::new();
    column_prefix.update(b"pvac.dom.h_gen");
    for input in [M, N, WEIGHT] {
        digest.update(input.to_le_bytes());
        column_prefix.update(input.to_le_bytes());
    }
    for col in 0..N {
        let mut prefix = column_prefix.clone();
        prefix.update(col.to_le_bytes());
        prefix.update(tag.to_le_bytes());
        let mut column = [0u8; COLUMN_BITS / 8];
        let mut used = 0;
        for counter in 0u64.. {
            let block = prefix
                .clone()
                .chain_update(counter.to_le_bytes())
                .finalize();
            for bytes in block.chunks_exact(8) {
                let word = low(bytes);
                if word > u64::MAX - u64::MAX % M {
                    continue;
                }
                let pos = (word % M) as usize;
                let bit = 1 << (pos % 8);
                if column[pos / 8] & bit == 0 {
                    column[pos / 8] |= bit;
                    used += 1;
                    if used == WEIGHT {
                        break;
                    }
                }
            }
            if used == WEIGHT {
                break;
            }
        }
        digest.update(column);
    }
    digest.finalize().into()
}