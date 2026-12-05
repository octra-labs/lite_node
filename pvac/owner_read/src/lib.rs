// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

#![no_std]

extern crate alloc;

mod image;
mod profile;
mod statement;

pub use statement::statement;

use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes256;
use sha2::{Digest, Sha256};

const PRIME: u128 = (1 << 127) - 1;
const ROW_WORDS: usize = 4096 / 64;

struct Stream {
    aes: Aes256,
    counter: u64,
    upper: Option<u64>,
}

impl Stream {
    fn new(key: &[u8; 32], counter: u64) -> Self {
        Self {
            aes: Aes256::new(key.into()),
            counter,
            upper: None,
        }
    }

    fn word(&mut self) -> u64 {
        if let Some(word) = self.upper.take() {
            return word;
        }
        let mut block = aes::Block::default();
        block[..8].copy_from_slice(&self.counter.to_le_bytes());
        self.aes.encrypt_block(&mut block);
        self.counter = self.counter.wrapping_add(1);
        self.upper = Some(low(&block[8..]));
        low(&block[..8])
    }

    fn noise(&mut self) -> u32 {
        let limit = u64::MAX - u64::MAX % 8;
        loop {
            let x = self.word();
            if x < limit {
                return u32::from(x % 8 == 0);
            }
        }
    }
}

fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut state = Sha256::new();
    for part in parts {
        state.update(part);
    }
    state.finalize().into()
}

fn low(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes[..8].try_into().unwrap())
}

fn domain(name: &[u8]) -> u64 {
    name.iter().fold(0xcbf29ce484222325, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x100000001b3)
    })
}

fn field_add(x: u128, y: u128) -> u128 {
    let sum = x + y;
    if sum >= PRIME {
        sum - PRIME
    } else {
        sum
    }
}

fn field_mul(mut x: u128, mut y: u128) -> u128 {
    let mut product = 0;
    while y != 0 {
        if y & 1 != 0 {
            product = field_add(product, x);
        }
        x = field_add(x, x);
        y >>= 1;
    }
    product
}

fn polynomial(a: u128, b: u128) -> u128 {
    (0..127).fold(0, |sum, shift| {
        sum ^ ((0u128.wrapping_sub((a >> shift) & 1)) & (b << shift))
    }) & PRIME
}

pub struct Owner {
    tag: u64,
    key: [u8; 32],
    secret: [u64; ROW_WORDS],
    generator: u128,
}

impl Owner {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let master = hash(&[b"OCTRA_PVAC_MASTER_V1", seed]);
        let tag = low(&hash(&[b"OCTRA_PVAC_TAG", &master]));
        let mut rng = Stream::new(&hash(&[b"OCTRA_PVAC_SK", &master]), 0);
        let mut key = [0; 32];
        for bytes in key.chunks_exact_mut(8) {
            bytes.copy_from_slice(&rng.word().to_le_bytes());
        }
        let secret = core::array::from_fn(|_| rng.word());
        Self {
            tag,
            key,
            secret,
            generator: profile::generator(&master),
        }
    }

    pub fn mask(&self, matrix: &[u8; 32], tag: u64, lo: u64, hi: u64) -> Option<u128> {
        let owner = self.tag.to_le_bytes();
        let left = lo.to_le_bytes();
        let right = hi.to_le_bytes();
        if tag != low(&hash(&[b"pvac.dom.ztag", &owner, &left, &right])) {
            return None;
        }
        let make = |id: u64, nonce| {
            Stream::new(
                &hash(&[
                    &self.key,
                    &owner,
                    matrix,
                    &tag.to_le_bytes(),
                    &left,
                    &right,
                    &id.to_le_bytes(),
                ]),
                nonce,
            )
        };
        let toeplitz = domain(b"pvac.dom.toeplitz");
        let component = |name: &[u8]| {
            let id = domain(name);
            let mut rows = make(id, id ^ lo);
            let mut top = make(toeplitz, toeplitz ^ lo ^ id);
            let a = u128::from(top.word()) | (u128::from(top.word()) << 64);
            let mut b = 0;
            for index in 0..127 {
                let dot = self
                    .secret
                    .iter()
                    .fold(0, |acc, word| acc ^ (rows.word() & word));
                let bit = (dot.count_ones() & 1) ^ rows.noise();
                b |= u128::from(bit) << index;
            }
            match polynomial(a, b) {
                0 | PRIME => 1,
                x => x,
            }
        };
        Some(field_mul(
            field_mul(component(b"pvac.prf.r.1"), component(b"pvac.prf.r.2")),
            component(b"pvac.prf.r.3"),
        ))
    }
}