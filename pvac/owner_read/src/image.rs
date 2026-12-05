// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

use super::profile::{matrix, power, COLUMN_BITS, POWERS};
use super::{field_add, field_mul, Owner, PRIME};
use alloc::vec::Vec;
use curve25519_dalek::ristretto::CompressedRistretto;

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (bytes, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(bytes)
    }

    fn word(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    fn index(&mut self) -> Option<usize> {
        usize::try_from(u32::from_le_bytes(self.take(4)?.try_into().ok()?)).ok()
    }

    fn field(&mut self) -> Option<u128> {
        let x = u128::from_le_bytes(self.take(16)?.try_into().ok()?);
        (x < PRIME).then_some(x)
    }
}

impl Owner {
    pub fn read(&self, image: &[u8]) -> Option<i64> {
        self.read_source(image, &matrix(self.tag))
    }

    pub(super) fn read_source(&self, image: &[u8], digest: &[u8; 32]) -> Option<i64> {
        let mut wire = Reader(image);
        if wire.take(4)? != b"PVAC" {
            return None;
        }
        let version = wire.take(1)?[0];
        if !matches!(version, 1 | 2) || wire.take(1)?[0] != 0 || wire.word()? != 1 {
            return None;
        }
        let layers = wire.word()?;
        if layers == 0 || layers > (wire.0.len() / 41) as u64 {
            return None;
        }
        let mut inverses: Vec<u128> = Vec::new();
        for _ in 0..layers {
            let kind = wire.take(1)?[0];
            let inverse = match kind {
                0 => power(
                    self.mask(digest, wire.word()?, wire.word()?, wire.word()?)?,
                    PRIME - 2,
                ),
                1 => field_mul(*inverses.get(wire.index()?)?, *inverses.get(wire.index()?)?),
                _ => return None,
            };
            wire.take(32)?;
            if version == 2 {
                match wire.word()? {
                    0 => (),
                    1 if kind == 0 => {
                        CompressedRistretto(wire.take(32)?.try_into().ok()?).decompress()?;
                    }
                    _ => return None,
                }
            }
            inverses.push(inverse);
        }
        let mut sum = match wire.word()? {
            0 => 0,
            1 => wire.field()?,
            _ => return None,
        };
        let mut terms = [1; POWERS];
        for i in 1..POWERS {
            terms[i] = field_mul(terms[i - 1], self.generator);
        }
        for _ in 0..wire.word()? {
            let inverse = *inverses.get(wire.index()?)?;
            let index = u16::from_le_bytes(wire.take(2)?.try_into().ok()?) as usize;
            let sign = wire.take(1)?[0];
            if wire.word()? != 1 {
                return None;
            }
            let x = field_mul(field_mul(*terms.get(index)?, wire.field()?), inverse);
            sum = match sign {
                0 => field_add(sum, x),
                1 => field_add(sum, if x == 0 { 0 } else { PRIME - x }),
                _ => return None,
            };
            if wire.word()? != COLUMN_BITS as u64 || wire.word()? != (COLUMN_BITS / 64) as u64 {
                return None;
            }
            wire.take(COLUMN_BITS / 8)?;
        }
        if !wire.0.is_empty() {
            return None;
        }
        i64::try_from(sum).ok()
    }
}