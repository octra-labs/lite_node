// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

use octra_owner_read::Owner;

const MATRIX: [u8; 32] = [
    0xa3, 0x5d, 0x9c, 0x4a, 0xfd, 0x3f, 0x84, 0x6a, 0xbd, 0x53, 0xa5, 0x42, 0xa6, 0x62, 0xa4, 0xfc,
    0x1b, 0x0b, 0x84, 0x05, 0x09, 0x04, 0xad, 0xbf, 0xaf, 0x38, 0xf1, 0xbd, 0xd1, 0x22, 0xde, 0x19,
];

const LAYERS: [(u64, u64, u64, u128); 2] = [
    (
        0x030cc2280cfd9a4e,
        0x7f884b13a51de971,
        0xce5a76b635fb01bf,
        0x4a0f27779e2a2106b3607483f90663bc,
    ),
    (
        0x4839eb70d8e9b4dd,
        0x37c47a2df8035e31,
        0x52a2a8e9a22611c4,
        0x043e960568b6fb771d447becb81a8bcc,
    ),
];

#[test]
fn stored_amount() {
    let owner = Owner::from_seed(&[31; 32]);
    let image = include_bytes!("../../../test/cases/historical_cipher.bin");
    assert_eq!(owner.read(image), Some(7));
    assert_eq!(Owner::from_seed(&[32; 32]).read(image), None);
}

#[test]
fn public_result() {
    let image = include_bytes!("../../../test/cases/historical_cipher.bin");
    let mut blind = [0; 32];
    blind[0] = 63;
    let public = octra_owner_read::statement(&[31; 32], &blind, &MATRIX, image).unwrap();
    let hex = public
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    assert_eq!(
        hex,
        concat!(
            "43046bfe4092b3e94994eada15dcc20d8aaa07b658fd3954eb8e0efb8bdca5de",
            "dddc00655f89c131662c7bc860f607b74dc4b2cc57153b6f4675b5b744e19166",
            "64e271c289f70f17f2cfb015ec4d1717af7cd9ac34c83840581d5b7887e9e961",
            "fb650ccfe01b06a6",
            "a35d9c4afd3f846abd53a542a662a4fc1b0b84050904adbfaf38f1bdd122de19"
        )
    );
}

#[test]
fn writer_masks() {
    let owner = Owner::from_seed(&[31; 32]);
    for (tag, lo, hi, expected) in LAYERS {
        assert_eq!(owner.mask(&MATRIX, tag, lo, hi), Some(expected));
    }
}

#[test]
fn other_inputs() {
    let owner = Owner::from_seed(&[31; 32]);
    let other = Owner::from_seed(&[32; 32]);
    let mut matrix = MATRIX;
    matrix[0] ^= 1;
    for (tag, lo, hi, expected) in LAYERS {
        assert_eq!(other.mask(&MATRIX, tag, lo, hi), None);
        assert_eq!(owner.mask(&MATRIX, tag, lo ^ 1, hi), None);
        assert_eq!(owner.mask(&MATRIX, tag ^ 1, lo, hi), None);
        assert_ne!(owner.mask(&matrix, tag, lo, hi).unwrap(), expected);
    }
}