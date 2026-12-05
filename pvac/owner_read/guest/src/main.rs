// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

#![no_main]

sp1_zkvm::entrypoint!(main);

fn main() {
    let input = sp1_zkvm::io::read_vec();
    let (seed, rest) = input.split_at_checked(32).expect("missing owner");
    let (blind, rest) = rest.split_at_checked(32).expect("missing amount opening");
    let (matrix, image) = rest.split_at_checked(32).expect("missing matrix digest");
    let public = octra_owner_read::statement(
        seed.try_into().unwrap(),
        blind.try_into().unwrap(),
        matrix.try_into().unwrap(),
        image,
    )
    .expect("historical source rejected");
    sp1_zkvm::io::commit_slice(&public);
}