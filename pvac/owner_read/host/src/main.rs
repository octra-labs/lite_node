// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

mod output;

use sha2::{Digest, Sha256};
use sp1_sdk::{Elf, HashableKey, ProveRequest, Prover, ProverClient, ProvingKey, SP1Stdin};
use std::io::{self, Read};
use std::os::fd::AsFd;
use std::os::unix::fs::FileTypeExt;
use std::{env, fs};

const ELF: &str = "026234abf345bc604e24dd0545d820db58410e9a3b70de135aefc390104adefa";
const PROGRAM: &str = "0x00073733e25268401b0109308c5a3cc7062873b6f9eb1a954f84233f937b64a6";
const STORED_BYTES: usize = 16 * 1024 * 1024;
const WITNESS_BYTES: usize = 96 + (STORED_BYTES - b"hfhe_v1|".len()) / 4 * 3;

fn witness(input: impl Read) -> Result<SP1Stdin, &'static str> {
    let mut bytes = Vec::new();
    input.take((WITNESS_BYTES + 1) as u64).read_to_end(&mut bytes).map_err(|_| "witness read failed")?;
    if !(97..=WITNESS_BYTES).contains(&bytes.len()) {
        return Err("witness length is outside the stored cipher format");
    }
    let mut stdin = SP1Stdin::new();
    stdin.write_vec(bytes);
    Ok(stdin)
}

fn statement(public: &[u8], expected: &[u8; 32]) -> Result<(), &'static str> {
    if public.len() == 136 && &Sha256::digest(public)[..] == expected {
        Ok(())
    } else {
        Err("owner statement differs")
    }
}

fn private_input() -> Result<(), &'static str> {
    for (name, value) in env::vars_os() {
        match name.to_str() {
            Some("HOME" | "TMPDIR" | "PATH" | "__CF_USER_TEXT_ENCODING") => (),
            Some("RAYON_NUM_THREADS" | "TOKIO_WORKER_THREADS" | "MEMORY_LIMIT"
                | "SP1_WORKER_NUM_CORE_WORKERS" | "SP1_WORKER_NUM_RECURSION_PROVER_WORKERS"
                | "SP1_WORKER_NUM_RECURSION_EXECUTOR_WORKERS" | "SP1_WORKER_NUM_SETUP_WORKERS"
                | "SP1_WORKER_NUM_PREPARE_REDUCE_WORKERS" | "SP1_WORKER_NUM_DEFERRED_WORKERS")
                if value.to_str().and_then(|v| v.parse::<usize>().ok()).is_some_and(|n| n > 0) => (),
            _ => return Err("launch owner proof with a clean local environment"),
        }
    }
    let input = io::stdin().as_fd().try_clone_to_owned().map_err(|_| "stdin unavailable")?;
    let kind = fs::File::from(input).metadata().map_err(|_| "stdin unavailable")?.file_type();
    if kind.is_fifo() || kind.is_socket() { Ok(()) } else { Err("expected a local input pipe") }
}

async fn run() -> Result<Vec<u8>, &'static str> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [action, image, expected] = args.as_slice() else { return Err("expected check or prove, guest ELF and public statement digest"); };
    if !matches!(action.as_str(), "check" | "prove") {
        return Err("use check or prove with a local input pipe");
    }
    let mut hash = [0u8; 32];
    hex::decode_to_slice(expected, &mut hash).map_err(|_| "invalid public statement digest")?;
    let guest = fs::read(image).map_err(|_| "guest ELF read failed")?;
    if hex::encode(Sha256::digest(&guest)) != ELF {
        return Err("guest ELF differs");
    }
    let elf = Elf::from(guest);
    let client = ProverClient::builder().cpu().build().await;
    let stdin = witness(io::stdin().lock())?;
    let output = if action == "check" {
        let (public, report) = client.execute(elf, stdin).await.map_err(|_| "guest refused the historical source")?;
        if report.exit_code != 0 { return Err("guest did not finish"); }
        statement(public.as_slice(), &hash)?;
        public.as_slice().to_vec()
    } else {
        let pk = client.setup(elf).await.map_err(|_| "owner program setup failed")?;
        if pk.verifying_key().bytes32() != PROGRAM { return Err("owner program key differs"); }
        let proof = client.prove(&pk, stdin).groth16().await.map_err(|_| "owner proof failed")?;
        client.verify(&proof, pk.verifying_key(), None).map_err(|_| "owner proof verification failed")?;
        let public = proof.public_values.as_slice();
        statement(public, &hash)?;
        let receipt = proof.bytes();
        if receipt.len() != 356 { return Err("owner receipt length differs"); }
        [public, receipt.as_slice()].concat()
    };
    Ok(output)
}

fn main() -> std::process::ExitCode {
    output::send(|| {
        private_input()?;
        let runtime = tokio::runtime::Runtime::new().map_err(|_| "local runtime unavailable")?;
        runtime.block_on(run())
    })
}