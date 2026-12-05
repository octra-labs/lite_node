// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

#[path = "../src/output.rs"]
mod output;

use std::io::{self, Write};
use std::process::{Command, ExitCode};

fn backend(pass: bool) -> Result<Vec<u8>, &'static str> {
    io::stdout().write_all(b"native stdout\n").unwrap();
    io::stderr().write_all(b"native stderr\n").unwrap();
    let child = Command::new("sh").args(["-c", "printf child-out; printf child-err >&2"]).status().unwrap();
    assert!(child.success());
    if pass { Ok(vec![0, 255, 0, 10]) } else { Err("proof refused") }
}

fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        Some("prior") => {
            io::stdout().write_all(&backend(true).unwrap()).unwrap();
            ExitCode::SUCCESS
        }
        Some("pass") => output::send(|| backend(true)),
        Some("refuse") => output::send(|| backend(false)),
        None => {
            let run = |mode| Command::new(std::env::current_exe().unwrap()).arg(mode).output().unwrap();
            let expected = [0, 255, 0, 10];
            let prior = run("prior");
            assert!(prior.status.success());
            assert_eq!(prior.stdout, [b"native stdout\nchild-out".as_slice(), &expected].concat());
            assert_eq!(prior.stderr, b"native stderr\nchild-err");
            let good = run("pass");
            assert!(good.status.success() && good.stdout == expected && good.stderr.is_empty());
            let bad = run("refuse");
            assert_eq!(bad.status.code(), Some(1));
            assert!(bad.stdout.is_empty() && bad.stderr == b"proof refused\n");
            println!("native output isolated; prior bytes differ; refusal is empty");
            ExitCode::SUCCESS
        }
        _ => ExitCode::FAILURE,
    }
}