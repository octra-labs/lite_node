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

#[test]
#[ignore = "invoked in separate processes by output_pipe"]
fn output_child() {
    io::stdout().flush().unwrap();
    let status = match std::env::var("OCTRA_OUTPUT_CASE").as_deref() {
        Ok("quiet") => ExitCode::SUCCESS,
        Ok("prior") => {
            io::stdout().write_all(&backend(true).unwrap()).unwrap();
            ExitCode::SUCCESS
        }
        Ok("pass") => output::send(|| backend(true)),
        Ok("refuse") => output::send(|| backend(false)),
        _ => panic!("expected an output case"),
    };
    std::process::exit(if status == ExitCode::SUCCESS { 0 } else { 1 });
}

#[test]
fn output_pipe() {
    let run = |mode| Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "output_child", "--ignored", "--nocapture", "--test-threads=1", "--color=never"])
        .env("OCTRA_OUTPUT_CASE", mode).output().unwrap();
    let quiet = run("quiet");
    assert!(quiet.status.success() && quiet.stderr.is_empty());
    let prefix = quiet.stdout.as_slice();
    let expected = [0, 255, 0, 10];
    let prior = run("prior");
    assert!(prior.status.success());
    assert_eq!(prior.stdout, [prefix, b"native stdout\nchild-out", &expected].concat());
    assert_eq!(prior.stderr, b"native stderr\nchild-err");
    let good = run("pass");
    assert!(good.status.success() && good.stderr.is_empty());
    assert_eq!(good.stdout, [prefix, &expected].concat());
    let bad = run("refuse");
    assert_eq!(bad.status.code(), Some(1));
    assert_eq!(bad.stdout, prefix);
    assert_eq!(bad.stderr, b"proof refused\n");
}