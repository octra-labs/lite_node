// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::process::ExitCode;

unsafe extern "C" {
    fn dup2(old: std::ffi::c_int, new: std::ffi::c_int) -> std::ffi::c_int;
}

fn streams() -> io::Result<(File, File)> {
    let public = File::from(io::stdout().as_fd().try_clone_to_owned()?);
    let reason = File::from(io::stderr().as_fd().try_clone_to_owned()?);
    let sink = File::options().write(true).open("/dev/null")?;
    for fd in [io::stdout().as_raw_fd(), io::stderr().as_raw_fd()] {
        if unsafe { dup2(sink.as_raw_fd(), fd) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok((public, reason))
}

pub fn send(run: impl FnOnce() -> Result<Vec<u8>, &'static str>) -> ExitCode {
    let Ok((mut public, mut reason)) = streams() else { return ExitCode::FAILURE; };
    let result = run().and_then(|bytes| public.write_all(&bytes).map_err(|_| "public output write failed"));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            let _ = writeln!(reason, "{message}");
            ExitCode::FAILURE
        }
    }
}