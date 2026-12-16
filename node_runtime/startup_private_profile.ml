(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

let sample values =
  let rec take n = function
    | _ when n = 0 -> []
    | [] -> []
    | value :: rest -> value :: take (n - 1) rest
  in
  take 3 values |> String.concat ","

let required ~chain_id ~crypto = crypto || String.equal chain_id "octra-mainnet"

let opening_size size = size > 0 && size <= Octra_core.Pvac_registry.max_pubkey_bytes

let inspect ~full store =
  let read = if full then Octra_core.Store_irmin.inspect_pvac_blobs
    else Octra_core.Store_irmin.inspect_pvac_start ~sized:opening_size in
  try Ok (Lwt_main.run (read store))
  with Invalid_argument reason | Failure reason -> Error reason

let run ~enabled ~full ~store ~exit_fatal =
  if enabled then
    match inspect ~full store with
    | Error reason ->
      Log.fatal "init" "event = private_profile_refused reason = %s" reason;
      exit_fatal ()
    | Ok report ->
      match report.missing, report.corrupt with
      | [], [] ->
        Log.info
          "init"
          "event = private_profile_ready keyed = %d"
          report.keyed
      | missing, corrupt ->
        Log.fatal
          "init"
          "event = private_profile_refused missing = %d corrupt = %d sample = %s"
          (List.length missing)
          (List.length corrupt)
          (sample (missing @ corrupt));
        exit_fatal ()