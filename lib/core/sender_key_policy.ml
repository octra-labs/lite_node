(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type decision =
  | Keep
  | Register of string

let env_name =
  Private_result_policy.env_name

let activation_epoch_of getenv =
  Result.map
    (fun epoch -> Some epoch)
    (Private_result_policy.activation_epoch_of getenv)

let activation_epoch_exn getenv =
  match activation_epoch_of getenv with
  | Ok value -> value
  | Error error -> failwith error

let resolve ?activation_epoch read =
  match activation_epoch, read with
  | Some _, Some _ -> invalid_arg "sender key policy supplied twice"
  | None, Some read -> read
  | Some at, None -> Private_result_policy.for_epoch ~activation_epoch:at
  | None, None ->
    match Private_result_policy.activation_epoch_of Sys.getenv_opt with
    | Error reason -> failwith reason
    | Ok activation_epoch -> Private_result_policy.for_epoch ~activation_epoch

let for_result ~mode ~stored ~carried =
  match mode, stored, carried with
  | Private_result_policy.Recoverable, None, Some key -> Register key
  | _ -> Keep

let decide ~activation_epoch ~epoch ~stored ~carried =
  match activation_epoch with
  | Some at -> for_result ~mode:(Private_result_policy.for_epoch ~activation_epoch:at epoch) ~stored ~carried
  | None -> Keep