(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module E = Octra_consensus.Epoch_time
module V = Validator_registry

type t = { address : string; id : string; epoch : int64; stamp : int64 }

let key address = "reward_cut:" ^ address
let penalty address = "validator_penalty:" ^ address
let ( let* ) = Result.bind

let make (proof : Validator_evidence.verified) ~epoch ~epoch_ts =
  let* stamp = E.of_seconds epoch_ts in
  if epoch <= 0L || epoch < proof.evidence_epoch then Error "reward penalty precedes evidence"
  else Ok {address = proof.offender; id = proof.id; epoch; stamp}

let encode cut = Yojson.Safe.to_string (`List [`String cut.address; `String cut.id;
  `String (Int64.to_string cut.epoch); `String (Int64.to_string cut.stamp)])

let decode ~address ~id raw =
  let invalid = Error "invalid reward penalty cut" in
  if String.length raw > 512 then invalid else
  try match Yojson.Safe.from_string raw with
    | `List [`String owner; `String saved; `String epoch; `String stamp] ->
      let cut = {address; id; epoch = Int64.of_string epoch; stamp = Int64.of_string stamp} in
      let bytes = Base64.decode_exn saved in
      if owner = address && saved = id && String.length bytes = 32 && Base64.encode_exn bytes = id
        && cut.epoch > 0L && cut.stamp >= 0L && encode cut = raw then Ok cut else invalid
    | _ -> invalid
  with Yojson.Json_error _ | Failure _ | Invalid_argument _ -> invalid

let history ~read ~address ~records =
  let open Lwt.Syntax in
  let* marker = read (penalty address) in
  let* raw = read (key address) in
  Lwt.return (match marker, raw, records with
    | None, None, [] -> Ok None
    | None, _, _ -> Error "reward penalty marker is missing"
    | Some _, None, _ -> Error "reward penalty cut is missing"
    | Some id, Some raw, _ -> Result.bind (decode ~address ~id raw) (fun cut ->
      if List.exists (fun (row : V.slash_record) -> row.applied_epoch < cut.epoch
        || (row.id = cut.id) <> (row.applied_epoch = cut.epoch)) records then
        Error "reward penalty history differs"
      else Ok (Some cut)))

let prepare ~read ~records cut =
  let open Lwt.Syntax in
  let* saved = history ~read ~address:cut.address ~records in
  match saved with
  | Error reason -> Lwt.return_error reason
  | Ok (Some first) ->
    if first.epoch < cut.epoch && first.stamp <= cut.stamp then Lwt.return_ok None
    else Lwt.return_error "reward penalty order differs"
  | Ok None -> Lwt.return_ok (Some cut)