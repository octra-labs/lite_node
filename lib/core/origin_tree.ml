(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module S = Store_irmin
module Tree = S.Store.Tree
open Lwt.Syntax

let verify kind visit ~limit ~epoch ~root encoded =
  let ( let* ) = Result.bind in
  let reason message = kind ^ " origin " ^ message in
  if String.length encoded > limit then Error (reason "exceeds opening capacity") else try
    let* raw = Base64.decode encoded |> Result.map_error (fun _ -> "invalid " ^ reason "text") in
    let* () = if Base64.encode_exn raw = encoded then Ok () else Error (reason "encoding differs") in
    let* proof = S.proof_of_bin raw |> Result.map_error (fun _ -> "invalid " ^ reason "proof") in
    let* () = if S.proof_bin proof = raw then Ok () else Error (reason "proof encoding differs") in
    let same p = S.proof_root p = Some root in
    if not (same (Tree.Proof.before proof) && same (Tree.Proof.after proof)) then Error (reason "root differs")
    else match Lwt.state (Tree.verify_proof proof (visit epoch)) with
      | Lwt.Return (Ok (_, rows)) -> Ok rows
      | _ -> Error (reason "proof differs")
  with Failure _ | Invalid_argument _ | Yojson.Json_error _ -> Error ("invalid " ^ kind ^ " origin")

let produce kind visit read store ~limit ~epoch ~commit ~root =
  let* view = S.capture_read_snapshot store in
  match view with
  | Error reason -> Lwt.return_error reason
  | Ok view when view.commit_hash <> commit || view.state_root <> root || view.epoch_id <> Int64.of_int epoch ->
    Lwt.return_error (kind ^ " origin snapshot differs")
  | Ok view ->
    let* key = S.tree_key store view.tree in
    match key with
    | None -> Lwt.return_error (kind ^ " origin tree missing")
    | Some key ->
      let* proof, addresses = Tree.produce_proof store.repo key (visit epoch) in
      let addresses = List.sort String.compare addresses in
      let encoded = Base64.encode_exn (S.proof_bin proof) in
      let+ tip = S.get_commit_hash store in
      if tip <> Some commit then Error "source commit differs"
      else Result.bind (read ~limit ~epoch ~root encoded) (fun proven ->
        if proven = addresses then Ok (encoded, addresses) else Error (kind ^ " origin addresses differ"))