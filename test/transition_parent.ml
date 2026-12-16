(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Store = Octra_core.Store_irmin

let restore store file root =
  let path = Filename.concat (Filename.dirname Sys.executable_name) file in
  let ch = open_in_bin path in
  let rows = Fun.protect ~finally:(fun () -> close_in ch)
    (fun () -> Yojson.Safe.from_channel ch |> Yojson.Safe.Util.to_list) in
  let add (previous, tree) = function
    | `List [`List fields; `String value] ->
      let key = List.map Yojson.Safe.Util.to_string fields in
      if key <= previous then failwith "predecessor leaf order differs";
      Lwt.map (fun tree -> key, tree) (Store.bulk_add tree key value)
    | _ -> failwith "predecessor leaf differs" in
  let open Lwt.Syntax in
  let* head = Store.get_commit_hash store in
  if Option.is_some head then failwith "predecessor needs an empty store";
  let* tree = Store.begin_bulk store in
  let* _, tree = Lwt_list.fold_left_s add ([], tree) rows in
  let actual = Irmin.Type.to_string Store.Store.Hash.t (Store.Store.Tree.hash tree) in
  if actual <> root then failwith "predecessor tree differs";
  Store.commit_bulk store tree "restore predecessor"