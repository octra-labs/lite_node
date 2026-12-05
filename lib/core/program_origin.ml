(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module S = Store_irmin
module Tree = S.Store.Tree
open Lwt.Syntax

let visit select epoch tree =
  let* height = Tree.find tree ["meta"; "last_epoch"] in
  if height <> Some (string_of_int epoch) then failwith "program origin epoch differs";
  let* kind = Tree.kind tree ["contracts"] in
  if kind = Some `Contents then failwith "program directory expected";
  let* entries = Tree.list tree ["contracts"] in
  let read (address, entry) =
    if not (Crypto.is_octra_address address) then failwith "invalid program address";
    let* meta = Tree.find entry ["meta"] in
    let* code = Tree.kind entry ["bytecode"] in
    match meta, code with
    | Some raw, Some `Contents ->
      (match Json_tree.read_plain raw with
       | `Assoc fields when List.filter_map (fun (k, v) -> if k = "address" then Some v else None) fields
           = [`String address] -> select address fields entry
       | _ -> failwith "program origin metadata differs")
    | _ -> failwith "program origin record missing" in
  let+ rows = Lwt_list.map_s read entries in
  tree, rows

let verify_with select = Origin_tree.verify "program" (visit select)

let name address _ _ = Lwt.return address

let verify ~limit ~epoch ~root encoded =
  Result.map (List.sort String.compare) (verify_with name ~limit ~epoch ~root encoded)

module Names = Map.Make (String)
type images = (string option * S.Store.Hash.t) Names.t

let addresses images = List.map fst (Names.bindings images)

let images ~limit ~epoch ~root encoded =
  let read address fields entry =
    let mode = match List.filter_map (fun (k, v) -> if k = "admission" then Some v else None) fields with
      | [] -> Some "binary" | [`String mode] -> Some mode | _ -> None in
    let+ leaf = Tree.find_tree entry ["bytecode"] in
    match leaf with Some leaf -> address, (mode, Tree.hash leaf)
    | None -> failwith "program image leaf missing" in
  Result.map (fun rows -> Names.of_seq (List.to_seq rows)) (verify_with read ~limit ~epoch ~root encoded)

let find images address =
  Option.map (fun (prior, hash) ~mode encoded ->
    prior = Some mode && hash = Tree.hash (Tree.of_contents encoded)) (Names.find_opt address images)

let matches images ~address ~mode encoded =
  Option.fold ~none:false ~some:(fun test -> test ~mode encoded) (find images address)

let produce = Origin_tree.produce "program" (visit name) verify