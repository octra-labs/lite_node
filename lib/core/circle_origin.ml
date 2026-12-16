(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Tree = Store_irmin.Store.Tree
module Names = Map.Make (String)
open Lwt.Syntax

type t = Store_irmin.Store.Hash.t Names.t

let visit hosts epoch tree =
  let* height = Tree.find tree ["meta"; "last_epoch"] in
  if height <> Some (string_of_int epoch) then failwith "circle origin epoch differs";
  let* directory = Tree.kind tree ["circles"] in
  if directory = Some `Contents then failwith "circle directory expected";
  let* entries = Tree.list tree ["circles"] in
  let check (row : Circle_host_names.row) =
    let path = ["circles"; row.address] in
    let* runtime = Tree.find tree (path @ ["runtime"]) in
    let* encoded = Tree.find tree (path @ ["program"; "code_b64"]) in
    match runtime, encoded with
    | Some name, Some encoded when Circles.runtime_of_string name = Ok Circles.Wasm ->
      begin match Base64.decode encoded with
      | Ok raw when Digestif.SHA256.(to_hex (digest_string raw)) = row.image -> Lwt.return_unit
      | _ -> failwith "Circle host image differs"
      end
    | _ -> failwith "Circle host image missing" in
  let* () = match hosts with
    | None -> Lwt.return_unit
    | Some names -> Lwt_list.iter_s check (Circle_host_names.rows names) in
  let read (address, entry) =
    if not (Crypto.is_octra_address address) then failwith "invalid circle address";
    let* kind = Tree.kind entry ["program"; "code_b64"] in
    match kind with
    | None -> Lwt.return_none
    | Some `Node -> failwith "circle image is not a leaf"
    | Some `Contents ->
      let* runtime = Tree.find entry ["runtime"] in
      match Option.bind runtime (fun name -> Result.to_option (Circles.runtime_of_string name)) with
      | Some Wasm -> Lwt.return_none
      | None -> failwith "circle image runtime differs"
      | Some Octb ->
        let+ leaf = Tree.get_tree entry ["program"; "code_b64"] in
        Some (address, Tree.hash leaf) in
  let+ rows = Lwt_list.filter_map_s read entries in
  tree, rows

let images ?hosts ~limit ~epoch ~root encoded =
  Result.map (fun rows -> Names.of_seq (List.to_seq rows))
    (Origin_tree.verify "circle" (visit hosts) ~limit ~epoch ~root encoded)

let addresses images = List.map fst (Names.bindings images)

let matches images ~address encoded =
  Option.fold ~none:false ~some:(fun hash -> hash = Tree.hash (Tree.of_contents encoded))
    (Names.find_opt address images)

type reader = {accept : address:string -> string -> bool; hosts : Circle_host_names.t option}
let reader images = {accept = matches images; hosts = None}
let at graph ~epoch =
  let ( let* ) = Result.bind in
  let* images = Rule_graph.circle_reader graph ~epoch in
  let* hosts = Rule_graph.circle_host_names graph ~epoch in
  Ok (Option.map (fun accept -> {accept; hosts}) images)
let accepts read ~address bytes = read.accept ~address bytes
let host reader ~address ~code = Option.bind reader (fun read ->
  Option.bind read.hosts (fun hosts -> Circle_host_names.at hosts ~address ~code))

let produce ?hosts store =
  let names epoch tree =
    let+ tree,rows = visit hosts epoch tree in tree,List.map fst rows in
  let read ~limit ~epoch ~root encoded = Result.map addresses (images ?hosts ~limit ~epoch ~root encoded) in
  Origin_tree.produce "circle" names read store