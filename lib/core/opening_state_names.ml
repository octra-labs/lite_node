(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Lwt.Syntax
module T = Store_irmin.Store.Tree
module N = Opening_labels

let root tree = Irmin.Type.to_string Store_irmin.Store.Hash.t (T.hash tree)
let need message ok = if not ok then invalid_arg message
let get = function Ok value -> value | Error why -> invalid_arg why

let entries tree key visit =
  let* kind = T.kind tree [key] in
  match kind with
  | None -> Lwt.return tree
  | Some `Contents -> invalid_arg "opening directory differs"
  | Some `Node ->
    let* seq = T.seq tree [key] in
    let rec loop state seq = match seq () with
      | Seq.Nil -> Lwt.return state
      | Seq.Cons ((name, _), rest) ->
        let* next = visit state [key; name] name in loop next rest in
    loop tree seq

let fields raw =
  let values = match Json_tree.read_plain raw with `Assoc items -> items | _ -> invalid_arg "opening object required" in
  let keys = List.map fst values in
  need "repeated opening field" (List.length keys = List.length (List.sort_uniq String.compare keys));
  values

let program labels state path address =
  let path = path @ ["meta"] in
  let* raw = T.get state path in
  let values = fields raw in
  need "opening Program address differs" (List.assoc_opt "address" values = Some (`String address));
  need "opening Program field already exists" (not (List.mem_assoc "check" values));
  need "unreviewed opening Program field" (List.for_all (fun (key, _) ->
    List.mem key ["address"; "code_hash"; "version"; "owner"; "ctype"; "balance"] || N.digest key = labels.N.program) values);
  match N.find labels.N.program values with
  | None -> Lwt.return state
  | Some (key, `String ("binary" | "source")) ->
    need "reserved Program field" (not (List.mem key ["address"; "code_hash"; "version"; "owner"; "ctype"; "balance"]));
    T.add state path (Yojson.Safe.to_string (`Assoc (List.map (fun (name, v) ->
      (if name = key then "check" else name), v) values)))
  | Some _ -> invalid_arg "opening Program check differs"

let output labels state path _ =
  let* raw = T.get state path in
  let values = fields raw in
  match List.assoc_opt "amount_hash" values with
  | None | Some (`String "") -> Lwt.return state
  | Some (`String value) ->
    need "opening output marker already exists" (value <> "keyed_output");
    if N.digest value <> labels.N.output then Lwt.return state else
    T.add state path (Yojson.Safe.to_string (`Assoc (List.map (function
      | "amount_hash", _ -> "amount_hash", `String "keyed_output" | pair -> pair) values)))
  | Some _ -> invalid_arg "opening output marker differs"

let delivery labels state path =
  let* children = T.list state path in
  need "opening delivery destination already exists" (not (List.mem_assoc "outbound" children));
  match N.find labels.N.delivery children with
  | None -> Lwt.return state
  | Some (key, branch) ->
    let* kind = T.kind branch [] in
    need "opening delivery directory differs" (kind = Some `Node);
    let* rows = T.list branch [] in
    need "opening delivery rows differ" (rows <> [] && List.for_all (fun (k, _) ->
      k = "outbox" || k = "by_delivery_key") rows);
    let* state = T.add_tree state (path @ ["outbound"]) branch in
    T.remove state (path @ [key])

let policy labels state path =
  let stable = path @ ["stable"] in
  let by_hash = stable @ ["by_hash"] and pin = path @ ["stable_root"] in
  let key = Circle_hfhe_policy.verify_keyed_mode_key in
  let target = by_hash @ [Circles.stable_key_hash key] in
  let source = by_hash @ [labels.N.policy] in
  let check_dir path = let+ kind = T.kind state path in
    need "opening stable directory differs" (kind <> Some `Contents) in
  let* () = check_dir stable in
  let* () = check_dir by_hash in
  let* taken = T.kind state target in
  need "opening policy destination already exists" (taken = None);
  let* kind = T.kind state source in
  match kind with
  | None -> Lwt.return state
  | Some `Node -> invalid_arg "opening policy value differs"
  | Some `Contents ->
    let* bytes = T.get state source in
    let old = get (Circles.stable_entry_of_yojson (Json_tree.read_plain bytes)) in
    need "opening policy identity differs" (old.key_hash = labels.policy &&
      Circles.stable_key_hash old.raw_key = old.key_hash && String.starts_with ~prefix:"hfhe_policy:" old.raw_key &&
      Yojson.Safe.to_string (Circles.yojson_of_stable_entry old) = bytes);
    (match old.value with Circles.Inline mode -> ignore (get (Circle_hfhe_policy.access_mode_of_string mode))
     | _ -> invalid_arg "opening policy mode differs");
    let* original = T.get_tree state stable in
    let* stamp = T.get state pin in
    need "opening stable root differs" (root original = stamp);
    let row = Circles.make_stable_entry key old.value in
    let* state = T.add state target (Yojson.Safe.to_string (Circles.yojson_of_stable_entry row)) in
    let* state = T.remove state source in
    let* next = T.get_tree state stable in T.add state pin (root next)

let project labels tree =
  let* tree = entries tree "contracts" (fun state path address ->
    let* entry = T.get_tree state path in
    let* present = Program_origin.requires_record (address, entry) in
    if present then program labels state path address else Lwt.return state) in
  let* tree = entries tree "stealth" (output labels) in
  entries tree "circles" (fun state path address ->
    need "opening Circle address differs" (Crypto.is_octra_address address);
    let* state = delivery labels state path in policy labels state path)

let prepare rules tree =
  match Option.bind rules Rule_graph.source_names with
  | None -> Lwt.return tree
  | Some labels ->
    let+ next = project labels tree in
    need "opening name projection differs" (root next = labels.root);
    next