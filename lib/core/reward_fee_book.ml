(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module S = Store_irmin
module T = Reward_time
open Lwt.Syntax

let scope = "reward_fee_span"
let key n = "reward_fee_slot:" ^ Z.to_string n
let check ok = if not ok then failwith "reward fee history differs"
let number raw =
  let value = Z.of_string raw in
  check (Z.sign value >= 0 && Z.to_string value = raw);
  value

let words values = Yojson.Safe.to_string (`List (List.map (fun word -> `String word) values))
let parse raw = match Yojson.Safe.from_string raw with
  | `List items ->
    let values = List.map (function `String word -> word | _ -> failwith "invalid reward fee row") items in
    check (words values = raw);
    values
  | _ -> failwith "invalid reward fee row"
  | exception Yojson.Json_error _ -> failwith "invalid reward fee row"

type span = { first : Z.t; last : Z.t; spent : Z.t; slot : Z.t; total : Z.t }
let balance = function None -> Z.zero | Some span -> Z.sub span.total span.spent

let read store n =
  let+ raw = S.get_meta store (key n) in
  match Option.map parse raw with
  | Some [slot; total] -> number slot, number total
  | _ -> failwith "reward fee row missing"

let load store clock pool =
  let* raw = S.get_meta store scope in
  match Option.map parse raw with
  | None | Some [] ->
    check (Z.equal pool Z.zero);
    Lwt.return_none
  | Some [identity; first; last; spent] ->
    let first = number first and last = number last and spent = number spent in
    check (identity = T.identity clock && Z.leq first last && Z.sign pool > 0);
    let+ slot, total = read store last in
    check (Z.equal total (Z.add spent pool));
    Some {first; last; spent; slot; total}
  | _ -> Lwt.fail_with "invalid reward fee span"

let save write clock book = write scope (words (match book with
  | None -> []
  | Some b -> [T.identity clock; Z.to_string b.first; Z.to_string b.last; Z.to_string b.spent]))

let fund write book (slot : T.slot) amount =
  check (Z.sign amount >= 0);
  if Z.equal amount Z.zero then Lwt.return book else
  let span = match book with
    | None -> {first = Z.zero; last = Z.zero; spent = Z.zero; slot = slot.index; total = amount}
    | Some b ->
      check (Z.leq b.slot slot.index);
      {b with last = (if Z.equal b.slot slot.index then b.last else Z.succ b.last);
        slot = slot.index; total = Z.add b.total amount} in
  let+ () = write (key span.last) (words [Z.to_string span.slot; Z.to_string span.total]) in
  Some span

let take store ~start ~stop book apply initial =
  let rec loop floor book state = match book with
    | None -> Lwt.return (None, state)
    | Some b ->
      let* slot, total = read store b.first in
      check (Z.leq floor slot && Z.leq slot b.slot && Z.lt b.spent total && Z.leq total b.total);
      check ((Z.equal b.first b.last) = (Z.equal total b.total)
        && (Z.equal b.first b.last) = (Z.equal slot b.slot));
      if Z.geq slot stop then Lwt.return (book, state) else
      let state = apply state slot (Z.sub total b.spent) in
      let* () = S.remove_path store ["meta"; key b.first] in
      let next = if Z.equal b.first b.last then None else Some {b with first = Z.succ b.first; spent = total} in
      loop (Z.succ slot) next state in
  loop start book initial