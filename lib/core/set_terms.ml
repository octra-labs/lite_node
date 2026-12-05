(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module P = Validator_participation

type t = { min_bond : Z.t; max_validators : int; exit_wait : int64; exit_window : int64; fold : Set_fold.cfg }

let names = ["cadence"; "challenge"; "delay"; "exit_wait"; "exit_window"; "max_members"; "max_validators"; "min_bond";
  "pulse_gap"; "rejoin_span"; "share_denominator"; "share_numerator"; "window"]

let fixed = ["cadence"; "challenge"; "delay"; "max_members"; "max_validators"; "pulse_gap"; "rejoin_span";
  "share_denominator"; "share_numerator"; "window"]

let pairs t =
  let numerator, denominator = match t.fold.minimum with
    | P.Share {numerator; denominator} -> numerator, denominator
    | P.Any -> 0, 0 in
  let z64 = Z.of_int64 and zi = Z.of_int in
  ["cadence", z64 t.fold.cadence; "challenge", z64 t.fold.challenge; "delay", z64 t.fold.delay;
   "exit_wait", z64 t.exit_wait; "exit_window", z64 t.exit_window; "max_members", zi t.fold.max_members;
   "max_validators", zi t.max_validators; "min_bond", t.min_bond; "pulse_gap", z64 t.fold.pulse_gap;
   "rejoin_span", z64 t.fold.rejoin_span; "share_denominator", zi denominator; "share_numerator", zi numerator;
   "window", z64 t.fold.window]

let encode t = Yojson.Safe.to_string (`List (List.map (fun (name, value) ->
  `List [`String name; `String (Z.to_string value)]) (pairs t)))

let check t =
  let ( let* ) = Result.bind in
  let* () = Set_fold.validate_cfg t.fold in
  let* () = match t.fold.minimum with P.Share _ -> Ok () | P.Any -> Error "set terms share differs" in
  if Z.sign t.min_bond <= 0 then Error "set terms minimum bond is not positive"
  else if Z.gt t.min_bond Denomination.max_supply then Error "set terms minimum bond exceeds supply"
  else if t.max_validators < 4 || t.max_validators > t.fold.max_members then Error "set terms validator limit differs"
  else if t.exit_window < 1L || t.exit_wait < t.exit_window then Error "set terms exit window differs"
  else if t.exit_wait > Int64.of_int32 Int32.max_int then Error "set terms exit wait exceeds limit"
  else Ok ()

let parse raw =
  let ( let* ) = Result.bind in
  let* () = if String.length raw <= Rule_graph.terms_limit then Ok () else Error "set terms exceed limit" in
  let* rows = match Yojson.Safe.from_string raw with
    | `List rows -> Ok rows
    | _ -> Error "set terms differ"
    | exception Yojson.Json_error _ -> Error "set terms differ" in
  let read = function
    | `List [`String name; `String value] ->
      (match Z.of_string value with
       | number when Z.sign number >= 0 && Z.to_string number = value -> Ok (name, number)
       | _ -> Error "set terms number differs"
       | exception Invalid_argument _ -> Error "set terms number differs")
    | _ -> Error "set terms differ" in
  let* values = List.fold_right (fun row rest -> Result.bind rest (fun rest ->
    Result.map (fun pair -> pair :: rest) (read row))) rows (Ok []) in
  let* () = if List.map fst values = names then Ok () else Error "set terms names differ" in
  let value name = List.assoc name values in
  let* () = if List.for_all (fun name -> name = "min_bond" || Z.fits_int (value name)) names then Ok ()
    else Error "set terms number differs" in
  let long name = Z.to_int64 (value name) and int name = Z.to_int (value name) in
  let fold = Set_fold.{window = long "window"; challenge = long "challenge"; rejoin_span = long "rejoin_span";
    pulse_gap = long "pulse_gap"; cadence = long "cadence"; delay = long "delay"; max_members = int "max_members";
    minimum = P.Share {numerator = int "share_numerator"; denominator = int "share_denominator"}} in
  let t = {min_bond = value "min_bond"; max_validators = int "max_validators"; exit_wait = long "exit_wait";
    exit_window = long "exit_window"; fold} in
  let* () = check t in
  if encode t = raw then Ok t else Error "set terms encoding differs"

let read graph = match Rule_graph.set_terms graph with
  | None -> Ok None
  | Some raw -> Result.map Option.some (parse raw)

let at graph ~epoch = match Rule_graph.set_terms_at graph ~epoch with
  | None -> Ok None
  | Some raw -> Result.map Option.some (parse raw)

let fold rules ~epoch = match Option.map (at ~epoch) rules with
  | None | Some (Ok None) -> Set_fold.participating
  | Some (Ok (Some terms)) -> terms.fold
  | Some (Error why) -> invalid_arg why

let duty rules ~epoch = match Option.map (fun graph -> Rule_graph.standard graph ~epoch) rules with
  | Some (Ok Rule_graph.Prior) -> Set_fold.standard
  | Some (Ok Rule_graph.Active | Error _) | None -> fold rules ~epoch

let duty_at = function
  | None -> Set_fold.participating
  | Some (graph, epoch) -> duty (Some graph) ~epoch:(Int64.to_int epoch)

let change ~prior ~next =
  let before = pairs prior and after = pairs next in
  if List.for_all (fun name -> List.assoc name before = List.assoc name after) fixed then Ok ()
  else Error "next table differs from the permitted changes"