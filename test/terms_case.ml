(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module T = K.Set_terms
module V = K.Validator_policy
module F = K.Set_fold

let need = Opening_chain.require

let base = ["cadence", "4"; "challenge", "16"; "delay", "8"; "exit_wait", "8192"; "exit_window", "4096";
  "max_members", "200"; "max_validators", "64"; "min_bond", "1000000"; "pulse_gap", "8"; "rejoin_span", "64";
  "share_denominator", "2"; "share_numerator", "1"; "window", "32"]

let others = ["cadence", "5"; "challenge", "17"; "delay", "9"; "exit_wait", "8193"; "exit_window", "4097";
  "max_members", "199"; "max_validators", "65"; "min_bond", "1000001"; "pulse_gap", "9"; "rejoin_span", "65";
  "share_denominator", "3"; "share_numerator", "2"; "window", "33"]

let outside = [["window", "7"]; ["window", "129"]; ["challenge", "0"]; ["challenge", "32"]; ["rejoin_span", "129"];
  ["pulse_gap", "0"]; ["pulse_gap", "65"]; ["cadence", "0"]; ["delay", "0"]; ["max_members", "3"]; ["max_members", "201"];
  ["max_members", "63"]; ["min_bond", "0"]; ["max_validators", "3"]; ["exit_window", "0"]; ["exit_wait", "4095"];
  ["share_numerator", "0"]; ["share_numerator", "3"]; ["share_denominator", "0"]; ["cadence", "04"]; ["cadence", "+4"];
  ["cadence", "-4"]; ["cadence", " 4"]; ["window", "9223372036854775808"]; ["min_bond", String.make 1100 '1'];
  ["exit_wait", "2147483648"]; ["min_bond", "1000000000000001"]]

let edge = [["exit_wait", "2147483647"]; ["min_bond", "1000000000000000"]]

let encode pairs = Yojson.Safe.to_string (`List (List.map (fun (name, value) -> `List [`String name; `String value]) pairs))

let raw ?(set = []) () = encode (List.map (fun (name, value) ->
  name, Option.value (List.assoc_opt name set) ~default:value) base)

let check () =
  let read = T.parse (raw ()) in
  need "standard terms differ from the written values" (match read with
    | Ok t -> Z.equal t.min_bond (Z.of_int 1_000_000) && t.max_validators = 64 && t.exit_wait = 8192L
      && t.exit_window = 4096L && t.fold = F.{window = 32L; challenge = 16L; rejoin_span = 64L; pulse_gap = 8L;
        cadence = 4L; delay = 8L; max_members = 200; minimum = K.Validator_participation.Share {numerator = 1; denominator = 2}}
      && t = V.terms
    | Error _ -> false);
  need "terms encoding not kept" (Result.map T.encode read = Ok (raw ()));
  List.iter (fun change ->
    need ("terms outside the limits opened: " ^ encode change) (Result.is_error (T.parse (raw ~set:change ()))))
    outside;
  List.iter (fun change ->
    need ("terms at the limits refused: " ^ encode change) (Result.is_ok (T.parse (raw ~set:change ())))) edge;
  let names = List.map fst base in
  let pairs = List.map (fun (name, value) -> `List [`String name; `String value]) base in
  let text rows = Yojson.Safe.to_string (`List rows) in
  List.iter (fun (label, bytes) -> need ("malformed terms opened: " ^ label) (Result.is_error (T.parse bytes)))
    ["order", text (List.rev pairs); "missing", text (List.tl pairs);
     "extra", text (pairs @ [`List [`String "zone"; `String "1"]]); "spaced", Yojson.Safe.pretty_to_string (`List pairs);
     "number", text (List.map (function `List [name; `String value] -> `List [name; `Int (int_of_string value)] | row -> row) pairs);
     "object", Yojson.Safe.to_string (`Assoc (List.map (fun (name, value) -> name, `String value) base))];
  List.iter (fun (name, value) ->
    need ("changed term not read: " ^ name) (Result.map T.encode (T.parse (raw ~set:[name, value] ()))
      = Ok (raw ~set:[name, value] ()))) others;
  let changed name = Result.is_error (T.change ~prior:V.terms ~next:(T.parse (raw ~set:[name, List.assoc name others] ()) |> Result.get_ok)) in
  need "successor term rule differs" (List.filter changed names
    = ["cadence"; "challenge"; "delay"; "max_members"; "max_validators"; "pulse_gap"; "rejoin_span"; "share_denominator";
       "share_numerator"; "window"]);
  Printf.printf "event = set_terms names = %d outside = %d malformed = 6 mutable = 3\n%!" (List.length names) (List.length outside)