(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module G = K.Rule_graph
module F = K.Fee_policy
module R = Octra_node_runtime.Opening_release

let ok = function Ok value -> value | Error why -> failwith why

let pin path =
  let raw = In_channel.with_open_bin path In_channel.input_all in
  let sha256 = Digestif.SHA256.(to_hex (digest_string raw)) in
  let head = Yojson.Safe.(Util.to_string (Util.member "head" (from_string raw))) in
  let rules = ok (R.stopped ~sha256 ~head raw) in
  let book = Option.get (ok (K.Fee_opening.read rules)) in
  let field select = String.concat "," (List.map (fun (tariff : F.tariff) -> select tariff) book.tariffs) in
  let ops (tariff : F.tariff) = String.concat ":" (List.map (fun (op, _) -> K.Transaction.op_type_to_string op) tariff.floors) in
  Printf.printf "event = table_pin sha256 = %s table = %s record = %s activation = %d lanes = %s tariffs = %s ops = %s work = %b\n"
    sha256 (Option.get (G.table_hash rules)) (Option.get (G.balance_record rules)) book.plan.activation_epoch
    (field (fun tariff -> K.Resource_lanes.to_string tariff.priced.lane)) (field (fun tariff -> tariff.priced.id))
    (field ops) (Option.is_some book.work)

let () = match Sys.argv with
  | [|_; path|] -> pin path
  | _ -> failwith "table pin arguments differ"