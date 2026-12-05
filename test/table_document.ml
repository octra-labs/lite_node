(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module G = Octra_core.Rule_graph
module J = Yojson.Safe

let () =
  let packet = Price_bridge.read Sys.argv.(1) in
  let pins = J.Util.to_assoc (J.from_file Sys.argv.(2)) in
  let change = J.Util.to_assoc (List.assoc "paid_marks" pins) in
  let head = J.Util.to_string (J.Util.member "head" (J.from_string packet)) in
  let graph = Octra_node_runtime.Opening_release.stopped ~head ~sha256:(Opening_chain.digest packet) packet
    |> Opening_payment.ok in
  let old, funds = Option.get (G.opening_ledger graph) in
  let _, domain = Option.get (G.signing_plan graph) and _, fees = Option.get (G.opening_prices graph) in
  let table = Price_import.linked (Price_opening.wire ~bonded:true ~domain ~retain:true ~marks:true fees)
    funds.ledger funds.money funds.amounts old in
  if List.assoc "next" change <> `String (Octra_net.Hash_domain.hash_hex "octra:continuation_rules" table)
  then failwith "successor table differs from expected hash";
  let change = `Assoc (("table", `String (Base64.encode_exn table)) :: change) in
  let original = List.remove_assoc "paid_marks" pins in
  Price_bridge.write Sys.argv.(3) (J.to_string (`Assoc (("table_change", change) :: original)));
  Price_bridge.write Sys.argv.(4) (J.to_string (`Assoc original));
  match Array.to_list Sys.argv with
  | [_; _; _; _; _; short; pins] ->
    let height = old.epoch_id + Int64.to_int Octra_core.Set_fold.participating.challenge / 2 in
    let near fields = `Assoc (List.map (function "epoch", _ -> "epoch", `Int height | row -> row) fields) in
    let write path key row = Price_bridge.write path (J.to_string (`Assoc ((key, row) :: original))) in
    write short "table_change" (near (J.Util.to_assoc change));
    write pins "paid_marks" (near (List.remove_assoc "table" (J.Util.to_assoc change)))
  | [_; _; _; _; _] -> ()
  | _ -> failwith "unexpected table document outputs"