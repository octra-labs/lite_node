(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

let read value =
  match Octra_core.Transaction.of_yojson value with
  | Ok tx -> Octra_core.Transaction.hash tx
  | Error message -> failwith message

let fee_order wire =
  let module S = Octra_core.Tx_signature in
  let module T = Octra_core.Transaction in
  let scope = S.Scoped ("octra-mainnet", "rehearsal.fee") in
  let get = function Ok v -> v | Error why -> failwith why in
  let tx = get (S.read_order scope wire) in
  let id = T.request_id (T.Budgeted tx) in
  if id <> "70e673fee6fc01130cbe5f44f251116d6b6502e627bd2a551e48ff4afddeb121" then failwith "signed Program ID differs from independent digest";
  let differs ou = T.request_id (T.Budgeted {tx with ou}) <> id in
  if not (differs {tx.ou with max_fee = Z.succ tx.ou.max_fee}
    && differs {tx.ou with vm_budget = Z.succ tx.ou.vm_budget})
  then failwith "fee identity omitted signed terms";
  if tx.ou.max_fee <> Z.of_int 8200 || tx.ou.vm_budget <> Z.of_int 2000000 then failwith "fee order terms differ";
  let fields = Yojson.Safe.Util.to_assoc wire in
  let change k v = `Assoc ((k, v) :: List.remove_assoc k fields) in
  let seconds = get (T.read_limits (change "timestamp" (`Int 1700000000))) in
  if seconds.timestamp <> 1700000000. || Result.is_ok (T.read_limits (change "timestamp" (`Int 9007199254740993)))
  then failwith "fee order seconds changed precision";
  let checks = [change "signature" (`String "orOXE4hrp4CtdJL8zuD9LQAuQlAYvtm/2aEgYzkP2sO4vHyBisx5sIHIvVlQZJECAlT/J5Vo8FRh22Vu+Z+8DQ==");
    change "max_fee" (`String "8201"); change "vm_budget" (`String "1999999");
    change "amount" (`String "6"); change "message" (`String "other"); change "nonce" (`Int 4);
    change "op_type" (`String "standard"); change "timestamp" (`Float 1700000001.125);
    change "to_" (`String "other"); change "from" (`String "other"); change "public_key" `Null;
    change "max_fee" (`String "08200"); change "vm_budget" (`Int 2000000); change "max_fee" (`String "-1");
    `Assoc (("timestamp", `Float infinity) :: ("timestamp", `Int 7) :: List.remove_assoc "timestamp" fields);
    change "vm_budget" (`String (String.make (T.network_number_chars + 1) '1'));
    `Assoc (List.remove_assoc "max_fee" fields); `Assoc (("max_fee", `String "8200") :: fields);
    change "ou" (`String "2000000")] in
  List.iter (fun other -> if Result.is_ok (S.read_order scope other) then failwith "edited fee order accepted") checks;
  List.iter (fun mode -> if Result.is_ok (S.read_order mode wire) then failwith "fee order domain differs")
    [S.Network ""; S.Network "octra-mainnet"; S.Scoped ("other", "rehearsal.fee"); S.Scoped ("octra-mainnet", "other")];
  let exact = ("ou", `String "8200") :: List.remove_assoc "vm_budget" (List.remove_assoc "max_fee" fields) in
  let legacy = get (T.of_network_yojson (`Assoc exact)) in
  if Result.is_ok (S.check scope legacy) then failwith "fee order accepted as exact payment";
  List.iter (fun name ->
    if Result.is_ok (T.of_network_yojson (`Assoc ((name, `String "1") :: exact))) then
      failwith "exact payment ignored a fee term") ["max_fee"; "vm_budget"];
  if Result.is_ok (T.of_network_yojson wire) then failwith "unassigned fee order accepted"

let wallet_order () =
  let address = "oct3if6S3YHWG2pn2T7UJoNSwPTCYuFd2PC8NM66a3GW5mx" in
  fee_order (`Assoc ["from", `String address; "to_", `String address; "amount", `String "7";
    "nonce", `Int 3; "timestamp", `Float 1700000000.125; "op_type", `String "program_exec";
    "max_fee", `String "8200"; "vm_budget", `String "2000000"; "message", `String "meter";
    "public_key", `String "dYS4PfbpaBKO9wG/Zv4pjIro7O6lBL96/Q1iNH4lXLQ=";
    "signature", `String "eqRlYIL8TWuj2OLTSU9TOk2YeiKGMz+wlyn6uvaAPfjqnZ8lYiJIGEvAUmrCop9w0QUjSOh57vBlKAy/zsjgCg=="])

let () =
  match Array.to_list Sys.argv with
  | [_; "--fee-order"] -> fee_order (Yojson.Safe.from_channel stdin); print_endline "status = pass case = fee_order"
  | [_; ("--read-order" | "--order-id" as mode); chain; domain] ->
    let module S = Octra_core.Tx_signature in
    let module T = Octra_core.Transaction in
    (match S.read_order (S.for_domain ~chain_id:chain ~domain) (Yojson.Safe.from_channel stdin) with
    | Error why -> failwith why
    | Ok tx when mode = "--order-id" -> print_endline (T.request_id (T.Budgeted tx))
    | Ok tx -> Printf.printf "op = %s max_raw = %s vm_budget = %s\n" (T.op_type_to_string tx.op_type)
      (Z.to_string tx.ou.max_fee) (Z.to_string tx.ou.vm_budget))
  | [_; "--signed"; chain_id; domain] ->
    let module S = Octra_core.Tx_signature in
    let module T = Octra_core.Transaction in
    let value = Yojson.Safe.from_channel stdin in
    (match T.of_network_yojson value with
     | Ok tx when Yojson.Safe.equal value (T.to_yojson tx) ->
       (match S.check (S.for_domain ~chain_id ~domain) tx with
        | Ok () -> print_endline (T.hash tx) | Error why -> failwith why)
     | _ -> failwith "signed transaction fields differ")
  | [_; ("--hash" | "--signing" as mode)] ->
    let value = Yojson.Safe.from_channel stdin in
    if mode = "--signing" then begin
      match Octra_core.Transaction.of_yojson value with
      | Ok tx -> print_endline (Octra_core.Transaction.serialize_for_signing tx)
      | Error error -> failwith error
    end else read value |> print_endline
  | [_; file] ->
    wallet_order ();
    let open Yojson.Safe.Util in
    let values = Yojson.Safe.from_file file |> to_list in
    List.iter (fun value ->
      let actual = value |> member "tx" |> read in
      let expected = value |> member "hash" |> to_string in
      if actual <> expected then
        failwith (value |> member "name" |> to_string);
      match Octra_core.Transaction.of_yojson (member "tx" value) with
      | Ok tx ->
        let expected = value |> member "signing" |> to_string in
        if Octra_core.Transaction.serialize_for_signing tx <> expected then
          failwith ("signing: " ^ (value |> member "name" |> to_string))
      | Error error -> failwith error) values;
    Printf.printf "status = pass test = tx_hash count = %d\n" (List.length values)
  | _ -> failwith "expected vector path or --hash"