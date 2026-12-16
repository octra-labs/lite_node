(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module G = K.Rule_graph
module F = K.Fee_policy
module P = Opening_pair
module W = Octra_net.Oce1
module J = Yojson.Safe
module R = Octra_node_runtime.Opening_release

let require = Opening_chain.require
let ok = Opening_chain.get

let wire ?domain ?terms ?(work = false) ?(public_debit = false) ?(bonded = false) ?(retain = false) ?(marks = false) prices point =
  let rows = if bonded then ["set_fold"; "set_live"; "set_open"; "set_fold_cap"; "validator_ready";
    "ready_ref"; "ready_exec"; "duty_marks"; "set_plan"; "exit"] else [] in
  let rows = if retain then "vm_bytes" :: rows else rows in
  let extra = "private_payload" :: (if Option.is_some domain then "tx_network" :: rows else rows) in
  P.table ~work ~public_debit ~private_work:8123L ~extra point ^
    W.encode (fun buf -> W.put_string buf "verification_prices"; W.put_string buf prices;
      if bonded then W.put_string buf "bonded_entry";
      Option.iter (fun row -> W.put_string buf "set_terms"; W.put_string buf (K.Set_terms.encode row)) terms;
      if marks then W.put_string buf "paid_marks";
      Option.iter (fun value -> W.put_string buf "tx_domain"; W.put_string buf value) domain)

let terms ?(capacity = "4") ?(ceiling = "50") ?(circle_floor = "33") target =
  let lane name ops = `List [`String name; `List (List.map (fun v -> `String v) [target; capacity; "8"; "7"; ceiling]);
    `List (List.map (fun (op, floor) -> `List [`String op; `String floor]) ops)] in
  let circle = lane "circle_compute" ["circle_call", circle_floor] in
  let pvac claim = lane "pvac" ["claim", claim; "decrypt", "1100"; "encrypt", "1300"; "private", "2300"; "stealth", "2500"] in
  let fhe = lane "fhe" ["circle_balance_cell_put", "23"; "circle_register_cell_put", "11000"; "key_switch", "19"; "recrypt", "29"] in
  let raw rows = J.to_string (`List rows) in
  circle, pvac, fhe, raw

let assigned ~ready ~profile wire parent =
  let pin = P.payment_record parent ~wire ~ready ~profile ~payments:true in
  K.Opening_rules.read ~chain_id:P.chain ~head:(K.Head_record.to_json parent) ~profile ~table:(wire parent)
    ~ready_config_hash:ready ~encrypt:true ~decrypt:true ~renew:false ~continuation_hash:pin |> ok

let packet sample wire =
  let source = J.from_file sample in
  let field name = J.Util.(member name source |> to_string) in
  let parent = K.Head_record.of_json (field "head") and profile = field "profile" in
  let set = (K.Reward_profile.decode ~chain_id:P.chain profile |> ok).context.validators in
  P.snapshot ~payments:true ~wire parent ~ready:(field "ready") ~profile ~config:(field "config")
    ~validators:set ~exporters:set

let store_packet sample target =
  let circle, pvac, fhe, raw = terms "2" in
  let packet = packet sample (wire (raw [circle; pvac "17"; fhe])) in
  require "priced store package opened startup" (R.read packet = Error "verification fees are not released");
  Out_channel.with_open_bin target (fun out -> output_string out packet)

let standard_row =
  let floor op = match op with "compute_return" -> "900" | "validator_evidence" | "validator_ready" -> "100" | _ -> "1000" in
  `List [`String "standard"; `List (List.map (fun v -> `String v) ["4"; "16"; "8"; "1000"; "100000"]);
    `List (List.map (fun op -> `List [`String op; `String (floor op)]) ["compute_return"; "standard"; "validator_bond";
      "validator_evidence"; "validator_exit"; "validator_ready"; "validator_set_update"; "validator_withdraw"])]

let circle_room tool sample =
  let module L = K.Resource_lanes in
  let make ?(suffix = "") ?(full = false) ?(batch = true) shared floor =
    let circle, pvac, fhe, raw = terms ~ceiling:"8" ~circle_floor:(string_of_int floor) "2" in
    let rows = raw ((if full then [standard_row] else []) @ [circle; pvac "17"; fhe]) in
    let extra = ["circle"; "vm_bytes"; "wasm_compute"; "proof_exec"; "private_payload"] in
    let extra = if batch then "circle_batch" :: extra else extra in
    packet sample (fun head -> P.table ~extra head ^ W.encode (fun buf ->
      W.put_string buf "circle_calls";
      if shared then W.put_string buf "shared_calls";
      W.put_string buf "private_work"; W.put_u64 buf 8123L;
      W.put_string buf "verification_prices"; W.put_string buf rows) ^ suffix) in
  Test_workspace.with_dir "circle-price" (fun dir ->
    let path = Filename.concat dir "opening.json" in
    let check bytes pin code expected =
      Out_channel.with_open_bin path (fun out -> output_string out bytes);
      let args = [|tool; "--circle-room"; path; pin|] in
      let status, text = Lwt_main.run (Lwt_process.with_process_full ~timeout:20. (tool, args) (fun child ->
        let open Lwt.Syntax in
        let* out, err = Lwt.both (Lwt_io.read child#stdout) (Lwt_io.read child#stderr) in
        let+ status = child#status in status, out ^ err)) in
      require ("Circle price inspection differs: " ^ text) (status = Unix.WEXITED code && text = expected ^ "\n");
      require "Circle price inspection changed file" (In_channel.with_open_bin path In_channel.input_all = bytes) in
    let row ?(full = false) ?(batch = true) shared floor low_work low_slots high_work high_slots =
      let bytes = make ~full ~batch shared floor in
      let rate = if full then L.Signed {capacity = None} else L.Declared in
      let pin = Opening_chain.digest bytes in
      let high = floor + 1 in
      let input = Fee_input.offer K.Transaction.CircleCall high in
      require "Circle price and input budget differ" (Result.is_ok (L.circle_check ~rate ~enhanced_update:batch input) = (high_slots > 0)
        && Result.is_ok (L.circle_work ~rate ~enhanced_update:batch [input]) = (high_slots > 0));
      check bytes pin (if high_slots > 0 then 0 else 2)
        (Printf.sprintf "event = circle_room min_fee = %d min_reserve = %d min_slots = %d peak_fee = %d peak_reserve = %d peak_slots = %d sha256 = %s"
          floor low_work low_slots high high_work high_slots pin) in
    row false 1000 1000000 1 1000000 1;
    row true 1000 1000000 20 1000000 20;
    row true 7700000 7700000 20 7700001 19;
    row true 153999999 153999999 1 154000000 1;
    row true 154000000 154000000 1 154000001 0;
    row ~batch:false false 19999999 19999999 1 20000000 1;
    row ~batch:false false 20000000 20000000 1 20000001 0;
    row ~full:true true 7700 7700000 20 7701000 19;
    row ~full:true false 1001 1001000 1 1002000 1;
    row ~full:true true 154000 154000000 1 154000000 1;
    row ~full:true ~batch:false false 20000 20000000 1 20000000 1;
    let refused reason = Printf.sprintf "event = circle_room status = refused reason = %S" reason in
    let digest = Opening_chain.digest in
    let money = "circle opening money" and amounts = "circle opening amounts" in
    let suffix = W.encode (fun buf -> List.iter (W.put_string buf)
      ["opening_ledger"; String.make 128 'e'; digest money; digest amounts]) in
    let plain = make ~suffix true 7700000 in
    let fields = J.Util.to_assoc (J.from_string plain) in
    let funding money amounts = "funding", `Assoc ["money", `String money; "amounts", `String amounts; "registry", `Null] in
    let original = funding money amounts in
    let packed rows = J.to_string (`Assoc (rows @ fields)) in
    let complete = packed [original] in
    let room bytes = check bytes (digest bytes) 0
      ("event = circle_room min_fee = 7700000 min_reserve = 7700000 min_slots = 20 peak_fee = 7700001 peak_reserve = 7700001 peak_slots = 19 sha256 = " ^ digest bytes) in
    room complete;
    let stopped = "predecessor", `String "stopped_ledger" in
    room (packed [original; stopped]);
    let deny bytes why = check bytes (digest bytes) 2 (refused why) in
    deny (packed [original; "predecessor", `String "other"]) "opening predecessor differs";
    deny (packed [original; stopped; stopped]) "opening release fields differ";
    deny plain "invalid opening funding";
    deny (packed [funding amounts amounts]) "reward opening record differs";
    deny (packed [funding money money]) "opening amounts digest differs";
    deny (packed [original; original]) "opening release fields differ";
    deny (J.to_string (`Assoc (original :: J.Util.to_assoc (J.from_string (make true 1000000)))))
      "opening ledger is not assigned";
    check complete (digest plain) 2 (refused "opening file digest differs");
    let bytes = make true 1000 in
    check bytes (Opening_chain.digest (make false 1000)) 2 (refused "opening file digest differs");
    let absent = packet sample (fun head -> P.table head) in
    check absent (Opening_chain.digest absent) 2 (refused "verification prices not assigned");
    let circle, pvac, fhe, raw = terms "2" in
    let disabled = packet sample (wire (raw [circle; pvac "17"; fhe])) in
    check disabled (Opening_chain.digest disabled) 2 (refused "circle execution not assigned"))

let run ?cold path =
  let source = J.from_file path |> J.Util.to_assoc in
  let field name = List.assoc name source |> J.Util.to_string in
  let head = K.Head_manifest.of_json (field "head") in
  let profile = field "profile" and ready = field "ready" in
  let record ?(config = ready) wire = P.payment_record head ~wire ~ready:config ~profile ~payments:false in
  let base ?(config = ready) wire pin = K.Opening_rules.read ~chain_id:P.chain ~head:(field "head") ~profile ~table:(wire head)
    ~ready_config_hash:config ~encrypt:false ~decrypt:false ~renew:false ~continuation_hash:pin in
  let circle, pvac, fhe, raw = terms "2" in
  let prices = raw [circle; pvac "17"; fhe] in
  let for_head = assigned ~ready ~profile (wire prices) in
  let assigned = wire prices in
  let pin = record assigned in
  let graph = base assigned pin |> ok in
  let book = K.Fee_opening.read graph |> ok |> Option.get in
  let tables = book.tariffs in
  let tx = K.Transaction.{from = ""; to_ = ""; amount = Z.zero; nonce = 1; ou = Z.zero; timestamp = 0.;
    op_type = ClaimOp; encrypted_data = None; message = None; public_key = None; signature = ""} in
  let cost table op price =
    let q = F.quote table ~price:(Z.of_int price) {tx with op_type = op} |> ok in
    Z.to_int q.required in
  let clock = (K.Reward_profile.decode ~chain_id:P.chain profile |> ok).context.clock in
  require "price opening height or clock differs" (List.for_all (fun (t : F.tariff) ->
    t.priced.activation = Int64.of_int (head.epoch_id + 1) && K.Reward_time.identity t.priced.clock = K.Reward_time.identity clock) tables);
  begin match tables with
  | [a; b; c] -> require "assigned verification prices differ"
      (cost a CircleCall 7 = 33 && cost b ClaimOp 7 = 17 && cost b ClaimOp 9 = 19 && cost c RecryptOp 9 = 31)
  | _ -> failwith "missing opening price lanes"
  end;
  let feed circle = let w = wire (raw [circle; pvac "17"; fhe]) in base w (record w) in
  let flat, _, _, _ = terms ~ceiling:"7" "2" in
  let full, _, _, _ = terms "4" in
  require "constant price at saturation" (feed flat = Error "verification price cannot respond to load");
  require "unreachable price increase" (feed full = Error "verification price cannot respond to load");
  let edge, _, _, _ = terms ~capacity:"3" ~ceiling:"8" "2" in
  let book = feed edge |> ok |> K.Fee_opening.read |> ok |> Option.get in
  let tariff = List.hd book.tariffs in
  let saturated = F.advance tariff.priced.terms ~price:(F.minimum tariff.priced) ~used:(Z.of_int 3) |> ok in
  require "one unit of price room was lost" (cost tariff CircleCall 7 = 33 && cost tariff CircleCall (Z.to_int saturated) = 34);
  let other = wire (raw [circle; pvac "18"; fhe]) in
  require "changed price read with original record" (base other pin = Error "balance continuation hash differs");
  let changed = base other (record other) |> ok |> K.Fee_opening.read |> ok |> Option.get in
  require "new price did not change its series" ((List.nth changed.tariffs 1).priced.id <> (List.nth tables 1).priced.id);
  let config = String.make 64 (if ready.[0] = 'b' then 'c' else 'b') in
  let separate = base ~config assigned (record ~config assigned) |> ok |> K.Fee_opening.read |> ok |> Option.get in
  let height = Int64.of_int (head.epoch_id + 1) in
  let bare = Compute_table_case.rules ~timed:true ~chain_id:P.chain ~root:head.state_root false in
  List.iter (fun own ->
    let listed rules at op = K.Fee_opening.assigned ?book:own (Some (rules, at)) op in
    require "held book changed the priced operations" (listed graph height K.Transaction.ClaimOp
      && not (listed graph height K.Transaction.Standard) && not (listed graph (Int64.pred height) K.Transaction.ClaimOp)
      && K.Fee_opening.read bare = Ok None && not (listed bare 8L K.Transaction.ClaimOp))) [None; K.Fee_opening.read graph |> ok; Some separate];
  let at = K.Reward_time.fee_slot clock ~epoch_ts:head.ts |> ok in
  List.iter2 (fun (a : F.tariff) (b : F.tariff) ->
    let row = F.open_window a.priced ~height ~at ~work:Z.zero |> ok |> F.encode in
    require "price window changed under original record" (Result.is_ok (F.restore a.priced ~height ~at row));
    require "price window crossed continuation records" (F.restore b.priced ~height ~at row = Error "stored fee window differs"))
    tables separate.tariffs;
  let prior head = P.table head in
  require "historical opening acquired verification prices" (base prior (record prior) |> ok |> K.Fee_opening.read = Ok None);
  let unused = wire (raw [circle; pvac "17"]) in
  require "opening without a lane of unpermitted operations refused" (Result.is_ok (base unused (record unused)));
  let renewed = K.Opening_rules.read ~chain_id:P.chain ~head:(field "head") ~profile ~table:(unused head) ~ready_config_hash:ready
    ~encrypt:false ~decrypt:false ~renew:true ~continuation_hash:(Octra_net.Hash_domain.hash_hex "octra:wallet_renewal" (record unused)) in
  require "opening without a key switch row accepted" (renewed = Error "operation has no price: key_switch");
  List.iter (fun (data, why) ->
    let encoded = wire data in
    require ("opening accepted other terms: " ^ why) (base encoded (record encoded) = Error why))
    [raw [], "opening price lanes differ"; raw [circle; fhe; pvac "17"], "opening price lane differs";
     raw [circle; pvac "0"; fhe], "invalid verification tariffs"; prices ^ " ", "opening price encoding differs";
     raw [standard_row; circle; fhe], "signed Program checks need a pvac price"];
  let fields = ["table", `String (Base64.encode_exn (assigned head)); "record", `String pin; "encrypt", `Bool false; "decrypt", `Bool false] in
  let release = `Assoc (fields @ List.filter (fun (name, _) -> not (List.mem_assoc name fields) && name <> "renew") source) in
  require "node accepted unimplemented fee collection" (R.read (J.to_string release) = Error "verification fees are not released");
  match cold with
  | None -> Price_parent.check ~package:(Unix.realpath path) ~for_head head
  | Some (dir, first, hot) -> Price_parent.cold dir ~for_head (K.Head_record.of_json first) (K.Head_record.of_json hot)