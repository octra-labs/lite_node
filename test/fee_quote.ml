(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module N = Octra_node_runtime
module H = K.Head_record
module T = K.Transaction
module X = K.Epoch_exec
module L = K.Ledger
module J = Yojson.Safe
module A = Opening_payment
module R = N.Node_rest_facade

let run = Lwt_main.run
let ok = A.ok
let need = A.require
let z = Z.of_int

let proof = 1, 4, 8, 7, 50

let cell = 8000

let bucket = 10000

let rows standard = [
  "compute_return", 900, standard; "standard", 1000, standard; "validator_bond", 1000, standard;
  "validator_evidence", 100, standard; "validator_exit", 1000, standard; "validator_ready", 100, standard;
  "validator_set_update", 1000, standard; "validator_withdraw", 1000, standard;
  "circle_call", 33, proof; "claim", 17, proof; "decrypt", 1100, proof; "encrypt", 1300, proof; "private", 2300, proof;
  "stealth", 2500, proof; "circle_balance_cell_put", max 23 bucket, proof; "circle_register_cell_put", max 11000 bucket, proof;
  "key_switch", 19, proof; "recrypt", 29, proof]

let services = ["validator_evidence"; "validator_ready"]

let sized = function T.CircleBalanceCellPut | T.CircleRegisterCellPut -> Some cell | _ -> None

let rec ahead ((_, capacity, _, _, _) as market) price windows =
  if windows = 0 then price else ahead market (Table_cover.step market price capacity) (windows - 1)

let level market price windows op_floor = let _, _, _, floor, _ = market in op_floor + ahead market price windows - floor

let reader ?(prior = fun _ -> Lwt.return_ok (`String "prior")) graph store (head : H.t) =
  N.Fee_read_rpc.create ~rules:graph ~chain_id:(K.Rule_graph.chain_id graph) store ~head:(fun () -> Some head) ~prior |> ok

let call read params = match run (read params) with
  | Ok json -> json
  | Error (e : K.Rpc.rpc_error) -> `Assoc ["code", `Int e.code; "error", `String e.message; "data", Option.value e.data ~default:`Null]

let quote ?size read op = call read (`List (`String op :: Option.to_list (Option.map (fun n -> `Int n) size)))

let field name = function `Assoc fields -> Option.value (List.assoc_opt name fields) ~default:`Null | _ -> `Null

let number name json = match field name json with `String s -> int_of_string s | _ -> -1

let shown json = J.to_string json

let expected ?(service = false) market price op_floor =
  let _, _, _, floor, ceiling = market in
  if service then List.init 4 (fun _ -> op_floor)
  else [level market price 0 op_floor; level market price 1 op_floor; level market price 4 op_floor; op_floor + ceiling - floor]

let numbers json = List.map (fun name -> number name json) ["minimum"; "recommended"; "fast"; "limit"]

let offer (owner : Cipher_payment.wallet) op_type nonce fee =
  T.{from = owner.address; to_ = owner.address; public_key = Some owner.public; amount = Z.zero; nonce; ou = z fee;
    timestamp = 60.25; signature = ""; op_type; message = None; encrypted_data = Option.map (fun n -> String.make n 'a') (sized op_type)}

let answer (head : H.t) lane values =
  let names = ["minimum"; "recommended"; "fast"; "limit"; "charge"; "base_fee"; "surcharge"] in
  `Assoc (List.map2 (fun name value -> name, `String value) names values
    @ ["parent_epoch", `Int head.epoch_id; "parent_root", `String head.state_root; "lane", `String lane])

let failure code data json = field "code" json = `Int code && field "data" json = data

let whole graph store (head : H.t) =
  let read = reader graph store head in
  let standard = quote read "standard" and work = quote read "circle_call" in
  need ("standard answer differs: " ^ shown standard)
    (standard = answer head "standard" ["1062"; "1460"; "3793"; "100000"; "required"; "1000"; "62"]);
  let rated = match answer head "circle_compute" ["33"; "35"; "48"; "76"; "signed"; "33"; "0"] with
    | `Assoc fields -> `Assoc (fields @ ["work_per_raw", `String "1000"; "work_cap", `String "20000000"])
    | json -> json in
  need ("work answer differs: " ^ shown work) (work = rated);
  let ready = quote read "validator_ready" in
  need ("service answer differs: " ^ shown ready) (ready = answer head "standard" ["100"; "100"; "100"; "100"; "required"; "100"; "0"]);
  let blank = quote read "circle_balance_cell_put" in
  need ("cell answer without a size differs: " ^ shown blank)
    (failure (-32602) (`String "expected cell payload wire size") blank && field "error" blank = `String "invalid params");
  let calls = ref 0 in
  let moving () = incr calls; Some (if !calls = 1 then head else {head with H.epoch_id = head.epoch_id + 1}) in
  let moved = N.Fee_read_rpc.create ~rules:graph ~chain_id:(K.Rule_graph.chain_id graph) store ~head:moving
    ~prior:(fun _ -> Lwt.return_ok `Null) |> ok in
  let late = call moved (`List [`String "standard"]) in
  need ("moved head answer differs: " ^ shown late) (failure 110 `Null late && field "error" late = `String "service unavailable")

let levels ~market ~price graph store (head : H.t) (owner : Cipher_payment.wallet) =
  let read = reader graph store head in
  let book = K.Fee_opening.read graph |> ok |> Option.get in
  let block = run (K.Fee_state.block store book ~parent:head) |> ok in
  let ledger = L.create store in
  let backend = {(X.make_overlay_backend store ledger (L.Overlay.create ledger)) with X.prices = Some block} in
  let floors = List.concat_map (fun (tariff : K.Fee_policy.tariff) ->
    List.map (fun (op, _) -> T.op_type_to_string op) tariff.floors) book.tariffs in
  need "quoted operations differ from the table" (List.sort compare floors = List.sort compare (List.map (fun (name, _, _) -> name) (rows market)));
  List.iter (fun (name, op_floor, lane) ->
    let op = T.op_type_of_string name |> ok in
    let json = quote ?size:(sized op) read name in
    let lane_price = if lane = market then price else let _, _, _, floor, _ = lane in floor in
    let wanted = expected ~service:(List.mem name services) lane lane_price op_floor in
    let work = K.Fee_policy.basis op = K.Fee_policy.Work in
    need ("fee levels differ: " ^ name ^ " " ^ shown json) (numbers json = wanted
      && field "charge" json = `String (if work then "signed" else "required")
      && field "parent_epoch" json = `Int head.epoch_id && field "parent_root" json = `String head.state_root
      && field "lane" json = `String (K.Resource_lanes.to_string (K.Resource_lanes.of_op op)));
    let _, nonce = Fee_pay_case.funds backend owner.address in
    let limit = number "limit" json and minimum = number "minimum" json in
    let tx = offer owner op (nonce + 1) limit in
    need ("executor charge differs from the quote: " ^ name)
      (X.pay ~backend tx = Ok (z (if work then limit else minimum)));
    need ("due differs from the quote: " ^ name)
      (K.Fee_state.due (Some block) {tx with ou = z minimum} = Ok {K.Fee_policy.required = z minimum; charge = z minimum}
      && Result.is_error (K.Fee_state.due (Some block) {tx with ou = z (minimum - 1)}))) (rows market);
  let missing = quote read (T.op_type_to_string T.Op01Burn) in
  need ("operation without a row quoted: " ^ shown missing)
    (field "error" missing = `String "invalid params" && failure (-32602) (`String "operation has no price") missing);
  let names = ["OCTRA_STEALTH_FEE_JITTER_MIN"; "OCTRA_STEALTH_FEE_JITTER_MAX"] in
  let before = quote read "stealth" and saved = List.map Sys.getenv_opt names in
  let moved = Fun.protect ~finally:(fun () ->
    List.iter2 (fun name value -> Unix.putenv name (Option.value value ~default:"")) names saved) (fun () ->
    List.iter (fun name -> Unix.putenv name "77777") names;
    quote read "stealth") in
  need "jitter changed the quote" (moved = before && number "minimum" before = 2500);
  need "restored environment differs" (List.for_all2 (fun name value -> value <> None || N.Env.int_value name (-1) = -1) names saved);
  whole graph store head

let minimum graph store head op = number "minimum" (quote (reader graph store head) op)

let shifted ~market base changed store (first : H.t) =
  let quoted graph = numbers (quote (reader graph store first) "standard") in
  let _, _, _, floor, _ = market in
  let low = quoted base and high = quoted changed in
  need ("opening quote differs: " ^ String.concat "," (List.map string_of_int low)) (low = expected market floor 1000);
  need ("floor change left a level: " ^ String.concat "," (List.map string_of_int high))
    (List.for_all2 (fun a b -> b = a + 1) low high)

let line graph store (head : H.t) (owner : Cipher_payment.wallet) =
  let read = reader graph store head in
  let book = K.Fee_opening.read graph |> ok |> Option.get in
  let block = run (K.Fee_state.block store book ~parent:head) |> ok in
  List.iter (fun name ->
    let blank = shown (quote read name) in
    need ("three row cell answer without a size differs: " ^ blank)
      (blank = {|{"code":-32602,"error":"invalid params","data":"expected cell payload wire size"}|}))
    ["circle_balance_cell_put"; "circle_register_cell_put"];
  List.iter (fun (name, required) ->
    let json = quote read name and op = T.op_type_of_string name |> ok in
    let minimum = number "minimum" json in
    let tx = offer owner op 2 minimum in
    need ("three row quote differs: " ^ name ^ " " ^ shown json) (minimum = required
      && field "limit" json = `Null && number "recommended" json = minimum && number "fast" json = minimum);
    need ("three row executor differs from the quote: " ^ name)
      (K.Fee_state.due (Some block) tx = Ok {K.Fee_policy.required = z minimum; charge = z minimum}
      && Result.is_error (K.Fee_state.due (Some block) {tx with ou = z (minimum - 1)})))
    (let pvac = Table_cover.step proof 7 2 in ["key_switch", 19; "encrypt", 1300 + pvac - 7; "claim", 17 + pvac - 7])

let ingress graph = R.check_ingress graph ~head:(fun () -> Option.map (fun (head : H.t) -> head.epoch_id) (K.Head_manifest.get_cached ()))

let chain graph state ledger book =
  let node = {state with R.check_ingress = ingress graph} in
  let accept (tx : T.t) = Lwt.map (fun taken -> K.Head_manifest.cached := None; taken)
    (R.submit_pinned ~fees:book ~now:(fun () -> tx.timestamp) node ledger tx) in
  let routes = N.Rpc_effect_dispatch.priced_submission ~required:(R.owed ~fees:book node ledger) ~accept ~program:None in
  fun (tx : T.t) ->
    let saved = !K.Head_manifest.cached in
    Fun.protect ~finally:(fun () -> K.Head_manifest.cached := saved; K.Tx_staging.clear ()) (fun () ->
      K.Tx_staging.clear ();
      run (List.assoc "octra_submit" routes (`List [T.to_yojson tx])))

let submit graph state ledger book ~required offer =
  let low = offer (required - 1) and good = offer required and wide = offer 5310 in
  let validate tx = Lwt.map (Result.map_error N.Tx_view.staging_error) (R.stage_tx ~fees:book ~bft_mode:true state ledger tx) in
  let send tx = run (N.Submit_rpc.submit ~required:(R.owed ~fees:book state ledger) ~validate (`List [T.to_yojson tx])) in
  Fun.protect ~finally:K.Tx_staging.clear (fun () ->
    K.Tx_staging.clear ();
    (match send low with
     | Error (e : K.Rpc.rpc_error) ->
       need ("submit refusal differs: " ^ shown (Option.value e.data ~default:`Null)) (e.code = 113 && e.message = "fee too low"
         && e.data = Some (`Assoc ["reason", `String "verification fee is insufficient"; "required", `String (string_of_int required)]))
     | Ok _ -> failwith "submit accepted a fee under the parent price");
    let parent = Option.fold ~none:`Null ~some:(fun (head : H.t) -> `Int head.epoch_id) (K.Head_manifest.get_cached ()) in
    (match send good with
    | Ok json -> need ("submit reply differs: " ^ shown json) (field "ou_cost" json = `String (string_of_int required)
      && field "parent_epoch" json = parent && parent <> `Null)
    | Error e -> failwith ("submit refused a priced transfer: " ^ e.message));
    match chain graph state ledger book wide with
    | Ok json -> need ("pinned reply differs: " ^ shown json) (Z.gt wide.ou (z required)
      && field "ou_cost" json = `String (string_of_int required) && field "parent_epoch" json = parent
      && field "status" json = `String "accepted")
    | Error e -> failwith ("pinned submit refused a priced transfer: " ^ e.message ^ " " ^ shown (Option.value e.data ~default:`Null)))

let accepted (tx : T.t) fields = `Assoc (["tx_hash", `String (T.hash tx); "status", `String "accepted"; "nonce", `Int tx.nonce] @ fields)

let reply state ledger book validate tx =
  match run (N.Submit_rpc.submit ~required:(R.owed ~fees:book state ledger) ~validate (`List [T.to_yojson tx])) with
  | Ok json -> json
  | Error (e : K.Rpc.rpc_error) -> `String e.message

let charges state ledger book (head : H.t) (owner : Cipher_payment.wallet) =
  let accept (tx : T.t) = Lwt.return_ok (T.hash tx) in
  let lose tx = K.Head_manifest.set_cached {head with epoch_id = head.epoch_id + 1}; accept tx in
  let answer ?(validate = accept) tx = Fun.protect ~finally:(fun () -> K.Head_manifest.set_cached head)
    (fun () -> reply state ledger book validate tx) in
  let sign tx = K.Tx_signature.sign (state.R.signing ()) tx owner.signing in
  let work = sign (offer owner T.CircleCall 9 5000) and wide = sign (offer owner T.Standard 9 5310) in
  let quoted tx cost = accepted tx ["ou_cost", `String cost; "parent_epoch", `Int head.epoch_id] in
  need ("accepted submit charges differ: " ^ shown (`List [answer work; answer wide]))
    (answer work = quoted work "5000" && answer wide = quoted wide "1062");
  let lost = answer ~validate:lose wide in
  need ("reply after a lost price read differs: " ^ shown lost) (Z.gt wide.ou (z 1062) && lost = accepted wide ["ou_cost", `Null]);
  let read required = N.Tx_view.Required {required = z required; parent = head.epoch_id} in
  need "unread price reply differs" (N.Tx_view.charged wide N.Tx_view.Unread = None
    && N.Tx_view.charged wide N.Tx_view.Unpriced = Some (T.ou_cost wide) && N.Tx_view.charged wide (read 1062) = Some (z 1062)
    && N.Tx_view.charged work (read 33) = Some (z 5000) && N.Tx_view.charged wide (read 5311) = None)

let previous (tx : T.t) =
  {|{"tx_hash":"|} ^ T.hash tx ^ {|","status":"accepted","nonce":|} ^ string_of_int tx.nonce ^ {|,"ou_cost":"|} ^ Z.to_string (T.ou_cost tx) ^ {|"}|}

let unpriced graph state ledger book (owner : Cipher_payment.wallet) (sent : T.t) =
  let tx = K.Tx_signature.sign (Network (K.Rule_graph.chain_id graph)) (offer owner T.Standard 9 5310) owner.signing in
  let text = J.to_string (reply state ledger book (fun tx -> Lwt.return_ok (T.hash tx)) tx) in
  need ("three row reply differs: " ^ text) (text = previous tx);
  let taken = Result.fold ~ok:J.to_string ~error:(fun (e : K.Rpc.rpc_error) -> e.message ^ " " ^ shown (Option.value e.data ~default:`Null))
    (chain graph state ledger book sent) in
  need ("three row pinned reply differs: " ^ taken) (taken = previous sent)

let far = Int64.succ (Int64.of_int32 Int32.max_int)

let failed cases = List.filter_map (fun (name, kept) -> if kept then None else Some name) cases

let reads runtime graph lines ledger (head : H.t) (owner : Cipher_payment.wallet) =
  let book graph = K.Fee_opening.read graph |> ok |> Option.get in
  let tx = K.Tx_signature.sign (Network (K.Rule_graph.chain_id graph)) (offer owner T.Standard 9 5310) owner.signing in
  let price graph check_ingress = run (R.owed ~fees:(book graph) {(runtime graph) with R.check_ingress} ledger tx) in
  let answer graph check_ingress validate = Fun.protect ~finally:(fun () -> K.Head_manifest.set_cached head)
    (fun () -> reply {(runtime graph) with R.check_ingress} ledger (book graph) validate tx) in
  let accept (tx : T.t) = Lwt.return_ok (T.hash tx) in
  let drop tx = K.Head_manifest.cached := None; accept tx in
  let at graph height = R.check_ingress graph ~head:(fun () -> height) in
  let bare = K.Rule_graph.create ~chain_id:(K.Rule_graph.chain_id graph) ~root_at:(fun _ -> K.Rule_graph.Missing) in
  let beyond _ = Ok (Some (graph, far)) in
  let lost = answer graph (ingress graph) drop in
  let unselected = answer graph beyond accept in
  let line = answer lines (at lines (Some head.epoch_id)) accept in
  let null = accepted tx ["ou_cost", `Null] in
  let pin full = {K.Fee_state.stable = (fun _ -> true); head; required = z 19; full} in
  let cases = [
    "pin_full", N.Tx_view.pinned (pin true) = N.Tx_view.Required {required = z 19; parent = head.epoch_id};
    "pin_line", N.Tx_view.pinned (pin false) = N.Tx_view.Unpriced;
    "no_table", price graph (at bare (Some head.epoch_id)) = N.Tx_view.Unpriced;
    "no_table_head", price graph (at bare None) = N.Tx_view.Unpriced;
    "line", price lines (at lines (Some head.epoch_id)) = N.Tx_view.Unpriced;
    "head", price graph (at graph (Some head.epoch_id)) = N.Tx_view.Required {required = z 1062; parent = head.epoch_id};
    "no_head", price graph (at graph None) = N.Tx_view.Unread;
    "line_no_head", price lines (at lines None) = N.Tx_view.Unread;
    "no_book", price graph beyond = N.Tx_view.Unread;
    "line_reply", line = accepted tx ["ou_cost", `String (Z.to_string (T.ou_cost tx))];
    "lost_head", lost = null;
    "lost_book", unselected = null] in
  need ("price reads differ cases = " ^ String.concat "," (failed cases) ^ " lost_head = " ^ shown lost
    ^ " lost_book = " ^ shown unselected ^ " line = " ^ shown line) (failed cases = [])