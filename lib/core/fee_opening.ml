(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module F = Fee_policy
module L = Resource_lanes
module G = Rule_graph

type work = { series : Fee_policy.series; limit : int; call_floor : Z.t; deploy_floor : Z.t }
type t = { plan : G.activation; tariffs : F.tariff list; work : work option; record : string; imported : (Head_record.t * G.opening_ledger) option;
  table : string; start : int; carried : F.series list; next : t option }

let ( let* ) = Result.bind

let number = function
  | `String text ->
    begin try
      let n = Z.of_string text in
      if Z.sign n > 0 && Z.to_string n = text then Ok n else Error "invalid fee parameter"
    with Invalid_argument _ -> Error "invalid fee parameter" end
  | _ -> Error "invalid fee parameter"

let series ~clock ~activation lane = function
  | `List [target; capacity; speed; floor; ceiling] ->
    let* target = number target in
    let* capacity = number capacity in
    let* speed = number speed in
    let* floor = number floor in
    let* ceiling = number ceiling in
    let* terms = F.market ~target ~capacity ~speed ~floor ~ceiling in
    let* () = if Z.equal target capacity || Z.equal floor ceiling then Error "verification price cannot respond to load" else Ok () in
    F.series terms ~budget:4096 ~activation ~lane ~clock
  | _ -> Error "opening price lane differs"

let lane ~record ~clock ~opens = function
  | `List [`String name; terms; rows] ->
    begin match List.find_opt (fun lane -> L.to_string lane = name) L.all with
    | None -> Error "opening price lane differs"
    | Some (L.Program | L.Program_deploy) -> Error "lane has no verification price"
    | Some lane ->
      let* series = series ~clock ~activation:(opens lane) lane terms in
      F.opening_tariff series ~record (Yojson.Safe.to_string rows)
    end
  | _ -> Error "opening price lane differs"

let rec suffix lane = function
  | [] -> None
  | first :: rest -> if first = lane then Some rest else suffix lane rest

let rec ascending order = function
  | [] -> true
  | (tariff : F.tariff) :: rest -> Option.fold ~none:false ~some:(fun next -> ascending next rest) (suffix tariff.priced.lane order)

let rec collect parse = function
  | [] -> Ok []
  | row :: rest ->
    let* tariff = parse row in
    let* more = collect parse rest in
    Ok (tariff :: more)

let program graph (plan : G.activation) ~record ~clock ~activation = function
  | `List [`String "program_work"; terms; limit; call_floor; deploy_floor] ->
    let* limit = number limit in
    let* call_floor = number call_floor in
    let* deploy_floor = number deploy_floor in
    let* series = series ~clock ~activation L.Program terms in
    let epoch = plan.activation_epoch in
    if not (Z.fits_int limit) || G.signing_plan graph = None || G.scalar_work graph ~epoch <> Ok G.Active
      || G.program_calls graph ~epoch <> Ok G.Active then Error "Program prices require signed metered calls"
    else if G.program_result graph ~epoch <> Ok G.Active then Error "Program prices require paid results"
    else Ok {series = F.bind_work series ~record; limit = Z.to_int limit; call_floor; deploy_floor}
  | _ -> Error "opening Program price differs"

let parse graph ~table:view ~opens =
  match G.opening_prices view, G.table_hash view with
  | None, _ | _, None -> Ok None
  | Some (plan, raw), Some table ->
    let* profile = Option.to_result ~none:"verification prices require opening profile" (G.opening_profile graph) in
    let* terms = Reward_profile.decode ~chain_id:(G.chain_id graph) profile in
    let* record = Option.to_result ~none:"verification prices require continuation record" (G.balance_record graph) in
    let clock = terms.context.clock in
    let parse = lane ~record ~clock ~opens:(opens plan) in
    try match Yojson.Safe.from_string raw with
      | `List rows as value when Yojson.Safe.to_string value = raw ->
        let* checks, work = match List.rev rows with
          | (`List (`String "program_work" :: _) as row) :: rest ->
            let* work = program view plan ~record ~clock ~activation:(opens plan L.Program) row in
            Ok (List.rev rest, Some work)
          | _ -> Ok (rows, None) in
        let* tariffs = collect parse checks in
        begin match tariffs with
        | [] -> Error "opening price lanes differ"
        | _ when not (ascending L.all tariffs) -> Error "opening price lane differs"
        | _ when Option.is_none work && List.exists (fun (tariff : F.tariff) -> not (L.preverify_managed tariff.priced.lane)) tariffs
            && not (List.exists (fun (tariff : F.tariff) -> tariff.priced.lane = L.Pvac) tariffs) ->
          Error "signed Program checks need a pvac price"
        | _ -> Ok (Some {plan; tariffs; work; record; imported = G.opening_ledger graph; table; start = plan.activation_epoch; carried = []; next = None})
        end
      | _ -> Error "opening price encoding differs"
    with Yojson.Json_error _ -> Error "invalid opening prices"

let whole graph = if G.table_view graph then Error "table view is not an opening" else Ok ()

let read graph =
  let* () = whole graph in
  parse graph ~table:graph ~opens:(fun (plan : G.activation) _ -> Int64.of_int plan.activation_epoch)

let lanes book = List.map (fun (tariff : F.tariff) -> tariff.priced) book.tariffs @ Option.to_list (Option.map (fun work -> work.series) book.work)

let change graph ~epoch =
  List.fold_left (fun found (height, _) -> if epoch >= height then Some height else found) None (G.table_changes graph)

let successor graph table ~height =
  let* parent = read graph in
  let carried = Option.fold ~none:[] ~some:lanes parent in
  let opens (plan : G.activation) lane =
    Int64.of_int (if List.exists (fun (series : F.series) -> series.lane = lane) carried then plan.activation_epoch else height) in
  Result.map (Option.map (fun book -> {book with start = height; carried})) (parse graph ~table ~opens)

let fits book graph ~epoch =
  G.balance_record graph = Some book.record && G.table_hash_at graph ~epoch = Some book.table
  && book.start = Option.value ~default:book.plan.activation_epoch (change graph ~epoch)

let current book graph ~epoch = not (G.table_view graph) && fits book graph ~epoch

let at ?book graph ~epoch =
  let* () = whole graph in
  let* table = G.stored_table graph ~epoch in
  let held = Option.fold ~none:[] ~some:(fun kept -> kept :: Option.to_list kept.next) book in
  match List.find_opt (fun kept -> fits kept graph ~epoch) held, change graph ~epoch with
  | Some kept, _ -> Ok (Some {kept with next = None})
  | None, Some height -> successor graph table ~height
  | None, None -> read graph

let hold graph =
  let* opening = read graph in
  match opening, List.rev (G.table_changes graph) with
  | Some book, (height, _) :: _ -> Result.map (fun next -> Some {book with next}) (at graph ~epoch:height)
  | _ -> Ok opening

let child ?book graph (parent : Head_record.t) =
  Result.bind (at ?book graph ~epoch:(parent.epoch_id + 1)) (Option.to_result ~none:"verification fee table unavailable")

let previous book (series : F.series) ~height =
  if height <> book.start then series
  else Option.value ~default:series (List.find_opt (fun (parent : F.series) -> parent.lane = series.lane) book.carried)

let find book op = List.find_opt (fun tariff -> Option.is_some (F.floor tariff op)) book.tariffs

let quoted pick book op = match find book op with
  | None -> Error "operation has no price"
  | Some _ when F.sized op -> Error "price needs the operation size"
  | Some (tariff : F.tariff) ->
    Result.map (fun (quote : F.quote) -> quote.required) (F.quote_size tariff ~price:(pick tariff.priced) op ~wire_len:0)

let least book op = quoted F.minimum book op

let limit book op = quoted F.maximum book op

let covers book ops = match List.find_opt (fun op -> Option.is_none (find book op)) ops with
  | None -> Ok ()
  | Some op -> Error ("operation has no price: " ^ Transaction.op_type_to_string op)

let full book = List.exists (fun (tariff : F.tariff) -> not (L.preverify_managed tariff.priced.lane)) book.tariffs

let signed book op = full book && Option.is_none book.work && L.program_op op

let pays_refusal book op = signed book op && L.vm_op op

let meets_cost (tx : Transaction.t) = if Z.lt tx.ou (Transaction.ou_cost tx) then Error "verification fee is insufficient" else Ok ()

let needs book ops = List.filter (fun op -> full book || L.preverify_managed (L.of_op op)) ops

let started ?book = function
  | Some (graph, epoch) when G.table_started graph ~epoch -> at ?book graph ~epoch:(Int64.to_int epoch)
  | _ -> Ok None

let pays_at point = Result.map (fun book op -> Option.fold ~none:false ~some:(fun book -> pays_refusal book op) book) (started point)

let book_rate ?rules ~chain_id epoch = function
  | Some book when signed book Transaction.ProgramExec ->
    Result.map (fun capacity -> L.Signed { capacity }) (G.deploy_capacity ?rules ~chain_id (Int64.to_int epoch))
  | _ -> Ok L.Declared

let call_rate ?rules ~chain_id epoch =
  let* table = G.table_at ?rules ~chain_id epoch in
  let* book = started (Option.map (fun graph -> graph, epoch) table) in
  book_rate ?rules ~chain_id epoch book

let gate_terms ?rules ~chain_id epoch =
  let* calls, private_work = G.receipt_terms ?rules ~chain_id epoch in
  let* rate = call_rate ?rules ~chain_id epoch in
  let* table = G.table_at ?rules ~chain_id epoch in
  let* enhanced_update = match table with
    | None -> Ok false
    | Some graph -> G.circle_update graph ~epoch:(Int64.to_int epoch)
      |> Result.map_error G.fault_message in
  Ok (calls, private_work, rate, enhanced_update)

let priced pick ?book point (tx : Transaction.t) = Result.bind (started ?book point) (function
  | Some book when full book && not (signed book tx.op_type) -> pick book tx.op_type
  | _ -> Ok (Transaction.ou_cost tx))

let limit_at ?book point tx = priced limit ?book point tx

let least_at ?book point tx = priced least ?book point tx

let full_at ?book graph target =
  let found = match target with
    | None -> read graph
    | Some epoch -> started ?book (Some (graph, Int64.of_int epoch)) in
  Result.map (Option.fold ~none:false ~some:full) found

let full_held graph target = Result.bind (hold graph) (fun book -> full_at ?book graph target)

let assigned ?book point op = match started ?book point with
  | Ok None -> false
  | Ok (Some book) -> full book || Option.is_some (find book op)
  | Error _ -> true

let metered book op = Option.is_some book.work &&
  (L.direct_program op || Transaction.compiles_program op)

let payable book ops = match List.find_opt (fun op -> full book && not (metered book op || signed book op)) ops with
  | None -> Ok ()
  | Some op -> Error ("operation has no payment path: " ^ Transaction.op_type_to_string op)

let keeps ~prior ~next =
  let held book = List.map (fun (series : F.series) -> series.lane) (lanes book) in
  match List.find_opt (fun lane -> full prior && not (List.mem lane (held next))) (held prior) with
  | None -> Ok ()
  | Some lane -> Error ("successor table drops a price lane: " ^ L.to_string lane)

let floors book ~epoch txs =
  let rec check = function
    | [] -> Ok ()
    | tx :: _ when metered book tx.Transaction.op_type -> Error "signed Program fee order required"
    | tx :: rest ->
      let* () = match find book tx.Transaction.op_type with
        | None when signed book tx.op_type -> meets_cost tx
        | None when full book -> Error "operation has no price"
        | None -> Ok ()
        | Some tariff ->
          let* fee = F.quote tariff ~price:(F.minimum tariff.priced) tx in
          if Z.lt tx.ou fee.required then Error "verification fee is insufficient" else Ok () in
      check rest in
  if epoch < book.plan.activation_epoch then Ok () else check txs

let after book (parent : Head_record.t) =
  if parent.epoch_id < 0 || Int64.of_int parent.epoch_id >= Int64.of_int32 Int32.max_int then
    Error "fee parent height differs"
  else if parent.epoch_id + 1 < book.plan.activation_epoch then Ok false
  else if parent.epoch_id = book.plan.anchor_epoch && parent.state_root <> book.plan.anchor_state_root then
    Error "fee opening root differs"
  else Ok true

let select book parent op =
  Result.map (fun active -> if active then find book op else None) (after book parent)