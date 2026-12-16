(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module F = Fee_policy
module S = Store_irmin
module T = Reward_time
module H = Head_record

let ( let* ) = Lwt_result.bind
let path lane = "work_price:" ^ Resource_lanes.to_string lane
let key (series : F.series) = path series.lane

let counter = "program_block_work"

let checked = "program_block_checks"

let value ?snapshot store name =
  let path = ["meta"; name] in
  let* value = Lwt_result.ok (S.read ?snapshot store path) in
  match value with
  | Some _ -> Lwt.return_ok value
  | None ->
    let* tree = Lwt_result.ok (S.read_tree ?snapshot store path) in
    if Option.is_some tree then Lwt.return_error "work price path is not a value" else Lwt.return_ok None

let leaf ?snapshot store series = value ?snapshot store (key series)

let snapshot store (head : H.t) =
  let* view = S.capture_read_snapshot_at ?index_root:head.epoch_index_root store
    ~epoch_id:(Int64.of_int head.epoch_id) ~state_root:head.state_root in
  if Option.fold ~none:false ~some:((<>) view.state_root) head.ledger_state_root then
    Lwt.return_error "fee parent ledger differs"
  else Lwt.return_ok view

let price_snapshot ?book store (head : H.t) =
  match Option.bind book (fun b -> b.Fee_opening.imported) with
  | Some (old, opening) when old.epoch_id = head.epoch_id ->
    if old <> head then Lwt.return_error "opening fee HEAD differs" else
    let* view = S.capture_read_snapshot store in
    if view.epoch_id <> Int64.of_int old.epoch_id || view.state_root <> opening.ledger
    then Lwt.return_error "opening fee ledger differs" else Lwt.return_ok view
  | _ -> snapshot store head

let row ?book store series head =
  let* view = price_snapshot ?book store head in
  let* raw = leaf ~snapshot:view store series in
  Lwt.return_ok (view.state_root, raw)

let decode (series : F.series) ~epoch ~stamp = function
  | None -> Error "fee window missing"
  | Some raw -> Result.bind (T.fee_slot series.clock ~epoch_ts:stamp) (fun at ->
    F.restore series ~height:(Int64.of_int epoch) ~at raw)

let empty_counter book read =
  let* checks = read checked in
  if checks <> None then Lwt.return_error "unfinished Program checks" else
  match book.Fee_opening.work with
  | None -> Lwt.return_ok ()
  | Some _ ->
    let* found = read counter in
    if found <> None then Lwt.return_error "unfinished Program work" else Lwt.return_ok ()

let check_count raw = match raw with
  | None -> Ok 0
  | Some text ->
    match int_of_string_opt text with
    | Some count when count > 0 && string_of_int count = text -> Ok count
    | _ -> Error "Program check count differs"

let block_checks store =
  let* raw = value store checked in
  Lwt.return (check_count raw)

let note_checks store count =
  if count <= 0 then Lwt.return_ok () else
  let* prior = block_checks store in
  if prior > max_int - count then Lwt.return_error "Program check count differs"
  else Lwt_result.ok (S.set_meta store checked (string_of_int (prior + count)))

let check_saved rules ~read ~epoch ~stamp =
  let* book = Lwt.return (Fee_opening.at rules ~epoch) in
  let rec lanes = function
    | [] -> Lwt.return_ok ()
    | series :: rest ->
      let name = key series in
      let* raw = Lwt_result.ok (read name) in
      let* _ = Lwt.return (decode series ~epoch ~stamp raw |> Result.map_error (fun why -> why ^ ": " ^ name)) in
      lanes rest in
  match book with None -> Lwt.return_ok () | Some book ->
    let* () = empty_counter book (fun k -> Lwt_result.ok (read k)) in lanes (Fee_opening.lanes book)

let read store series head =
  let* _, raw = row store series head in
  Lwt.return (decode series ~epoch:head.epoch_id ~stamp:head.ts raw)

type prior = Opening | Recorded of F.window

let unopened raw = if Option.is_some raw then Error "fee window already open" else Ok ()

let check_import store rules =
  let* book = Lwt.return (Fee_opening.read rules) in
  let rec check = function
    | [] -> Lwt.return_ok ()
    | lane :: rest ->
      let* raw = value store (path lane) in
      let* () = Lwt.return (unopened raw) in
      check rest in
  match book with None -> Lwt.return_ok () | Some book ->
    let* () = empty_counter book (value store) in check Resource_lanes.all

let prior ?book (series : F.series) (head : H.t) raw =
  if head.epoch_id < 0 || head.epoch_id = max_int then Error "fee parent height differs" else
  let height = Int64.succ (Int64.of_int head.epoch_id) in
  let source = Option.fold ~none:series ~some:(fun book -> Fee_opening.previous book series ~height:(head.epoch_id + 1)) book in
  if height < series.activation then Error "work price is not active"
  else if height = series.activation then Result.map (fun () -> Opening) (unopened raw)
  else Result.map (fun state -> Recorded (F.carry series state)) (decode source ~epoch:head.epoch_id ~stamp:head.ts raw)

let from_row ?book series parent raw =
  Result.map (function Opening -> F.minimum series | Recorded state -> state.next_price) (prior ?book series parent raw)

let stored_price ?book store series ~parent =
  let* _, raw = row ?book store series parent in
  Lwt.return (from_row ?book series parent raw)

type block = { parent : H.t; book : Fee_opening.t; prices : (F.tariff * Z.t) list;
  work : (Fee_opening.work * Z.t) option; commit : string; origin : S.read_snapshot option }

let read_block book parent source =
  let* active = Lwt.return (Fee_opening.after book parent) in
  if not active then Lwt.return_error "work price is not active" else
  let* (tip : S.read_snapshot), origin, read = source () in
  let* () = empty_counter book read in
  let rec collect = function
    | [] -> Lwt.return_ok []
    | (tariff : F.tariff) :: rest ->
      let* raw = read (key tariff.priced) in
      let* price = Lwt.return (from_row ~book tariff.priced parent raw) in
      let* other = collect rest in
      Lwt.return_ok ((tariff, price) :: other) in
  let* prices = collect book.tariffs in
  let* work = match book.work with
    | None -> Lwt.return_ok None
    | Some terms ->
      let* raw = read (key terms.series) in
      let* price = Lwt.return (from_row ~book terms.series parent raw) in
      Lwt.return_ok (Some (terms, price)) in
  Lwt.return_ok {parent; book; prices; work; commit = tip.S.commit_hash; origin}

let stored_block store book ~parent =
  read_block book parent (fun () ->
    let* view = price_snapshot ~book store parent in
    if book.work <> None && not (Option.fold ~none:false ~some:(fun (old, _) -> old = parent) book.imported)
      && Option.fold ~none:false ~some:((<>) view.commit_hash) parent.irmin_commit
    then Lwt.return_error "fee parent commit differs" else Lwt.return_ok (view, None, value ~snapshot:view store))

let input_block store book parent =
  match book.Fee_opening.imported with
  | Some (old, opening) when old = parent && S.batch_open store ->
    let* tip = S.capture_read_snapshot store in
    if tip.state_root = opening.ledger then stored_block store book ~parent else
    let* batch = Lwt.return (S.save_batch store) in
    if tip.state_root <> H.ledger_state_root old || Some tip.commit_hash <> old.irmin_commit
      || tip.epoch_id <> Int64.of_int old.epoch_id
      || Irmin.Type.to_string S.Store.Hash.t (S.Store.Tree.hash batch.tree) <> opening.ledger
    then Lwt.return_error "opening fee ledger differs" else
    let read name =
      let* found = Lwt_result.ok (S.Store.Tree.find_tree batch.tree ["meta"; name]) in
      if Option.is_none found then Lwt.return_ok None else Lwt.return_error "fee window already open" in
    read_block book parent (fun () -> Lwt.return_ok (tip, Some tip, read))
  | _ -> stored_block store book ~parent

let pinned store book parent first =
  if first.parent <> parent || first.book <> book || not (Option.fold ~none:false
    ~some:(fun (old, _) -> old = parent) book.Fee_opening.imported)
  then Lwt.return_error "opening fee HEAD differs" else
  let* tip = S.capture_read_snapshot store in
  if Some tip.commit_hash <> parent.irmin_commit || tip.state_root <> H.ledger_state_root parent
    || tip.epoch_id <> Int64.of_int parent.epoch_id
  then Lwt.return_error "opening fee ledger differs" else Lwt.return_ok first

let block ?opening store book ~parent = match opening with
  | None -> stored_block store book ~parent
  | Some first -> pinned store book parent first

let price ?opening ?book store series ~parent = match opening, book with
  | None, _ -> stored_price ?book store series ~parent
  | Some first, Some book ->
    let* block = pinned store book parent first in
    Lwt.return (List.find_map (fun ((t : F.tariff), value) ->
      if t.priced = series then Some value else None) block.prices |> Option.to_result ~none:"opening fee series differs")
  | Some _, None -> Lwt.return_error "opening fee table unavailable"

let parent block = block.parent

let full block = Fee_opening.full block.book

let full_book = function Some block -> full block | None -> false

let tariff_for block op =
  List.find_opt (fun (tariff, _) -> Option.is_some (F.floor tariff op)) block.prices

let order_quote block (tx : Transaction.fee_order) =
  match tariff_for block tx.op_type with
  | None -> Error "fee order tariff is not assigned"
  | Some (tariff, price) ->
    Result.bind (F.quote tariff ~price tx) (fun quote ->
      if Z.gt quote.required tx.ou.max_fee then Error "fee order exceeds maximum" else Ok quote)

let required block tx =
  if Fee_opening.metered block.book tx.Transaction.op_type then Error "signed Program fee order required" else
  match tariff_for block tx.op_type with
  | Some (tariff, price) -> Result.map (fun (fee : F.quote) -> fee.required) (F.quote tariff ~price tx)
  | None when Fee_opening.full block.book && not (Fee_opening.signed block.book tx.op_type) -> Error "operation has no price"
  | None -> Ok (Transaction.ou_cost tx)

type ladder = { minimum : F.quote; recommended : Z.t; fast : Z.t; limit : Z.t; basis : F.basis }

let ladder block op ~wire_len =
  let ( let* ) = Result.bind in
  match tariff_for block op with
  | _ when Fee_opening.metered block.book op -> Error "signed Program fee order required"
  | None -> Error "operation has no price"
  | Some ((tariff : F.tariff), price) ->
    let level price = Result.map (fun (fee : F.quote) -> fee.required) (F.quote_size tariff ~price op ~wire_len) in
    let ahead windows = Result.bind (F.ahead tariff.priced.terms ~price ~windows) level in
    let* minimum = F.quote_size tariff ~price op ~wire_len in
    let* recommended = ahead 1 in
    let* fast = ahead 4 in
    let* limit = level (F.maximum tariff.priced) in
    Ok {minimum; recommended; fast; limit; basis = F.basis op}

let listed prices op = match prices with
  | Some block -> Fee_opening.full block.book && F.basis op = F.Listed
  | None -> false

let pays_refusal prices op = Option.fold ~none:false ~some:(fun block -> Fee_opening.pays_refusal block.book op) prices

let call_rate ?rules ~chain_id epoch prices = Fee_opening.book_rate ?rules ~chain_id epoch (Option.map (fun block -> block.book) prices)

let check_price prices = Option.bind prices (fun block ->
  List.find_map (fun ((tariff : F.tariff), price) ->
    if tariff.priced.lane = Resource_lanes.Pvac then Some price else None) block.prices)

let threshold prices tx = match prices with
  | Some block when Fee_opening.full block.book -> required block tx
  | _ -> Ok (Transaction.ou_cost tx)

let active rules epoch = match rules with
  | Some graph -> Rule_graph.table_started graph ~epoch && Option.is_some (Rule_graph.prices_at graph ~epoch:(Int64.to_int epoch))
  | None -> false

let matches rules ~chain_id ~epoch = function
  | None -> not (active rules epoch)
  | Some block -> active rules epoch && Option.fold ~none:false ~some:(fun graph ->
    chain_id = Rule_graph.chain_id graph && Fee_opening.current block.book graph ~epoch:(Int64.to_int epoch)
    && epoch = Int64.succ (Int64.of_int block.parent.epoch_id)) rules

let at_tip store block =
  let open Lwt.Syntax in
  let+ commit = S.get_commit_hash store in commit = Some block.commit

let current store block =
  if not (S.batch_open store) then Lwt.return_error "Program fee requires epoch batch" else
  let* same = Lwt_result.ok (at_tip store block) in
  if same then Lwt.return_ok () else Lwt.return_error "Program work parent differs"

let prefix block (terms : Fee_opening.work) =
  String.concat " " [terms.series.id; block.parent.state_root; string_of_int block.parent.epoch_id; ""]

let pending store block terms =
  let* raw = value store counter in
  match raw with
  | None -> Lwt.return_ok Z.zero
  | Some raw ->
    let lead = prefix block terms in
    if not (String.starts_with ~prefix:lead raw) then Lwt.return_error "Program work record differs" else
    let text = String.sub raw (String.length lead) (String.length raw - String.length lead) in
    begin match Z.of_string text with
    | n when Z.sign n >= 0 && n <= Z.of_int terms.limit && Z.to_string n = text -> Lwt.return_ok n
    | _ | exception Invalid_argument _ -> Lwt.return_error "Program work record differs" end

type ticket = { block : block; terms : Fee_opening.work; before : Z.t; reserve : F.reserve }

let program_terms ?target block ~rules op ~work =
  let ( let* ) = Result.bind in
  let epoch = block.parent.epoch_id + 1 and chain_id = Rule_graph.chain_id rules in
  let* () = if matches (Some rules) ~chain_id ~epoch:(Int64.of_int epoch) (Some block)
    then Ok () else Error "Program work parent differs" in
  let* terms, price = Option.to_result ~none:"Program price is not assigned" block.work in
  let* minimum = match op with
    | Transaction.ProgramExec | LegacyCall ->
      let* () = match target with
        | Some address -> Result.map ignore (Tx_envelope.program_destination rules ~epoch op address)
        | None when op = LegacyCall -> Error "call target required"
        | None -> Tx_envelope.program_call rules epoch in
      Ok terms.call_floor
    | ProgramDeploy | ProgramUpgrade ->
      let* limit = Rule_graph.deploy_capacity ~rules ~chain_id epoch in
      if Option.is_some limit then Ok terms.deploy_floor else Error "program deployment capacity not assigned"
    | _ -> Error "fee order is not a Program" in
  if Z.sign work <= 0 || Z.gt work (Z.of_int terms.limit) then Error "Program fee order terms differ"
  else Result.map (fun offer -> terms, offer) (F.work_offer ~minimum ~price ~work)

let program_offer ?target block ~rules op ~work = Result.map snd (program_terms ?target block ~rules op ~work)

let signed_reserve block ~rules scope wire =
  let ( let* ) = Result.bind in
  let* order = Tx_signature.read_order scope wire in
  let* () = Tx_payload.decode_message order in
  if order.nonce <= 0 then Error "Program fee order terms differ"
  else if Transaction.compiles_program order.op_type && not (Z.equal order.amount Z.zero)
  then Error "Program deployment value must be zero"
  else
    let* terms, offer = program_terms ~target:order.to_ block ~rules order.op_type ~work:order.ou.vm_budget in
    let* reserve = F.cover offer ~cap:order.ou.max_fee in Ok (order, terms, reserve)

let pool_order store block ~rules ~head wire =
  let parent = block.parent and network = Rule_graph.chain_id rules in
  let epoch = Int64.succ (Int64.of_int parent.epoch_id) in
  if S.batch_open store || head () <> Some parent || not (matches (Some rules) ~chain_id:network ~epoch (Some block))
  then Lwt.return_error "Program check parent differs" else
  let* same = Lwt_result.ok (at_tip store block) in
  if not same then Lwt.return_error "Program check parent differs" else
  let* scope = Lwt.return (Tx_signature.assigned (Some rules) ~chain_id:network ~epoch) in
  let* order, _, reserve = Lwt.return (signed_reserve block ~rules scope wire) in
  if head () <> Some parent || S.batch_open store then Lwt.return_error "Program check parent differs"
  else Lwt.return_ok (order, reserve)

let program_reserve store block ~rules ~parent wire =
  let chain_id = Rule_graph.chain_id rules and epoch = Int64.succ (Int64.of_int block.parent.epoch_id) in
  if parent <> block.parent || not (matches (Some rules) ~chain_id ~epoch (Some block)) then
    Lwt.return_error "Program work parent differs" else
  let* () = current store block in
  if Option.is_none block.work then Lwt.return_error "Program price is not assigned" else
  let* scope = Lwt.return (Tx_signature.assigned (Some rules) ~chain_id ~epoch) in
  let* order, terms, reserve = Lwt.return (signed_reserve block ~rules scope wire) in
  let* before = pending store block terms in
  if Z.gt (Z.add before reserve.work) (Z.of_int terms.limit) then Lwt.return_error "Program fee order terms differ" else
  Lwt.return_ok (order, reserve, {block; terms; before; reserve})

let program_charge store ticket ~used =
  let* () = current store ticket.block in
  let* before = pending store ticket.block ticket.terms in
  if not (Z.equal before ticket.before) then Lwt.return_error "Program work changed during execution" else
  let* payment = Lwt.return (F.settle ticket.reserve ~used) in
  let* () = Lwt_result.ok (S.set_meta store counter (prefix ticket.block ticket.terms ^ Z.to_string (Z.add before used))) in
  Lwt.return_ok payment

let due prices (tx : Transaction.t) = match prices with
  | None -> Ok {F.required = Transaction.ou_cost tx; charge = tx.ou}
  | Some block when Fee_opening.full block.book ->
    Result.bind (required block tx) (fun required -> F.due (F.basis tx.op_type) ~required ~signed:tx.ou)
  | Some block -> Result.bind (required block tx) (fun required ->
    if Z.lt tx.ou required then Error "verification fee is insufficient" else Ok {F.required; charge = tx.ou})

let check_offers block ~rules members =
  let chain_id = Rule_graph.chain_id rules and epoch = Int64.succ (Int64.of_int block.parent.epoch_id) in
  if not (matches (Some rules) ~chain_id ~epoch (Some block)) then Error "verification fee parent differs" else
  let scope = lazy (Tx_signature.assigned (Some rules) ~chain_id ~epoch) in
  let check_member = function
    | Transaction.Exact tx -> Result.map ignore (due (Some block) tx)
    | Budgeted _ when Option.is_none block.work -> Error "Program price is not assigned"
    | Budgeted _ as request -> Result.bind (Lazy.force scope) (fun mode ->
        Result.map (fun _ -> ()) (signed_reserve block ~rules mode (Transaction.request_wire request))) in
  let rec check = function
    | [] -> Ok ()
    | tx :: rest -> Result.bind (check_member tx) (fun () -> check rest) in
  check members

let execution store ~rules ~chain_id ~epoch ~root ~head members =
  if not (active rules epoch) then
    if List.exists (function Transaction.Budgeted _ -> true | Exact _ -> false) members
    then Lwt.return_error "Program price is not assigned" else Lwt.return_ok None
  else
  match rules, head () with
  | Some graph, Some parent when Rule_graph.chain_id graph = chain_id
    && epoch = Int64.succ (Int64.of_int parent.H.epoch_id)
    && H.matches_root root parent.state_root ->
    let* book = Lwt.return (Fee_opening.at graph ~epoch:(Int64.to_int epoch)) in
    let* book = Lwt.return (Option.to_result ~none:"verification prices unavailable" book) in
    let* block = input_block store book parent in
    let* () = Lwt.return (check_offers block ~rules:graph members) in
    if head () = Some parent then Lwt.return_ok (Some block) else Lwt.return_error "verification fee parent differs"
  | _ -> Lwt.return_error "verification fee parent differs"

let quote ?opening ?book store (tariff : F.tariff) ~parent tx =
  let* price = price ?opening ?book store tariff.priced ~parent in
  Lwt.return (F.quote tariff ~price tx)

let check ?opening ?book store tariff ~parent tx =
  let* fee = quote ?opening ?book store tariff ~parent tx in
  if Z.lt tx.Transaction.ou fee.required then Lwt.return_error "verification fee is insufficient"
  else Lwt.return_ok fee

type pin = { stable : Tx_envelope.entry option -> bool; head : H.t; required : Z.t; full : bool }

let pin ?opening store book ~head ~at tx =
  let* book = match at with
    | Some (graph, epoch) when Rule_graph.table_started graph ~epoch ->
      begin match Fee_opening.at ?book graph ~epoch:(Int64.to_int epoch) with
      | Ok book -> Lwt.return_ok book
      | Error reason ->
        Octra_log.warn "fee" "event = pin_book status = refused epoch = %Ld reason = %s" epoch reason;
        Lwt.return_error "verification fee parent differs"
      end
    | _ -> Lwt.return_ok book in
  if Option.fold ~none:false ~some:(fun b -> Fee_opening.metered b tx.Transaction.op_type &&
    Option.fold ~none:false ~some:(fun (graph, epoch) -> Rule_graph.table_started graph ~epoch
      && Rule_graph.balance_record graph = Some b.record) at) book then Lwt.return_error "signed Program fee order required"
  else if not (Fee_opening.assigned ?book at tx.op_type) then Lwt.return_ok None else
  match at, book, head () with
  | Some (rules, epoch), Some book, Some parent when Rule_graph.balance_record rules = Some book.Fee_opening.record
    && Int64.pred epoch = Int64.of_int parent.H.epoch_id ->
    let* tariff = Lwt.return (Fee_opening.select book parent tx.op_type |> Result.map_error (fun _ -> "verification fee parent differs")) in
    let* required = match tariff with
      | Some tariff -> Lwt_result.map (fun (fee : F.quote) -> fee.required) (Lwt_result.map_error (function "verification fee is insufficient" as why -> why
        | _ -> "verification fee parent unavailable") (check ?opening ~book store tariff ~parent tx))
      | None when Fee_opening.signed book tx.op_type ->
        Lwt.return (Result.bind (Fee_opening.meets_cost tx) (fun () -> Fee_opening.least_at ~book at tx))
      | None -> Lwt.return_error (if Fee_opening.full book then "operation has no price" else "verification fee parent unavailable") in
    let stable = function
      | Some (current, height) -> height = epoch && Fee_opening.current book current ~epoch:(Int64.to_int height)
        && head () = Some parent
      | None -> false in
    Lwt.return_ok (Some {stable; head = parent; required; full = Fee_opening.full book})
  | _ -> Lwt.return_error "verification fee parent differs"

type demand = { network : string; height : int64; root : string; used : (Resource_lanes.lane * Resource_lanes.used) list;
  flat : (Resource_lanes.lane * int) list }

let lane_load txs lane =
  List.length (List.filter (fun (tx : Transaction.t) ->
    Resource_lanes.of_op tx.op_type = lane && F.counts_load tx.op_type) txs)

let measured ~rules ~height ~parent_root txs receipts =
  let ( let* ) = Result.bind in
  if height < 0L || height > Int64.of_int32 Int32.max_int then Error "fee height outside range" else
  let network = Rule_graph.chain_id rules in
  if network = "octra-mainnet" && not (Rule_graph.table_started rules ~epoch:height) then
    Error "fee work needs the active opening" else
  let* calls, private_work, rate, enhanced_update = Fee_opening.gate_terms ~rules ~chain_id:network height in
  let gate = Preverify_commit.create ~calls ?private_work ~rate ~enhanced_update receipts in
  let payment tx = network = "octra-mainnet" && Tx_envelope.wallet_payment (Some rules) ~epoch:(Int64.to_int height) tx in
  if network = "octra-mainnet" && Option.is_none private_work && List.exists (fun tx -> Resource_lanes.private_unit tx.Transaction.op_type) txs
  then Error "private verification work is not assigned" else
  Preverify_commit.inspect ~payment gate txs (fun _ used -> {network; height; root = parent_root; used;
    flat = List.map (fun lane -> lane, lane_load txs lane) Resource_lanes.all})

let demand ~rules ~height ~parent_root ~confirmed receipts =
  let ( let* ) = Result.bind in
  let* rows = Tx_outcome.decode_final ~confirmed receipts in
  let* hosts = Rule_graph.host_names_at ~rules ~chain_id:(Rule_graph.chain_id rules) height in
  let* receipts = Preverify_commit.receipts_of_strings ?hosts rows.preverify |> Result.map_error (fun reason -> "receipt_parse:" ^ reason) in
  measured ~rules ~height ~parent_root (Tx_outcome.executed ~confirmed rows.rejections) receipts

let with_checks demand count =
  if count = 0 then demand else
  {demand with used = List.map (fun (lane, (used : Resource_lanes.used)) ->
    lane, if lane = Resource_lanes.Pvac then {used with proof = used.proof + count} else used) demand.used}

let units demand lane =
  Z.of_int (if Resource_lanes.preverify_managed lane then (List.assoc lane demand.used).Resource_lanes.proof
    else List.assoc lane demand.flat)

let plan ?origin ?book store (series : F.series) ~(parent : H.t) ~epoch_ts ~network ~height ~root ~work =
  if not (S.batch_open store) then Lwt.return_error "fee write requires epoch batch"
  else if network <> T.chain_id series.clock || height <> Int64.succ (Int64.of_int parent.epoch_id)
    || root <> parent.state_root then Lwt.return_error "fee work belongs to another block"
  else
    let* at = Lwt.return (T.fee_slot series.clock ~epoch_ts) in
    let* parent_ms = Lwt.return (Octra_consensus.Epoch_time.of_seconds parent.ts) in
    let* block_ms = Lwt.return (Octra_consensus.Epoch_time.of_seconds epoch_ts) in
    if block_ms < parent_ms then Lwt.return_error "fee block time precedes parent"
    else
      let* root, raw = match origin with
        | None -> row ?book store series parent
        | Some (tip : S.read_snapshot) ->
          let* commit = Lwt_result.ok (S.get_commit_hash store) in
          if commit = Some tip.commit_hash then Lwt.return_ok (tip.state_root, None)
          else Lwt.return_error "fee write parent differs" in
      let* base = Lwt_result.ok (S.state_hash store) in
      let* staged = leaf store series in
      if base <> root || staged <> raw then Lwt.return_error "fee write parent differs"
      else
        let* state = Lwt.return (prior ?book series parent raw) in
        let height = Int64.succ (Int64.of_int parent.epoch_id) in
        let* state = Lwt.return (match state with Opening -> F.open_window series ~height ~at ~work
          | Recorded state -> F.observe state ~height ~at ~work) in
        Lwt.return_ok state

let save store state = S.set_meta store (key state.F.series) (F.encode state)

let verification ?origin ?book store (series : F.series) ~parent ~epoch_ts demand =
  match series.lane with
  | Resource_lanes.Program | Program_deploy -> Lwt.return_error "lane has no verification price"
  | lane -> plan ?origin ?book store series ~parent ~epoch_ts ~network:demand.network ~height:demand.height
    ~root:demand.root ~work:(units demand lane)

let stage store series ~parent ~epoch_ts demand =
  let* state = verification store series ~parent ~epoch_ts demand in
  let* () = Lwt_result.ok (save store state) in
  Lwt.return_ok state

let close store block ~rules ~epoch_ts ~paid receipts =
  let height = Int64.succ (Int64.of_int block.parent.epoch_id) in
  if not (matches (Some rules) ~chain_id:(Rule_graph.chain_id rules) ~epoch:height (Some block)) then
    Lwt.return_error "verification fee record differs"
  else
    let rec debits = function
      | [] -> Ok ()
      | (tx, fee) :: rest ->
        Result.bind (due (Some block) tx) (fun (owed : F.due) ->
          if Z.equal fee owed.charge then debits rest else Error "verification fee debit differs") in
    let* () = Lwt.return (debits paid) in
    let* demand = Lwt.return (measured ~rules ~height ~parent_root:block.parent.state_root (List.map fst paid) receipts) in
    let* checks = block_checks store in
    let demand = with_checks demand checks in
    let* () = if checks = 0 then Lwt.return_ok () else Lwt_result.ok (S.remove_path store ["meta"; checked]) in
    let rec collect = function
      | [] -> Lwt.return_ok []
      | ((tariff : F.tariff), _) :: rest ->
        let* state = verification ?origin:block.origin ~book:block.book store tariff.priced ~parent:block.parent ~epoch_ts demand in
        let* other = collect rest in
        Lwt.return_ok (state :: other) in
    let* states = collect block.prices in
    let* states = match block.work with
      | None -> Lwt.return_ok states
      | Some (terms, _) ->
        let* () = current store block in
        let* work = pending store block terms in
        let* state = plan ?origin:block.origin ~book:block.book store terms.series ~parent:block.parent ~epoch_ts
          ~network:demand.network ~height ~root:demand.root ~work in
        let* () = Lwt_result.ok (S.remove_path store ["meta"; counter]) in
        Lwt.return_ok (state :: states) in
    Lwt_result.ok (Lwt_list.iter_s (save store) states)