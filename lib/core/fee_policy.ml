(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type split = {
  burned : Z.t;
  rewarded : Z.t;
}

let burn_numerator = Z.one
let burn_denominator = Z.of_int 5
let consensus_id = "fee_burn:1:5"

type market = {
  target : Z.t;
  capacity : Z.t;
  speed : Z.t;
  floor : Z.t;
  ceiling : Z.t;
}

type reserve = {
  minimum : Z.t;
  price : Z.t;
  work : Z.t;
  held : Z.t;
}

type payment = {
  charged : Z.t;
  refund : Z.t;
}

let market ~target ~capacity ~speed ~floor ~ceiling =
  if Z.sign target <= 0 || Z.lt capacity target || Z.sign speed <= 0
     || Z.sign floor <= 0 || Z.lt ceiling floor then
    Error "invalid fee policy"
  else Ok {target; capacity; speed; floor; ceiling}

let advance market ~price ~used =
  if Z.lt price market.floor || Z.gt price market.ceiling then
    Error "invalid unit price"
  else if Z.sign used < 0 || Z.gt used market.capacity then
    Error "invalid work total"
  else
    let delta = Z.sub used market.target in
    let change = Z.div
      (Z.mul price (Z.abs delta))
      (Z.mul market.target market.speed) in
    let next =
      if Z.sign delta > 0 then Z.add price (Z.max Z.one change)
      else if Z.equal used Z.zero then Z.sub price (Z.max Z.one change)
      else Z.sub price change in
    Ok (Z.min market.ceiling (Z.max market.floor next))

let ahead market ~price ~windows =
  let rec full price left =
    if left = 0 then Ok price
    else Result.bind (advance market ~price ~used:market.capacity) (fun next ->
      if Z.equal next price then Ok price else full next (left - 1)) in
  if windows < 0 then Error "invalid window count"
  else if Z.lt price market.floor || Z.gt price market.ceiling then Error "invalid unit price"
  else full price windows

type series = { terms : market; activation : int64; lane : Resource_lanes.lane; clock : Reward_time.schedule; id : string }
type window = { series : series; at : Reward_time.slot; height : int64; next_price : Z.t; work : Z.t }

let series terms ~budget ~activation ~lane ~clock =
  let groups = Z.max Z.one (Z.div terms.ceiling terms.speed) in
  let bits = Z.of_int (Z.numbits terms.ceiling) in
  let halves = Z.(succ (mul bits (succ (mul (of_int 2) terms.speed)))) in
  if activation < 0L || not (Reward_time.uses_finalized_clock clock) then Error "fee schedule differs"
  else if Z.gt (Z.min groups halves) (Z.of_int budget) then Error "fee window computation exceeds budget"
  else
    let fields = ["work_price"; Reward_time.identity clock; Resource_lanes.to_string lane; Int64.to_string activation]
      @ List.map Z.to_string [terms.target; terms.capacity; terms.speed; terms.floor; terms.ceiling] in
    let id = Digestif.SHA256.(to_hex (digest_string (String.concat " " fields))) in
    Ok {terms; activation; lane; clock; id}

let bind_work series ~record =
  let id = Octra_net.Hash_domain.hash_encoded_hex "octra:program_work_price" (fun out ->
    Octra_net.Oce1.put_string out record; Octra_net.Oce1.put_string out series.id) in
  {series with id}

let open_window series ~height ~(at : Reward_time.slot) ~work =
  if height <> series.activation || at.clock <> Reward_time.identity series.clock then
    Error "fee window opening differs"
  else if Z.sign work < 0 then Error "negative verified work"
  else Ok {series; at; height; next_price = series.terms.floor; work}

let encode state =
  String.concat " " [state.series.id; Int64.to_string state.height; Z.to_string state.at.index;
    Z.to_string state.next_price; Z.to_string state.work]

let minimum series = series.terms.floor
let maximum series = series.terms.ceiling

type tariff = { priced : series; floors : (Transaction.op_type * Z.t) list }
type due = { required : Z.t; charge : Z.t }
type quote = { minimum_fee : Z.t; surcharge : Z.t; required : Z.t }
type basis = Listed | Work

let basis = function
  | Transaction.CircleCall | Transaction.CircleDeploy | Transaction.CircleProgramUpdate -> Work
  | op when Resource_lanes.program_op op -> Work
  | _ -> Listed

let basis_label = function Listed -> "required" | Work -> "signed"

let service op = List.mem op Transaction.[ValidatorReady; ValidatorEvidence]

let sized op = List.mem op Transaction.[CircleAssetPut; CircleAssetPutEncrypted; CircleSealedSlotPut; CircleBalanceCellPut; CircleRegisterCellPut]

let counts_load op = not (service op)

let price_row = function
  | Transaction.Burn -> Transaction.Standard
  | Transaction.ProgramOwner | Transaction.CircleOwner -> Transaction.CircleSlotPolicyPut
  | op -> op

let floor tariff op = List.assoc_opt (price_row op) tariff.floors

let due basis ~required ~signed =
  if Z.lt signed required then Error "verification fee is insufficient"
  else Ok {required; charge = (match basis with Listed -> required | Work -> signed)}

let tariff_id series bytes =
  Octra_net.Hash_domain.hash_encoded_hex "octra:verification_prices" (fun buf ->
    Octra_net.Oce1.put_string buf series.id; Octra_net.Oce1.put_string buf bytes)

let floor_row lane = function
  | `List [`String name; `String text] ->
    begin match Transaction.op_type_of_string name, Z.of_string text with
    | Ok op, amount when price_row op = op && Resource_lanes.of_op op = lane && Z.sign amount > 0 && Z.to_string amount = text ->
      Some (name, (op, amount))
    | _ | exception Invalid_argument _ -> None
    end
  | _ -> None

let rec ascending = function
  | (first, _) :: ((second, _) :: _ as rest) -> String.compare first second < 0 && ascending rest
  | _ -> true

let read_tariff ?expected series raw =
  let invalid = Error "invalid verification tariffs" in
  if String.length raw > 4096 then invalid else
  let id = tariff_id series raw in
  if Option.fold ~none:false ~some:((<>) id) expected then Error "verification tariff digest differs"
  else
    match Yojson.Safe.from_string raw with
    | `List (_ :: _ as rows) ->
      let listed = List.filter_map (floor_row series.lane) rows in
      if List.length listed <> List.length rows || not (ascending listed) then invalid
      else if Yojson.Safe.to_string (`List rows) <> raw then Error "verification tariff encoding differs"
      else Ok {priced = {series with id}; floors = List.map snd listed}
    | _ | exception Yojson.Json_error _ -> invalid

let tariff series ~expected raw = read_tariff ~expected series raw

let opening_tariff series ~record raw =
  Result.map (fun table ->
    let id = Octra_net.Hash_domain.hash_encoded_hex "octra:opening_prices" (fun buf ->
      Octra_net.Oce1.put_string buf record; Octra_net.Oce1.put_string buf table.priced.id) in
    {table with priced = {table.priced with id}}) (read_tariff series raw)

let quote_size tariff ~price op ~wire_len =
  match floor tariff op with
  | None -> Error "operation not in verification tariffs"
  | Some floor ->
    let terms = tariff.priced.terms in
    if Z.lt price terms.floor || Z.gt price terms.ceiling then Error "invalid verification price" else
    if wire_len < 0 || wire_len > Sys.max_string_length then Error "invalid operation size" else
    let minimum_fee = if sized op then Z.max floor (Transaction.circle_asset_min_ou_from_wire_len wire_len) else floor in
    let surcharge = if service op then Z.zero else Z.sub price terms.floor in
    Ok {minimum_fee; surcharge; required = Z.add minimum_fee surcharge}

let quote tariff ~price tx =
  let wire_len = Option.fold ~none:0 ~some:String.length tx.Transaction.encrypted_data in
  quote_size tariff ~price tx.op_type ~wire_len

let restore series ~height ~(at : Reward_time.slot) raw =
  let invalid = Error "stored fee window differs" in
  match String.split_on_char ' ' raw with
  | [id; h; slot; price; work] when id = series.id && h = Int64.to_string height && slot = Z.to_string at.index
    && height >= series.activation && at.clock = Reward_time.identity series.clock ->
    begin try
      let next_price = Z.of_string price and work = Z.of_string work in
      let state = {series; at; height; next_price; work} in
      if Z.sign work < 0 || Z.lt next_price series.terms.floor || Z.gt next_price series.terms.ceiling
        || ((height = series.activation || Z.equal at.index Z.zero) && not (Z.equal next_price series.terms.floor))
        || encode state <> raw then invalid else Ok state
    with Invalid_argument _ -> invalid end
  | _ -> invalid

let carry series state =
  let terms = series.terms in
  let next_price = if Z.equal state.at.index Z.zero then terms.floor else Z.min terms.ceiling (Z.max terms.floor state.next_price) in
  {state with series; next_price}

let rec idle terms price windows =
  if Z.equal windows Z.zero || Z.equal price terms.floor then price else
  let step = Z.div price terms.speed in
  if Z.leq step Z.one then Z.max terms.floor (Z.sub price windows) else
  let span = Z.min windows Z.(succ (div (rem price terms.speed) step)) in
  let next = Z.max terms.floor Z.(sub price (mul span step)) in
  idle terms next (Z.sub windows span)

let observe state ~height ~(at : Reward_time.slot) ~work =
  if state.height = Int64.max_int || height <> Int64.succ state.height then Error "fee height is not consecutive"
  else if at.clock <> state.at.clock || Z.lt at.index state.at.index then Error "fee window clock differs"
  else if Z.sign work < 0 then Error "negative verified work"
  else if Z.equal at.index state.at.index then Ok {state with height; work = Z.add state.work work}
  else
    let used = Z.min state.series.terms.capacity state.work in
    Result.map (fun price ->
      let gaps = Z.pred (Z.sub at.index state.at.index) in
      {state with height; at; next_price = idle state.series.terms price gaps; work})
      (advance state.series.terms ~price:state.next_price ~used)

let work_offer ~minimum ~price ~work =
  if Z.sign minimum < 0 || Z.sign price <= 0 || Z.sign work < 0 then Error "invalid fee offer"
  else Ok {minimum; price; work; held = Z.max minimum (Z.mul price work)}

let cover reserve ~cap =
  if Z.sign cap < 0 then Error "invalid fee offer"
  else if Z.gt reserve.held cap then Error "fee cap exceeded" else Ok reserve

let reserve_work ~minimum ~price ~work ~cap =
  Result.bind (work_offer ~minimum ~price ~work) (fun reserve -> cover reserve ~cap)

let reserve ~price ~work ~cap = reserve_work ~minimum:Z.zero ~price ~work ~cap

let settle (reserve : reserve) ~used =
  if Z.sign used < 0 || Z.gt used reserve.work then
    Error "execution work exceeded"
  else
    let charged = Z.max reserve.minimum (Z.mul reserve.price used) in
    Ok {charged; refund = Z.sub reserve.held charged}

let split ~active fees =
  if Z.sign fees < 0 then
    Error "negative confirmed fees"
  else
    let burned =
      if active then
        Z.div
          (Z.mul fees burn_numerator)
          burn_denominator
      else
        Z.zero
    in
    Ok {
      burned;
      rewarded = Z.sub fees burned;
    }