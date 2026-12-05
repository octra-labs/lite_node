(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module T = Reward_time
module P = Reward_share
module B = Reward_fee_book
module S = Store_irmin
module Names = Map.Make (String)
module Payees = Set.Make (String)
module Ends = Map.Make (Z)
open Lwt.Syntax

let key = "reward_fee_accounts"
let pool_key = "reward_fee_pool"
let credit_key address = "reward_fee_credit:" ^ address
let unwrap = function Ok value -> value | Error reason -> failwith reason
let precision clock = P.factor (T.windows clock)

type carry = { opening : Z.t; rounding : Z.t; missed : Z.t; penalty : Z.t; owned : Z.t; funds : Z.t }
type state = { cursor : Z.t; carry : carry; earned : Z.t Names.t }

let zero = {opening = Z.zero; rounding = Z.zero; missed = Z.zero; penalty = Z.zero; owned = Z.zero; funds = Z.zero}

let save write clock cursor c =
  write key (B.words ("stake_rate" :: T.identity clock :: List.map Z.to_string
    [precision clock; cursor; c.opening; c.rounding; c.missed; c.penalty; c.owned; c.funds]))

let load store clock cursor =
  let+ raw = S.get_meta store key in
  match Option.map B.parse raw with
  | None when Z.equal cursor Z.zero -> zero
  | Some ["stake_rate"; identity; unit; edge; a; b; c; d; owned; funds] ->
    let scale = precision clock in
    let opening = B.number a and rounding = B.number b in
    B.check (identity = T.identity clock && B.number unit = scale && B.number edge = cursor);
    let i = Z.erem cursor (Z.of_int (T.windows clock)) in
    let limit = Z.pred Denomination.max_supply in
    B.check (Z.leq opening (Z.mul (Z.of_int (T.windows clock)) limit) && Z.leq rounding (Z.mul i limit));
    {opening; rounding; missed = B.number c; penalty = B.number d;
      owned = B.number owned; funds = B.number funds}
  | _ -> failwith "invalid fee accounts"

let traversal clock progress spans =
  let scale = precision clock in
  let n = Z.of_int (T.windows clock) in
  let at window = Z.add progress.T.first_slot (Z.of_int window) in
  let start = at progress.before and edge = at progress.through and stop = at progress.horizon in
  let prefix opening index = Z.ediv (Z.mul opening index) n in
  let add limit (left, map) (right, weight) =
    B.check (Z.lt left right && Z.leq right limit && Z.sign weight > 0
      && Z.leq weight Denomination.max_supply);
    right, Ends.add right weight map in
  let active = List.fold_left (fun ((left, _) as range) (part : T.part) ->
    B.check (Z.equal left (at part.first));
    add edge range (at part.stop, part.stake)) (start, Ends.empty) progress.parts in
  B.check (Z.equal (fst active) edge);
  let last, weights = List.fold_left (add stop) active spans in
  B.check (Z.equal last stop);
  let interval cursor =
    match Ends.find_first_opt (fun right -> Z.gt right cursor) weights with
    | Some row -> row
    | None -> failwith "fee window exceeds close" in
  let empty total ticks =
    let _, rest = P.fee_rate ticks total |> unwrap in
    Z.sub ticks rest in
  let advance cursor carry earned =
    let carry = if Z.equal (Z.erem cursor n) Z.zero then
      {carry with opening = carry.rounding; rounding = Z.zero} else carry in
    {cursor; carry; earned} in
  let slot state amount =
    let i = Z.erem state.cursor n and c = state.carry in
    let ticks = Z.add (Z.mul amount scale) (Z.sub (prefix c.opening (Z.succ i)) (prefix c.opening i)) in
    let c, earned = if Z.equal ticks Z.zero then c, state.earned
      else if Z.geq state.cursor edge then
        let _, weight = interval state.cursor in
        let missed = empty weight ticks in
        {c with missed = Z.add c.missed missed; rounding = Z.add c.rounding (Z.sub ticks missed)}, state.earned
      else
        let id = T.slot_at clock state.cursor |> unwrap in
        let row = P.fee_window progress ~slot:id ~ticks |> unwrap in
        let earned = List.fold_left (fun names (who, value) ->
          Names.update who (fun before -> Some (Z.add (Option.value ~default:Z.zero before) value)) names)
          state.earned row.earned in
        {c with missed = Z.add c.missed row.missing; penalty = Z.add c.penalty row.disqualified;
          rounding = Z.add c.rounding row.rounding}, earned in
    advance (Z.succ state.cursor) c earned in
  let rec skip state finish =
    if Z.gt state.cursor finish then failwith "fee cursor exceeds close" else
    if Z.equal state.cursor finish then state else
    let c = state.carry in
    if Z.lt state.cursor edge && Z.sign c.opening > 0 then skip (slot state Z.zero) finish else
    let right, stake = interval state.cursor in
    let stop = Z.min finish right in
    let opening, rounding, missed = P.empty_span ~width:n ~first:state.cursor ~stop ~stake
      ~opening:c.opening ~rounding:c.rounding |> unwrap in
    skip {state with cursor = stop; carry = {c with opening; rounding; missed = Z.add c.missed missed}} finish in
  let stage state index amount = slot (skip state index) amount in
  stage, skip

let part_payees parts =
  List.fold_left (fun names (part : T.part) ->
    List.fold_left (fun names member -> Payees.add member.T.address names) names part.members)
    Payees.empty parts

let transfer ~payees ~clock ~progress ~spans ~store ~write ~pool ~held =
  B.check (progress.T.time_policy = T.identity clock);
  let names = List.fold_left (fun names name ->
    if name = "" || Payees.mem name names then failwith "invalid fee payees";
    Payees.add name names) Payees.empty payees in
  if not (Payees.subset (part_payees progress.parts) names) then failwith "fee payees omit assigned members";
  let scale = precision clock in
  let n = Z.of_int (T.windows clock) in
  let start = Z.add progress.T.first_slot (Z.of_int progress.before) in
  let stop = Z.add progress.first_slot (Z.of_int progress.horizon) in
  let* book = B.load store clock pool in
  let* saved = load store clock start in
  if Z.gt (Z.add pool saved.funds) held then failwith "fee funds exceed escrow";
  let stage, skip = traversal clock progress spans in
  let* book, state = B.take store ~start ~stop book stage {cursor = start; carry = saved; earned = Names.empty} in
  let state = skip state stop in
  let c = state.carry in
  let liability x = Z.sub x.carry.opening (Z.ediv (Z.mul x.carry.opening (Z.erem x.cursor n)) n)
    |> Z.add x.carry.rounding in
  let loss c = Z.add c.missed c.penalty in
  let fresh = Z.mul scale (Z.sub pool (B.balance book)) in
  let earned = Names.fold (fun _ value sum -> Z.add sum value) state.earned Z.zero in
  let prior = {state with cursor = start; carry = saved} in
  let check_funds state =
    let c = state.carry in
    if Z.mul c.funds scale <> Z.add c.owned (Z.add (liability state) (Z.erem (loss c) scale)) then
      failwith "fee claims differ from escrow" in
  check_funds prior;
  B.check (Z.add fresh (liability prior) = Z.add earned (Z.add (liability state) (Z.sub (loss c) (loss saved))));
  let final = Z.equal (Z.erem stop n) Z.zero in
  let* rows = Lwt_list.map_s (fun address ->
    let name = credit_key address in
    let* raw = S.get_meta store name in
    let before = Option.fold ~none:Z.zero ~some:B.number raw in
    let ticks = Z.add before (Option.value ~default:Z.zero (Names.find_opt address state.earned)) in
    let paid, credit = if final then Z.ediv_rem ticks scale else Z.zero, ticks in
    let+ () = if Z.equal credit before then Lwt.return_unit else write name (Z.to_string credit) in
    address, before, paid) (Payees.elements names) in
  let before, paid = List.fold_left (fun (sum, paid) (_, a, b) -> Z.add sum a, Z.add paid b)
    (Z.zero, Z.zero) rows in
  if Z.gt before saved.owned then failwith "fee credits exceed attributed ticks";
  let burn = Z.sub (Z.ediv (loss c) scale) (Z.ediv (loss saved) scale) in
  let owned = Z.sub (Z.add saved.owned earned) (Z.mul paid scale) in
  let funds = Z.sub (Z.add saved.funds (Z.sub pool (B.balance book))) (Z.add paid burn) in
  B.check (Z.sign owned >= 0 && Z.sign funds >= 0);
  check_funds {state with carry = {c with owned; funds}};
  let* () = save write clock stop {c with owned; funds} in
  let* () = B.save write clock book in
  let+ () = write pool_key (Z.to_string (B.balance book)) in
  List.map (fun (who, _, paid) -> who, paid) rows, burn, Z.add (B.balance book) funds