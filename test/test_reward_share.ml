(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module T = Octra_core.Reward_time
module R = Octra_core.Reward_cycle
module P = Octra_core.Reward_share
module C = Octra_consensus.C_types
module E = Mirage_crypto_ec.Ed25519
module S = Octra_core.Store_irmin
module F = Octra_core.Reward_fee_settle
module B = Octra_core.Reward_fee_book

let z = Z.of_int
let fine n = Z.mul (z n) (P.factor 4)
let ok = function Ok value -> value | Error reason -> failwith reason
let require name value = if not value then failwith name
let key index = E.priv_of_octets (Digestif.SHA256.(to_raw_string
  (digest_string ("reward-share-" ^ string_of_int index)))) |> Result.get_ok
let address index = "signer-" ^ string_of_int index
let member index = C.{address = address index; pubkey = E.pub_of_priv (key index) |> E.pub_to_octets}
let validators weights = List.mapi (fun index weight -> member index, z weight) weights
  |> C.make_weighted_validator_set |> ok
let clock = T.schedule ~chain_id:"reward-share-test" ~origin_ms:Z.zero ~window_ms:(z 60000)
  ~grace_ms:(z 120000) ~skew_ms:(z 2000) ~windows:4 |> ok
let policy = R.timed_policy ~clock ~scale:(z 10) ~year_seconds:(z 240)
  ~stake_rate:(Z.one, Z.one) ~capacity_rate:(Z.one, Z.one) |> ok
let head = T.{height = 10L; root = String.make 64 'a'}

let setup ?(period = 0L) weights =
  let validators = validators weights in
  let stake = List.fold_left ( + ) 0 weights |> z in
  let money = R.create policy ~supply:(z 1000000)
    ~remaining:(Z.sub Octra_core.Denomination.max_supply (z 1000000)) ~credit:Z.zero |> ok
    |> fun state -> R.start_period state ~id:period ~stake |> ok in
  let time = T.create clock ~period ~first:0 ~opening:(Option.get money.period).opening ~validators |> ok in
  let credits = List.mapi (fun index _ -> address index, Z.zero) weights in
  let shares = P.start ~carry:Z.zero money ~validators ~credits |> ok in
  validators, money, time, shares

let note state window index =
  let slot = Int64.to_int (T.period_id state) * T.windows clock + window in
  let proof = T.sign_work state ~key:(key index) ~window ~head
    ~now_ms:(z (slot * 60000 + 30000)) |> ok in
  T.note state ~window ~head proof |> ok

let close ?cut signers through money time =
  let reward_hash = R.commitment money in
  let now = Int64.to_int (T.period_id time) * 240000 + through * 60000 + 122000 in
  let votes = List.map (fun index ->
    let signature = T.sign_clock time ~key:(key index) ~now_ms:(z now) ~through |> ok in
    T.{through; signature}) signers in
  T.close_clocks ?cut time ~through ~reward_hash votes |> ok

let advance ?cut signers through (money, time, shares) =
  let time, progress = close ?cut signers through money time in
  let shares, payment = P.advance shares ~money ~progress |> ok in
  let next, issue = R.settle money ~progress ~paid:[] ~burned:Z.zero |> ok in
  require "repeated share settlement accepted"
    (Result.is_error (P.advance shares ~money:next ~progress));
  (next, time, shares), payment, issue.issued

let sum amounts = List.fold_left (fun total (_, amount) -> Z.add total amount) Z.zero amounts
let add left right = List.map (fun (name, amount) -> name, Z.add amount (List.assoc name right)) left

let test_members () =
  let validators, money, time, shares = setup [40; 30; 20; 10] in
  let time = List.fold_left (fun state index -> note state 0 index) time [0; 1; 2] in
  let (next, time, pending), accrual, issued = advance [0; 1; 3] 1 (money, time, shares) in
  require "partial close released cash" (sum accrual.amounts = Z.zero);
  require "partial work claims differ" (List.map snd accrual.credits = List.map fine [100; 75; 50; 0]);
  require "unpaid issuance differs" (issued = z 25 && accrual.liability = fine 250 && accrual.loss = Z.zero);
  let check raw = P.decode next ~validators (Yojson.Safe.to_string raw) in
  let raw = P.encode pending |> Yojson.Safe.from_string |> Yojson.Safe.Util.to_list in
  require "prior issue record accepted" (Result.is_error (check (`List (`String "period_cash" :: List.tl raw))));
  let accounts change = match List.rev raw with
    | rows :: `List [a; b; c; d] :: scope ->
      check (`List (List.rev (rows :: `List (change a b c d) :: scope)))
    | _ -> failwith "invalid issuance test accounts" in
  require "extra issue loss accepted" (accounts (fun a b _ d -> [a; b; `String (Z.to_string (Z.succ (fine 25))); d])
    = Error "issuance accounts differ");
  require "excess issue dust accepted" (accounts (fun a _ c d -> [a; `String "100"; c; d])
    = Error "saved reward share scope differs");
  require "leading zero in issuance amount accepted" (Result.is_error (accounts (fun _ b c d -> [`String "00"; b; c; d])));
  let replace credit = match List.rev raw with
    | `List (`List [name; seen; _] :: rest) :: scope ->
      check (`List (List.rev (`List (`List [name; seen; `String credit] :: rest) :: scope)))
    | _ -> failwith "invalid share test state" in
  require "lost accrued claim accepted" (replace (Z.to_string (Z.pred (fine 100))) = Error "saved reward credit differs");
  require "extra accrued unit accepted" (replace (Z.to_string (fine 110)) = Error "saved reward credit differs");
  let pending = check (`List raw) |> ok in
  let _, paid, later = advance [0; 1; 3] 4 (next, time, pending) in
  require "work signer omitted from payout" (List.assoc (address 2) paid.amounts = z 5);
  require "close signer paid without work" (List.assoc (address 3) paid.amounts = Z.zero);
  require "weight share differs" (List.assoc (address 0) paid.amounts = z 10);
  require "unassigned reward redistributed" (sum paid.amounts = z 22 && later = Z.zero
    && paid.liability = fine 5 && paid.loss = fine 25 && paid.carry = Z.zero)

let test_issue_cash report =
  let policy = R.timed_policy ~clock ~scale:(z 10) ~year_seconds:(z 240)
    ~stake_rate:(z 7, z 13) ~capacity_rate:(Z.one, Z.one) |> ok in
  let initial = R.create policy ~supply:(z 1000000)
    ~remaining:(Z.sub Octra_core.Denomination.max_supply (z 1000000)) ~credit:Z.zero |> ok in
  let roster = validators [7; 7; 7; 7] and ids = List.init 4 Fun.id in
  let periods = [[7; 14; 5; 13]; [11; 15; 0; 12]] in
  let pay (money, credits, cash, loss, carry, history) (id, masks) =
    let money = R.start_period money ~id ~stake:roster.total_weight |> ok in
    let time = T.create clock ~period:id ~first:0 ~opening:(Option.get money.period).opening ~validators:roster |> ok in
    let shares = P.start ~carry money ~validators:roster ~credits |> ok in
    let window ((money, time, shares), cash, loss, _, rows) (i, mask) =
      let marked = List.filter (fun k -> mask land (1 lsl k) <> 0) ids in
      let time = List.fold_left (fun time signer -> note time i signer) time marked in
      let (next, time, shares), payment, issued = advance ids (i + 1) (money, time, shares) in
      let burn, loss = Z.ediv_rem (Z.add loss payment.loss) (P.precision policy) in
      let next = R.burn next burn |> ok in
      let cash = Z.sub (Z.add cash issued) (Z.add (sum payment.amounts) burn) in
      let restored = P.decode next ~validators:roster (P.encode shares) |> ok in
      let row = [issued; next.credit; burn; loss; cash; payment.liability; payment.carry]
        @ List.map snd payment.amounts @ List.map snd payment.credits in
      (next, time, restored), cash, loss, payment.carry, String.concat "," (List.map Z.to_string row) :: rows in
    let (money, _, shares), cash, loss, carry, rows = List.fold_left window
      ((money, time, shares), cash, loss, carry, history) (List.mapi (fun i mask -> i, mask) masks) in
    money, P.credits shares, cash, loss, carry, rows in
  let _, _, _, _, _, rows = List.fold_left pay
    (initial, List.map (fun i -> address i, Z.zero) ids, Z.zero, Z.zero, Z.zero, [])
    (List.mapi (fun i row -> Int64.of_int i, row) periods) in
  let rows = List.rev rows in
  require "issue cash history differs" (rows = [
    "3,7,0,0,3,148000000000000000,20,0,0,0,0,36999999999999995,36999999999999995,36999999999999995,0";
    "4,5,0,0,7,300000000000000000,36,0,0,0,0,36999999999999995,74999999999999991,74999999999999991,37999999999999996";
    "0,5,0,0,7,300000000000000000,36,0,0,0,0,36999999999999995,74999999999999991,74999999999999991,37999999999999996";
    "4,2,2,31999999999999986,4,136000000000000014,56,1,1,2,1,33999999999999990,34999999999999991,31999999999999986,34999999999999991";
    "3,9,0,31999999999999986,7,284000000000000014,48,0,0,0,0,70999999999999992,71999999999999993,31999999999999986,71999999999999993";
    "4,7,0,31999999999999986,11,436000000000000014,36,0,0,0,0,108999999999999995,109999999999999996,69999999999999989,109999999999999996";
    "0,7,0,31999999999999986,11,436000000000000014,36,0,0,0,0,108999999999999995,109999999999999996,69999999999999989,109999999999999996";
    "0,7,1,28999999999999988,3,119000000000000012,36,2,2,1,2,28999999999999995,29999999999999996,29999999999999989,29999999999999996";
  ]);
  if report then List.iter (Printf.printf "row = %s\n") rows

let test_partition () =
  let validators, money, time, shares = setup [7; 7; 7; 7] in
  let time = List.fold_left (fun state window ->
    List.fold_left (fun state index -> note state window index) state [0; 1; 2]) time [0; 1; 2; 3] in
  let (whole, _, whole_shares), whole_pay, whole_issued = advance [1; 2; 3] 4 (money, time, shares) in
  let ((money, time, shares), first, issued) = advance [1; 2; 3] 1 (money, time, shares) in
  Test_workspace.with_dir "reward-share" (fun directory ->
    let path = Filename.concat directory "store" in
    let store = Lwt_main.run (S.open_store path) in
    Lwt_main.run (S.set_meta store "shares" (P.encode shares));
    Lwt_main.run (S.close store);
    let store = Lwt_main.run (S.open_store path) in
    let raw = Lwt_main.run (S.get_meta store "shares") |> Option.get in
    Lwt_main.run (S.close store);
    let shares = P.decode money ~validators raw |> ok in
    let (last, _, last_shares), rest, rest_issued = advance [1; 2; 3] 4 (money, time, shares) in
    require "share settlement depends on epochs" (whole = last && P.encode whole_shares = P.encode last_shares);
    require "share rounding depends on epochs" (whole_pay.amounts = add first.amounts rest.amounts);
    require "share credits lost on restart" (whole_pay.credits = rest.credits);
    require "share issuance differs" (whole_issued = Z.add issued rest_issued);
    require "issue loss differs" (whole_pay.loss = rest.loss && whole_pay.carry = rest.carry);
    let credits = sum rest.credits in
    require "share conservation differs"
      (Z.mul (fine 10) whole_issued = Z.add (Z.mul (fine 10) (sum whole_pay.amounts))
        (Z.add credits (Z.add whole_pay.carry whole_pay.loss)));
    require "saved duplicate share accepted"
      (Result.is_error (P.decode money ~validators "[]")))

let test_split () =
  let run weights =
    let _, money, time, shares = setup weights in
    let indices = List.mapi (fun index _ -> index) weights in
    let time = List.fold_left (fun state window ->
      List.fold_left (fun state index -> note state window index) state indices) time [0; 1; 2; 3] in
    let _, pay, _ = advance indices 4 (money, time, shares) in
    pay in
  let whole = run [100; 70] and split = run [100; 30; 40] in
  require "splitting stake increased payout"
    (Z.geq (List.assoc (address 1) whole.amounts)
      (Z.add (List.assoc (address 1) split.amounts) (List.assoc (address 2) split.amounts)))

let test_penalty_window () =
  let set, opening, time, shares = setup [7; 7; 7; 7] in
  let mark time = List.fold_left (fun time window ->
    List.fold_left (fun time i -> note time window i) time [0; 1; 2]) time [0; 1; 2; 3] in
  let state = opening, mark time, shares in
  let close stamp =
    let cut name = if name = address 0 then Some stamp else None in
    advance ~cut [1; 2; 3] in
  List.iter (fun (stamp, halves) ->
    let (_, pay, issued) = close stamp 4 state in
    let value i = Z.add (Z.mul (fine 10) (List.assoc (address i) pay.amounts))
      (List.assoc (address i) pay.credits) in
    let due = Z.div (fine halves) (z 2) in
    require "penalty window edge differs" (value 0 = due);
    require "penalty changed quorum work" (issued = z 28 && value 1 = fine 70 && value 2 = fine 70);
    require "penalty redistributed missing work" (value 3 = Z.zero && pay.loss = Z.sub (fine 140) due))
    [0L, 0; 59999L, 0; 60000L, 35; 60001L, 35; 119999L, 35; 120000L, 70;
     190000L, 105; 240000L, 140];
  let ((whole, _, last), paid, issued) = close 190000L 4 state in
  let (money, time, prior), first, first_issue = advance [1; 2; 3] 1 state in
  let restored = P.decode money ~validators:set (P.encode prior) |> ok in
  let time = T.decode clock ~validators:set (T.encode time) |> ok in
  let (split, _, final), rest, rest_issue = close 190000L 4 (money, time, restored) in
  require "precut payment depends on close" (whole = split && P.encode last = P.encode final
    && paid.amounts = add first.amounts rest.amounts && issued = Z.add first_issue rest_issue
    && paid.loss = Z.add first.loss rest.loss);
  let next = R.start_period whole ~id:1L ~stake:(z 28) |> ok in
  let time = T.create clock ~period:1L ~first:0 ~opening:(Option.get next.period).opening ~validators:set |> ok in
  let shares = P.start ~carry:paid.carry next ~validators:set ~credits:paid.credits |> ok in
  let _, later, _ = close 190000L 4 (next, mark time, shares) in
  require "old penalty repeated its window" (List.assoc (address 0) later.amounts = Z.zero
    && List.assoc (address 0) later.credits = Z.div (fine 5) (z 2))

let test_sets () =
  List.iter (fun count ->
    let _, money, time, shares = setup (List.init count (fun _ -> 100)) in
    let indices = List.init ((count * 2 / 3) + 1) Fun.id in
    let time = List.fold_left (fun state index -> note state 0 index) time indices in
    let _, pay, issued = advance indices 4 (money, time, shares) in
    require "missing members received reward"
      (List.for_all (fun index -> List.assoc (address index) pay.amounts = Z.zero)
        (List.init (count - List.length indices) (fun index -> index + List.length indices)));
    require "set shares exceed issue" (Z.leq (sum pay.amounts) issued)) [20; 100; 1000]

let test_credit () =
  let validators, money, time, shares = setup [7; 7; 7; 7] in
  let time = List.fold_left (fun state index -> note state 0 index) time [0; 1; 2] in
  let (money, _, shares), pay, _ = advance [1; 2; 3] 4 (money, time, shares) in
  let next = R.start_period money ~id:1L ~stake:(z 28) |> ok in
  let opened = P.start ~carry:pay.carry next ~validators ~credits:pay.credits |> ok in
  let start carry = P.start ~carry next ~validators ~credits:pay.credits in
  List.iter (fun carry -> require "invalid opening carry accepted" (start carry = Error "invalid issuance carry"))
    [Z.minus_one; P.factor (T.windows clock)];
  require "period opening lost credit" (P.credits opened = P.credits shares);
  require "carried share is not fractional" (Z.sign (List.assoc (address 0) pay.credits) > 0);
  require "duplicate carry accepted"
    (Result.is_error (P.start ~carry:pay.carry next ~validators ~credits:((address 0, Z.one) :: pay.credits)));
  let wrong = R.start_period money ~id:1L ~stake:(z 280) |> ok in
  require "unfunded reward quota accepted"
    (Result.is_error (P.start ~carry:pay.carry wrong ~validators ~credits:pay.credits));
  require "unfunded saved quota accepted"
    (Result.is_error (P.decode wrong ~validators (P.encode opened)))

let test_empty_ranges () =
  let rec count i last f =
    if i <= last then (f i; count (i + 1) last f) in
  count 1 5 (fun width -> count 1 9 (fun stake -> count 0 40 (fun carry ->
    count 0 (width - 1) (fun first ->
      let rounding = first * (stake - 1) in
      let rec one cursor opening dust missed = function
        | 0 -> z opening, z dust, z missed
        | left ->
          let i = cursor mod width in
          let amount = opening * (i + 1) / width - opening * i / width in
          let lost = amount / stake * stake in
          let dust = dust + amount - lost in
          let opening, dust = if i + 1 = width then dust, 0 else opening, dust in
          one (cursor + 1) opening dust (missed + lost) (left - 1) in
      count 1 (3 * width + 2) (fun length ->
        let measured = P.empty_span ~width:(z width) ~first:(z first) ~stop:(z (first + length))
          ~stake:(z stake) ~opening:(z carry) ~rounding:(z rounding) |> ok in
        require "empty range differs from single windows" (measured = one first carry rounding 0 length))))))

let test_issue_skip () =
  let opening, money, time, _ = setup [100000; 100000; 100000; 100000] in
  let middle = validators [7; 7; 7; 7] and last = validators [11; 11; 11; 11] in
  let credits = List.init 4 (fun i -> address i, z (i + 1)) in
  let initial = z 1316704 in
  let shares = P.start ~carry:initial money ~validators:opening ~credits |> ok in
  let proof cash state through work =
    let votes = List.init 3 (fun i ->
      let signature = T.sign_clock state ~key:(key i) ~now_ms:(z 10000000) ~through |> ok in
      T.{through; signature}) in
    snd (T.close_clocks ~work state ~through ~reward_hash:(R.commitment cash) votes |> ok) in
  let step cash period roster remainder work =
    let cash = R.start_period cash ~id:period ~stake:roster.C.total_weight |> ok in
    let state = T.create clock ~period ~first:0 ~opening:(Option.get cash.period).opening ~validators:roster |> ok in
    let shares = P.start ~carry:remainder cash ~validators:roster ~credits |> ok in
    let signed = proof cash state 4 work in
    let _, paid = P.advance shares ~money:cash ~progress:signed |> ok in
    let next, mint = R.settle cash ~progress:signed ~paid:[] ~burned:Z.zero |> ok in
    require "empty period issued or paid" (mint.issued = Z.zero && sum paid.amounts = Z.zero && paid.credits = credits);
    next, paid in
  let signed = proof money time 12 [4, opening] in
  let jump spans = P.advance ~spans shares ~money ~progress:signed in
  let _, jumped = jump [z 5, z 400000; z 7, z 28; z 12, z 44] |> ok in
  let first = proof money time 4 [4, opening] in
  let _, p0 = P.advance shares ~money ~progress:first |> ok in
  let next, mint = R.settle money ~progress:first ~paid:[] ~burned:Z.zero |> ok in
  let next, p1 = step next 1L opening p0.carry [1, opening; 3, middle; 4, last] in
  let _, p2 = step next 2L last p1.carry [4, last] in
  require "signed empty closes differ" (mint.issued = Z.zero && p0.carry = initial && p1.carry = z 329204
    && p2.carry = z 84 && jumped.carry = p2.carry && jumped.loss = Z.add p0.loss (Z.add p1.loss p2.loss)
    && jumped.loss = Z.sub initial (z 84) && jumped.liability = Z.add (sum credits) (z 84)
    && jumped.credits = p2.credits && jumped.amounts = p2.amounts);
  require "incomplete empty history accepted" (List.for_all (fun rows -> Result.is_error (jump rows))
    [[]; [z 11, z 28]; [z 7, Z.zero; z 12, z 44]; [z 8, z 28; z 7, z 44; z 12, z 44]]);
  let result = P.empty_span ~width:(z 4) ~first:(z 12) ~stop:(z 1000000003) ~stake:(z 44)
    ~opening:p2.carry ~rounding:Z.zero |> ok in
  require "long empty interval differs" (result = (z 84, z 63, Z.zero))

let test_fee_rate () =
  let cap = Octra_core.Denomination.max_supply in
  let max_clock = T.schedule ~chain_id:"many-windows" ~origin_ms:Z.zero ~window_ms:(z 60000)
    ~grace_ms:(z 120000) ~skew_ms:(z 2000) ~windows:4096 |> ok in
  let scale = F.precision max_clock in
  require "fee precision differs" (scale = Z.of_string "4096000000000000000");
  require "fee precision lost smallest share" (P.fee_rate scale cap = Ok (z 4096, Z.zero));
  require "invalid fee stake accepted" (List.for_all (fun weight ->
    Result.is_error (P.fee_rate Z.one weight)) [Z.zero; Z.minus_one; Z.succ cap]);
  let _, rest = P.fee_rate (Z.pred scale) cap |> ok in
  require "fee carry reached one unit" (rest = Z.pred cap && Z.lt (Z.mul rest (z 4096)) scale)

let test_fee_window () =
  let _, money, time, _ = setup ~period:2L [4; 5; 3; 4] in
  let time = List.fold_left (fun time (window, names) -> List.fold_left (fun time i -> note time window i) time names)
    time [0, [0; 1; 2]; 1, [1; 2; 3]; 2, [0; 1]] in
  let close money time through =
    let votes = List.map (fun i ->
      let signature = T.sign_clock time ~through ~key:(key i) ~now_ms:(z 1000000) |> ok in
      T.{through; signature}) [0; 1; 2] in
    let cut name = if name = address 1 then Some 540000L else None in
    let time, progress = T.close_clocks ~cut time ~through ~reward_hash:(R.commitment money) votes |> ok in
    let next, _ = R.settle money ~progress ~paid:[] ~burned:Z.zero |> ok in
    next, time, progress in
  let slot clock epoch_ts = T.fee_slot clock ~epoch_ts |> ok in
  let allocate progress stamp = P.fee_window progress ~slot:(slot clock stamp) ~ticks:(z 101) in
  let final, _, whole = close money time 3 in
  let next, time, first = close money time 1 in
  let split, _, rest = close next time 3 in
  require "fee close changed issuance" (R.encode final = R.encode split);
  let check progress stamp names missing disqualified =
    let fees = allocate progress stamp |> ok in
    require "fee window paid other work"
      (List.sort compare fees.earned = List.sort compare (List.map (fun (i, n) -> address i, z n) names));
    require "missing fee work differs" (fees.missing = z missing);
    require "penalty fee work differs" (fees.disqualified = z disqualified);
    require "fee window rounding differs" (fees.rounding = z 5
      && Z.add (sum fees.earned) (Z.add fees.rounding (Z.add fees.missing fees.disqualified)) = z 101) in
  List.iter (fun progress -> check progress 539.999 [0, 24; 1, 30; 2, 18] 24 0) [whole; first];
  List.iter (fun progress ->
    check progress 540. [2, 18; 3, 24] 24 30;
    check progress 600. [] 96 0) [whole; rest];
  List.iter (fun (progress, stamp) ->
    require "fee outside close accepted" (Result.is_error (allocate progress stamp)))
    [whole, 479.999; whole, 660.; first, 540.; rest, 539.999];
  let other = T.schedule ~chain_id:"other-clock" ~origin_ms:(z 1) ~window_ms:(z 60000)
    ~grace_ms:(z 120000) ~skew_ms:(z 2000) ~windows:4 |> ok in
  require "fee from other clock accepted"
    (Result.is_error (P.fee_window whole ~slot:(slot other 541.) ~ticks:Z.one));
  require "fee before opening accepted" (Result.is_error (T.fee_slot other ~epoch_ts:0.));
  require "negative fee ticks accepted"
    (Result.is_error (P.fee_window whole ~slot:(slot clock 541.) ~ticks:Z.minus_one))

let test_fee_jump () =
  let _, money, time, _ = setup [8; 2; 1; 1] in
  let through = 40000 in
  let votes = List.map (fun i ->
    let now_ms = Z.add (Z.mul (z through) (z 60000)) (z 122000) in
    let signature = T.sign_clock time ~through ~key:(key i) ~now_ms |> ok in
    T.{through; signature}) [0; 1; 2] in
  let _, progress = T.close_clocks time ~through ~reward_hash:(R.commitment money) votes |> ok in
  let stage, skip = F.traversal clock progress [z through, z 12] in
  let start = F.{cursor = Z.zero; carry = zero; earned = Names.empty} in
  let first = List.fold_left (fun state (i, fee) -> stage state (z i) (z fee))
    start [0, 4; 1, 4; 2, 4; 3, 2] in
  let missed = Z.of_string "55999999999999980" in
  require "fee jump opening differs" (first.carry.opening = z 20 && first.carry.missed = missed);
  let last = skip first (z through) in
  require "empty fee periods differ" (last.cursor = z through && last.carry.opening = z 20
    && last.carry.missed = missed && last.carry.rounding = Z.zero && F.Names.is_empty last.earned);
  let late = stage first (z (through - 1)) Z.one in
  require "skipped fee used a different rate" (late.carry.opening = z 24
    && late.carry.missed = Z.of_string "59999999999999976" && F.Names.is_empty late.earned);
  let _, jump = F.traversal clock progress [z 15, z 12; z 21, z 3; z through, z 2] in
  let last = jump first (z through) in
  let rec step i opening dust missed =
    if i = through then opening, dust, missed else
    let weight = z (if i < 15 then 12 else if i < 21 then 3 else 2) in
    let j = i mod 4 in
    let ticks = Z.(sub (ediv (mul opening (z (Stdlib.succ j))) (z 4)) (ediv (mul opening (z j)) (z 4))) in
    let rem = Z.erem ticks weight in
    let dust = Z.add dust rem and missed = Z.add missed (Z.sub ticks rem) in
    if j = 3 then step (i + 1) dust Z.zero missed else step (i + 1) opening dust missed in
  let expected = step 4 first.carry.opening Z.zero missed in
  require "fee jump skipped a weight change"
    (expected = (last.carry.opening, last.carry.rounding, last.carry.missed)
      && Z.lt last.carry.opening first.carry.opening && F.Names.is_empty last.earned);
  let refused spans = match F.traversal clock progress spans with
    | _ -> false | exception Failure reason -> reason = "reward fee history differs" in
  require "uncovered fee windows accepted" (List.for_all refused [
    []; [z through, Z.zero]; [z 4, Z.one; z through, Z.one]; [z (through - 1), Z.one]])

let with_store label f =
  Test_workspace.with_dir label (fun dir ->
    let store = Lwt_main.run (S.open_store (Filename.concat dir "store")) in
    Fun.protect ~finally:(fun () -> Lwt_main.run (S.close store)) (fun () -> f store))

let assigned_mark state (window, validators, index) =
  let now_ms = z (window * 60000 + 30000) in
  let proof = T.sign_work ~validators state ~key:(key index) ~now_ms ~window ~head |> ok in
  T.note ~validators state ~window ~head proof |> ok

let assigned_close time money through work =
  let votes = List.map (fun index ->
    let signature = T.sign_clock time ~through ~key:(key index) ~now_ms:(z 400000) |> ok in
    T.{through; signature}) [0; 1] in
  T.close_clocks ~work time ~through ~reward_hash:(R.commitment money) votes

let test_fee_members () =
  let opening, money, time, shares = setup [3; 1] in
  let later = C.make_weighted_validator_set [member 1, Z.one; member 2, z 3] |> ok in
  let mark = assigned_mark and close = assigned_close in
  let eligible set index =
    let time = mark time (1, set, index) in
    let _, progress = close time money 4 [1, opening; 4, set] |> ok in
    progress.eligible in
  let changed = validators [1; 3] in
  require "fee work ignored historical weight" (eligible changed 1 = 1 && eligible changed 0 = 0
    && eligible later 2 = 1 && eligible later 1 = 0);
  let time = List.fold_left mark time [0, opening, 0; 0, opening, 1; 1, later, 1; 1, later, 2] in
  let whole = close time money 4 in
  let progress = snd (whole [1, opening; 4, later] |> ok) in
  require "fee windows lack signed work" (progress.eligible = 2);
  require "wrong fee membership accepted"
    (List.for_all (fun set -> whole [4, set] = Error "reward window validator set differs") [opening; later]);
  require "incomplete fee ranges accepted" (List.for_all (fun work ->
    whole work = Error "invalid reward work intervals") [[]; [1, opening]; [1, opening; 1, later]; [5, later]]);
  let entrant = address 2, fine 5 in
  let issue joining = P.advance ~joining shares ~money ~progress in
  List.iter (fun joining -> require "inexact joining credits accepted" (Result.is_error (issue joining)))
    [[]; [entrant; entrant]; [entrant; address 0, Z.zero]];
  let _, payout = issue [entrant] |> ok in
  let _, mint = R.settle money ~progress ~paid:[] ~burned:Z.zero |> ok in
  let quota = (Option.get money.period).quota in
  let amounts = List.mapi (fun i n -> address i, z n) [0; 0; 1] in
  let credits = List.mapi (fun i n -> address i, Z.ediv (fine n) (z 2)) [15; 10; 5] in
  require "two-window issuance assigned to wrong roster"
    (quota = z 40 && mint.issued = z 2 && List.sort compare payout.amounts = amounts
      && List.sort compare payout.credits = credits && payout.liability = sum credits
      && payout.carry = Z.zero && payout.loss = Z.zero
      && Z.add (Z.mul (fine 10) (sum payout.amounts)) payout.liability =
        Z.add (snd entrant) (Z.mul (fine 1) (Z.ediv quota (z 2))));
  let run = Lwt_main.run in
  let fund store indices =
    let write = S.set_meta store in
    let book = List.fold_left (fun book index ->
      let slot = T.slot_at clock (z index) |> ok in
      run (B.fund write book slot (z 100))) None indices in
    run (B.save write clock book) in
  let transfer store progress ~pool ~held ids =
    run (F.transfer ~payees:(List.map address ids) ~clock ~progress ~spans:[] ~store ~write:(S.set_meta store)
      ~pool:(z pool) ~held:(z held)) in
  let check (paid, burned, held) =
    let expected = List.mapi (fun index n -> address index, z n) [75; 50; 75] in
    require "fee payout followed wrong set" (List.sort compare paid = expected);
    require "fee rotation changed funds" (sum paid = z 200 && burned = Z.zero && held = Z.zero) in
  with_store "fee-members" (fun store ->
    run (S.begin_epoch_batch store);
    fund store [0; 1];
    let transfer = transfer store progress ~pool:200 ~held:200 in
    let refuses ids = try ignore (transfer ids); false
      with Failure reason -> reason = "fee payees omit assigned members" in
    require "old or new fee roster accepted" (refuses [0; 1] && refuses [1; 2]);
    check (transfer [0; 1; 2]);
    run (S.commit_epoch_batch store "fee members"));
  Test_workspace.with_dir "fee-members-reopen" (fun dir ->
    let batch f =
      let store = run (S.open_store (Filename.concat dir "store")) in
      Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
        run (S.begin_epoch_batch store);
        let result = f store in
        run (S.commit_epoch_batch store "fee members");
        result) in
    let time, first = close time money 1 [1, opening] |> ok in
    let next, _ = R.settle money ~progress:first ~paid:[] ~burned:Z.zero |> ok in
    batch (fun store ->
      fund store [0];
      let paid, burn, held = transfer store first ~pool:100 ~held:100 [0; 1] in
      require "early fee release" (sum paid = Z.zero && burn = Z.zero && held = z 100));
    let _, rest = close time next 4 [4, later] |> ok in
    batch (fun store ->
      fund store [1];
      check (transfer store rest ~pool:100 ~held:200 [0; 1; 2])))

let test_issue_reentry () =
  let opening, money, time, _ = setup [7; 4] in
  let away = C.make_weighted_validator_set [member 1, z 2; member 2, z 5] |> ok in
  let back = C.make_weighted_validator_set [member 0, z 4; member 1, z 9] |> ok in
  let carry = z 19 and scale = Z.of_string "40000000000000000" in
  let prior = Z.pred scale in
  let shares = P.start ~carry money ~validators:opening ~credits:[address 0, Z.zero; address 1, Z.zero] |> ok in
  let time = List.fold_left assigned_mark time
    [0, opening, 0; 0, opening, 1; 1, away, 2; 3, back, 0; 3, back, 1] in
  let step joining through work (money, time, shares) =
    let time, progress = assigned_close time money through work |> ok in
    let shares, pay = P.advance ~joining shares ~money ~progress |> ok in
    let next, mint = R.settle money ~progress ~paid:[] ~burned:Z.zero |> ok in
    (next, time, shares), pay, mint.issued in
  let history = [1, opening; 3, away] and joining = [address 2, prior] in
  let initial = money, time, shares in
  let (whole, _, complete), payment, issued = step joining 4 (history @ [4, back]) initial in
  let rows values = List.mapi (fun i value -> address i, Z.of_string value) values in
  let cash = rows ["2"; "2"; "2"] in
  let credits = rows ["21958041958041958"; "34041958041958044"; "39999999999999999"] in
  let check (p : P.payment) =
    require "reentry payouts or personal remainders differ"
      (List.sort compare p.amounts = cash && List.sort compare p.credits = credits);
    require "reentry loss or global remainder differs"
      (p.carry = z 17 && p.loss = Z.of_string "32000000000000000"
        && p.liability = Z.add (sum credits) p.carry) in
  check payment;
  let quota = (Option.get money.period).quota in
  let accrued = Z.ediv (Z.mul quota (z 3)) (z 4) in
  let unit = Z.of_string "4000000000000000" in
  require "mixed issuance did not conserve funded ticks"
    (quota = z 110 && issued = z 8 && whole.credit = z 2
      && accrued = Z.add (Z.mul (z 10) issued) whole.credit
      && Z.(add (mul accrued unit) (add carry prior) =
        add (mul scale (sum payment.amounts)) (add payment.liability payment.loss)));
  Test_workspace.with_dir "issue-reentry" (fun dir ->
    let run = Lwt_main.run in
    let session f =
      let store = run (S.open_store (Filename.concat dir "store")) in
      Fun.protect ~finally:(fun () -> run (S.close store)) (fun () -> f store) in
    let key = Octra_core.Reward_payout.credit_key in
    let save store shares (pay : P.payment) =
      let write = S.set_meta store in
      List.iter (fun (name, value) -> run (write (key name) (Z.to_string value))) pay.credits;
      let raw = run (P.persist ~write shares) in
      run (write Octra_core.Reward_payout.shares_key raw) in
    let ((m1, t1, s1), p1, n1) = step [] 1 [1, opening] initial in
    let next, time, n2 = session (fun store ->
      run (S.begin_epoch_batch store);
      save store s1 p1;
      run (S.set_meta store (key (address 2)) (Z.to_string prior));
      let _, progress = assigned_close t1 m1 3 [3, away] |> ok in
      require "unseen signer accrued without supplied prior credit"
        (Result.is_error (P.advance s1 ~money:m1 ~progress));
      let saved = run (S.get_meta store (key (address 2))) |> Option.get |> Z.of_string in
      let (next, time, shares), p2, n2 = step [address 2, saved] 3 [3, away] (m1, t1, s1) in
      require "exit released cash before the final close"
        (sum p1.amounts = Z.zero && sum p2.amounts = Z.zero && p1.loss = Z.zero && p2.loss = Z.zero);
      save store shares p2;
      run (S.commit_epoch_batch store "partial issuance");
      next, time, n2) in
    session (fun store ->
      let read = S.get_meta store in
      require "exiting signer lost unsettled claim" (run (read (key (address 0))) = Some "68727272727272726");
      let raw = run (read Octra_core.Reward_payout.shares_key) |> Option.get in
      let restore read history = run (P.restore ~read next ~validators:opening ~history raw) in
      let wrong value name = if name = key (address 0) then Lwt.return value else read name in
      require "missing personal credit accepted" (Result.is_error (restore (wrong None) history));
      require "changed personal credit accepted"
        (Result.is_error (restore (wrong (Some "68727272727272727")) history));
      require "incomplete issuance history accepted" (Result.is_error (restore read [1, opening]));
      let shifted = [2, opening; 3, away] in
      require "changed issuance window accepted" (Result.is_error (restore read shifted));
      let damaged replacement name =
        if name = "reward_earned:" ^ address 0 then replacement () else read name in
      require "missing earned row accepted"
        (restore (damaged (fun () -> Lwt.return_none)) history = Error "reward earned row is missing");
      require "wrong owner of earned row accepted"
        (restore (damaged (fun () -> read ("reward_earned:" ^ address 1))) history = Error "reward earned row scope differs");
      let shares = restore read history |> ok in
      let _, progress = assigned_close time next 4 [4, back] |> ok in
      require "returning signer accepted another joining credit"
        (Result.is_error (P.advance ~joining:[address 0, Z.zero] shares ~money:next ~progress));
      let (last, _, shares), p3, n3 = step [] 4 [4, back] (next, time, shares) in
      check p3;
      require "partition changed issuance or mint remainder" (last = whole && Z.(n1 + n2 + n3 = issued));
      require "partition changed issuance record" (P.encode shares = P.encode complete);
      run (S.begin_epoch_batch store);
      save store shares p3;
      require "persisted issue header differs" (run (read Octra_core.Reward_payout.shares_key) = Some (P.encode complete));
      run (S.commit_epoch_batch store "final issuance")))

let funded store ids progress amount held =
  let run = Lwt_main.run and write = S.set_meta store in
  let finish = Z.add progress.T.first_slot (z progress.through) in
  let slot = T.slot_at clock (Z.pred finish) |> ok in
  run (S.begin_epoch_batch store);
  let book = run (B.load store clock Z.zero) in
  let book = run (B.fund write book slot amount) in
  run (B.save write clock book);
  let paid, burned, held = run (F.transfer ~payees:(List.map address ids) ~clock ~progress ~spans:[] ~store ~write ~pool:amount
    ~held:(Z.add held amount)) in
  run (S.commit_epoch_batch store "fee close");
  let saved = run (F.load store clock finish) in
  let credits = List.map (fun (name, _) ->
    let raw = run (S.get_meta store (F.credit_key name)) in
    name, Option.fold ~none:Z.zero ~some:B.number raw) paid in
  paid, credits, burned, held, saved.opening

let test_fee_clock () =
  let _, money, time, _ = setup [8; 2; 1; 1] in
  let _, progress = close [0; 1; 2] 4 money time in
  let other = T.schedule ~chain_id:"other-clock" ~origin_ms:Z.zero ~window_ms:(z 60000)
    ~grace_ms:(z 120000) ~skew_ms:(z 2000) ~windows:4 |> ok in
  with_store "fee-clock" (fun store ->
    let refused = try
      ignore (Lwt_main.run (F.transfer ~payees:[] ~clock:other ~progress ~spans:[] ~store ~write:(S.set_meta store)
        ~pool:Z.zero ~held:Z.zero));
      false
    with Failure reason -> reason = "reward fee history differs" in
    require "empty fee close accepted another clock" (refused && Lwt_main.run (S.get_meta store F.key) = None))

let test_fee_split () =
  let trial count fee later owners = with_store "fee-split" (fun store ->
    let weights = List.init count (fun _ -> 12) @ owners in
    let roster, money, time, _ = setup weights in
    let ids = List.init (List.length weights) Fun.id in
    let step money time names held fee =
      let time = List.fold_left (fun t w -> List.fold_left (fun t i -> note t w i) t names) time [0; 1; 2; 3] in
      let _, progress = close names 4 money time in
      let amount = (R.fees (z fee) |> ok).security in
      let paid, credits, _, held, carry = funded store ids progress amount held in
      let money, _ = R.settle money ~progress ~paid:[] ~burned:Z.zero |> ok in
      let sum rows = List.fold_left (fun x i -> Z.add x (List.assoc (address i) rows)) Z.zero
        (List.filter (fun i -> i >= count) ids) in
      money, held, (sum paid, Z.add (Z.mul (sum paid) (F.precision clock)) (sum credits), carry) in
    let money, held, first = step money time (List.init count Fun.id) Z.zero fee in
    let money = R.start_period money ~id:1L ~stake:roster.total_weight |> ok in
    let time = T.create clock ~period:1L ~first:0 ~opening:(Option.get money.period).opening ~validators:roster |> ok in
    let _, _, next = step money time ids held later in
    first, next) in
  let check trial a b early residue total cash split =
    let first, (paid, earned, carry) = trial [a + b] in
    let other, (parts, ticks, rest) = trial [a; b] in
    require "split stake changed earned fees" (earned = ticks);
    require "split stake changed fee history" (first = other && carry = rest);
    require "funded stake rate differs" (first = (Z.zero, Z.zero, z early) && carry = z residue
      && earned = Z.of_string total && paid = z cash && parts = z split) in
  check (trial 3 18 32) 1 2 13 12 "7076923076923077" 1 1;
  check (trial 7 13 104) 5 5 30 92 "31914893617021270" 7 6

let test_share_periods report =
  let policy = R.timed_policy ~clock ~scale:(z 10) ~year_seconds:(z 240)
    ~stake_rate:(z 7, z 13) ~capacity_rate:(Z.one, Z.one) |> ok in
  let initial = R.create policy ~supply:(z 1000000)
    ~remaining:(Z.sub Octra_core.Denomination.max_supply (z 1000000)) ~credit:Z.zero |> ok in
  let settle store id fee (money, credits, held, prior) weights marks =
    let roster = validators weights in
    let money = R.start_period money ~id ~stake:roster.total_weight |> ok in
    let shares = P.start ~carry:prior money ~validators:roster ~credits |> ok in
    let time = T.create clock ~period:id ~first:0 ~opening:(Option.get money.period).opening ~validators:roster |> ok in
    let time = List.mapi (fun index count -> index, count) marks
      |> List.fold_left (fun state (index, count) ->
        List.fold_left (fun state window -> note state window index) state (List.init count Fun.id)) time in
    let ids = List.init (List.length weights) Fun.id in
    let _, progress = close ids 4 money time in
    let _, issued = P.advance shares ~money ~progress |> ok in
    let money, _ = R.settle money ~progress ~paid:[] ~burned:Z.zero |> ok in
    let paid, credits, _, held, carry = funded store ids progress (z fee) held in
    let row = List.concat_map (fun index ->
      let name = address index in
      [Z.add (List.assoc name issued.amounts) (List.assoc name paid);
        List.assoc name issued.credits; List.assoc name credits]) ids in
    (money, issued.credits, held, issued.carry), row @ [carry] in
  let start n = initial, List.init n (fun i -> address i, Z.zero), Z.zero, Z.zero in
  let cases = [
    [31; 2; 7; 3; 3; 17], "29,26500000000000000,700000000000000,3,24900000000000000,0,0,29,26500000000000000,700000000000000,0,32200000000000000,0,2,32700000000000000,0,0";
    [41; 7; 11; 2; 1; 23], "38,27652542372881292,632203389830505,5,17713559322033880,0,5,38,27652542372881292,632203389830505,2,27183050847457620,0,2,11615254237288130,0,5";
    [57; 1; 13; 1; 1; 39], "62,14356767724993952,1871640009548798,2,12643136786822612,0,26,62,14356767724993952,1871640009548798,0,32535163523513958,0,2,1192719026020524,0,26";
    [37; 6; 8; 3; 3; 0], "20,9494022626954716,1871640009548798,5,37741176002508878,0,26,20,9494022626954716,1871640009548798,3,9005751758808072,0,3,9820170006412676,0,26";
    [35; 8; 2; 4; 4; 3], "21,2382911515843706,3204973342882108,6,12852287113620018,2666666666666660,56,21,2382911515843706,3204973342882108,4,21094640647696984,2133333333333328,1,12842392228634904,533333333333332,56";
    [40; 1; 1; 1; 1; 17], "37,23335292468224586,3966878104786868,0,23518953780286684,2666666666666660,58,37,23335292468224586,3966878104786868,0,26427973981030317,2133333333333328,0,18175725561968237,533333333333332,58";
  ] in
  with_store "whole-fees" (fun one -> with_store "split-fees" (fun two ->
    ignore (List.fold_left (fun (id, joined, parts) -> function
      | ([other; left; right; a; b; fee] as input), expected ->
        let joined, u = settle one id fee joined [other; left + right] [4; max a b] in
        let parts, v = settle two id fee parts [other; left; right] [4; a; b] in
        let row = String.concat "," (List.map Z.to_string (u @ v)) in
        require "share period payout or credit differs" (row = expected);
        if report then Printf.printf "row = %s\n" (String.concat "," (List.map string_of_int input @ [row]));
        Int64.succ id, joined, parts
      | _ -> failwith "invalid share period case") (0L, start 2, start 3) cases)))

let test_first_funded () =
  let prior_clock = clock in
  let clock = T.finalized_clock prior_clock and voters = validators [40; 40; 40; 40] in
  let policy = R.timed_policy ~clock ~scale:(z 10) ~year_seconds:(z 240)
    ~stake_rate:(Z.one, Z.one) ~capacity_rate:(Z.one, Z.one) |> ok in
  let origin = String.make 64 'a' in
  let initial = R.burn (R.observed policy origin |> ok) (z 10000) |> ok in
  let open_at ms = P.first_funded ~clock ~at_ms:(z ms) initial ~validators:voters |> ok in
  List.iter (fun (ms, period, slot) ->
    let money, time, shares = open_at ms in
    let p = Option.get money.period in
    require "first funded window differs" (p.id = period && T.first_open time = z slot
      && p.closed = slot mod 4 && p.active = 0 && money.remaining = z 10000 && money.credit = Z.zero
      && R.total money = None && List.for_all (fun (_, n) -> n = Z.zero) (P.credits shares)))
    [0, 0L, 0; 239999, 1L, 4; 240000, 1L, 4; 240001, 1L, 5;
      300000, 1L, 5; 300001, 1L, 6; 479999, 2L, 8; 480000, 2L, 8];
  let _, original, old_time, old_shares = setup [40; 40; 40; 40] in
  require "negative backing time accepted" (T.funding_edge clock ~at_ms:Z.minus_one
    = Error "backing precedes reward clock");
  require "unrepresentable funding period accepted" (T.funding_edge clock
    ~at_ms:Z.(mul (succ (of_int64 Int64.max_int)) (of_int 240000)) = Error "reward funding period exceeds clock");
  let other = T.funding_edge prior_clock ~at_ms:Z.zero |> ok in
  require "other funding clock accepted" (T.funded_time clock other ~opening:(String.make 64 'a')
    ~validators:voters = Error "reward funding clock differs");
  let base = R.create original.policy ~supply:(z 1000000) ~remaining:original.remaining ~credit:Z.zero |> ok in
  let money, time, shares = P.first_funded ~clock:prior_clock ~at_ms:Z.zero base ~validators:voters |> ok in
  require "existing first period bytes differ" (R.encode money = R.encode original
    && T.encode time = T.encode old_time && P.encode shares = P.encode old_shares);
  let money, time, shares = open_at 300001 in
  require "active funding period was reset"
    (P.first_funded ~clock ~at_ms:(z 480000) money ~validators:voters = Error "first reward period is not vacant");
  let money = R.decode ~origin policy (R.encode money) |> ok in
  let time = T.decode clock ~validators:voters (T.encode time) |> ok in
  let shares = P.decode money ~validators:voters (P.encode shares) |> ok in
  let _, before, _ = open_at 240000 in
  let prior = T.sign_work before ~key:(key 0) ~now_ms:(z 330000) ~window:1 ~head |> ok in
  ignore (T.note_at before ~epoch_ts:390. ~window:1 ~head prior |> ok);
  require "unassigned work counted after funding" (T.note_at time ~epoch_ts:390. ~window:1 ~head prior
    = Error "invalid reward work scope");
  let names = [0; 1; 2; 3] in
  let marked = List.fold_left (fun state (window, ms) ->
    List.fold_left (fun state i ->
      let signature = T.sign_work state ~key:(key i) ~window ~head ~now_ms:(z ms) |> ok in
      T.note_at state ~epoch_ts:(float_of_int ms /. 1000.) ~window ~head signature |> ok) state names)
    time [2, 390000; 3, 450000] in
  let authority = T.authority ~since:11L voters |> ok in
  let votes = List.map (fun i -> let signature = T.sign_clock ~authority marked ~key:(key i)
    ~now_ms:(z 602000) ~through:4 |> ok in T.{through = 4; signature}) [0; 1; 2] in
  let _, progress = T.close_clocks ~authority marked ~through:4 ~reward_hash:(R.commitment money) votes |> ok in
  let shares, payout = P.advance shares ~money ~progress |> ok in
  let after, issued = R.settle money ~progress ~paid:[] ~burned:Z.zero |> ok in
  require "first backed payout differs" (progress.before = 2 && progress.eligible = 2 && issued.issued = z 80
    && after.remaining = z 9920 && payout.amounts = List.map (fun i -> address i, z 20) names
    && Result.is_error (P.advance shares ~money:after ~progress));
  print_endline "event = first_funded windows = 2 skipped = 2 issued = 80 members = 4 payment = 20"

let test_funding_terms path pin =
  let bytes = In_channel.with_open_bin path In_channel.input_all in
  let digest raw = Digestif.SHA256.(to_hex (digest_string raw)) in
  require "opening file digest differs" (digest bytes = pin);
  let json = Yojson.Safe.from_string bytes in
  let text obj key = Yojson.Safe.Util.(member key obj |> to_string) in
  let terms = Octra_core.Reward_profile.decode ~chain_id:(text json "chain") (text json "profile") |> ok in
  let funding = text (Yojson.Safe.Util.member "funding" json) "amounts" in
  require "funding is not measured from burns" (text (Yojson.Safe.from_string funding) "kind" = "octra:observed_burns");
  let clock = terms.context.clock and width = 1440 in
  let opening = T.opening_ms clock (z 4319) in
  let voters = validators [10000000000; 10000000000; 10000000000; 10000000000] in
  let authority = T.authority ~since:11L voters |> ok in
  let ids = [0; 1; 2; 3] in
  List.iter (fun room ->
    let minutes = z (365 * 24 * 60) in
    let cash = Z.(ediv (min (mul (z 3) voters.total_weight) (mul (z 2) (z room))) (mul (z 50) minutes)) in
    let initial = R.burn (R.observed terms.policy (digest funding) |> ok) (z room) |> ok in
    let money, time, shares = P.first_funded ~clock ~at_ms:(Z.pred opening) initial ~validators:voters |> ok in
    require "funding did not reach the last minute" (T.windows clock = width && T.first_open time = z 4319
      && (Option.get money.period).closed = 1439 && T.period_id time = 2L);
    let time = List.fold_left (fun state i ->
      let signature = T.sign_work state ~key:(key i) ~window:1439 ~head ~now_ms:(Z.add opening (z 30000)) |> ok in
      T.note state ~window:1439 ~head signature |> ok) time ids in
    let votes = List.map (fun i -> let signature = T.sign_clock ~authority time ~key:(key i)
      ~now_ms:(Z.add opening (z 68000)) ~through:width |> ok in T.{through = width; signature}) [0; 1; 2] in
    let _, work = T.close_clocks ~authority time ~through:width ~reward_hash:(R.commitment money) votes |> ok in
    let _, payout = P.advance shares ~money ~progress:work |> ok in
    let after, payment = R.settle money ~progress:work ~paid:[] ~burned:Z.zero |> ok in
    require "one minute monetary model differs" (work.eligible = 1 && payment.issued = cash
      && after.remaining = Z.sub (z room) cash && List.for_all (fun i ->
        List.assoc (address i) payout.amounts = Z.ediv cash (z 4)) ids && R.total after = None);
    Printf.printf "event = funded_minute observed_room = %d issued = %s per_member = %s remaining = %s\n%!"
      room (Z.to_string payment.issued) (Z.to_string (List.assoc (address 0) payout.amounts))
      (Z.to_string after.remaining)) [0; 201; 1000000000; 60000000000; 100000000000]

let () = match Array.to_list Sys.argv with
  | [_; "--funding-terms"; path; pin] -> test_funding_terms path pin
  | [_; "--first-funded"] -> test_first_funded ()
  | [_; "--issue-cash"] -> test_issue_cash true
  | [_; "--periods"] -> test_share_periods true
  | [_] ->
    test_first_funded ();
    test_issue_cash false;
    test_fee_split ();
    test_fee_members ();
    test_issue_reentry ();
    test_fee_clock ();
    test_share_periods false;
    test_fee_window ();
    test_fee_jump ();
    test_empty_ranges (); test_issue_skip ();
    test_members (); test_partition (); test_split (); test_sets (); test_credit (); test_fee_rate (); test_penalty_window ();
    print_endline "event = test name = reward_share status = passed"
  | _ -> failwith "invalid reward share test arguments"