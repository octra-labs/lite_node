(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module F = Octra_core.Fee_policy

let expect label condition =
  if not condition then failwith label

let ok = function
  | Ok value -> value
  | Error error -> failwith error

let refused = function
  | Error _ -> true
  | Ok _ -> false

let z = Z.of_int

let policy () =
  F.market ~target:(z 100) ~capacity:(z 200) ~speed:(z 8)
    ~floor:Z.one ~ceiling:(z 1_000_000) |> ok

let test_prices () =
  let market = policy () in
  let advance price used = F.advance market ~price ~used:(z used) |> ok in
  let raised = advance Z.one 101 in
  expect "idle window kept surcharge" (Z.equal raised (z 2) && Z.equal (advance raised 0) Z.one);
  expect "partial window lost integer price" (Z.equal (advance raised 1) raised);
  let rec cool price left =
    if Z.equal price Z.one then expect "minimum moved on empty window" (Z.equal (advance price 0) Z.one)
    else begin
      let next = advance price 0 in
      expect "idle price did not fall" (left > 0 && Z.lt next price && Z.geq next Z.one);
      cool next (left - 1)
    end in
  List.iter (fun price -> cool (z price) (price - 1)) [1; 2; 7; 8; 9; 81; 1000000];
  List.iter (fun (price, used, expected) ->
    expect "price step differs"
      (Z.equal (F.advance market ~price:(z price) ~used:(z used) |> ok)
        (z expected)))
    [1, 0, 1; 1, 100, 1; 1, 101, 2; 80, 0, 70;
     80, 99, 80; 80, 100, 80; 80, 101, 81; 80, 200, 90;
     1_000_000, 200, 1_000_000];
  List.iter (fun (price, used) ->
    expect "invalid market input accepted"
      (refused (F.advance market ~price:(z price) ~used:(z used))))
    [0, 0; -1, 1; 1_000_001, 0; 1, -1; 1, 201];
  for target = 1 to 8 do
    for speed = 1 to 8 do
      let market = F.market ~target:(z target) ~capacity:(z (2 * target))
        ~speed:(z speed) ~floor:(z 3) ~ceiling:(z 48) |> ok in
      for price = 3 to 48 do
        let prior = ref Z.zero in
        for used = 0 to 2 * target do
          let next = F.advance market ~price:(z price) ~used:(z used) |> ok in
          expect "price outside policy" (Z.leq (z 3) next && Z.leq next (z 48));
          expect "price decreases with work" (Z.leq !prior next);
          expect "price direction differs"
            (if used = target then Z.equal next (z price)
             else if used < target then Z.leq next (z price)
             else Z.geq next (z price));
          expect "excess work is free"
            (used <= target || price = 48 || Z.gt next (z price));
          let exact = price * abs (used - target) / (target * speed) in
          let expected = if used > target then price + max 1 exact
            else if used = 0 then price - max 1 exact else price - exact in
          expect "integer price differs" (Z.equal next (z (min 48 (max 3 expected))));
          prior := next
        done
      done
    done
  done

let window_splits ~capacity terms put slot (start : F.window) =
  let push state n units = List.fold_left (fun c value -> put c (slot (z n)) (z value)) state units in
  let rec walk (whole : F.window) split previous used price = function
    | [] -> ()
    | (n, volume) :: rest ->
      let next = ref price in
      for i = previous to n - 1 do
        let work = if i = previous then z (min capacity used) else Z.zero in
        next := F.advance terms ~price:!next ~used:work |> ok
      done;
      let a = push whole n [volume] and k = volume / 3 in
      let b = push split n [0; k; k; volume - 2 * k] in
      expect "price depends on number of blocks" (a.height < b.height && a.next_price = !next
        && b.next_price = !next && a.work = z volume && b.work = z volume);
      walk a b n volume !next rest in
  List.iter (fun x -> List.iter (fun y -> List.iter (fun gap ->
    walk start start 0 0 start.next_price [0,x; 1,y; 1 + gap,x; 2 + gap,0])
    [1; 2; 7]) [0; 100; 101; 200; 270]) [0; 99; 100; 101; 275]

let test_windows () =
  let module Time = Octra_core.Reward_time in
  let clock origin = Time.schedule ~chain_id:"fee-study" ~origin_ms:(z origin) ~window_ms:(z 1000)
    ~grace_ms:Z.zero ~skew_ms:Z.zero ~windows:1 |> ok |> Time.finalized_clock in
  let schedule = clock 0 in
  let slot index = Time.slot_at schedule index |> ok in
  let at seconds = Time.fee_slot schedule ~epoch_ts:seconds |> ok in
  let series terms budget = F.series terms ~budget ~activation:17L ~lane:Pvac ~clock:schedule in
  let start terms = F.open_window (series terms 4096 |> ok) ~height:17L ~at:(at 0.) in
  let put (state : F.window) at work = F.observe state ~height:(Int64.succ state.height) ~at ~work |> ok in
  let terms = policy () in
  window_splits ~capacity:200 terms put slot (start terms ~work:Z.zero |> ok);
  let whole = start terms ~work:(z 250) |> ok in
  let split = start terms ~work:(z 90) |> ok in
  let split = put (put split (at 0.5) (z 80)) (at 0.999) (z 80) in
  expect "price changed inside window" (split.next_price = Z.one && split.work = whole.work);
  let a = put whole (at 1.) Z.zero and b = put split (at 1.) (z 300) in
  expect "closed price included new work" (a.next_price = z 2 && b.next_price = a.next_price
    && a.work = Z.zero && b.work = z 300);
  expect "next window ignored its own demand" ((put a (at 2.) Z.zero).next_price = Z.one
    && (put b (at 2.) Z.zero).next_price = z 3);
  let record height at work = F.observe b ~height ~at ~work |> refused in
  let height = Int64.succ b.height in
  expect "invalid fee observation accepted" (record b.height b.at Z.one && record (Int64.succ height) b.at Z.one
    && record height (at 0.) Z.one && record height (Time.slot_at (clock 1) b.at.index |> ok) Z.one
    && record height b.at Z.minus_one);
  let open_at budget height at work = Result.bind (series terms budget) (fun s -> F.open_window s ~height ~at ~work) |> refused in
  expect "invalid fee opening accepted" (open_at 0 17L (at 0.) Z.zero && open_at 340 17L (at 0.) Z.zero
    && not (open_at 341 17L (at 0.) Z.zero));
  expect "opening scope differs" (open_at 4096 18L (at 1.) Z.zero
    && open_at 4096 17L (Time.slot_at (clock 1) Z.one |> ok) Z.zero && open_at 4096 17L (at 1.) Z.minus_one
    && refused (Time.fee_slot (clock 2000) ~epoch_ts:1.999));
  let lane = series terms 4096 |> ok in
  List.iter (fun later ->
    let point = at (float_of_int later) in
    List.iter (fun units ->
      let work = z units in
      let opened = F.open_window lane ~height:17L ~at:point ~work |> ok in
      let regular = start terms ~work:Z.zero |> ok in
      let empty = ref regular in
      for n = 1 to later - 1 do empty := put !empty (slot (z n)) Z.zero done;
      let expected = put !empty point work in
      expect "delayed opening counted absent work" (opened.work = work && opened.at = point && opened.height = 17L
        && opened.next_price = expected.next_price && opened.work = expected.work);
      let restored = F.restore lane ~height:17L ~at:point (F.encode opened) |> ok in
      let next = slot (z (later + 1)) in
      let closed = put restored next Z.zero in
      expect "first work settled more than once" (closed.next_price = (put expected next Z.zero).next_price
        && closed.work = Z.zero)) [0; 1; 200]) [1; 2; 1440];
  List.iter (fun floor -> List.iter (fun speed -> List.iter (fun top ->
    let market = F.market ~target:Z.one ~capacity:(z 2) ~speed:(z speed) ~floor:(z floor) ~ceiling:(z top) |> ok in
    let rec heat (state : F.window) =
      if state.next_price = z top then state else heat (put state (slot (Z.succ state.at.index)) (z 2)) in
    let hot = heat (start market ~work:(z 2) |> ok) in
    let p = ref top in
    for gaps = 0 to top + 1 do
      let sample = put hot (slot (Z.add hot.at.index (z (1 + gaps)))) Z.zero in
      expect "idle span differs from separate windows" (sample.next_price = z !p);
      p := max floor (!p - max 1 (!p / speed))
    done;
    let distant = put hot (slot (Z.shift_left Z.one 100)) Z.zero in
    expect "distant empty windows retained price" (distant.next_price = z floor))
    [12; 43; 126; 255]) [1; 2; 3; 8; 17; 1000]) [1; 7]

let test_policy () =
  List.iter (fun (target, capacity, speed, floor, ceiling) ->
    expect "invalid fee policy accepted"
      (refused (F.market ~target:(z target) ~capacity:(z capacity)
        ~speed:(z speed) ~floor:(z floor) ~ceiling:(z ceiling))))
    [0, 0, 1, 1, 2; -1, 1, 1, 1, 2; 2, 1, 1, 1, 2;
     1, 2, 0, 1, 2; 1, 2, -1, 1, 2; 1, 2, 1, 0, 2;
     1, 2, 1, -1, 2; 1, 2, 1, 2, 1];
  let fixed = F.market ~target:Z.one ~capacity:Z.one ~speed:Z.one
    ~floor:(z 7) ~ceiling:(z 7) |> ok in
  expect "fixed price changed"
    (Z.equal (F.advance fixed ~price:(z 7) ~used:Z.zero |> ok) (z 7))

let test_payment () =
  for price = 1 to 17 do
    for work = 0 to 31 do
      let held = z (price * work) in
      let offer = F.reserve ~price:(z price) ~work:(z work) ~cap:held |> ok in
      let extra = F.reserve ~price:(z price) ~work:(z work) ~cap:(Z.succ held) |> ok in
      expect "underfunded offer accepted"
        (refused (F.reserve ~price:(z price) ~work:(z work) ~cap:(Z.pred held)));
      expect "excess execution accepted"
        (refused (F.settle offer ~used:(z (work + 1))));
      expect "negative execution accepted" (refused (F.settle offer ~used:Z.minus_one));
      for used = 0 to work do
        let paid = F.settle offer ~used:(z used) |> ok in
        expect "payment differs" (Z.equal paid.charged (z (price * used)));
        expect "payment exceeds reserve" (Z.leq paid.charged held);
        expect "refund is negative" (Z.sign paid.refund >= 0);
        expect "reserve conservation differs" (Z.equal (Z.add paid.charged paid.refund) held);
        expect "unused cap was charged" (F.settle extra ~used:(z used) = Ok paid);
        expect "payment replay differs" (F.settle offer ~used:(z used) = Ok paid)
      done
    done
  done;
  List.iter (fun (price, work, cap) ->
    expect "invalid fee offer accepted"
      (refused (F.reserve ~price:(z price) ~work:(z work) ~cap:(z cap))))
    [0, 1, 1; -1, 1, 1; 1, -1, 1; 1, 1, -1];
  let work = z 10 in
  let low = F.reserve ~price:(z 2) ~work ~cap:(z 100) |> ok in
  let high = F.reserve ~price:(z 7) ~work ~cap:(z 100) |> ok in
  expect "price increased execution allowance"
    (refused (F.settle low ~used:(z 11)) && refused (F.settle high ~used:(z 11)))

let test_work_floor () =
  List.iter (fun floor -> for work = 0 to 8 do
    let held = max floor (3 * work) in
    let reserve cap = F.reserve_work ~minimum:(z floor) ~price:(z 3) ~work:(z work) ~cap:(z cap) in
    expect "fee reserve below minimum" (refused (reserve (held - 1)));
    let hold = reserve (held + 7) |> ok in
    for used = 0 to work do
      let due = max floor (3 * used) in
      let paid = F.settle hold ~used:(z used) |> ok in
      expect "absolute minimum changed work price" (hold.held = z held && paid.charged = z due
        && paid.refund = z (held - due))
    done
  done) [1; 7; 24; 31];
  expect "negative minimum accepted" (refused (F.reserve_work ~minimum:Z.minus_one ~price:Z.one ~work:Z.one ~cap:Z.one))

let test_large () =
  let large = Z.pow (z 10) 200 in
  let market = F.market ~target:large ~capacity:(Z.mul (z 2) large)
    ~speed:(z 8) ~floor:Z.one ~ceiling:(Z.mul (z 2) large) |> ok in
  let next = F.advance market ~price:large ~used:(Z.mul (z 2) large) |> ok in
  expect "large price differs" (Z.equal next (Z.add large (Z.div large (z 8))));
  let held = Z.mul large large in
  let offer = F.reserve ~price:large ~work:large ~cap:held |> ok in
  let paid = F.settle offer ~used:(Z.pred large) |> ok in
  expect "large refund differs" (Z.equal paid.refund large);
  expect "large conservation differs" (Z.equal (Z.add paid.charged paid.refund) held)

let check () =
  test_windows ();
  Fee_input.check ();
  Fee_store_case.check ();
  Fee_store_case.lane_windows ();
  Tariff_case.check ();
  Fee_pay_case.check ();
  test_prices ();
  test_policy ();
  test_payment ();
  test_work_floor ();
  test_large ();
  Printf.printf "status = pass test = fee_market\n%!"

let () = match Array.to_list Sys.argv with
  | [_] -> check ()
  | [_; "lane-windows"] -> Fee_store_case.lane_windows (); Printf.printf "status = pass case = lane_windows\n%!"
  | [_; "read-tariff"; dir; parent] -> Tariff_case.cold dir (Octra_core.Head_record.of_json parent)
  | [_; "read-work"; dir; a; b; c] ->
    let head = Octra_core.Head_record.of_json in
    Fee_store_case.resume dir (head a) (head b) (head c)
  | _ -> failwith "fee market arguments differ"