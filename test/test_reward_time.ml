(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module T = Octra_core.Reward_time
module R = Octra_core.Reward_cycle
module C = Octra_consensus.C_types
module E = Mirage_crypto_ec.Ed25519
module S = Octra_core.Store_irmin
module D = Octra_core.Denomination

let z = Z.of_int
let ok = function Ok value -> value | Error reason -> failwith reason
let require name condition = if not condition then failwith name
let error name result = require name (Result.is_error result)

let key index =
  let raw = Digestif.SHA256.(to_raw_string (digest_string ("reward-time-" ^ string_of_int index))) in
  E.priv_of_octets raw |> Result.get_ok

let member index =
  let pubkey = E.pub_of_priv (key index) |> E.pub_to_octets in
  C.{address = "member-" ^ string_of_int index; pubkey}

let validators weights =
  List.mapi (fun index weight -> member index, z weight) weights
  |> C.make_weighted_validator_set |> ok

let make_schedule chain =
  T.schedule ~chain_id:chain ~origin_ms:Z.zero ~window_ms:(z 60000)
    ~grace_ms:(z 120000) ~skew_ms:(z 2000) ~windows:4 |> ok

let policy clock =
  R.timed_policy ~clock ~scale:(z 10) ~year_seconds:(z 240)
    ~stake_rate:(Z.one, Z.one) ~capacity_rate:(Z.one, Z.one) |> ok

let money policy =
  R.create policy ~supply:(z 1000) ~remaining:(Z.sub D.max_supply (z 1000)) ~credit:Z.zero |> ok
  |> fun state -> R.start_period state ~id:0L ~stake:(z 200) |> ok

let clock schedule validators money =
  let period = Option.get money.R.period in
  T.create schedule ~period:period.id ~first:period.closed ~opening:period.opening ~validators |> ok

let head = T.{height = 10L; root = String.make 64 'a'}

let work state window index =
  T.sign_work state ~key:(key index) ~now_ms:(z (window * 60000 + 30000)) ~window ~head |> ok

let note state window index = T.note state ~window ~head (work state window index) |> ok

let vote state through index =
  let signature = T.sign_clock state ~key:(key index) ~now_ms:(z 1000000) ~through |> ok in
  T.{through; signature}

let close state reward through =
  T.close_clocks state ~through ~reward_hash:(R.commitment reward) (List.map (vote state through) [0; 1; 2]) |> ok

let test_clock () =
  let schedule = make_schedule "time-test" in
  let state = clock schedule (validators [1; 1; 1; 1]) (money (policy schedule)) in
  for now = 0 to 200 do
    let now_ms = z (now * 1000) in
    let allowed = now >= 2 && now < 58 in
    require "work clock guard differs" (T.work_guard state ~window:0 ~now_ms = allowed);
    require "work signing bypassed clock"
      (Result.is_ok (T.sign_work state ~key:(key 0) ~now_ms ~window:0 ~head) = allowed);
    require "epoch time differs" (Result.is_ok (T.check_epoch state ~through:1 ~epoch_ts:(float_of_int now)) = (now >= 180));
    require "close signing bypassed clock"
      (Result.is_ok (T.sign_clock state ~key:(key 0) ~now_ms ~through:1) = (now >= 182))
  done;
  for actual = 0 to 200 do
    for skew = -2 to 2 do
      let now_ms = z ((actual + skew) * 1000) in
      if T.work_guard state ~window:0 ~now_ms then
        require "work outside physical window" (actual >= 0 && actual < 60);
      if Result.is_ok (T.sign_clock state ~key:(key 0) ~through:1 ~now_ms) then
        require "close before physical allowance" (actual >= 180)
    done
  done;
  error "small window accepted" (T.schedule ~chain_id:"test" ~origin_ms:Z.zero
    ~window_ms:(z 8000) ~grace_ms:Z.zero ~skew_ms:(z 2000) ~windows:4);
  require "negative clock accepted" (not (T.work_guard state ~window:0 ~now_ms:Z.minus_one));
  error "outsider signed work" (T.sign_work state ~key:(key 9) ~now_ms:(z 30000) ~window:0 ~head)

let test_short_window () =
  let schedule = T.schedule ~chain_id:"short-window" ~origin_ms:Z.zero ~window_ms:(z 500)
    ~grace_ms:Z.zero ~skew_ms:Z.zero ~windows:4 |> ok in
  let reward = money (policy schedule) in
  let state = clock schedule (validators [1; 1; 1; 1]) reward in
  let state = List.fold_left (fun state index ->
    let signed = T.sign_work state ~key:(key index) ~now_ms:(z 250) ~window:0 ~head |> ok in
    T.note state ~window:0 ~head signed |> ok) state [0; 1; 2] in
  let _, progress = close state reward 1 in
  let next, payment = R.settle reward ~progress ~paid:[] ~burned:Z.zero |> ok in
  require "short window rounded duration" (Z.equal payment.issued Z.zero && Z.equal next.credit (z 4))

let test_rollover () =
  let members = validators [1; 1; 1; 1] in
  let states window grace skew =
    let schedule = T.schedule ~chain_id:"time-test" ~origin_ms:Z.zero ~window_ms:(z window)
      ~grace_ms:(z grace) ~skew_ms:(z skew) ~windows:4 |> ok in
    let state period = T.create schedule ~period ~first:0 ~opening:(String.make 64 'c')
      ~validators:members |> ok in
    state 0L, state 1L in
  let old, fresh = states 1000 150 100 in
  List.iter (fun delay ->
    for t = 0 to 1000 do
      let due offset = T.due fresh ~signer:"member-0" ~now_ms:(z (4000 + t + offset)) |> ok in
      let common = List.for_all (fun offset ->
        T.due_clock old ~now_ms:(z (4000 + t - delay + offset)) = Some 4
        && due offset = Some 0) [-100; 100] in
      require "common rollover instant differs" (common = (350 + delay <= t && t < 800))
    done) [449; 450; 451];
  let old, fresh = states 60000 120000 2000 in
  require "earliest period close refused" (Result.is_ok (T.sign_clock old ~key:(key 0) ~through:4 ~now_ms:(z 362000)));
  List.iter (fun offset ->
    let now_ms = z (360000 + offset) in
    List.iter (fun window -> error "expired opening signed"
      (T.sign_work fresh ~key:(key 0) ~now_ms ~window ~head)) [0; 1]) [-2000; 0; 2000];
  ignore (T.sign_work fresh ~key:(key 0) ~now_ms:(z 362000) ~window:2 ~head |> ok)

let test_scope () =
  let schedule = make_schedule "time-test" in
  let reward = money (policy schedule) in
  let members = validators [1; 1; 1; 1] in
  let state = clock schedule members reward in
  let signed = work state 0 0 in
  let first = T.note state ~window:0 ~head signed |> ok in
  let repeat = T.note first ~window:0 ~head signed |> ok in
  require "work replay added marks" (T.encode first = T.encode repeat);
  error "signature corruption accepted" (T.note state ~window:0 ~head {signed with bytes = String.make 64 'x'});
  error "signer changed" (T.note state ~window:0 ~head {signed with signer = "member-1"});
  error "another window accepted" (T.note state ~window:1 ~head signed);
  error "another root accepted" (T.note state ~window:0 ~head:{head with root = String.make 64 'b'} signed);
  error "another height accepted" (T.note state ~window:0 ~head:{head with height = 11L} signed);
  let other = T.create schedule ~period:1L ~first:0 ~opening:(Option.get reward.period).opening ~validators:members |> ok in
  error "another period accepted" (T.note other ~window:0 ~head signed);
  let other = clock (make_schedule "other-chain") members reward in
  error "another chain accepted" (T.note other ~window:0 ~head signed);
  let other = clock schedule (validators [1; 1; 1; 2]) reward in
  error "another set accepted" (T.note other ~window:0 ~head signed);
  let other = T.create schedule ~period:0L ~first:0 ~opening:(String.make 64 'c') ~validators:members |> ok in
  error "another opening accepted" (T.note other ~window:0 ~head signed);
  let signed = List.map (vote first 1) [0; 1; 2] in
  let apply state votes = T.close_clocks state ~through:1 ~reward_hash:(R.commitment reward) votes in
  error "repeated signer counted" (apply first
    [List.hd signed; List.hd signed; List.hd signed]);
  error "close without quorum accepted" (apply first
    [List.nth signed 0; List.nth signed 1]);
  error "close without signatures accepted" (apply first []);
  let changed = note (note first 0 1) 0 2 in
  let _, earned = apply changed signed |> ok in
  let closed, idle = apply first signed |> ok in
  require "clock votes replaced recorded work" (earned.eligible = 1 && idle.eligible = 0);
  let changed_money = R.burn reward Z.one |> ok in
  error "close ignored money state" (R.settle changed_money ~progress:earned ~paid:[] ~burned:Z.zero);
  error "closed work paid" (T.note closed ~window:0 ~head (work state 0 0));
  error "closed prefix paid twice" (apply closed signed)

let test_money () =
  let schedule = make_schedule "time-test" in
  let policy = policy schedule in
  let reward = money policy in
  let state = clock schedule (validators [1; 1; 1; 1]) reward in
  let state = List.fold_left (fun state index -> note state 0 index) state [0; 1; 2] in
  let state = note state 1 0 in
  let closed, progress = close state reward 2 in
  require "missing quorum earned time" (progress.eligible = 1);
  let next, payment = R.settle reward ~progress ~paid:[z 1; z 1; z 5; z 20] ~burned:(z 3) |> ok in
  require "window issuance differs" (Z.equal payment.issued (z 50));
  require "fees aggregated before rounding" (Z.equal payment.fees.burned (z 7));
  require "fee shares differ" (Z.equal payment.fees.proposer Z.one && Z.equal payment.fees.security (z 19));
  require "recycled supply differs" (Z.equal (Option.get (Octra_core.Reward_cycle.total next)) (z 1040)
    && Z.equal (Z.add (Option.get (Octra_core.Reward_cycle.total next)) next.remaining) D.max_supply);
  let public = Z.(add (sub (of_int 600) (of_int 30)) (of_int 70)) in
  require "encrypted principal became reserve" (Z.equal (Z.sub (Option.get (Octra_core.Reward_cycle.total next)) public) (z 400));
  error "settlement replay minted" (R.settle next ~progress ~paid:[] ~burned:Z.zero);
  error "negative actual fee accepted" (R.settle reward ~progress ~paid:[Z.minus_one] ~burned:Z.zero);
  error "negative burn accepted" (R.settle reward ~progress ~paid:[] ~burned:Z.minus_one);
  error "burn spent later issuance" (R.settle reward ~progress ~paid:[] ~burned:(z 1001));
  let zero, _ = R.settle reward ~progress ~paid:[] ~burned:Z.zero |> ok in
  let many, payment = R.settle reward ~progress ~paid:(List.init 1000 (fun _ -> Z.zero)) ~burned:Z.zero |> ok in
  require "system count changed money" (R.encode many = R.encode zero && payment.fees.burned = Z.zero);
  let _, idle = close closed next 4 in
  let idle_state, payment = R.settle next ~progress:idle ~paid:[] ~burned:Z.zero |> ok in
  require "outage minted" (payment.issued = Z.zero && (Option.get (Octra_core.Reward_cycle.total idle_state)) = (Option.get (Octra_core.Reward_cycle.total next)));
  let resumed = R.start_period idle_state ~id:1_000_000L ~stake:(z 200) |> ok in
  require "outage changed existing supply" ((Option.get (Octra_core.Reward_cycle.total resumed)) = (Option.get (Octra_core.Reward_cycle.total idle_state)));
  let changed = R.burn reward Z.one |> ok in
  error "changed money accepted" (R.settle changed ~progress ~paid:[] ~burned:Z.zero);
  let other = clock (make_schedule "other-chain") (validators [1; 1; 1; 1]) reward in
  let _, other = close other reward 2 in
  error "another clock paid" (R.settle reward ~progress:other ~paid:[] ~burned:Z.zero);
  let other = T.create schedule ~period:0L ~first:0 ~opening:(String.make 64 'c')
    ~validators:(validators [1; 1; 1; 1]) |> ok in
  let _, other = close other reward 2 in
  error "another opening paid" (R.settle reward ~progress:other ~paid:[] ~burned:Z.zero)

let test_rounding () =
  let schedule = make_schedule "time-test" in
  let reward = money (policy schedule) in
  let _, progress = close (clock schedule (validators [1; 1; 1; 1]) reward) reward 2 in
  let fifth n = n / 5 + if n mod 5 = 0 then 0 else 1 in
  let check amounts =
    let state, report = R.settle reward ~progress ~paid:(List.map z amounts) ~burned:Z.zero |> ok in
    let burn = List.fold_left (fun total n -> total + fifth n) 0 amounts in
    let sum = List.fold_left (+) 0 amounts in
    let uneven = List.filter (fun n -> n mod 5 <> 0) amounts in
    let extra = burn - fifth sum and most = 4 * List.length uneven / 5 in
    require "per-receipt burn differs" (report.fees.burned = z burn && report.issued = Z.zero
      && (Option.get (Octra_core.Reward_cycle.total state)) = Z.sub (Option.get (Octra_core.Reward_cycle.total reward)) (z burn) && state.remaining = Z.add reward.remaining (z burn));
    require "receipt rounding exceeds its range" (extra >= 0 && extra <= most);
    if List.for_all (fun n -> n mod 5 = 1) uneven then require "rounding maximum differs" (extra = most) in
  let rec visit left fees =
    check fees;
    if left > 0 then List.iter (fun n -> visit (left - 1) (n :: fees)) [0; 11; 2; 8; 4; 5] in
  visit 5 []

let test_partitions () =
  let schedule = make_schedule "time-test" in
  let policy = policy schedule in
  let reward = money policy in
  let members = validators [1; 1; 1; 1] in
  let initial = clock schedule members reward in
  let marked = List.fold_left (fun state window ->
    List.fold_left (fun state index -> note state window index) state [0; 1; 2]) initial [0; 1; 3] in
  let _, progress = close marked reward 4 in
  let joined, _ = R.settle reward ~progress ~paid:[] ~burned:Z.zero |> ok in
  for split = 1 to 3 do
    let state, progress = close marked reward split in
    let midway, _ = R.settle reward ~progress ~paid:[] ~burned:Z.zero |> ok in
    let midway = R.decode policy (R.encode midway) |> ok in
    let state = T.decode schedule ~validators:members (T.encode state) |> ok in
    let _, progress = close state midway 4 in
    let divided, _ = R.settle midway ~progress ~paid:[] ~burned:Z.zero |> ok in
    require "settlement partition changed emission" (R.encode joined = R.encode divided)
  done;
  Test_workspace.with_dir "reward-time" (fun directory ->
    let path = Filename.concat directory "store" in
    let use action =
      let store = Lwt_main.run (S.open_store path) in
      Fun.protect ~finally:(fun () -> Lwt_main.run (S.close store)) (fun () -> action store) in
    use (fun store ->
      Lwt_main.run (S.begin_epoch_batch store);
      Lwt_main.run (S.set_meta store "reward_time" (T.encode marked));
      Lwt_main.run (S.set_meta store "reward_cycle" (R.encode reward));
      Lwt_main.run (S.commit_epoch_batch store "reward time"));
    use (fun store ->
      let state = Lwt_main.run (S.get_meta store "reward_time") |> Option.get
        |> T.decode schedule ~validators:members |> ok in
      let money = Lwt_main.run (S.get_meta store "reward_cycle") |> Option.get |> R.decode policy |> ok in
      let _, progress = close state money 4 in
      let resumed, _ = R.settle money ~progress ~paid:[] ~burned:Z.zero |> ok in
      require "store restart changed emission" (R.encode joined = R.encode resumed)))

let test_weight () =
  let schedule = make_schedule "time-test" in
  let reward = money (policy schedule) in
  let members = validators [1; 1; 1; 100] in
  let state = clock schedule members reward in
  let state = List.fold_left (fun state index -> note state 0 index) state [0; 1; 2] in
  let apply state votes = T.close_clocks state ~through:1 ~reward_hash:(R.commitment reward) votes in
  error "identity count replaced weight" (apply state (List.map (vote state 1) [0; 1; 2]));
  let _, progress = apply state [vote state 1 3] |> ok in
  require "minority work earned quota" (progress.eligible = 0);
  let three = clock schedule (validators [1; 1; 1]) reward in
  error "exactly two thirds accepted" (apply three (List.map (vote three 1) [0; 1]));
  List.iter (fun count ->
    let members = validators (List.init count (fun _ -> 1)) in
    let state = clock schedule members reward in
    let quorum = count * 2 / 3 + 1 in
    let state = List.init quorum Fun.id |> List.fold_left (fun state index -> note state 0 index) state in
    let _, progress = apply state (List.init quorum (vote state 1)) |> ok in
    require "large set did not earn window" (progress.eligible = 1)) [20; 100; 1000]

let test_capacity () =
  let schedule = T.schedule ~chain_id:"capacity-test" ~origin_ms:Z.zero ~window_ms:(z 60000)
    ~grace_ms:(z 120000) ~skew_ms:(z 2000) ~windows:66 |> ok in
  let members = validators (List.init 1024 (fun _ -> 1)) in
  let initial = T.create schedule ~period:0L ~first:0 ~opening:(String.make 64 'b') ~validators:members |> ok in
  let raw = T.encode initial in
  let prefix = match Yojson.Safe.from_string raw with
    | `List [a; b; c; d; e; f; `List []] -> [a; b; c; d; e; f]
    | _ -> failwith "time state shape differs" in
  let names = List.map (fun item -> `String item.C.address) members.validators in
  let rows = List.init 64 (fun window -> `List [`Int window; `List names]) in
  let encoded rows = Yojson.Safe.to_string (`List (prefix @ [`List rows])) in
  let full = T.decode schedule ~validators:members (encoded rows) |> ok in
  error "pending capacity exceeded" (T.note full ~window:65 ~head (work full 65 0));
  let repeated = note full 0 0 in
  require "duplicate occupied capacity" (T.encode repeated = T.encode full);
  error "decoded capacity exceeded" (T.decode schedule ~validators:members
    (encoded (rows @ [`List [`Int 65; `List [`String "member-0"]]])));
  error "duplicate saved window accepted" (T.decode schedule ~validators:members
    (encoded [List.hd rows; List.hd rows]));
  error "duplicate saved signer accepted" (T.decode schedule ~validators:members
    (encoded [`List [`Int 0; `List [`String "member-0"; `String "member-0"]]]));
  error "unknown saved signer accepted" (T.decode schedule ~validators:members
    (encoded [`List [`Int 0; `List [`String "unknown"]]]));
  error "other saved schedule accepted" (T.decode (make_schedule "other") ~validators:members raw);
  error "other saved set accepted" (T.decode schedule ~validators:(validators [1; 1; 1]) raw);
  error "oversized time state accepted" (T.decode schedule ~validators:members (String.make 16_777_217 ' '))

let () =
  test_clock ();
  test_short_window ();
  test_rollover ();
  test_scope ();
  test_money ();
  test_rounding ();
  test_partitions ();
  test_weight ();
  test_capacity ();
  print_endline "event = test name = reward_time status = passed"