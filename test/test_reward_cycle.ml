(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module R = Octra_core.Reward_cycle
module D = Octra_core.Denomination
module S = Octra_core.Store_irmin

let require name condition = if not condition then failwith name
let ok = function Ok value -> value | Error reason -> failwith reason
let z = Z.of_int

let policy scale windows =
  R.policy ~scale:(z scale) ~period_seconds:(z windows) ~year_seconds:(z windows)
    ~windows ~stake_rate:(Z.one, Z.one) ~capacity_rate:(z 3, z 5) |> ok

let state policy remaining credit =
  R.create policy ~supply:(Z.sub D.max_supply (z remaining))
    ~remaining:(z remaining) ~credit:(z credit) |> ok

let close state through eligible =
  R.close_windows state ~period_id:0L ~through ~eligible |> ok

let test_retire () =
  let policy = policy 10 10 in
  let check start =
    let open R in
    let first = retire start (z 700) |> ok in
    let next = retire first (z 80) |> ok in
    require "retirement added issuance capacity" (next.remaining = start.remaining && next.credit = start.credit);
    require "retired amount differs" (next.retired = z 780 && ceiling next = Z.sub (ceiling start) (z 780));
    require "retirement changed basis" (total next = Option.map (fun n -> Z.sub n (z 780)) (total start));
    require "retired mirror accepted different amounts"
      (matches_retired next (Some "780") && not (matches_retired next None) && not (matches_retired next (Some "0")));
    require "retired amount lost on restore" (decode ?origin:next.origin next.policy (encode next) = Ok next);
    let after = burn next (z 7) |> ok in
    require "fee burn changed retirement" (after.retired = next.retired && after.remaining = Z.add start.remaining (z 7));
    List.iter (fun n -> require "invalid retirement accepted" (Result.is_error (retire next n)))
      [Z.zero; Z.minus_one; Z.succ (ceiling next)] in
  check (state policy 10 0);
  check (R.observed policy (String.make 64 'a') |> ok)

let test_supply () =
  test_retire ();
  for scale = 1 to 10 do
    let policy = policy scale 10 in
    for remaining = 0 to 20 do
      for credit = 0 to scale - 1 do
        let created = R.create policy ~supply:(Z.sub D.max_supply (z remaining))
          ~remaining:(z remaining) ~credit:(z credit) in
        if remaining = 0 && credit > 0 then
          require "fraction without reserve accepted" (Result.is_error created)
        else begin
          let initial = created |> ok |> fun value -> R.start_period value ~id:0L ~stake:(z 20) |> ok in
          let quota = (Option.get initial.R.period).quota in
          let expected = Z.div (Z.mul (z 3) (Z.sub (Z.mul (z scale) (z remaining)) (z credit))) (z 5) in
          require "quota ignored accrued credit" (Z.equal quota expected);
          let final, issued = close initial 10 10 in
          require "supply cap changed" (Z.equal (Z.add (Option.get (Octra_core.Reward_cycle.total final)) final.remaining) D.max_supply);
          require "issued amount differs" (Z.equal issued (Z.div (Z.add (z credit) quota) (z scale)));
          require "fraction lost" (Z.equal final.credit (Z.rem (Z.add (z credit) quota) (z scale)));
          let recycled = R.burn final issued |> ok in
          require "burn did not return capacity" (Z.equal recycled.remaining (z remaining));
          require "burn changed fractional credit" (Z.equal recycled.credit final.credit);
          require "burn did not reduce supply" (Z.equal (Option.get (Octra_core.Reward_cycle.total recycled)) (Option.get (Octra_core.Reward_cycle.total initial)))
        end
      done
    done
  done

let test_quota_threshold () =
  let p = R.policy ~scale:(z 7) ~period_seconds:Z.one ~year_seconds:(z 10)
    ~windows:1 ~stake_rate:(Z.one, z 3) ~capacity_rate:(z 2, z 3) |> ok in
  let opening id stake money = R.start_period money ~id ~stake:(z stake) |> ok in
  let quota money = (Option.get money.R.period).quota in
  List.iter (fun (stake, reserve, credit, ticks, cash, rest) ->
    let opened = opening 0L stake (state p reserve credit) in
    let settled, issued = close opened 1 1 in
    require "reward threshold differs" (Z.equal (quota opened) (z ticks));
    require "reward threshold cash differs" (Z.equal issued (z cash) && Z.equal settled.credit (z rest)))
    [4, 3, 6, 0, 0, 6; 5, 2, 0, 0, 0, 0; 5, 3, 6, 1, 1, 0;
      5, 3, 5, 1, 0, 6; 9, 5, 6, 1, 1, 0; 9, 5, 5, 2, 1, 0];
  let initial = state p 2 0 in
  let rec periods id money =
    let opened = opening id 5 money in
    require "unfunded tick accrued" (Z.equal (quota opened) Z.zero);
    let settled, issued = R.close_windows opened ~period_id:id ~through:1 ~eligible:1 |> ok in
    require "subtick reserve changed" (Z.equal issued Z.zero && Z.equal (Option.get (Octra_core.Reward_cycle.total initial)) (Option.get (Octra_core.Reward_cycle.total settled))
      && Z.equal initial.remaining settled.remaining && Z.equal initial.credit settled.credit);
    if id = 7L then settled else periods (Int64.succ id) settled in
  let current = opening 8L 5 (periods 0L initial) in
  let funded = R.burn current Z.one |> ok in
  let settled, issued = R.close_windows funded ~period_id:8L ~through:1 ~eligible:1 |> ok in
  require "burn repriced an open period" (Z.equal (quota funded) Z.zero && Z.equal issued Z.zero);
  require "returned capacity not counted" (Z.equal (quota (opening 9L 5 settled)) Z.one)

let test_saved_quota () =
  let rules = policy 10 10 in
  let check stake reserve quota =
    let first = R.start_period (state rules reserve 5) ~id:0L ~stake:(z stake) |> ok in
    require "opening quota differs" ((Option.get first.period).quota = z quota);
    for closed = 0 to 10 do
      for active = 0 to closed do
        let current, _ = close first closed active in
        let raw = R.encode current in
        let map f value = `Assoc (List.map f (Yojson.Safe.Util.to_assoc value)) in
        let raised = Yojson.Safe.from_string raw |> map (function
          | "period", row -> "period", map (function
            | "quota", _ -> "quota", `String (string_of_int (quota + 1))
            | field -> field) row
          | field -> field) |> Yojson.Safe.to_string in
        require "saved reward quota exceeded its rate"
          (R.decode rules raised = Error "reward quota exceeds policy");
        List.iter (fun burn ->
          let paid = R.burn current (z burn) |> ok |> R.encode in
          require "valid quota refused after burn" (Result.map R.encode (R.decode rules paid) = Ok paid))
          [0; 1; 11]
      done
    done in
  check 8 25 80;
  check 100 20 117

let test_period_burn () =
  let policy = policy 10 10 in
  let initial = state policy 20 6 |> fun value -> R.start_period value ~id:0L ~stake:(z 100) |> ok in
  let marks cut = List.length (List.filter (fun slot -> slot <= cut) [1; 2; 4; 6; 7; 9; 10]) in
  for a = 0 to 10 do
    for b = a to 10 do
      for when_paid = 0 to 3 do
        let cuts = [0; a; b; 10] in
        let step (before, money, issue) (i, cut) =
          let money = if i = when_paid then R.burn money (z 5) |> ok else money in
          let next, paid = close money cut (marks cut - marks before) in
          let next = R.decode policy (R.encode next) |> ok in
          cut, next, Z.add issue paid in
        let _, money, issue = List.fold_left step (0, initial, Z.zero) (List.mapi (fun i cut -> i, cut) cuts) in
        require "period burn changed issue" (Z.equal issue (z 8));
        require "period burn changed credit" (Z.equal money.credit (z 7));
        require "period burn changed reserve" (Z.equal money.remaining (z 17));
        require "period burn changed supply" (Z.equal (Option.get (Octra_core.Reward_cycle.total money)) (Z.add (Option.get (Octra_core.Reward_cycle.total initial)) (z 3)))
      done
    done
  done

let test_partitions () =
  let policy = policy 10 10 in
  let initial = state policy 20 6 |> fun value -> R.start_period value ~id:0L ~stake:(z 100) |> ok in
  for active = 0 to 10 do
    let joined, joined_issue = close initial 10 active in
    for first = 0 to active do
      let midway, left = close initial first first in
      let midway = R.decode policy (R.encode midway) |> ok in
      let split, right = close midway 10 (active - first) in
      require "epoch split changed money" (R.encode joined = R.encode split);
      require "epoch split changed payment" (Z.equal joined_issue (Z.add left right))
    done
  done;
  let skipped, issued = close initial 10 0 in
  require "outage minted rewards" (Z.equal issued Z.zero && skipped.credit = initial.credit);
  let repeated, issued = close skipped 10 0 in
  require "close repeat changed money" (R.encode repeated = R.encode skipped && Z.equal issued Z.zero);
  require "duplicate window paid" (Result.is_error (R.close_windows skipped ~period_id:0L ~through:10 ~eligible:1));
  require "unfinished period replaced" (Result.is_error (R.start_period initial ~id:1L ~stake:(z 100)));
  require "period rewind accepted" (Result.is_error (R.start_period skipped ~id:0L ~stake:(z 100)));
  let next = R.start_period skipped ~id:Int64.max_int ~stake:(z 100) |> ok in
  require "old period receipt paid" (Result.is_error (R.close_windows next ~period_id:0L ~through:1 ~eligible:1));
  let burned = R.burn initial (z 100) |> ok in
  require "burn changed current quota" (burned.period = initial.period);
  let paid, _ = close burned 10 10 in
  require "burn enlarged current reward"
    (Z.equal paid.credit (fst (close initial 10 10)).credit);
  require "negative fee accepted" (Result.is_error (R.fees Z.minus_one));
  require "negative burn accepted" (Result.is_error (R.burn initial Z.minus_one));
  require "excess burn accepted" (Result.is_error (R.burn initial D.max_supply))

let test_fees () =
  for amount = 0 to 1000 do
    let fees = R.fees (z amount) |> ok in
    require "fee shares changed total" (Z.equal (Z.add fees.burned (Z.add fees.proposer fees.security)) (z amount));
    require "fee burn rounded down" (Z.equal fees.burned (z ((amount + 4) / 5)));
    require "leader received wrong fee" (Z.equal fees.proposer (Z.div (Z.sub (z amount) fees.burned) (z 10)));
    if amount > 0 then require "paid fee escaped burn" (Z.sign fees.burned > 0)
  done

let test_unbonded_fees () =
  let p = policy 10 10 in
  let remaining = Z.sub D.max_supply (z 1000) in
  let create credit = R.create p ~supply:(z 1000) ~remaining ~credit |> ok in
  let initial = create Z.zero in
  let paid = List.map z [1; 4; 5; 11; 20; 101] in
  let hold money held paid = R.hold_fees money ~held ~excluded:false paid |> ok in
  let money, fees, held = hold initial (z 7) paid in
  require "unbonded fee shares differ" (fees = R.{burned = z 31; proposer = z 9; security = z 102});
  require "unbonded fee custody differs" (held = z 109 && (Option.get (Octra_core.Reward_cycle.total money)) = z 969
    && money.remaining = Z.add remaining (z 31) && money.credit = Z.zero && money.period = None);
  let first, _, mid = hold initial (z 7) [z 1; z 4; z 5] in
  let second, _, last = hold (R.decode p (R.encode first) |> ok) mid [z 11; z 20; z 101] in
  require "fee grouping changed custody" (last = held && R.encode money = R.encode second);
  List.iter (fun paid ->
    let same, fees, same_held = hold money held paid in
    require "empty collection changed custody"
      (R.encode same = R.encode money && same_held = held && R.charged fees = Z.zero)) [[]; [Z.zero]];
  let denied, fees, last = R.hold_fees initial ~held:(z 7) ~excluded:true paid |> ok in
  require "excluded proposer received fees" (fees = R.{burned = z 40; proposer = Z.zero; security = z 102}
    && (Option.get (Octra_core.Reward_cycle.total denied)) = z 960 && last = held);
  let check money held paid reason = require reason
    (R.hold_fees money ~held ~excluded:false paid = Error reason) in
  let reason = "reward fees require an unopened period without credit" in
  check (R.start_period initial ~id:0L ~stake:(z 5) |> ok) Z.zero [] reason;
  check (create Z.one) Z.zero [] reason;
  check initial (z 859) paid "held fees exceed available supply";
  check initial Z.minus_one [] "held fees exceed available supply";
  check initial Z.zero [z 1000; Z.one] "paid fees exceed supply";
  check initial Z.zero [z 2; Z.minus_one] "invalid paid fee"

let test_private_supply () =
  let module E = Octra_core.Emission_policy in
  let policy = policy 10 10 in
  let supply = z 100 in
  let remaining = Z.sub D.max_supply supply in
  let initial = R.create policy ~supply ~remaining ~credit:Z.zero |> ok in
  let expected = R.start_period initial ~id:0L ~stake:(z 20) |> ok in
  for public = 0 to 100 do
    let public_supply = z public in
    let stored = E.runtime_state ~policy:E.Allow ~public_supply
      ~emission:(Some (Z.to_string remaining)) ~total:(Some "100") ~legacy:None |> ok in
    require "private principal reduced total supply" (Z.equal stored.total_supply supply);
    require "private principal increased reserve" (Z.equal stored.emission_remaining remaining);
    let hidden = E.hidden_supply ~total_supply:stored.total_supply ~public_supply |> ok in
    require "supply categories lost principal" (Z.equal (Z.add public_supply hidden) supply);
    let reward = R.create policy ~supply:stored.total_supply
      ~remaining:stored.emission_remaining ~credit:Z.zero |> ok in
    let opened = R.start_period reward ~id:0L ~stake:(z 20) |> ok in
    require "public visibility changed reward state" (R.encode opened = R.encode expected);
    if public < 100 then
      require "public sum accepted as total"
        (Result.is_error (R.create policy ~supply:public_supply ~remaining ~credit:Z.zero))
  done;
  require "missing total inferred from public sum"
    (Result.is_error (E.runtime_state ~policy:E.Allow ~public_supply:(z 60)
      ~emission:(Some (Z.to_string remaining)) ~total:None ~legacy:None));
  require "public excess accepted"
    (Result.is_error (E.runtime_state ~policy:E.Allow ~public_supply:(z 101)
      ~emission:(Some (Z.to_string remaining)) ~total:(Some "100") ~legacy:None))

let test_encoding () =
  let policy = policy 10 10 in
  let initial = state policy 20 6 |> fun value -> R.start_period value ~id:0L ~stake:(z 100) |> ok in
  let saved = fst (close initial 3 2) in
  let raw = R.encode saved in
  require "reward restart differs" (R.encode (R.decode policy raw |> ok) = raw);
  let fields = match Yojson.Safe.from_string raw with `Assoc fields -> fields | _ -> assert false in
  List.iter (fun (name, value) ->
    require "reward metadata mutation accepted"
      (Result.is_error (R.decode policy (Yojson.Safe.to_string (`Assoc ((name, value) :: List.remove_assoc name fields)))))) [
    "policy", `String (String.make 64 '0');
    "supply", `String "0";
    "remaining", `String "-1";
    "remaining", `String "020";
    "remaining", `String "0x14";
    "credit", `String "10";
  ];
  List.iter (fun fields ->
    require "reward fields accepted" (Result.is_error (R.decode policy (Yojson.Safe.to_string (`Assoc fields)))))
    [List.remove_assoc "credit" fields; List.hd fields :: fields; ("extra", `Null) :: fields];
  require "huge reward state accepted" (Result.is_error (R.decode policy (String.make 8193 ' ')));
  let other = R.policy ~scale:(z 10) ~period_seconds:(z 10) ~year_seconds:(z 10)
    ~windows:10 ~stake_rate:(Z.one, Z.one) ~capacity_rate:(z 4, z 5) |> ok in
  require "another policy resumed state" (Result.is_error (R.decode other raw));
  Test_workspace.with_dir "reward-cycle" (fun directory ->
    let path = Filename.concat directory "store" in
    let use action =
      let store = Lwt_main.run (S.open_store path) in
      Fun.protect ~finally:(fun () -> Lwt_main.run (S.close store)) (fun () -> action store) in
    use (fun store -> Lwt_main.run (S.set_meta store "reward_cycle" raw));
    use (fun store ->
      let recovered = Lwt_main.run (S.get_meta store "reward_cycle") |> Option.get
        |> R.decode policy |> ok in
      let completed, _ = close recovered 10 6 in
      let direct, _ = close initial 10 8 in
      require "store restart changed reward" (R.encode completed = R.encode direct)))

let vectors () =
  try while true do
    let words = String.split_on_char ' ' (read_line ()) |> List.map Z.of_string in
    match words with
    | [scale; remaining; credit; windows; active; stake; burned] ->
      let windows = Z.to_int windows in
      let policy = R.policy ~scale ~period_seconds:(z windows) ~year_seconds:(z windows)
        ~windows ~stake_rate:(Z.one, Z.one) ~capacity_rate:(z 3, z 5) |> ok in
      let state = R.create policy ~supply:(Z.sub D.max_supply remaining) ~remaining ~credit |> ok in
      let state = R.start_period state ~id:0L ~stake |> ok in
      let quota = (Option.get state.period).quota in
      let state = R.burn state burned |> ok in
      let state, issued = R.close_windows state ~period_id:0L ~through:windows ~eligible:(Z.to_int active) |> ok in
      print_endline (String.concat " " (List.map Z.to_string
        [quota; issued; (Option.get (Octra_core.Reward_cycle.total state)); state.remaining; state.credit]))
    | _ -> failwith "invalid reward vector"
  done with End_of_file -> ()

let () = if Array.mem "--vectors" Sys.argv then vectors () else begin
  test_period_burn ();
  test_saved_quota ();
  test_quota_threshold ();
  test_supply ();
  test_partitions ();
  test_fees ();
  test_unbonded_fees ();
  test_private_supply ();
  test_encoding ();
  print_endline "event = test name = reward_cycle status = passed"
end