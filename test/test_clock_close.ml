(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module T = Octra_core.Reward_time
module V = Octra_core.Reward_close
module R = Octra_core.Reward_cycle
module C = Octra_consensus.C_types
module E = Mirage_crypto_ec.Ed25519

let z = Z.of_int
let ok = function Ok value -> value | Error reason -> failwith reason
let require name value = if not value then failwith name
let reject name value = require name (Result.is_error value)
let key index = E.priv_of_octets (String.make 32 (Char.chr (65 + index))) |> Result.get_ok
let address index = "member-" ^ string_of_int index
let validators = List.mapi (fun index weight ->
  C.{address = address index; pubkey = E.pub_of_priv (key index) |> E.pub_to_octets}, z weight)
  [60; 20; 10; 10] |> C.make_weighted_validator_set |> ok
let clock = T.schedule ~chain_id:"clock-test" ~origin_ms:(z 10000) ~window_ms:(z 60000)
  ~grace_ms:(z 120000) ~skew_ms:(z 2000) ~windows:4 |> ok
let policy_at clock = R.timed_policy ~clock ~scale:(z 10) ~year_seconds:(z 240)
  ~stake_rate:(Z.one, Z.one) ~capacity_rate:(Z.one, Z.one) |> ok
let funded policy = R.create policy ~supply:(z 1000)
  ~remaining:Z.(sub Octra_core.Denomination.max_supply (of_int 1000)) ~credit:Z.zero |> ok
  |> fun money -> R.start_period money ~id:0L ~stake:validators.total_weight |> ok
let policy = policy_at clock
let money = funded policy
let initial = T.create clock ~period:0L ~first:0 ~opening:(Option.get money.period).opening
  ~validators |> ok
let vote state index through = T.{through;
  signature = T.sign_clock state ~key:(key index) ~now_ms:(z 1000000) ~through |> ok}
let close state through votes = T.close_clocks state ~through ~reward_hash:(R.commitment money) votes
let save state votes = List.fold_left (fun stored (item : T.clock_vote) ->
  V.note state stored ~through:item.through item.signature |> ok) [] votes

let test_due () =
  require "invalid cursor read epoch time"
    (T.check_epoch initial ~through:0 ~epoch_ts:Float.nan = Error "reward clock cursor differs");
  require "invalid cursor read signing time"
    (T.sign_clock initial ~key:(key 0) ~through:5 ~now_ms:Z.zero = Error "reward clock cursor differs");
  List.iter (fun epoch_ts -> reject "invalid epoch close time" (T.check_epoch initial ~through:1 ~epoch_ts))
    [Float.nan; Float.infinity; -1.; 189.999];
  require "epoch close cutoff differs" (T.check_epoch initial ~through:1 ~epoch_ts:190. = Ok ());
  List.iter (fun now -> require "unexpected due cursor" (T.due_clock initial ~now_ms:now = None))
    [Z.minus_one; Z.zero; z 10000; z 132000; z 191999];
  require "first cursor missing" (T.due_clock initial ~now_ms:(z 192000) = Some 1);
  let closed, _ = close initial 2 [vote initial 0 3; vote initial 1 2] |> ok in
  require "closed cursor repeated" (T.due_clock closed ~now_ms:(z 252000) = None);
  require "next cursor missing" (T.due_clock closed ~now_ms:(z 312000) = Some 3);
  let sign now_ms through = T.sign_clock initial ~key:(key 0) ~now_ms ~through in
  for step = 0 to 1200 do
    let now_ms = z (step * 1000) in
    match T.due_clock initial ~now_ms with
    | None -> reject "due omitted allowed close" (sign now_ms 1)
    | Some through ->
      let next = if through < 4 then through + 1 else through + 4 in
      require "due bypassed clock" (Result.is_ok (sign now_ms through));
      reject "due did not choose latest" (sign now_ms next)
  done

let test_votes () =
  let exact = List.mapi (fun i weight -> C.{address = address i; pubkey = E.pub_of_priv (key i)
    |> E.pub_to_octets}, z weight) [60; 7; 20; 13] |> C.make_weighted_validator_set |> ok in
  let state = T.create clock ~period:0L ~first:0 ~opening:(Option.get money.period).opening ~validators:exact |> ok in
  let early = vote state 0 1 and later = vote state 1 2 in
  require "short vote approved later cursor"
    (close state 2 [early; later] = Error "reward close has insufficient weight"
    && Result.is_ok (close state 1 [early; later])
    && Result.is_ok (close state 2 [vote state 0 2; later]));
  let proofs = [vote state 0 4; vote state 1 4] in
  require "weighted cursor differs" (exact.quorum_weight = z 67 && V.target ~validators:exact proofs = Some 4
    && Result.is_ok (close state 4 proofs) && V.target ~validators:exact [List.hd proofs] = None);
  let votes = [vote initial 0 4; vote initial 1 2; vote initial 2 1] in
  require "weighted cursor differs" (V.target ~validators votes = Some 2);
  let closed, progress = close initial 2 votes |> ok in
  require "close lost cursor" (progress.before = 0 && progress.through = 2
    && T.check_epoch closed ~through:2 ~epoch_ts:400. = Error "reward clock cursor differs"
    && T.check_epoch closed ~through:3 ~epoch_ts:400. = Ok ());
  require "absent work was credited" (progress.eligible = 0);
  reject "low cursor counted" (close initial 3 votes);
  reject "duplicate signer counted" (close initial 2 [List.hd votes; List.hd votes]);
  require "excess votes not refused first" (close initial 2 (votes @ votes) = Error "too many reward close signatures");
  let altered = {(List.hd votes) with T.through = 3} in
  reject "cursor signature ignored" (close initial 2 [altered; vote initial 1 2]);
  reject "outside cursor accepted" (close initial 5 votes);
  reject "closed cursor accepted" (close closed 2 votes);
  let other = T.create clock ~period:1L ~first:0 ~opening:(Option.get money.period).opening ~validators |> ok in
  reject "period signature ignored" (close other 2 votes)

let test_targets () =
  let cached = Array.init 4 (fun index -> Array.init 4 (fun through -> vote initial index (through + 1))) in
  for encoded = 0 to 624 do
    let _, votes = List.fold_left (fun (number, votes) index ->
      let through = number mod 5 in
      number / 5, if through = 0 then votes else cached.(index).(through - 1) :: votes)
      (encoded, []) [0; 1; 2; 3] in
    let expected = List.fold_left (fun best through ->
      let weight = List.fold_left (fun total (item : T.clock_vote) ->
        if item.through < through then total else
        Z.add total (Option.get (C.weight_of_addr validators item.signature.signer))) Z.zero votes in
      if Z.geq weight validators.quorum_weight then Some through else best) None [1; 2; 3; 4] in
    require "target differs from enumeration" (V.target ~validators votes = expected);
    require "target depends on arrival" (V.target ~validators (List.rev votes) = expected)
  done

let test_store () =
  let opened = T.encode initial in
  let shifted = match Yojson.Safe.from_string opened with
    | `List [schedule; set; opening; period; `Int 0; `Int 0; rows] ->
      Yojson.Safe.to_string (`List [schedule; set; opening; period; `Int 1; `Int 1; rows])
    | _ -> failwith "unexpected time state" in
  require "nonzero opening cursor accepted" (T.decode clock ~validators shifted = Error "invalid reward time opening");
  require "opening cursor changed on restart" (T.encode (T.decode clock ~validators opened |> ok) = opened);
  let first = vote initial 0 2 and later = vote initial 0 4 in
  let votes = save initial [first; vote initial 1 2; later; first] in
  require "signer added weight twice" (List.length votes = 2 && V.target ~validators votes = Some 2);
  let raw = V.save votes in
  require "clock restart differs" (V.load initial (Some raw) = Ok votes);
  let old = Yojson.Safe.to_string (`List [`List [`String first.signature.signer;
    `String (Base64.encode_exn first.signature.bytes)]]) in
  reject "old clock encoding accepted" (V.load initial (Some old));
  reject "saved duplicate accepted" (V.load initial (Some (V.save (votes @ votes))));
  let corrupt = [{later with signature = {later.signature with bytes = String.make 64 'x'}}] in
  reject "saved signature ignored" (V.load initial (Some (V.save corrupt)));
  require "repeat close emitted" (V.prepare ~state:initial ~votes ~key:(key 0)
    ~address:(address 0) ~now_ms:(z 400000) = Ok None);
  let message = V.prepare ~state:initial ~votes ~key:(key 1) ~address:(address 1)
    ~now_ms:(z 400000) |> ok |> Option.get in
  let decoded = V.decode (Some message) |> ok in
  require "sender did not advance cursor" (decoded.through = 4 && decoded.period = 0L);
  reject "sender identity ignored" (V.prepare ~state:initial ~votes:[] ~key:(key 1)
    ~address:(address 0) ~now_ms:(z 1000000));
  require "early close emitted" (V.prepare ~state:initial ~votes:[] ~key:(key 0)
    ~address:(address 0) ~now_ms:(z 191999) = Ok None)

let test_money () =
  let head = T.{height = 1L; root = String.make 64 'a'} in
  let state = List.fold_left (fun state window ->
    List.fold_left (fun state index ->
      let signature = T.sign_work state ~key:(key index) ~now_ms:(z (40000 + window * 60000))
        ~window ~head |> ok in
      T.note state ~window ~head signature |> ok) state [0; 1]) initial [0; 2] in
  let votes = [vote state 0 4; vote state 1 4] in
  let settle state money through =
    let state, progress = T.close_clocks state ~through ~reward_hash:(R.commitment money) votes |> ok in
    let money, payment = R.settle money ~progress ~paid:[] ~burned:Z.zero |> ok in
    state, money, payment.R.issued in
  let _, bulk, amount = settle state money 4 in
  let _, separate, sum = List.fold_left (fun (state, money, sum) through ->
    let state, money, paid = settle state money through in state, money, Z.add sum paid)
    (state, money, Z.zero) [1; 2; 3; 4] in
  require "close partition changed money" (R.encode bulk = R.encode separate && amount = sum);
  let _, empty = close initial 4 votes |> ok in
  let empty, payment = R.settle money ~progress:empty ~paid:[] ~burned:Z.zero |> ok in
  require "idle windows issued" (payment.issued = Z.zero && (Option.get (Octra_core.Reward_cycle.total empty)) = (Option.get (Octra_core.Reward_cycle.total money)))

let test_closing_set () =
  let module P = Octra_core.Reward_share in
  let roster weights = List.map (fun (i, units) -> C.{address = address i;
    pubkey = E.pub_of_priv (key i) |> E.pub_to_octets}, z units) weights |> C.make_weighted_validator_set |> ok in
  let next = roster [1, 33; 2, 33; 3, 33; 4, 1] in
  let old_hash = Octra_consensus.C_config.validator_set_hash validators |> Digestif.SHA256.of_raw_string
    |> Digestif.SHA256.to_hex in
  List.iter (fun (end_slot, tag) ->
    let fields = [tag; T.identity clock; old_hash; (Option.get money.period).opening; "0"; string_of_int end_slot] in
    let bytes = Yojson.Safe.to_string (`List (List.map (fun s -> `String s) fields)) in
    require "historical closing bytes changed" (T.clock_message initial ~through:end_slot = Ok bytes)) [4, "reward_clock"; 12, "reward_resume"];
  let historical = initial in
  let clock = T.finalized_clock clock in
  let policy = policy_at clock in
  let money = funded policy in
  let initial = T.create clock ~period:0L ~first:0 ~opening:(Option.get money.period).opening ~validators |> ok in
  let current = T.authority ~since:16L next |> ok in
  reject "historical clock used parent" (T.clock_message ~authority:current historical ~through:4);
  let previous = T.authority ~since:12L validators |> ok in
  let returned = T.authority ~since:20L validators |> ok in
  reject "negative closing height accepted" (T.authority ~since:(-1L) next);
  reject "wrong closing threshold accepted" (T.authority ~since:16L {next with quorum_weight = Z.one});
  let head = T.{height = 10L; root = String.make 64 'a'} in
  let state = List.fold_left (fun state window -> List.fold_left (fun state i ->
    let signature = T.sign_work state ~key:(key i) ~now_ms:(z (40000 + window * 60000)) ~window ~head |> ok in
    T.note state ~window ~head signature |> ok) state [0; 1]) initial [0; 1; 2; 3] in
  let sign active i = T.{through = 4;
    signature = T.sign_clock ~authority:active state ~key:(key i) ~now_ms:(z 400000) ~through:4 |> ok} in
  let close authority votes = T.close_clocks ~authority state ~through:4 ~reward_hash:(R.commitment money) votes in
  let one = sign current 1 and two = sign current 2 and four = sign current 4 in
  let sufficient = [one; two; four] in
  let votes = List.fold_left (fun prior (v : T.clock_vote) ->
    V.note ~authority:current state prior ~through:v.through v.signature |> ok) [] sufficient in
  let saved = Some (V.save votes) in
  require "saved closing votes changed" (V.load ~authority:current state saved = Ok votes);
  reject "saved votes changed authority" (V.load ~authority:previous state saved);
  reject "old set signed for new office" (T.sign_clock ~authority:current state ~key:(key 0)
    ~now_ms:(z 400000) ~through:4);
  reject "two thirds minus one confirmed close" (close current [one; two]);
  reject "duplicate vote confirmed close" (close current [one; two; one]);
  let departed = sign previous 0 and overlap = sign previous 1 in
  reject "former quorum confirmed close" (close current [departed; overlap]);
  reject "mixed closing weights accepted" (close current [overlap; two; four]);
  reject "former vote survived set return" (T.check_clock ~authority:returned state ~through:4 overlap.signature);
  reject "old signing format confirmed close" (close current [vote historical 1 4; two; four]);
  reject "current signing format confirmed old close" (T.check_clock historical ~through:4 one.signature);
  let changed = T.authority ~since:16L (roster [1, 34; 2, 32; 3, 33; 4, 1]) |> ok in
  reject "closing vote changed stake" (T.check_clock ~authority:changed state ~through:4 one.signature);
  let larger = T.authority ~since:17L (roster [1, 34; 2, 33; 3, 50; 4, 33]) |> ok in
  reject "opening threshold counted on current weight" (close larger (List.map (sign larger) [1; 2; 4]));
  require "current majority refused" (Result.is_ok (close larger (List.map (sign larger) [1; 2; 3])));
  let wider = T.authority ~since:17L (roster (List.init 5 (fun i -> i + 1, 20))) |> ok in
  require "current roster size refused" (Result.is_ok (close wider (List.init 5 (fun i -> sign wider (i + 1)))));
  let later = T.create clock ~period:1L ~first:0 ~opening:(Option.get money.period).opening ~validators |> ok in
  reject "closing signature changed period" (T.check_clock ~authority:current later ~through:4 one.signature);
  reject "closing signature changed cursor" (T.check_clock ~authority:current state ~through:3 one.signature);
  reject "current authority signed early" (T.sign_clock ~authority:current state ~key:(key 1) ~now_ms:(z 360000) ~through:4);
  let _, paid = close current votes |> ok in
  let _, prior = close previous [departed; overlap] |> ok in
  let credits = List.init 4 (fun i -> address i, Z.zero) in
  let shares = P.start ~carry:Z.zero money ~validators ~credits |> ok in
  let distribute progress = snd (P.advance shares ~money ~progress |> ok) in
  let now = distribute paid in
  require "closing voters changed allocation" (now = distribute prior && paid.set_hash = prior.set_hash
    && paid.eligible = 4 && now.credits = credits && now.carry = Z.zero
    && now.amounts = List.mapi (fun i units -> address i, z units) [60; 20; 0; 0]
    && now.loss = Z.mul (z 20) (P.precision policy));
  let units = List.fold_left (fun sum (_, amount) -> Z.add sum amount) Z.zero now.amounts in
  Printf.printf "event = closing_set threshold = %s paid = %s missed = %s\n%!"
    (Z.to_string next.quorum_weight) (Z.to_string units) (Z.to_string (Z.ediv now.loss (P.precision policy)))

let test_resume () =
  let through = 12 in
  let sign through i = vote initial i through in
  let late = z 852000 in
  require "resume sender cutoff differs" (T.due_clock initial ~now_ms:late = Some through
    && T.due_clock initial ~now_ms:(Z.pred late) = Some 8);
  require "resume epoch cutoff differs" (T.check_epoch initial ~through ~epoch_ts:850. = Ok ()
    && Result.is_error (T.check_epoch initial ~through ~epoch_ts:849.999));
  reject "resume signed before skew margin" (T.sign_clock initial ~key:(key 0) ~now_ms:(Z.pred late) ~through);
  reject "partial future period signed" (T.sign_clock initial ~key:(key 0) ~now_ms:late ~through:9);
  let normal = sign 4 0 and further = sign through 1 in
  let mixed = [normal; further] in
  require "short vote became outage authority" (V.target ~validators mixed = Some 4);
  reject "outage used lower weight" (close initial through mixed);
  reject "normal signature changed domain" (T.check_clock initial ~through normal.signature);
  let fields = Yojson.Safe.from_string (T.clock_message initial ~through |> ok) |> Yojson.Safe.Util.to_list in
  let prior = Yojson.Safe.to_string (`List (`String "reward_clock" :: List.tl fields)) in
  let old_signature = T.{signer = address 0; bytes = E.sign ~key:(key 0) prior} in
  reject "resume accepted ordinary signing domain" (T.check_clock initial ~through old_signature);
  let saved = save initial [sign through 0; further] in
  require "resume votes lost on restart" (V.load initial (Some (V.save saved)) = Ok saved);
  let done_, progress = close initial through saved |> ok in
  require "resume entered unopened work" (progress.through = 4 && progress.eligible = 0
    && T.due_clock done_ ~now_ms:late = None);
  let state period = T.create clock ~period ~first:0 ~opening:(Option.get money.period).opening ~validators |> ok in
  let last = T.clock_limit - T.clock_limit mod 4 in
  require "resume exceeds portable cursor" (T.due_clock initial ~now_ms:Z.(pow (of_int 10) 100) = Some last);
  reject "resume exceeds encoded range" (T.next_period initial ~through:(last + 1));
  let near = state (Int64.pred Int64.max_int) in
  require "period addition wrapped" (T.next_period near ~through:4 = Ok Int64.max_int
    && Result.is_error (T.next_period near ~through:8)
    && T.due_clock near ~now_ms:Z.(pow (of_int 10) 100) = Some 4);
  require "terminal period closed" (T.due_clock (state Int64.max_int) ~now_ms:Z.(pow (of_int 10) 100) = Some 3)

let () = test_due (); test_votes (); test_targets (); test_store (); test_money (); test_resume (); test_closing_set ();
  print_endline "event = test name = clock_close status = passed"