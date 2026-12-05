(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_consensus.C_types
module R = Reward_cycle
module T = Reward_time

module Accounts = Map.Make (String)
type member = { ticks : Z.t; credit : Z.t }
type history = { last : (string * Z.t) list; hash : string }
type t = {
  period : int64;
  opening : string;
  set_hash : string;
  scale : Z.t;
  windows : int;
  quota : Z.t;
  closed : int;
  active : int;
  carry : Z.t;
  rounding : Z.t;
  missed : Z.t;
  penalty : Z.t;
  weights : (string * Z.t) list;
  history : history option;
  members : member Accounts.t;
}
type payment = {
  amounts : (string * Z.t) list;
  credits : (string * Z.t) list;
  loss : Z.t;
  carry : Z.t;
  liability : Z.t;
}

let ( let* ) = Result.bind

let factor windows = Z.mul (Z.of_int windows) Denomination.max_supply
let precision policy = Z.mul (R.scale policy) (factor (R.windows policy))
let prefix total n i = Z.ediv (Z.mul total (Z.of_int i)) (Z.of_int n)
let limit n stake = Z.mul (Z.of_int n) (Z.pred stake)

let checked_set (validators : C.validator_set) =
  if validators.n <= 0 || validators.n > 4096 || validators.authors <> None
    || List.compare_length_with validators.validators validators.n <> 0
    || List.compare_length_with validators.weights validators.n <> 0
    || Z.gt validators.total_weight Denomination.max_supply then Error "invalid reward share set"
  else C.validate_validator_set_shape validators |> Result.map_error C.set_error_message

let period_state money validators carry =
  match money.R.period with
  | None -> Error "reward share period is missing"
  | Some period when period.stake <> validators.C.total_weight -> Error "reward share stake differs"
  | Some _ when Z.sign carry < 0 || Z.gt carry (limit (R.windows money.policy) Denomination.max_supply) ->
    Error "invalid issuance carry"
  | Some period ->
    Ok {period = period.id; opening = period.opening;
      set_hash = Digestif.SHA256.(to_hex (of_raw_string (Octra_consensus.C_config.validator_set_hash validators)));
      scale = precision money.policy; windows = R.windows money.policy; quota = period.quota;
      closed = period.closed; active = period.active; carry; rounding = Z.zero; missed = Z.zero;
      penalty = Z.zero; weights = validators.weights; history = None; members = Accounts.empty}

let credit_index scale credits =
  List.fold_left (fun result (address, credit) ->
    let* found = result in
    if Accounts.mem address found || Z.sign credit < 0 || Z.geq credit scale then
      Error "reward share credits differ"
    else Ok (Accounts.add address credit found)) (Ok Accounts.empty) credits

let start ~carry money ~validators ~credits =
  let* validators = checked_set validators in
  let* state = period_state money validators carry in
  if state.closed <> 0 then Error "reward share period already started" else
  let* credits = credit_index state.scale credits in
  if Accounts.cardinal credits <> validators.n
    || not (List.for_all (fun (address, _) -> Accounts.mem address credits) state.weights) then
    Error "reward share credits differ"
  else Ok {state with members = Accounts.map (fun credit -> {credit; ticks = Z.zero}) credits}

let first_funded ~clock ~at_ms money ~validators =
  if money.R.period <> None || not (Z.equal money.credit Z.zero) then Error "first reward period is not vacant"
  else if not (R.uses_clock money.policy clock) then Error "reward funding policy differs" else
  let* edge = T.funding_edge clock ~at_ms in
  let* money = R.start_period money ~id:edge.period_id ~stake:validators.C.total_weight in
  let credits = List.map (fun (address, _) -> address, Z.zero) validators.weights in
  let* shares = start ~carry:Z.zero money ~validators ~credits in
  let* time = T.funded_time clock edge ~opening:shares.opening ~validators in
  let* money, issued = R.close_windows money ~period_id:edge.period_id ~through:edge.skipped ~eligible:0 in
  if not (Z.equal issued Z.zero) then Error "unassigned windows issued rewards" else
  Ok (money, time, {shares with closed = edge.skipped})

let rates state (part : T.part) =
  let slots = Array.make (part.stop - part.first) false in
  List.iter (fun mark -> T.fold_marks (fun i () -> slots.(i - part.first) <- true) mark ()) part.members;
  let unit = factor state.windows in
  let budget amount i = Z.sub (prefix amount state.windows (i + 1)) (prefix amount state.windows i) in
  let slot (at, active, dust, nominal) worked =
    let fresh = if worked then Z.mul (budget state.quota active) unit else Z.zero in
    let rate, rest = Z.ediv_rem (Z.add fresh (budget state.carry at)) part.stake in
    (at + 1, (if worked then active + 1 else active), Z.add dust rest, Z.add nominal (Z.mul rate part.stake)), rate in
  Array.fold_left_map slot (part.first, state.active, state.rounding, Z.zero) slots

let assignment state prior first weights =
  let last, hash = match prior with
    | None -> state.weights, state.set_hash
    | Some h -> h.last, h.hash in
  if weights = last then prior else
  let module H = Digestif.SHA256 in
  let seed = Yojson.Safe.to_string (`List [`String "issue_assignment"; `String hash; `Int first]) in
  let digest = List.fold_left (fun acc (address, weight) ->
    H.feed_string acc (Yojson.Safe.to_string (`List [`String address; `String (Z.to_string weight)])))
    (H.feed_string (H.init ()) seed) weights in
  Some {last = weights; hash = H.to_hex (H.get digest)}

let accrue_part through (state, joining) (part : T.part) =
  if part.first <> state.closed || part.stop <= part.first || part.stop > through
    || Z.sign part.stake <= 0 || Z.gt part.stake Denomination.max_supply then Error "reward share interval differs"
  else
    let (_, active, rounding, nominal), rates = rates state part in
    let accrue result (mark : T.participation) =
      let* members, joining, gain, cut = result in
      let* member, joining = match Accounts.find_opt mark.address members with
        | Some member -> Ok (member, joining)
        | None ->
          match Accounts.find_opt mark.address joining with
          | None -> Error "joining reward credit is missing"
          | Some credit -> Ok ({credit; ticks = Z.zero}, Accounts.remove mark.address joining) in
      let count, rate, barred = T.fold_marks (fun i (n, a, b) ->
        let x = rates.(i - part.first) in
        if i < mark.until then n + 1, Z.add a x, b else n, a, Z.add b x) mark (0, Z.zero, Z.zero) in
      if count <> mark.count then Error "reward share participation differs" else
      let delta = Z.mul rate mark.weight in
      let member = {ticks = Z.add member.ticks delta; credit = Z.add member.credit delta} in
      Ok (Accounts.add mark.address member members, joining, Z.add gain delta, Z.add cut (Z.mul mark.weight barred)) in
    let* members, joining, gain, cut =
      List.fold_left accrue (Ok (state.members, joining, Z.zero, Z.zero)) part.members in
    let absent = Z.sub nominal (Z.add gain cut) in
    if Z.sign absent < 0 then Error "reward shares exceed issuance" else
    let weights = List.map (fun (m : T.participation) -> m.address, m.weight) part.members in
    let history = assignment state state.history part.first weights in
    Ok ({state with closed = part.stop; active; history; members; rounding;
      missed = Z.add state.missed absent; penalty = Z.add state.penalty cut}, joining)

let credits state = Accounts.bindings state.members |> List.map (fun (address, m) -> address, m.credit)

let payment state =
  let final = state.closed = state.windows in
  let amounts = Accounts.bindings state.members |> List.map (fun (address, m) ->
    address, if final then Z.ediv m.credit state.scale else Z.zero) in
  let members = if final then Accounts.map (fun m -> {m with credit = Z.erem m.credit state.scale}) state.members
    else state.members in
  let state = {state with members} in
  let unused = Z.sub state.carry (prefix state.carry state.windows state.closed) in
  let carry = Z.add unused state.rounding and losses = Z.add state.missed state.penalty in
  let credits = credits state in
  let owned = List.fold_left (fun sum (_, credit) -> Z.add sum credit) Z.zero credits in
  let loss = if final then losses else Z.zero in
  state, {amounts; credits; loss; carry; liability = Z.add owned (Z.add carry (Z.sub losses loss))}

let empty_span ~width ~first ~stop ~stake ~opening ~rounding =
  if Z.sign width <= 0 || Z.sign first < 0 || Z.leq stop first
    || Z.sign stake <= 0 || Z.gt stake Denomination.max_supply
    || Z.sign opening < 0 || Z.sign rounding < 0 then Error "invalid empty reward range" else
  let cap = Z.mul width (Z.pred stake) in
  let rec walk cursor opening rounding loss =
    if Z.equal cursor stop then Ok (opening, rounding, loss) else
    let i = Z.erem cursor width in
    let length = Z.min (Z.sub width i) (Z.sub stop cursor) in
    let prefix j = Z.ediv (Z.mul opening j) width in
    let budget = Z.sub (prefix (Z.add i length)) (prefix i) in
    let base = Z.ediv opening width in
    let extra = Z.sub budget (Z.mul length base) in
    let dust = Z.add (Z.mul (Z.sub length extra) (Z.erem base stake))
      (Z.mul extra (Z.erem (Z.succ base) stake)) in
    let rounding = Z.add rounding dust and loss = Z.add loss (Z.sub budget dust) in
    let next = Z.add cursor length in
    if Z.equal (Z.add i length) width then
      let next = if Z.leq rounding cap then Z.sub stop (Z.erem (Z.sub stop next) width) else next in
      walk next rounding Z.zero loss
    else Ok (opening, rounding, loss) in
  walk first opening rounding Z.zero

let empty_payment windows (progress : T.progress) spans (payment : payment) =
  let start = Z.add progress.first_slot (Z.of_int progress.through) in
  let stop = Z.add progress.first_slot (Z.of_int progress.horizon) in
  if spans = [] && Z.equal start stop then Ok payment else
  let width = Z.of_int windows in
  let rec walk cursor opening rounding loss = function
    | [] when Z.equal cursor stop && Z.equal rounding Z.zero ->
      Ok {payment with carry = opening; loss = Z.add payment.loss loss;
        liability = Z.sub payment.liability loss}
    | (edge, stake) :: rest when Z.leq edge stop ->
      let* opening, rounding, missed = empty_span ~width ~first:cursor ~stop:edge ~stake ~opening ~rounding in
      walk edge opening rounding (Z.add loss missed) rest
    | _ -> Error "issuance history does not cover empty windows" in
  walk start payment.carry Z.zero Z.zero spans

let advance ?(joining = []) ?(spans = []) state ~money ~(progress : T.progress) =
  match money.R.period with
  | None -> Error "reward share period is missing"
  | Some period ->
    if progress.reward_hash <> R.commitment money || progress.period <> state.period
      || progress.opening <> state.opening || progress.set_hash <> state.set_hash
      || progress.before <> state.closed || progress.through <= state.closed
      || progress.through > state.windows || progress.eligible < 0
      || progress.eligible > progress.through - state.closed
      || period.id <> state.period || period.opening <> state.opening
      || period.quota <> state.quota || period.closed <> state.closed || period.active <> state.active
      || precision money.policy <> state.scale || R.windows money.policy <> state.windows then
      Error "reward share scope differs"
    else
      let* joining = credit_index state.scale joining in
      let* next, unused = List.fold_left (fun result part ->
        let* acc = result in accrue_part progress.through acc part) (Ok (state, joining)) progress.parts in
      if not (Accounts.is_empty unused) then Error "unexpected joining reward credit"
      else if next.closed <> progress.through || next.active <> state.active + progress.eligible then
        Error "issuance window count differs"
      else let state, paid = payment next in
        let* paid = empty_payment state.windows progress spans paid in
        Ok (state, paid)

let number n = `String (Z.to_string n)
let header state tag body =
  Yojson.Safe.to_string (`List [`String tag; `String (Int64.to_string state.period);
    `String state.opening; `String state.set_hash; `Int state.closed; `Int state.active;
    `List (List.map number [state.carry; state.rounding; state.missed; state.penalty]); body])

let accounts_hash history members =
  let module H = Digestif.SHA256 in
  Accounts.fold (fun address m digest ->
    H.feed_string digest (Yojson.Safe.to_string (`List [`String address; number m.ticks; number m.credit])))
    members (H.feed_string (H.init ()) ("octra:reward_share_accounts:" ^ history.hash))
  |> H.get |> H.to_hex

let encode state =
  match state.history with
  | Some history -> header state "issue_parts" (`String (accounts_hash history state.members))
  | None ->
    let rows = List.map (fun (address, weight) ->
      let m = Accounts.find address state.members in
      `List [`String address; number (Z.divexact m.ticks weight); number m.credit]) state.weights in
    header state "issue_rate" (`List rows)

let opening_carry (state : t) = state.carry

type allocation = { earned : (string * Z.t) list; missing : Z.t; disqualified : Z.t; rounding : Z.t }

let fee_rate ticks total =
  if Z.sign ticks < 0 || Z.sign total <= 0 || Z.gt total Denomination.max_supply then
    Error "invalid window fee allocation"
  else Ok (Z.ediv_rem ticks total)

let fee_window progress ~slot ~ticks =
  let* work = T.work_at progress slot in
  let total = List.fold_left (fun sum (_, weight, _) -> Z.add sum weight) Z.zero work in
  let* rate, rounding = fee_rate ticks total in
  let allocation = List.fold_left (fun acc (address, weight, mark) ->
    let share = Z.mul rate weight in
    match mark with
    | T.Earned -> {acc with earned = (address, share) :: acc.earned}
    | T.Missing -> {acc with missing = Z.add acc.missing share}
    | T.Disqualified -> {acc with disqualified = Z.add acc.disqualified share})
    {earned = []; missing = Z.zero; disqualified = Z.zero; rounding} work in
  Ok {allocation with earned = List.rev allocation.earned}

type saved = Rates of Yojson.Safe.t list | Shards of string

let decimal text =
  try
    let n = Z.of_string text in
    if Z.sign n >= 0 && Z.to_string n = text then Ok n else Error "invalid issuance amount"
  with Invalid_argument _ | Failure _ -> Error "invalid issuance amount"

let amount = function `String text -> decimal text | _ -> Error "invalid issuance amount"

let parse money ~validators raw =
  if String.length raw > 2_097_152 then Error "reward share encoding too large" else
  try match Yojson.Safe.from_string raw with
  | `List [`String tag; `String id; `String opening; `String set_hash; `Int closed; `Int active;
      `List [a; b; c; d]; body] ->
    let* saved = match tag, body with
      | "issue_rate", `List rows -> Ok (Rates rows)
      | "issue_parts", `String hash when String.length raw <= 16_384 && String.length hash = 64
        && String.for_all (function '0' .. '9' | 'a' .. 'f' -> true | _ -> false) hash -> Ok (Shards hash)
      | _ -> Error "invalid reward share encoding" in
    let* carry = amount a in
    let* rounding = amount b in
    let* missed = amount c in
    let* penalty = amount d in
    let* validators = checked_set validators in
    let* state = period_state money validators carry in
    let state = {state with rounding; missed; penalty} in
    if id <> Int64.to_string state.period || opening <> state.opening || set_hash <> state.set_hash
      || closed <> state.closed || active <> state.active then Error "saved reward share scope differs"
    else (match saved with
      | Shards _ when header state tag body <> raw -> Error "reward share header encoding differs"
      | _ -> Ok (state, saved))
  | _ -> Error "invalid reward share encoding"
  with Yojson.Json_error _ -> Error "invalid reward share encoding"

let check_credit state ticks credit =
  let fraction = if state.closed = state.windows then credit else Z.sub credit ticks in
  if Z.sign fraction < 0 || Z.geq fraction state.scale then Error "saved reward credit differs"
  else Ok {ticks; credit}

let check_accounts (state : t) members =
  let gained = Accounts.fold (fun _ m sum -> Z.add m.ticks sum) members Z.zero in
  let budget = Z.add (prefix state.carry state.windows state.closed)
    (Z.mul (factor state.windows) (prefix state.quota state.windows state.active)) in
  if budget <> Z.add gained (Z.add state.rounding (Z.add state.missed state.penalty)) then
    Error "issuance accounts differ"
  else Ok {state with members}

let fixed state rows =
  let rec load members weights rows =
    match weights, rows with
    | [], [] -> check_accounts state members
    | (address, weight) :: rest, `List [`String owner; rate; credit] :: more when owner = address ->
      let* rate = amount rate in
      let* credit = amount credit in
      let* m = check_credit state (Z.mul rate weight) credit in
      load (Accounts.add address m members) rest more
    | _ -> Error "saved reward share members differ" in
  let stake = List.fold_left (fun sum (_, w) -> Z.add sum w) Z.zero state.weights in
  if Z.gt state.rounding (limit state.closed stake) then Error "saved reward share scope differs"
  else load Accounts.empty state.weights rows

let decode money ~validators raw =
  let* state, saved = parse money ~validators raw in
  match saved with
  | Rates rows -> fixed state rows
  | Shards _ -> Error "reward share history required"

let earned_key address = "reward_earned:" ^ address
let credit_key address = "reward_credit:" ^ address

let earned_row state address ticks =
  Yojson.Safe.to_string (`List [`String "issue_earned"; `String (Int64.to_string state.period);
    `String state.opening; `String address; number ticks])

let persist ~write state =
  match state.history with
  | None -> Lwt.return (encode state)
  | Some _ ->
    let rec save rows = match rows () with
      | Seq.Nil -> Lwt.return (encode state)
      | Seq.Cons ((address, m), rest) ->
        Lwt.bind (write (earned_key address) (earned_row state address m.ticks)) (fun () -> save rest) in
    save (Accounts.to_seq state.members)

let owners weights names =
  List.fold_left (fun names (address, _) -> Accounts.add address () names) names weights

let history_scope state ~skip history =
  let rec walk first previous names path dust = function
    | [] when first = state.closed -> Ok (names, path, dust)
    | (stop, source) :: rest when first < stop && stop <= state.closed ->
      let* names, path, stake = match previous with
        | Some (prior, stake) when prior == source -> Ok (names, path, stake)
        | _ ->
          let* set = checked_set source in
          let next = assignment state path first set.weights in
          let names = if next == path then names else owners set.weights names in
          Ok (names, next, set.total_weight) in
      walk stop (Some (source, stake)) names path (Z.add dust (limit (stop - first) stake)) rest
    | _ -> Error "invalid reward share history" in
  if skip < 0 || skip > state.closed || state.active > state.closed - skip ||
    (skip > 0 && not (Z.equal state.carry Z.zero)) then Error "invalid reward share history"
  else walk skip None (owners state.weights Accounts.empty) None Z.zero history

let read_earned state address raw =
  if String.length raw > 8192 then Error "reward earned row exceeds limit" else
  try match Yojson.Safe.from_string raw with
  | `List [`String "issue_earned"; `String id; `String opening; `String owner; value]
    when id = Int64.to_string state.period && opening = state.opening && owner = address ->
    let* ticks = amount value in
    if raw = earned_row state address ticks then Ok ticks else Error "reward earned encoding differs"
  | _ -> Error "reward earned row scope differs"
  with Yojson.Json_error _ -> Error "invalid reward earned row"

let restore_shards ~read state history names hash =
  let rec load members rows = match rows () with
    | Seq.Nil ->
      let checked =
        let* state = check_accounts state members in
        if accounts_hash history members <> hash then Error "reward share accounts hash differs"
        else Ok {state with history = Some history} in
      Lwt.return checked
    | Seq.Cons ((address, ()), rest) ->
      Lwt.bind (read (earned_key address)) (function
        | None -> Lwt.return_error "reward earned row is missing"
        | Some row -> match read_earned state address row with
          | Error reason -> Lwt.return_error reason
          | Ok ticks -> Lwt.bind (read (credit_key address)) (function
            | Some raw when String.length raw <= 4096 ->
              let checked = let* credit = decimal raw in check_credit state ticks credit in
              (match checked with
              | Error reason -> Lwt.return_error reason
              | Ok m -> load (Accounts.add address m members) rest)
            | _ -> Lwt.return_error "reward share credit is missing or too large")) in
  load Accounts.empty (Accounts.to_seq names)

let restore_fixed ~read state rows =
  match fixed state rows with
  | Error reason -> Lwt.return_error reason
  | Ok state ->
    let rec verify rows = match rows () with
      | Seq.Nil -> Lwt.return_ok state
      | Seq.Cons ((address, m), rest) ->
        Lwt.bind (read (credit_key address)) (function
          | Some raw when raw = Z.to_string m.credit -> verify rest
          | _ -> Lwt.return_error "saved reward credit differs") in
    verify (Accounts.to_seq state.members)

let restore ?(skip = 0) ~read money ~validators ~history raw =
  let prepared =
    let* state, saved = parse money ~validators raw in
    let* names, path, dust = history_scope state ~skip history in
    if Z.gt state.rounding dust then Error "saved reward share scope differs"
    else Ok (state, saved, names, path) in
  match prepared with
  | Error reason -> Lwt.return_error reason
  | Ok (state, Rates rows, _, None) -> restore_fixed ~read state rows
  | Ok (state, Shards hash, names, Some history) -> restore_shards ~read state history names hash
  | Ok _ -> Lwt.return_error "reward share format differs from history"