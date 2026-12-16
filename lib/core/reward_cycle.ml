(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type policy = {
  scale : Z.t;
  period_seconds : Z.t;
  year_seconds : Z.t;
  windows : int;
  stake_rate : Z.t * Z.t;
  capacity_rate : Z.t * Z.t;
  time_policy : string option;
  identity : string;
}

type period = { id : int64; stake : Z.t; quota : Z.t; closed : int; active : int; opening : string }

type t = {
  policy : policy;
  origin : string option;
  remaining : Z.t;
  retired : Z.t;
  credit : Z.t;
  period : period option;
}

type fees = { burned : Z.t; proposer : Z.t; security : Z.t }
type payment = { issued : Z.t; fees : fees }

let ( let* ) = Result.bind

let make_policy ~time_policy ~scale ~period_seconds ~year_seconds ~windows ~stake_rate ~capacity_rate =
  let valid_rate (a, d) = Z.sign a >= 0 && Z.sign d > 0 && Z.leq a d in
  if Z.sign scale <= 0 || Z.sign period_seconds <= 0 || Z.lt year_seconds period_seconds
    || windows <= 0
    || (time_policy = None && not (Z.equal (Z.rem period_seconds (Z.of_int windows)) Z.zero))
    || not (valid_rate stake_rate && valid_rate capacity_rate) then
    Error "invalid reward policy"
  else
    let a, d = stake_rate in
    let b, e = capacity_rate in
    let identity = String.concat ":" (["reward_cycle"; "fee_burn_ceil_1_5";
      "proposer_fee_floor_1_10"; "active_prefix"; string_of_int windows]
      @ List.map Z.to_string [Denomination.max_supply; scale; period_seconds; year_seconds; a; d; b; e]
      @ Option.fold ~none:[] ~some:(fun identity -> [identity]) time_policy) in
    if String.length identity > 2048 then Error "reward policy encoding too large"
    else
      let identity = Digestif.SHA256.(to_hex (digest_string identity)) in
      Ok {scale; period_seconds; year_seconds; windows; stake_rate; capacity_rate; time_policy; identity}

let policy ~scale ~period_seconds ~year_seconds ~windows ~stake_rate ~capacity_rate =
  make_policy ~time_policy:None ~scale ~period_seconds ~year_seconds ~windows ~stake_rate ~capacity_rate

let timed_policy ~clock ~scale ~year_seconds ~stake_rate ~capacity_rate =
  make_policy ~time_policy:(Some (Reward_time.identity clock)) ~scale
    ~period_seconds:(Reward_time.period_seconds clock) ~windows:(Reward_time.windows clock)
    ~year_seconds ~stake_rate ~capacity_rate

let policy_id policy = policy.identity
let uses_clock policy clock = policy.time_policy = Some (Reward_time.identity clock)
let scale policy = policy.scale
let windows policy = policy.windows

let encode_policy policy =
  let a, d = policy.stake_rate and b, e = policy.capacity_rate in
  Yojson.Safe.to_string (`List (List.map (fun n -> `String (Z.to_string n))
    [policy.scale; policy.year_seconds; a; d; b; e]))

let decode_policy ~clock raw =
  try
    if String.length raw > 2048 then Error "reward policy exceeds limit" else
    match Yojson.Safe.from_string raw with
    | `List [`String scale; `String year; `String a; `String d; `String b; `String e] ->
      let* value = timed_policy ~clock ~scale:(Z.of_string scale) ~year_seconds:(Z.of_string year)
        ~stake_rate:(Z.of_string a, Z.of_string d) ~capacity_rate:(Z.of_string b, Z.of_string e) in
      if encode_policy value = raw then Ok value else Error "reward policy encoding differs"
    | _ -> Error "invalid reward policy"
  with _ -> Error "invalid reward policy"

let free state = Z.sub (Z.mul state.policy.scale state.remaining) state.credit

let ceiling state = Z.sub Denomination.max_supply (Z.add state.remaining state.retired)
let matches_retired state = function
  | None -> Z.equal state.retired Z.zero
  | Some raw -> raw = Z.to_string state.retired
let total state = match state.origin with None -> Some (ceiling state) | Some _ -> None
let counters state =
  Option.fold ~none:[] ~some:(fun value -> ["total_supply", Z.to_string value]) (total state)
  @ ["emission_remaining", Z.to_string state.remaining]
  @ (if Z.equal state.retired Z.zero then [] else ["supply_retired", Z.to_string state.retired])

let issue_room ~prior ~burned ~issued =
  let available = Z.add prior burned in
  if Z.sign prior < 0 || Z.sign burned < 0 || Z.sign issued < 0 || Z.gt issued available then
    Error "reward issuance exceeds available room"
  else Ok (Z.sub available issued)

let period_quota policy stake capacity =
  let rate amount (a, d) =
    Z.div Z.(mul (mul amount a) policy.period_seconds) Z.(mul d policy.year_seconds) in
  Z.min (rate (Z.mul stake policy.scale) policy.stake_rate) (rate capacity policy.capacity_rate)

let validate ?(saved = false) state =
  if Z.sign state.remaining < 0 || Z.sign state.retired < 0 || Z.sign (ceiling state) < 0 then
    Error "reward supply sum differs"
  else if Z.sign state.credit < 0 || Z.geq state.credit state.policy.scale
    || Z.sign (free state) < 0 then Error "reward credit exceeds capacity"
  else match state.period with
  | None -> Ok state
  | Some period ->
    if period.id < 0L || Z.sign period.stake < 0 || Z.gt period.stake Denomination.max_supply
      || Z.sign period.quota < 0 || period.active < 0
      || String.length period.opening <> 64
      || not (String.for_all (function '0' .. '9' | 'a' .. 'f' -> true | _ -> false) period.opening)
      || period.closed < period.active || period.closed > state.policy.windows then
      Error "invalid reward period"
    else
      let earned = Z.div (Z.mul period.quota (Z.of_int period.active))
        (Z.of_int state.policy.windows) in
      if Z.gt (Z.sub period.quota earned) (free state) then
        Error "reward quota exceeds capacity"
      else if saved && Z.gt period.quota
        (period_quota state.policy period.stake (Z.add (free state) earned)) then
        Error "reward quota exceeds policy"
      else Ok state

let create policy ~supply ~remaining ~credit =
  if not (Z.equal (Z.add supply remaining) Denomination.max_supply) then Error "reward supply sum differs"
  else validate {policy; origin = None; remaining; retired = Z.zero; credit; period = None}

let observed policy origin =
  if String.length origin <> 64 || not (String.for_all (function '0'..'9' | 'a'..'f' -> true | _ -> false) origin)
  then Error "invalid reward issuance origin"
  else validate {policy; origin = Some origin; remaining = Z.zero; retired = Z.zero; credit = Z.zero; period = None}

let start_period state ~id ~stake =
  if id < 0L || Z.sign stake < 0 || Z.gt stake (ceiling state) then
    Error "invalid reward opening"
  else if Option.fold ~none:false ~some:(fun period ->
    id <= period.id || period.closed <> state.policy.windows) state.period then
    Error "reward period is not closed"
  else
    let quota = period_quota state.policy stake (free state) in
    let basis = Option.fold ~none:(Z.to_string (ceiling state)) ~some:(fun id -> "observed:" ^ id) state.origin in
    let raw = String.concat ":" ([state.policy.identity; Int64.to_string id; basis]
      @ List.map Z.to_string [state.remaining; state.credit; stake; quota]) in
    let opening = Digestif.SHA256.(to_hex (digest_string raw)) in
    validate {state with period = Some {id; stake; quota; closed = 0; active = 0; opening}}

let close_windows state ~period_id ~through ~eligible =
  match state.period with
  | None -> Error "reward period is missing"
  | Some period when period.id <> period_id -> Error "reward period id differs"
  | Some period ->
    if through < period.closed || through > state.policy.windows
      || eligible < 0 || eligible > through - period.closed then
      Error "invalid reward window progress"
    else
      let active = period.active + eligible in
      let prefix count = Z.div (Z.mul period.quota (Z.of_int count))
        (Z.of_int state.policy.windows) in
      let earned = Z.sub (prefix active) (prefix period.active) in
      if Z.gt earned (free state) then Error "reward accrual exceeds capacity"
      else
        let total = Z.add state.credit earned in
        let issued, credit = Z.ediv_rem total state.policy.scale in
        let* state = validate {state with remaining = Z.sub state.remaining issued; credit;
          period = Some {period with active; closed = through}} in
        Ok (state, issued)

let burn state amount =
  if Z.sign amount < 0 || Z.gt amount (ceiling state) then Error "invalid reward burn"
  else validate {state with remaining = Z.add state.remaining amount}

let retire state amount =
  if Z.sign amount <= 0 || Z.gt amount (ceiling state) then Error "invalid retired amount"
  else validate {state with retired = Z.add state.retired amount}

let fees amount =
  if Z.sign amount < 0 || Z.gt amount Denomination.max_supply then
    Error "invalid paid fee"
  else
    let burned = Z.div (Z.add amount (Z.of_int 4)) (Z.of_int 5) in
    let rest = Z.sub amount burned in
    let proposer = Z.div rest (Z.of_int 10) in
    Ok {burned; proposer; security = Z.sub rest proposer}

let charged fee = Z.(add fee.burned (add fee.proposer fee.security))

let collect state ~excluded paid =
  let rec sum total = function
    | [] ->
      let total = if excluded then
        {total with burned = Z.add total.burned total.proposer; proposer = Z.zero}
        else total in
      let* money = burn state total.burned in
      Ok (money, total)
    | amount :: rest ->
      let* part = fees amount in
      let next = {burned = Z.add total.burned part.burned;
        proposer = Z.add total.proposer part.proposer; security = Z.add total.security part.security} in
      if Z.gt (charged next) (ceiling state) then Error "paid fees exceed supply"
      else sum next rest in
  sum {burned = Z.zero; proposer = Z.zero; security = Z.zero} paid

let held_after state ~held split =
  if Z.sign held < 0 || Z.sign split.burned < 0 || Z.sign split.proposer < 0 || Z.sign split.security < 0
    || Z.gt (Z.add held (charged split)) (ceiling state) then Error "held fees exceed available supply"
  else Ok (Z.add held split.security)

let hold_fees state ~held ~excluded paid =
  if state.period <> None || not (Z.equal state.credit Z.zero) then
    Error "reward fees require an unopened period without credit"
  else
    let* money, split = collect state ~excluded paid in
    let* held = held_after state ~held split in
    Ok (money, split, held)

let encode state =
  let period = match state.period with
    | None -> `Null
    | Some period -> `Assoc [
      "id", `String (Int64.to_string period.id);
      "stake", `String (Z.to_string period.stake);
      "quota", `String (Z.to_string period.quota);
      "closed", `Int period.closed;
      "active", `Int period.active;
      "opening", `String period.opening;
    ] in
  Yojson.Safe.to_string (`Assoc ([
    "policy", `String state.policy.identity;
    (match state.origin with None -> "supply", `String (Z.to_string (ceiling state)) | Some id -> "origin", `String id);
    "remaining", `String (Z.to_string state.remaining);
    "credit", `String (Z.to_string state.credit);
    "period", period;
  ] @ if Z.equal state.retired Z.zero then [] else ["retired", `String (Z.to_string state.retired)]))

let commitment state = Digestif.SHA256.(to_hex (digest_string (encode state)))

let settle state ~(progress : Reward_time.progress) ~paid ~burned =
  if state.policy.time_policy <> Some progress.time_policy
    || progress.reward_hash <> commitment state then Error "reward settlement scope differs"
  else match state.period with
  | None -> Error "reward period is missing"
  | Some period when period.id <> progress.period || period.closed <> progress.before
    || period.opening <> progress.opening ->
    Error "reward settlement cursor differs"
  | Some _ ->
    let* state, fees = collect state ~excluded:false paid in
    let* state = burn state burned in
    let* state, issued = close_windows state ~period_id:progress.period
      ~through:progress.through ~eligible:progress.eligible in
    Ok (state, {issued; fees})

let decimal = function
  | `String raw ->
    begin try
      let value = Z.of_string raw in
      if Z.sign value < 0 || Z.to_string value <> raw then Error "invalid reward integer"
      else Ok value
    with Invalid_argument _ -> Error "invalid reward integer" end
  | _ -> Error "invalid reward integer"

let decode_period = function
  | `Null -> Ok None
  | `Assoc fields ->
    begin match List.sort (fun (a, _) (b, _) -> String.compare a b) fields with
    | ["active", `Int active; "closed", `Int closed; "id", id;
        "opening", `String opening; "quota", quota; "stake", stake] ->
      let* id = decimal id in
      let* quota = decimal quota in
      let* stake = decimal stake in
      if not (Z.fits_int64 id) then Error "reward period id too large"
      else Ok (Some {id = Z.to_int64 id; stake; quota; closed; active; opening})
    | _ -> Error "invalid reward period encoding"
    end
  | _ -> Error "invalid reward period encoding"

let decode ?origin policy raw =
  if String.length raw > 8192 then Error "reward state encoding too large"
  else try
    match Yojson.Safe.from_string raw with
    | `Assoc fields ->
      let* retired, fields = match List.assoc_opt "retired" fields with
        | None -> Ok (Z.zero, fields)
        | Some value ->
          let* amount = decimal value in
          if Z.equal amount Z.zero then Error "unexpected zero retired amount"
          else Ok (amount, List.remove_assoc "retired" fields) in
      let name = if Option.is_some origin then "origin" else "supply" in
      begin match List.assoc_opt name fields,
        List.sort (fun (a, _) (b, _) -> String.compare a b) (List.remove_assoc name fields) with
      | Some basis, ["credit", credit; "period", period; "policy", `String identity;
          "remaining", remaining] when identity = policy.identity ->
        let* credit = decimal credit in
        let* remaining = decimal remaining in
        let* opening = match origin with
          | None -> let* supply = decimal basis in create policy ~supply:(Z.add supply retired) ~remaining ~credit
          | Some id when basis = `String id -> observed policy id
          | Some _ -> Error "reward issuance origin differs" in
        let* period = decode_period period in
        validate ~saved:true {opening with remaining; retired; credit; period}
      | _ -> Error "reward state fields or policy differ"
      end
    | _ -> Error "invalid reward state encoding"
  with Yojson.Json_error _ -> Error "invalid reward state encoding"