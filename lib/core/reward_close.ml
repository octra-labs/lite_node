(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module T = Reward_time
let ( let* ) = Result.bind
let meta_key = "reward_close"

type vote = { period : int64; through : int; signature : string }
type t = T.clock_vote list

let encode ?(resume = false) ?term vote =
  let scope = match term with None -> [] | Some (since, digest) -> [`String (Int64.to_string since); `String digest] in
  Yojson.Safe.to_string (`Assoc [(if resume then "reward_resume" else "reward_close"), `List
    ([`String (Int64.to_string vote.period); `Int vote.through; `String (Base64.encode_exn vote.signature)] @ scope)])

let scoped = function
  | None -> Error "reward close message is missing"
  | Some raw when String.length raw > 1024 -> Error "reward close message too large"
  | Some raw ->
    try match Yojson.Safe.from_string raw with
    | `Assoc [(("reward_close" | "reward_resume") as tag), `List (`String period :: `Int through :: `String signature :: rest)] ->
      let* term = match rest with
        | [] -> Ok None
        | [`String start; `String digest] ->
          let since = Int64.of_string start in
          if since < 0L || Int64.to_string since <> start || String.length digest <> 64
            || not (String.for_all (function '0' .. '9' | 'a' .. 'f' -> true | _ -> false) digest)
          then Error "invalid reward close term" else Ok (Some (since, digest))
        | _ -> Error "invalid reward close term" in
      let id = Int64.of_string period in
      let bytes = Base64.decode_exn signature in
      let resume = tag = "reward_resume" in
      if id < 0L || Int64.to_string id <> period || through <= 0 || through > (if resume then T.clock_limit else 4096)
        || String.length bytes <> 64 || Base64.encode_exn bytes <> signature then
        Error "invalid reward close fields"
      else Ok (resume, {period = id; through; signature = bytes}, term)
    | _ -> Error "invalid reward close fields"
    with Yojson.Json_error _ | Failure _ | Invalid_argument _ -> Error "invalid reward close encoding"

let read raw = Result.map (fun (resume, vote, _) -> resume, vote) (scoped raw)
let decode raw = Result.map snd (read raw)

let is_close = function
  | Some raw when String.length raw <= 1024 ->
    begin try match Yojson.Safe.from_string raw with
    | `Assoc [(("reward_close" | "reward_resume"), _)] -> true
    | _ -> false
    with Yojson.Json_error _ -> false end
  | _ -> false

let note ?authority time votes ~through signature =
  let* () = T.check_clock ?authority time ~through signature in
  let prior = List.find_opt (fun item -> item.T.signature.signer = signature.T.signer) votes in
  if Option.fold ~none:false ~some:(fun (item : T.clock_vote) -> item.through >= through) prior then Ok votes
  else if prior = None && List.length votes >= 4096 then Error "reward close votes full"
  else
    let remaining = List.filter (fun item -> item.T.signature.signer <> signature.T.signer) votes in
    Ok (List.sort (fun a b -> String.compare a.T.signature.signer b.T.signature.signer)
      (T.{through; signature} :: remaining))

let save votes = Yojson.Safe.to_string (`List (List.map (fun vote ->
  `List [`String vote.T.signature.signer; `Int vote.T.through;
    `String (Base64.encode_exn vote.T.signature.bytes)]) votes))

let load ?authority time raw =
  match raw with
  | None -> Ok []
  | Some raw when String.length raw > 1048576 -> Error "reward close state too large"
  | Some raw ->
    try match Yojson.Safe.from_string raw with
    | `List rows when List.length rows <= 4096 ->
      let* votes = List.fold_left (fun result row ->
        let* votes = result in
        match row with
        | `List [`String signer; `Int through; `String signature] ->
          let bytes = Base64.decode_exn signature in
          if Base64.encode_exn bytes <> signature
            || List.exists (fun item -> item.T.signature.signer = signer) votes then
            Error "invalid saved reward close signer"
          else note ?authority time votes ~through {signer; bytes}
        | _ -> Error "invalid saved reward close vote") (Ok []) rows in
      if save votes <> raw then Error "reward close encoding differs" else Ok votes
    | _ -> Error "invalid saved reward close votes"
    with Yojson.Json_error _ | Failure _ | Invalid_argument _ -> Error "invalid saved reward close encoding"

let prepare_with authority ~state ~votes ~key ~address ~now_ms =
  match T.due_clock state ~now_ms with
  | Some through when not (List.exists (fun item -> item.T.signature.signer = address && item.through >= through) votes) ->
    let* signed = T.sign_clock ?authority state ~key ~now_ms ~through in
    if signed.signer <> address then Error "reward close signing address differs"
    else Ok (Some (encode ~resume:(T.resumes state ~through) ?term:(Option.map T.closing_term authority)
      {period = T.period_id state; through; signature = signed.bytes}))
  | _ -> Ok None

let prepare = prepare_with None

let read_scope ?authority state tx =
  let* resume, vote, term = scoped tx.Transaction.message in
  if term <> Option.map T.closing_term authority then Error "reward close term differs"
  else if vote.period <> T.period_id state then Error "reward close period differs"
  else if resume <> T.resumes state ~through:vote.through then Error "reward close scope differs"
  else Ok vote

let pending ?authority ~state ~votes tx =
  let* vote = read_scope ?authority state tx in
  note ?authority state votes ~through:vote.through {signer = tx.from; bytes = vote.signature}

let check ?authority ~epoch_ts ~state ~votes tx =
  let* vote = read_scope ?authority state tx in
  let* () = T.check_epoch state ~through:vote.through ~epoch_ts in
  note ?authority state votes ~through:vote.through {signer = tx.from; bytes = vote.signature}

let target ~validators votes =
  let ordered = List.sort (fun (a : T.clock_vote) (b : T.clock_vote) -> Int.compare b.through a.through) votes in
  let rec select weight = function
    | [] -> None
    | vote :: remaining ->
      let weight = Z.add weight (Option.get
        (Octra_consensus.C_types.weight_of_addr validators vote.T.signature.signer)) in
      if Z.geq weight validators.Octra_consensus.C_types.quorum_weight then Some vote.through
      else select weight remaining in
  select Z.zero ordered