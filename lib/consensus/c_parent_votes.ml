(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open C_types

module Names = Map.Make (String)

type t = {
  parent : parent_commit;
  mutable votes : vote Names.t;
  mutable chosen : parent_commit option;
}

let index votes =
  List.fold_left (fun acc (v : vote) -> Names.add v.validator v acc) Names.empty votes

let create parent = {parent; votes = index parent.certificate.precommits; chosen = None}

let matches t (v : vote) =
  let c = t.parent.certificate in
  v.vote_type = Precommit && v.epoch_id = c.epoch_id && v.round = c.commit_round
  && v.proposal_id = c.proposal_id && v.chain_id = c.chain_id

let note t (v : vote) =
  if Option.is_none t.chosen && matches t v && not (Names.mem v.validator t.votes) then
    match pubkey_of_addr t.parent.validator_set v.validator with
    | Some key when C_hash.verify_vote ~pubkey_raw:key v ->
      t.votes <- Names.add v.validator v t.votes
    | _ -> ()

let observe t (f : finalize) =
  let c = t.parent.certificate in
  if Option.is_none t.chosen && c.epoch_id = f.epoch_id && c.commit_round = f.commit_round
    && c.proposal_id = f.proposal_id && c.header = f.header && c.chain_id = f.chain_id
    && List.length f.precommits <= t.parent.validator_set.n then List.iter (note t) f.precommits

let same t parent =
  C_parent_commit.same_block t.parent parent && t.parent.validator_set = parent.validator_set
  && t.parent.certificate.commit_round = parent.certificate.commit_round
  && t.parent.certificate.chain_id = parent.certificate.chain_id

let choose t ~check parent =
  if not (same t parent) then Ok parent
  else match t.chosen with
    | Some chosen -> Ok chosen
    | None ->
      let c = parent.certificate in
      let votes = Names.union (fun _ original _ -> Some original) (index c.precommits) t.votes in
      let chosen = if Names.cardinal votes = List.length c.precommits then parent else
        {parent with certificate = {c with precommits = List.map snd (Names.bindings votes)}} in
      Result.map (fun () -> t.chosen <- Some chosen; chosen)
        (if chosen == parent then Ok () else check chosen)