(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Epoch_exec = Octra_core.Epoch_exec
module Parent = Octra_consensus.C_parent_commit
module Reward_source = Octra_consensus.C_reward_source
module C_types = Octra_consensus.C_types

let consensus_id = "reward_source:finalized_parent"

type t = Epoch_exec.reward_attribution = {
  proposer_addr : string;
  proposer_public_key : string option;
  validators : Epoch_exec.reward_validator list;
}

let full_set ~proposer_addr ~validator_pubkeys =
  {
    proposer_addr;
    proposer_public_key = List.assoc_opt proposer_addr validator_pubkeys;
    validators =
      List.map
        (fun (address, public_key) ->
          Epoch_exec.{
            address;
            public_key = Some public_key;
            weight = Z.one;
          })
        validator_pubkeys;
  }

let raw_public_key = function
  | None -> Ok None
  | Some encoded ->
    begin
      try
        let value = Base64.decode_exn encoded in
        if String.length value = 32 then Ok (Some value)
        else Error "reward public key length is invalid"
      with _ ->
        Error "reward public key is invalid"
    end

let source_member (validator : Epoch_exec.reward_validator) =
  match raw_public_key validator.public_key with
  | Error _ as error -> error
  | Ok reward_public_key ->
    Ok C_types.{
      reward_address = validator.address;
      reward_public_key;
      reward_weight = validator.weight;
    }

let source_members validators =
  let rec loop result = function
    | [] -> Ok (List.rev result)
    | validator :: rest ->
      begin
        match source_member validator with
        | Error _ as error -> error
        | Ok member -> loop (member :: result) rest
      end
  in
  loop [] validators

let to_source reward =
  match raw_public_key reward.proposer_public_key with
  | Error _ as error -> error
  | Ok reward_proposer_public_key ->
    begin
      match source_members reward.validators with
      | Error _ as error -> error
      | Ok reward_members ->
        Reward_source.validate C_types.{
          reward_proposer_addr = reward.proposer_addr;
          reward_proposer_public_key;
          reward_members;
        }
    end

let encoded_public_key =
  Option.map Base64.encode_exn

let of_source source =
  match Reward_source.validate source with
  | Error _ as error -> error
  | Ok source ->
    Ok {
      proposer_addr = source.reward_proposer_addr;
      proposer_public_key =
        encoded_public_key source.reward_proposer_public_key;
      validators =
        List.map
          (fun member ->
            Epoch_exec.{
              address = member.C_types.reward_address;
              public_key = encoded_public_key member.reward_public_key;
              weight = member.reward_weight;
            })
          source.reward_members;
    }

let reward_participant role =
  role = "validator" || role = "proposer_validator"

let legacy_current_reward ~proposer_addr ~validator_pubkeys header =
  let participant_addresses =
    header.Octra_core.Epochlog.reward_recipients
    |> List.filter (fun recipient ->
      reward_participant recipient.Octra_core.Epochlog.reward_role)
    |> List.map (fun recipient -> recipient.Octra_core.Epochlog.reward_addr)
    |> List.sort_uniq String.compare
  in
  let participant_addresses =
    if participant_addresses = []
       && header.validator_reward_each = "0"
    then
      List.map fst validator_pubkeys
    else
      participant_addresses
  in
  let rec members result = function
    | [] -> Ok (List.rev result)
    | address :: rest ->
      begin
        match List.assoc_opt address validator_pubkeys with
        | None ->
          Error ("legacy reward validator key is missing: " ^ address)
        | Some public_key ->
          members
            (Epoch_exec.{
              address;
              public_key = Some public_key;
              weight = Z.one;
            } :: result)
            rest
      end
  in
  match members [] participant_addresses with
  | Error _ as error -> error
  | Ok validators ->
    to_source {
      proposer_addr;
      proposer_public_key = List.assoc_opt proposer_addr validator_pubkeys;
      validators;
    }

let epoch_source ~validator_activation_epoch ~validator_pubkeys header =
  match header.Octra_core.Epochlog.reward_source with
  | Some source -> Reward_source.validate source
  | None ->
    let epoch_id = header.Octra_core.Epochlog.id in
    let proposer_addr =
      let recorded = header.proposer.creator_addr in
      if String.length recorded > 3 then recorded else header.finalized_by
    in
    let protocol =
      Octra_consensus.C_protocol.version_for_epoch (Int64.of_int epoch_id)
    in
    if
      Option.fold
        ~none:false
        ~some:(fun activation -> epoch_id >= activation)
        validator_activation_epoch
    then
      Error "weighted reward source is missing"
    else if
      protocol = Octra_consensus.C_types.proto_version_parent_legacy
    then
      full_set ~proposer_addr ~validator_pubkeys
      |> to_source
    else
      legacy_current_reward ~proposer_addr ~validator_pubkeys header

let of_parent_commit parent =
  match Parent.proposer parent, Parent.participant_set parent with
  | Error error, _
  | _, Error error -> Error error
  | Ok proposer, Ok participants ->
    Ok {
      proposer_addr = proposer.address;
      proposer_public_key = Some (Base64.encode_exn proposer.pubkey);
      validators =
        List.map
          (fun (participant : Parent.participant) ->
            Epoch_exec.{
              address = participant.address;
              public_key = Some (Base64.encode_exn participant.pubkey);
              weight = participant.weight;
            })
          participants;
    }

let checked_opening rules (s : Octra_core.Rule_graph.stopped) policy ~chain_id (p : C_types.parent_commit) =
  if p.validator_set <> s.voters || p.certificate.epoch_id <> Int64.succ (Int64.of_int s.head.epoch_id) then
    Error "opening reward origin differs"
  else Consensus_parent_commit.validate ?rules ~policy ~chain_id p

let of_parent_at ?rules ?policy ~chain_id ~epoch_id parent =
  let module Policy = Octra_consensus.C_quorum_policy in
  let policy = Option.value policy ~default:(Policy.for_chain chain_id) in
  let ( let* ) = Result.bind in
  let* parent = match Octra_core.Rule_graph.first_parent rules ~epoch:(Int64.pred epoch_id) with
    | Some s -> checked_opening rules s policy ~chain_id parent
    | None -> Ok parent in
  if not (Policy.seatless policy epoch_id) then of_parent_commit parent
  else if parent.C_types.certificate.chain_id <> chain_id
    || parent.certificate.epoch_id <> Int64.pred epoch_id then
    Error "reward parent epoch or chain differs"
  else if not parent.validator_set.weighted then
    Error "reward parent weights are not declared"
  else
    let rec members result = function
      | [] -> Ok (List.rev result)
      | member :: rest ->
        begin match C_types.weight_of_addr parent.validator_set member.C_types.address with
        | Some weight when Z.sign weight > 0 -> members ((member, weight) :: result) rest
        | _ -> Error "reward parent member weight is missing"
        end in
    Result.bind (members [] parent.validator_set.validators) (fun entries ->
      Result.bind (C_types.make_weighted_validator_set entries) (fun checked ->
        if checked <> {parent.validator_set with authors = None} then
          Error "reward parent set fields differ"
        else
          let authors = match parent.validator_set.authors with
            | None -> Ok ()
            | Some (height, authors) when height = parent.certificate.epoch_id && authors <> [] ->
              Result.map (fun _ -> ()) (C_types.make_weighted_validator_set (entries @ authors))
            | Some _ -> Error "reward parent author context differs" in
          Result.bind authors (fun () -> Result.bind (Parent.proposer parent) (fun proposer ->
          Ok {
            proposer_addr = proposer.address;
            proposer_public_key = Some (Base64.encode_exn proposer.pubkey);
            validators = List.map (fun (member, weight) -> Epoch_exec.{
              address = member.C_types.address;
              public_key = Some (Base64.encode_exn member.pubkey);
              weight;
            }) entries;
          }))))

let legacy_finality_reward ~validator_set finalize =
  let validator_pubkeys =
    List.map
      (fun (validator : C_types.validator_info) ->
        validator.address,
        Base64.encode_exn validator.pubkey)
      validator_set.C_types.validators
  in
  full_set
    ~proposer_addr:finalize.C_types.header.creator_addr
    ~validator_pubkeys
  |> to_source
  |> fun source -> Result.bind source of_source

let require_reward label expected supplied =
  Result.bind expected (fun expected ->
    if expected = supplied then Ok expected
    else Error ("reward source does not match " ^ label))

let standard_mode ~chain_id epoch_id =
  if Int64.compare epoch_id 0L < 0
     || Int64.compare epoch_id (Int64.of_int max_int) > 0 then
    Octra_core.Rule_graph.Active
  else
    Octra_core.Rule_graph.standard_at
      ~chain_id
      ~epoch:(Int64.to_int epoch_id)

let opening rules (s : Octra_core.Rule_graph.stopped) policy ~chain_id ~epoch_id proposer_addr =
  let ( let* ) = Result.bind in
  let* timed = Octra_core.Reward_profile.active rules ~chain_id ~epoch:(Int64.to_int epoch_id) in
  if not (timed && s.voters.weighted && Octra_consensus.C_quorum_policy.seatless policy epoch_id) then
    Error "opening reward policy differs" else
  let* proposer, _ = C_types.author_entry ~chain_id ~epoch_id s.voters proposer_addr
    |> Option.to_result ~none:"opening reward proposer is not assigned" in
  let members = C_types.weights_of_set s.voters |> List.map (fun (member, weight) ->
    C_types.{reward_address = member.address; reward_public_key = Some member.pubkey; reward_weight = weight}) in
  of_source C_types.{reward_proposer_addr = proposer_addr; reward_proposer_public_key = Some proposer.pubkey;
    reward_members = members}

let signed_opening rules (s : Octra_core.Rule_graph.stopped) policy validator_set (f : C_types.finalize) =
  let ( let* ) = Result.bind in
  if f.parent_commit <> None then Error "opening reward origin differs" else
  let* _ = checked_opening rules s policy ~chain_id:f.chain_id
    C_types.{certificate = certificate_of_finalize f; validator_set} in
  opening rules s policy ~chain_id:f.chain_id ~epoch_id:f.epoch_id f.header.creator_addr

let ordinary_finality rules ~policy ~validator_set finalize supplied =
  if Octra_consensus.C_quorum_policy.seatless policy finalize.C_types.epoch_id
     && (finalize.header.proto_version <> C_types.proto_version_current
         || Option.is_none finalize.parent_commit) then
    Error "weighted reward requires current parent commit"
  else
  match finalize.C_types.header.proto_version with
  | version when version = C_types.proto_version_parent_legacy ->
    legacy_finality_reward ~validator_set finalize
    |> fun expected -> require_reward "legacy finality" expected supplied
  | version when version = C_types.proto_version_current ->
    begin
      match
        standard_mode
          ~chain_id:finalize.C_types.chain_id
          finalize.C_types.epoch_id,
        finalize.C_types.epoch_id,
        finalize.C_types.parent_commit
      with
      | Octra_core.Rule_graph.Prior, _, None -> Ok supplied
      | Octra_core.Rule_graph.Prior, _, Some parent ->
        of_parent_at ?rules ~policy ~chain_id:finalize.chain_id ~epoch_id:finalize.epoch_id parent
        |> fun expected -> require_reward "parent commit" expected supplied
      | Octra_core.Rule_graph.Active, 0L, None ->
        legacy_finality_reward ~validator_set finalize
        |> fun expected -> require_reward "current genesis" expected supplied
      | Octra_core.Rule_graph.Active, 0L, Some _ ->
        Error "genesis reward parent commit is unexpected"
      | Octra_core.Rule_graph.Active, _, None ->
        Error "current reward parent commit is missing"
      | Octra_core.Rule_graph.Active, _, Some parent ->
        of_parent_at ?rules ~policy ~chain_id:finalize.chain_id ~epoch_id:finalize.epoch_id parent
        |> fun expected -> require_reward "parent commit" expected supplied
    end
  | _ -> Error "reward finality protocol is unsupported"

let reward_policy ?rules ?policy ~chain_id epoch_id =
  let ( let* ) = Result.bind in
  let* policy = Consensus_finality_journal.quorum ?rules ?policy ~chain_id epoch_id in
  Ok (Option.value policy ~default:(Octra_consensus.C_quorum_policy.for_chain chain_id))

let from_finality proved ?rules ?policy ~validator_set (finalize : C_types.finalize) supplied =
  let ( let* ) = Result.bind in
  let* policy = reward_policy ?rules ?policy ~chain_id:finalize.chain_id finalize.epoch_id in
  match Octra_core.Rule_graph.first_parent rules ~epoch:finalize.epoch_id with
  | Some s -> require_reward "opening" (signed_opening rules s policy validator_set finalize) supplied
  | None when proved && finalize.header.proto_version = C_types.proto_version_current
     && standard_mode ~chain_id:finalize.chain_id finalize.epoch_id
        = Octra_core.Rule_graph.Prior
     && Option.is_none finalize.parent_commit ->
    Error "reward proof is missing"
  | None -> ordinary_finality rules ~policy ~validator_set finalize supplied

let bind_finality ?rules ?policy = from_finality false ?rules ?policy
let prove_finality ?rules ?policy = from_finality true ?rules ?policy

let range_source ?rules ~chain_id ~epoch_id ~historical (proof : Octra_consensus.C_codec.catchup_finality) header =
  let ( let* ) = Result.bind in
  let* policy = Octra_core.Tx_envelope.quorum_at ?rules ~chain_id epoch_id in
  match policy with
  | None -> historical ()
  | Some plan ->
    let final = proof.finalize in
    let weighted = Octra_consensus.C_quorum_policy.seatless plan epoch_id in
    if final.chain_id <> chain_id || final.epoch_id <> epoch_id
      || Int64.of_int header.Octra_core.Epochlog.id <> epoch_id then Error "range reward epoch differs"
    else if weighted && Option.is_none header.reward_source then Error "weighted reward source is missing"
    else
      let* expected = match Octra_core.Rule_graph.first_parent rules ~epoch:epoch_id with
      | Some s -> signed_opening rules s plan proof.validator_set final
      | None -> match final.header.proto_version, final.parent_commit with
        | version, Some parent when version = C_types.proto_version_current && epoch_id > 0L ->
          let certificate = parent.certificate in
          let expected = Parent.{chain_id; epoch_id = Int64.pred epoch_id; proposal_id = certificate.proposal_id;
            state_root = final.header.prev_state_root;
            validator_set_hash = Octra_consensus.C_config.validator_set_hash parent.validator_set} in
          (match Parent.validate ~policy:plan expected parent with
           | Parent.Invalid why -> Error ("range reward parent invalid: " ^ why)
           | Parent.Valid -> of_parent_at ?rules ~policy:plan ~chain_id ~epoch_id parent)
        | version, None when not weighted && (version = C_types.proto_version_parent_legacy
          || version = C_types.proto_version_current && epoch_id = 0L) ->
          legacy_finality_reward ~validator_set:proof.validator_set final
        | _ -> Error "range reward origin is not proved" in
      let* expected = to_source expected in
      match header.reward_source with
      | None -> Ok expected
      | Some saved ->
        let* checked = Reward_source.validate saved in
        if checked = expected then Ok expected else Error "recorded reward differs from finality"

let resolve_for_epoch ?rules ?policy ~chain_id ~epoch_id ~proposer_addr ~validator_pubkeys parent =
  let ( let* ) = Result.bind in
  let* policy = reward_policy ?rules ?policy ~chain_id epoch_id in
  let version = Octra_consensus.C_protocol.version_for_epoch epoch_id in
  match Octra_core.Rule_graph.first_parent rules ~epoch:epoch_id with
  | Some s when version = C_types.proto_version_current && Option.is_none parent ->
    opening rules s policy ~chain_id ~epoch_id proposer_addr
  | Some _ -> Error "opening reward predecessor differs"
  | None when Octra_consensus.C_quorum_policy.seatless policy epoch_id
     && (version <> C_types.proto_version_current || Option.is_none parent) ->
    Error "weighted reward requires current parent commit"
  | None ->
  match
    version,
    epoch_id,
    parent
  with
  | version, _, None
    when version = C_types.proto_version_parent_legacy ->
    Ok (full_set ~proposer_addr ~validator_pubkeys)
  | version, _, Some _
    when version = C_types.proto_version_parent_legacy ->
    Error "legacy reward parent commit is unexpected"
  | version, 0L, None when version = C_types.proto_version_current ->
    Ok (full_set ~proposer_addr ~validator_pubkeys)
  | version, 0L, Some _ when version = C_types.proto_version_current ->
    Error "genesis reward parent commit is unexpected"
  | version, _, None when version = C_types.proto_version_current ->
    begin
      match standard_mode ~chain_id epoch_id with
      | Octra_core.Rule_graph.Prior ->
        Ok (full_set ~proposer_addr ~validator_pubkeys)
      | Octra_core.Rule_graph.Active ->
        Error "current reward parent commit is missing"
    end
  | version, _, Some parent when version = C_types.proto_version_current ->
    of_parent_at ?rules ~policy ~chain_id ~epoch_id parent
  | _ -> Error "reward protocol is unsupported"