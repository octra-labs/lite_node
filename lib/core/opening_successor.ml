(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_consensus.C_types

type duty = Opening of Rule_graph.stopped | Signed of C.parent_commit | Missing

let received_key = "stopped_opening"

let received rules = function
  | None -> Ok None
  | Some digest ->
    match Option.bind rules Rule_graph.stopped_parent with
    | Some s when String.length digest = 64 && Octra_net.Hash_domain.hash "octra:stopped_ledger" digest = s.previous
      && s.head.epoch_id < max_int && s.head.txid_hi >= -1L && s.head.txid_hi < Int64.max_int
      && s.head.epoch_index_hash = None && s.head.epoch_index_root = None
      && Head_record.ledger_state_root s.head = s.head.state_root -> Ok (Some s)
    | _ -> Error "received history origin differs"

let members (s : Rule_graph.stopped) =
  List.map (fun (v : C.validator_info) -> v.address) s.voters.validators |> List.sort String.compare

let duty rules ~at parent =
  let prior = Int64.pred at in
  match Rule_graph.first_parent rules ~epoch:at, parent with
  | Some s, None -> Ok (Opening s)
  | Some _, Some _ -> Error "opening duty predecessor differs"
  | None, Some (p : C.parent_commit) when p.certificate.epoch_id <> prior && Option.is_some (Rule_graph.first_parent rules ~epoch:prior) ->
    Error "opening duty successor height differs"
  | None, Some p -> Ok (Signed p)
  | None, None -> Ok Missing

let header (s : Rule_graph.stopped) (h : C.epoch_header) =
  if h.chain_id <> "octra-mainnet" || h.epoch_id <> Int64.succ (Int64.of_int s.head.epoch_id)
    || h.proto_version <> C.proto_version_current || h.parent_commit_hash <> Octra_net.Hash_domain.nil_hash
    || h.prev_state_root <> s.previous then Error "opening successor predecessor differs"
  else if h.txid_hi < s.head.txid_hi || not (Float.is_finite h.ts) || h.ts < s.head.ts
  then Error "opening successor precedes the stopped ledger" else Ok ()

let range_base rules ~epoch ~head ~physical ~wire current =
  match Rule_graph.first_parent rules ~epoch with
  | None -> Ok current
  | Some s when head () = Some s.head && current = physical s.head.state_root -> Ok (wire s.previous)
  | Some _ -> Error "opening range base differs"

let root_set rules ~epoch ~head ~physical root =
  match Rule_graph.first_parent rules ~epoch:(Int64.succ epoch) with
  | Some s when head () = Some s.head && root = Some (physical s.head.state_root) -> Some s.voters
  | Some _ | None -> None

let parent rules (p : C.parent_commit) =
  match Rule_graph.first_parent rules ~epoch:p.certificate.epoch_id with
  | None -> Ok ()
  | Some s ->
    let hash = Octra_consensus.C_config.validator_set_hash in
    if hash s.voters <> hash p.validator_set then Error "opening successor signer set differs"
    else header s p.certificate.header

let range_root rules ~epoch ~raw (proof : Octra_consensus.C_codec.catchup_finality) previous =
  match Rule_graph.first_parent rules ~epoch with
  | None -> Ok (raw previous)
  | Some s when previous <> s.head.state_root || proof.finalize.epoch_id <> epoch || proof.finalize.parent_commit <> None ->
    Error "opening range ledger differs"
  | Some s -> Result.map (fun () -> s.previous) (parent rules C.{certificate = certificate_of_finalize proof.finalize;
    validator_set = proof.validator_set})