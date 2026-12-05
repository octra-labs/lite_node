(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module G = Rule_graph
module Tree = Store_irmin.Store.Tree
open Lwt.Syntax

type amounts = Measured of Z.t * Z.t * Z.t | From_burns

let origin = "issuance_origin"
let require why ok = if not ok then failwith why
let digest raw = Digestif.SHA256.(to_hex (digest_string raw))

let domain head_hash voters =
  let set = Octra_consensus.C_config.validator_set_hash voters in
  "rehearsal." ^ head_hash ^ "." ^ Digestif.SHA256.(to_hex (of_raw_string set))

type basis = Fees | Fees_and_bonds

let kind = function Fees -> "octra:observed_burns" | Fees_and_bonds -> "octra:bonded_burns"

let burn_record basis ~chain_id ~head_hash ~domain =
  Yojson.Safe.to_string (`Assoc ["kind", `String (kind basis); "chain", `String chain_id;
    "head_sha256", `String head_hash; "domain", `String domain])

let record = burn_record Fees

let basis rules = Option.bind rules (fun rules ->
  match G.stopped_parent rules, G.signing_plan rules, G.opening_ledger rules with
  | Some stop, Some (plan, scope), Some (parent, row) ->
    let chain_id = G.chain_id rules and head_hash = digest stop.bytes in
    if chain_id = "octra-mainnet" && parent = stop.head && plan.activation_epoch = parent.epoch_id + 1
    then
      let rehearsal = scope = domain head_hash stop.voters in
      let matches basis = row.amounts = digest (burn_record basis ~chain_id ~head_hash ~domain:scope) in
      if rehearsal && matches Fees then Some (Fees, row.amounts)
      else if (rehearsal || scope = chain_id) && Option.is_some (G.bonded_plan rules) && matches Fees_and_bonds
      then Some (Fees_and_bonds, row.amounts) else None
    else None
  | _ -> None)

let assigned rules = Option.map snd (basis rules)

let read ?rules ~chain_id ~head_hash ~amounts_hash amounts =
  require "opening amounts digest differs" (String.length amounts <= 4096 && digest amounts = amounts_hash);
  let units raw =
    let value = match Z.of_string raw with n -> n | exception Invalid_argument _ -> Z.minus_one in
    require "opening amount is invalid"
      (Z.sign value >= 0 && Z.leq value Denomination.max_supply && Z.to_string value = raw);
    value in
  match Yojson.Safe.from_string amounts with
  | `Assoc fields ->
    (match List.sort (fun a b -> String.compare (fst a) (fst b)) fields with
    | ["chain", `String network; "encrypted", `String encrypted; "head_sha256", `String head;
      "kind", `String "octra:opening_amounts"; "public", `String public; "unclaimed", `String notes] ->
      require "opening amounts network differs" (network = chain_id);
      require "opening amounts HEAD differs" (head = head_hash);
      Measured (units public, units encrypted, units notes)
    | ["chain", `String network; "domain", `String scope; "head_sha256", `String head;
      "kind", `String tag] when tag = kind Fees || tag = kind Fees_and_bonds ->
      let source = if tag = kind Fees then Fees else Fees_and_bonds in
      let valid = network = chain_id && head = head_hash && basis rules = Some (source, amounts_hash) in
      require (if source = Fees then "opening burn record requires the stopped rehearsal domain"
        else "bond retirement differs from the scoped opening") valid;
      require "opening burn record encoding differs" (burn_record source ~chain_id ~head_hash ~domain:scope = amounts);
      From_burns
    | _ -> failwith "opening amounts fields differ")
  | _ -> failwith "opening amounts fields differ"

let funding tree ~amounts_hash = function
  | Measured (public, encrypted, notes) ->
    let supply = Z.add public (Z.add encrypted notes) in
    require "opening supply exceeds capacity" (Z.leq supply Denomination.max_supply);
    let+ key = Tree.kind tree ["meta"; origin] in
    require "opening has an issuance origin" (key = None);
    ["total_supply", Some (Z.to_string supply);
      "emission_remaining", Some (Z.to_string (Z.sub Denomination.max_supply supply))]
  | From_burns ->
    let+ () = Lwt_list.iter_s (fun key ->
      let+ prior = Tree.kind tree ["meta"; key] in
      require ("opening monetary entry already exists: " ^ key) (prior = None))
      [origin; "total_supply"; "emission_remaining"; "supply_retired"] in
    [origin, Some amounts_hash; "emission_remaining", Some "0"]