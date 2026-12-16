(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Core = Octra_core
module Set = Octra_consensus.C_types
module M = Octra_bootstrap.State_sync_manifest
module K = Octra_bootstrap.State_sync_checkpoint

let ( let* ) = Result.bind
let chain = "octra-mainnet"

let bytes text =
  let* raw = Base64.decode text |> Result.map_error (fun _ -> "invalid opening base64") in
  if Base64.encode_exn raw = text then Ok raw else Error "opening base64 differs"

let members text =
  let* raw = bytes text in
  let set = Octra_consensus.C_codec.decode_validator_set raw in
  let* set = if set.weighted then Set.validate_validator_set_shape set |> Result.map_error Set.set_error_message
    else Ok set in
  let* set = Octra_bootstrap.Sync_anchor.encoded_validator_set set in
  let* () = M.validate_validator_set set in
  let matches ((member : Set.validator_info), _) =
    Core.Crypto.Address.verify_address_pubkey member.address member.pubkey in
  if Option.fold ~none:true ~some:(fun (_, rows) -> List.for_all matches rows) set.authors
  then Ok set else Error "opening author identity differs"

let devices (voters : Set.validator_set) = function
  | None -> Ok []
  | Some (`Assoc rows) ->
    let addresses = List.map (fun (v : Set.validator_info) -> v.address) voters.validators in
    let* () = K.exact_fields addresses rows |> Result.map_error (fun _ -> "opening device members differ") in
    let keys = List.map (fun (v : Set.validator_info) -> v.pubkey) voters.validators in
    let add acc (address, value) =
      let* seen, pins = acc in
      let* encoded = K.string_value value in
      let* key = bytes encoded in
      if not (Octra_ed25519.safe key) || List.mem key seen then Error "invalid opening device key"
      else Ok (key :: seen, (address, key) :: pins) in
    Result.map snd (List.fold_left add (Ok (keys, [])) rows)
  | Some _ -> Error "invalid opening devices"

let image_proof name fields = match List.assoc_opt name fields with
  | None -> Ok None | Some (`String encoded) -> Ok (Some (M.manifest_limit, encoded))
  | Some _ -> Error (if name = "programs" then "invalid program directory" else "invalid Circle image proof")

let unpack ?(stopped = false) funding check raw =
  try match Yojson.Safe.from_string raw with
  | `Null -> Error "mainnet rule plan missing"
  | `Assoc fields ->
    let names = ["chain"; "head"; "profile"; "table"; "ready"; "encrypt"; "decrypt";
      "record"; "config"; "validators"; "exporters"] in
    let names = if List.mem_assoc "renew" fields then "renew" :: names else names in
    let names = if List.mem_assoc "programs" fields then "programs" :: names else names in
    let names = if stopped && List.mem_assoc "circle_images" fields then "circle_images" :: names else names in
    let names = if stopped then "predecessor" :: names else names in
    let names = if stopped && List.mem_assoc "devices" fields then "devices" :: names else names in
    let names = if stopped && List.mem_assoc "archive_prefix" fields then "archive_prefix" :: names else names in
    let names = if stopped && List.mem_assoc "archive_prefix" fields && List.mem_assoc "public_keys" fields
      then "public_keys" :: names else names in
    let names = match funding with
      | `Required -> "funding" :: names
      | `Optional when List.mem_assoc "funding" fields -> "funding" :: names
      | `Absent | `Optional -> names in
    let* () = K.exact_fields names fields |> Result.map_error (fun _ -> "opening release fields differ") in
    let* () = if not stopped || List.assoc_opt "predecessor" fields = Some (`String "stopped_ledger")
      then Ok () else Error "opening predecessor differs" in
    let* renew = match List.assoc_opt "renew" fields with
      | None -> Ok false | Some (`Bool true) -> Ok true | Some _ -> Error "invalid opening renewal" in
    let string name = K.string_value (List.assoc name fields) in
    let flag name = match List.assoc name fields with `Bool v -> Ok v | _ -> Error "invalid opening permission" in
    let* network = string "chain" in
    if network <> chain then Error "opening release network differs" else
    let* head = string "head" in
    let* profile = string "profile" in
    let* terms = Core.Reward_profile.decode ~chain_id:chain profile in
    let* wire = string "table" in
    let* table = bytes wire in
    let* ready_config_hash = string "ready" in
    let* encrypt = flag "encrypt" in
    let* decrypt = flag "decrypt" in
    let* continuation_hash = string "record" in
    let* directory = image_proof "programs" fields in
    let* circles = image_proof "circle_images" fields in
    let* rules = Core.Opening_rules.read_catalogs ~circles ~directory ~chain_id:chain ~head ~profile ~table ~ready_config_hash
      ~encrypt ~decrypt ~renew ~continuation_hash in
    let* () = check rules in
    let* config = string "config" in
    if not (K.lower_hex 64 config) then Error "opening snapshot configuration differs" else
    let* validators = Result.bind (string "validators") members in
    let* exporters = Result.bind (string "exporters") members in
    Ok (Sync_cert.{chain; config; validators; exporters; rules = Some rules}, terms, head, profile, fields)
  | _ -> Error "invalid opening release"
  with Failure why | Invalid_argument why -> Error why
    | Yojson.Json_error _ -> Error "invalid opening release"

let no_import rules =
  if Option.is_some (Core.Rule_graph.opening_ledger rules) then Error "opening ledger is not released" else Ok ()

let package check raw =
  Result.map (fun (trust, terms, _, _, _) -> trust, terms) (unpack `Absent check raw)

let funding_rows rules fields =
  match List.assoc_opt "funding" fields with
  | Some (`Assoc rows) ->
    let* () = K.exact_fields ["money"; "amounts"; "registry"] rows |> Result.map_error (fun _ -> "opening funding fields differ") in
    let* money = K.string_value (List.assoc "money" rows) in
    let* amounts = K.string_value (List.assoc "amounts" rows) in
    let* registry = match List.assoc "registry" rows with
      | `Null -> Ok None | `String bytes -> Ok (Some bytes) | _ -> Error "invalid opening registry" in
    let* _, row = Option.to_result ~none:"opening ledger is not assigned" (Core.Rule_graph.opening_ledger rules) in
    let digest value = Digestif.SHA256.(to_hex (digest_string value)) in
    if digest money <> row.money then Error "reward opening record differs"
    else if digest amounts <> row.amounts then Error "opening amounts digest differs"
    else Ok (money, amounts, registry)
  | _ -> Error "invalid opening funding"

let fee_books graph ~height =
  let module G = Core.Rule_graph in
  let* () = if G.prices_at graph ~epoch:(height - 1) = Option.map snd (G.opening_prices graph) then Ok ()
    else Error "fee window transition is not installed" in
  let* opening = Core.Fee_opening.read graph in
  let* next = Core.Fee_opening.at graph ~epoch:height in
  let work (book : Core.Fee_opening.t) = Option.is_some book.work in
  match opening, next with
  | None, Some _ -> Error "fee book requires opening prices"
  | Some opening, Some next when work opening <> work next -> Error "Program work price differs from the opening"
  | _ -> Ok graph

let change_table ~changes ~archive rules packet fields =
  let module G = Core.Rule_graph in
  match changes, archive, G.signing_plan rules with
  | [], _, _ -> Ok rules
  | changes, Some (pin, `Stopped _), Some (_, domain) when pin = packet ->
    let* directory = image_proof "programs" fields in
    let* circles = image_proof "circle_images" fields in
    let rec apply graph = function
      | [] -> Ok graph
      | (height, prior, next, edit) :: rest ->
        let* table = match edit with `Paid_marks -> G.marked_bytes graph | `Table encoded -> bytes encoded in
        let* graph = Core.Opening_rules.change ?circles graph ~directory ~chain_id:chain ~domain ~packet ~height ~prior ~next table in
        let* graph = fee_books graph ~height in
        apply graph rest in
    apply rules changes
  | _ -> Error "table change opening differs"

let release_table rules packet fields = change_table ~changes:Opening_blob.changes ~archive:Opening_blob.archive rules packet fields

let funded ?(stopped = false) ~sha256 ?head raw =
  if String.length raw > M.manifest_limit then Error "opening exceeds size limit" else
  if Digestif.SHA256.(to_hex (digest_string raw)) <> sha256 then Error "opening file digest differs" else
  let* trust, terms, expected, profile, fields = unpack ~stopped `Required (fun _ -> Ok ()) raw in
  let* rules = Option.to_result ~none:"mainnet rule plan missing" trust.rules in
  if Option.fold ~none:false ~some:((<>) expected) head then Error "opening HEAD bytes differ" else
  let* money, amounts, registry = funding_rows rules fields in
  let* public_keys = match List.assoc_opt "public_keys" fields with
    | None -> Ok None | Some value -> Result.map Option.some (Core.Opening_keys.read value) in
  let* files = match List.assoc_opt "archive_prefix" fields with
    | None -> Ok None
    | Some row ->
      (try match (Core.Head_manifest.of_json expected).txlog_seg with
       | None -> Error "stopped transaction segment missing"
       | Some last -> Ok (Some (Core.Stopped_files.read ~last row))
       with Failure why -> Error why) in
  let* rules = if not stopped then Ok rules else
    let* voters = Octra_bootstrap.Sync_anchor.raw_validator_set trust.validators in
    let hash = Octra_consensus.C_config.validator_set_hash in
    if hash voters <> hash terms.context.validators then Error "opening reward members differ"
    else Core.Rule_graph.bind_stopped ?files rules ~head:expected ~sha256 ~voters in
  let* rules = release_table rules sha256 fields in
  let* pins = devices terms.context.validators (List.assoc_opt "devices" fields) in
  Ok (({trust with rules = Some rules}, fun store -> Opening_frame.prepare ?public_keys ~rules store ~registry ~head:expected ~record:money ~profile ~amounts), (pins, files))

let funding ~sha256 ~head raw = Result.map fst (funded ~sha256 ~head raw)

let stopped ~sha256 ~head raw =
  let* (trust, _), _ = funded ~stopped:true ~sha256 ~head raw in
  Option.to_result ~none:"opening table missing" trust.rules

let frame ~sha256 ~head raw store =
  match funding ~sha256 ~head raw with
  | Error why -> Lwt.return_error why
  | Ok (_, prepare) -> prepare store

let read raw =
  let released rules =
    if Option.is_some (Core.Rule_graph.bonded_plan rules) then Error "bonded entry requires opening funding"
    else if Option.is_some (Core.Rule_graph.opening_prices rules) then Error "verification fees are not released"
    else no_import rules in
  Result.map fst (package released raw)

let store_rules ~sha256 raw =
  if Digestif.SHA256.(to_hex (digest_string raw)) <> sha256 then Error "opening file digest differs" else
  let* trust, _ = package no_import raw in
  Option.to_result ~none:"mainnet rule plan missing" trust.rules

let inspection_rules ~allow_draft raw =
  let* stopped = try match Yojson.Safe.from_string raw with
    | `Assoc fields -> Ok (List.mem_assoc "predecessor" fields)
    | _ -> Ok false
    with Yojson.Json_error _ -> Error "invalid opening release" in
  let* trust, terms, _, _, fields = unpack ~stopped `Optional (fun _ -> Ok ()) raw in
  let* graph = Option.to_result ~none:"mainnet rule plan missing" trust.rules in
  let* () = if List.mem_assoc "funding" fields || (not allow_draft && Option.is_some (Core.Rule_graph.opening_ledger graph))
    then Result.map (fun _ -> ()) (funding_rows graph fields) else Ok () in
  Ok (graph, terms)

let signing_room raw ~error_ms ~delay_ms =
  let* graph, terms = inspection_rules ~allow_draft:true raw in
  if Option.is_none (Core.Rule_graph.epoch_time_activation graph) then Error "reward windows not assigned"
  else Core.Reward_time.signing_room terms.context.clock ~error_ms ~delay_ms

type circle_price = { fee : Z.t; reserve : Z.t; slots : int }

let circle_room ~sha256 raw =
  let module G = Core.Rule_graph in
  let module F = Core.Fee_policy in
  let module L = Core.Resource_lanes in
  if Digestif.SHA256.(to_hex (digest_string raw)) <> sha256 then Error "opening file digest differs" else
  let* graph, _ = inspection_rules ~allow_draft:false raw in
  let* book = Core.Fee_opening.read graph in
  let* book = Option.to_result ~none:"verification prices not assigned" book in
  let epoch = book.plan.activation_epoch in
  let* enabled = Result.map_error G.fault_message (G.circle graph ~epoch) in
  if enabled <> G.Active then Error "circle execution not assigned" else
  let* mode = Result.map_error G.fault_message (G.shared_calls graph ~epoch) in
  let* enhanced_update = Result.map_error G.fault_message (G.circle_update graph ~epoch) in
  let* rate = Core.Fee_opening.book_rate ~rules:graph ~chain_id:(G.chain_id graph) (Int64.of_int epoch) (Some book) in
  let cap = L.block_budget ~enhanced_update mode L.Circle_compute in
  let* tariff = List.find_opt (fun (t : F.tariff) -> t.priced.lane = L.Circle_compute) book.tariffs
    |> Option.to_result ~none:"circle prices not assigned" in
  let room price =
    let* quote = F.quote_size tariff ~price Core.Transaction.CircleCall ~wire_len:0 in
    let reserve = L.circle_reserve ~enhanced_update rate quote.required in
    let slots = Z.min (Z.of_int (min cap.max_txs cap.max_proof)) (Z.div cap.max_ou reserve) in
    Ok {fee = quote.required; reserve; slots = Z.to_int slots} in
  let* low = room (F.minimum tariff.priced) in
  let* high = room (F.maximum tariff.priced) in
  Ok (low, high)

type predecessor = [ `Certified of string | `Stopped of string ]
type archive = {raw : string; sha256 : string; predecessor : predecessor; devices : (string * string) list}

let checked_archive ~predecessor ~sha256 ?head raw =
  let signers, stopped = match predecessor with `Certified hash -> hash, false | `Stopped hash -> hash, true in
  if not (K.lower_hex 64 signers) then Error "invalid opening signer hash" else
  let* ((trust, _), _) as checked = funded ~stopped ~sha256 ?head raw in
  match predecessor, Option.bind trust.rules Core.Rule_graph.stopped_parent with
  | `Certified _, None -> Ok checked
  | `Stopped _, Some s ->
    if Octra_consensus.Finality_log.hex (Octra_consensus.C_config.validator_set_hash s.voters) = signers
    then Ok checked else Error "opening signer set differs"
  | _ -> Error "opening predecessor differs"

let sealed ~predecessor ~sha256 ?head raw =
  Result.map fst (checked_archive ~predecessor ~sha256 ?head raw)

let sealed_files ~predecessor ~sha256 ~head raw =
  Result.map (fun (release, (_, files)) -> release, files) (checked_archive ~predecessor ~sha256 ~head raw)

let installation = lazy (
  let* raw = bytes Opening_blob.data in
  let* remote = Join_context.select Sys.getenv_opt
    ~empty:(String.length raw <= 16 && String.trim raw = "null")
    ~archive:(Option.is_some Opening_blob.archive || Opening_blob.changes <> []) in
  match remote, Opening_blob.archive with
  | Some trust, None -> Ok (trust, None)
  | Some _, Some _ -> Error "assigned release forbids join inputs"
  | None, None -> Result.map (fun trust -> trust, None) (read raw)
  | None, Some (sha256, predecessor) ->
    let* (trust, _), (devices, _) = checked_archive ~predecessor ~sha256 raw in
    Ok (trust, Some {raw; sha256; predecessor; devices}))

let assigned = lazy (Result.map fst (Lazy.force installation))

let configured () =
  Option.is_some Opening_blob.archive || Join_context.present Sys.getenv_opt

let funded_members () =
  if not (configured ()) then Ok None
  else Result.map (fun (trust : Sync_cert.trust) -> Some trust.validators) (Lazy.force assigned)

let archive () =
  let* _, source = Lazy.force installation in
  Option.to_result ~none:"opening archive is not assigned" source

let pinned_stopped ~head ~sha256 ~signers =
  let* trust, source = Lazy.force installation in
  let* source = Option.to_result ~none:"opening archive is not assigned" source in
  if source.sha256 <> sha256 then Error "opening file digest differs"
  else if source.predecessor <> `Stopped signers then Error "opening signer set differs"
  else if source.devices = [] then Error "opening devices are not assigned"
  else match Option.bind trust.rules Core.Rule_graph.stopped_parent with
    | Some parent when Digestif.SHA256.(to_hex (digest_string parent.bytes)) = head -> Ok source
    | _ -> Error "opening HEAD digest differs"

let for_chain ~chain_id =
  let* trust = Lazy.force assigned in
  if trust.chain <> chain_id then Error "opening release network differs"
  else match trust.rules with
    | Some rules when Core.Rule_graph.has_table rules -> Ok trust
    | _ -> Error "opening table is not assigned"