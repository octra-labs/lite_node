(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module G = Rule_graph
module W = Octra_net.Oce1

let table_limit = 16384

let digest bytes = Digestif.SHA256.(to_hex (digest_string bytes))

let decode_table ~circles ~directory ~chain_id ~head table =
  if String.length head > Head_manifest.max_record_bytes || String.length table > table_limit
  then Error "opening inputs exceed limit" else
  try
    let old = Head_manifest.of_json head in
    let root_at at = if at = old.epoch_id then G.Root old.state_root else G.Missing in
    let count = List.length (G.startup_checks (G.create ~chain_id ~root_at)) in
    let decode c =
      let network = W.get_string c in
      let height = W.get_u64 c in
      let root = W.get_string c in
      let first = W.get_u64 c in
      if network <> chain_id then failwith "opening table network differs";
      if height <> Int64.of_int old.epoch_id || root <> old.state_root then failwith "opening table parent differs";
      if first <> Int64.succ height || first >= Int64.of_int32 Int32.max_int then failwith "opening table epoch differs";
      let plan = G.{anchor_epoch = old.epoch_id; anchor_state_root = root; activation_epoch = Int64.to_int first} in
      let round = W.get_option W.get_u64 c in
      if W.get_u32_int c <> count then failwith "opening table count differs";
      let rows = List.init count (fun _ ->
        let name = W.get_string c in
        name, if W.get_bool c then Some plan else None) in
      let tag () = if W.remaining c = 0 then None else Some (W.get_string c) in
      let source_names, last = match tag () with
        | Some "source_names" ->
          let labels = match Opening_labels.decode (W.get_string_limited ~max:512 c) with
            | Ok value -> value | Error why -> failwith why in
          Some labels, tag ()
        | other -> None, other in
      let stamp, last = match last with
        | Some "program_slots" -> let value = W.get_string c in Some value, tag ()
        | other -> None, other in
      let circle_calls, last = match last with
        | Some "circle_calls" -> true, tag () | other -> false, other in
      let circle_code, last = match last with
        | Some "circle_code" -> true, tag () | other -> false, other in
      let circle_writes, last = match last with
        | Some "circle_writes" ->
          let names = W.get_list_limited ~max:18 (W.get_string_limited ~max:64) c in
          if names = [] then failwith "empty Circle write list";
          names, tag ()
        | other -> [], other in
      let circle_hosts, last = match last with
        | Some "circle_hosts" ->
          let raw = W.get_string_limited ~max:table_limit c in
          let names = match Circle_host_names.read raw with Ok rows -> rows | Error why -> failwith why in
          Some names, tag ()
        | other -> None, other in
      let circle_images, last = match last, circles with
        | Some "circle_images", Some (limit, encoded) ->
          let pin = W.get_string_limited ~max:64 c in
          if digest encoded <> pin then failwith "Circle proof digest differs";
          let root = match Head_record.checked_ledger_root old with Ok value -> value | Error why -> failwith why in
          let images = match Circle_origin.images ?hosts:circle_hosts ~limit ~epoch:old.epoch_id ~root encoded with
            | Ok value -> value | Error why -> failwith why in
          Some (pin, Circle_origin.matches images), tag ()
        | Some "circle_images", _ | _, Some _ -> failwith "Circle proof and table differ"
        | other, None -> None, other in
      let public_debit, last = match last with
        | Some "public_debit" -> true, tag () | other -> false, other in
      let first_output, last = match last with
        | Some "first_output" -> let n = W.get_u64 c in Some n, tag ()
        | other -> None, other in
      let wallet_outputs, last = match last with
        | Some "wallet_outputs" -> true, tag () | other -> false, other in
      let wallet_entry, last = match last with
        | Some "wallet_entry" -> true, tag () | other -> false, other in
      let deploy_capacity, last = match last with
        | Some "deploy_capacity" ->
          let n = W.get_u64 c in
          if n <= 0L || n > Int64.of_int32 Int32.max_int then failwith "program deployment capacity differs";
          Some (Int64.to_int n), tag ()
        | other -> None, other in
      let result_epoch, last = match last with
        | Some "private_result_epoch" ->
          let at = W.get_u64 c in
          if at < 0L || at > first then failwith "private result epoch outside opening";
          Some (Int64.to_int at), tag ()
        | other -> None, other in
      let shared_calls, last = match last with
        | Some "shared_calls" -> true, tag () | other -> false, other in
      let program_calls, last = match last with
        | Some "program_calls" -> true, tag () | other -> false, other in
      let stored_programs, last = match last, directory with
        | Some "stored_programs", Some (limit, encoded) when program_calls ->
          let expected = W.get_string c in
          let root = match Head_record.checked_ledger_root old with Ok root -> root | Error why -> failwith why in
          let images = match Program_origin.images ?source_names ~limit ~epoch:old.epoch_id ~root encoded with
            | Ok images -> images | Error why -> failwith why in
          let rows = Program_origin.addresses images in
          if G.program_directory rows <> expected then failwith "stored program directory differs";
          Some (rows, Program_origin.find images), tag ()
        | Some "stored_programs", _ | _, Some _ -> failwith "stored program proof and assignment differ"
        | other, None -> None, other in
      let program_factory, last = match last with
        | Some "program_factory" -> true, tag () | other -> false, other in
      let archived_calls, last = match last with
        | Some "archived_calls" -> true, tag () | other -> false, other in
      let program_bytes, last = match last with
        | Some "program_bytes" -> true, tag () | other -> false, other in
      let program_xcalls, last = match last with
        | Some "program_xcalls" -> true, tag () | other -> false, other in
      let private_work, last = match last with
        | Some "private_work" ->
          let n = W.get_u64 c in
          if n <= 0L || n > Int64.of_int G.pvac_capacity then failwith "private verification work differs";
          Some (Int64.to_int n), tag ()
        | other -> None, other in
      let fee_rows, last = match last with
        | Some "verification_prices" -> let rows = W.get_string c in Some rows, tag ()
        | other -> None, other in
      let bonded_entry, last = match last with
        | Some "bonded_entry" -> true, tag () | other -> false, other in
      let set_terms, last = match last with
        | Some "set_terms" -> let raw = W.get_string c in Some raw, tag ()
        | other -> None, other in
      let paid_marks, last = match last with
        | Some "paid_marks" -> true, tag () | other -> false, other in
      let founder_entry, last = match last with
        | Some "founder_entry" -> true, tag () | other -> false, other in
      let bond_release, last = match last with
        | Some "roster_bonds" -> G.Roster_only, tag ()
        | Some "public_bonds" -> let height = W.get_u64 c in G.Public_at height, tag ()
        | Some "public_bond_step" -> let height = W.get_u64 c in G.Stepped_at height, tag ()
        | Some "paced_bonds" -> let height = W.get_u64 c in G.Paced_at height, tag ()
        | other -> G.After_election, other in
      let unearned_burn, last = match last with
        | Some "unearned_burn" -> true, tag () | other -> false, other in
      let tx_domain, last = match last with
        | Some "tx_domain" -> let value = W.get_string c in Some value, tag ()
        | other -> None, other in
      let opening = match last with
        | None -> None
        | Some "opening_ledger" ->
          let ledger = W.get_string c in
          let money = W.get_string c in
          let amounts = W.get_string c in
          Some G.{ledger; money; amounts}
        | Some _ -> failwith "opening table suffix differs" in
      G.open_table ?source_names ?tx_domain ~bonded_entry ~paid_marks ~founder_entry ~bond_release ~unearned_burn ?slot_stamp:stamp ~circle_calls ~circle_writes ?circle_hosts ?circle_images ~shared_calls ~program_calls ~program_factory ~archived_calls ~program_bytes ~program_xcalls ?stored_programs ?private_work ?fee_rows ?set_terms ?opening ~circle_code ~public_debit ?first_output ~wallet_outputs ~wallet_entry ?deploy_capacity ?result_epoch ~chain_id ~root_at ~round_epoch:round
        ~table_hash:(Octra_net.Hash_domain.hash_hex "octra:continuation_rules" table) rows in
    Result.map (fun graph -> graph, old) (W.decode decode table)
  with Failure reason | Invalid_argument reason -> Error reason
    | Yojson.Json_error _ | Yojson.Safe.Util.Type_error _ -> Error "invalid opening inputs"

let price_cover graph =
  Result.bind (Fee_opening.read graph) (Option.fold ~none:(Ok ()) ~some:(fun (book : Fee_opening.t) ->
    let epoch = Int64.of_int book.plan.activation_epoch in
    let ops = Tx_envelope.table_ops graph ~epoch in
    if not (Fee_opening.full book) && List.exists (fun op -> Transaction.is_circle_noncall op &&
      not (Tx_envelope.circle_code_op op)) ops then Error "Circle writes require a full price table" else
    Result.bind (Fee_opening.covers book (Fee_opening.needs book ops))
      (fun () -> Fee_opening.payable book (Tx_envelope.work_ops graph ~epoch))))

let lane_change rules ~height next =
  let ( let* ) = Result.bind in
  let* before = Fee_opening.at rules ~epoch:(height - 1) in
  let* after = Fee_opening.read next in
  match before, after with
  | Some prior, Some next -> Fee_opening.keeps ~prior ~next
  | _ -> Ok ()

let terms_change rules ~height next =
  let ( let* ) = Result.bind in
  let* before = Set_terms.at rules ~epoch:(height - 1) in
  let* after = Set_terms.read next in
  match after with
  | None -> Ok ()
  | Some after -> Set_terms.change ~prior:(Option.value before ~default:Validator_policy.terms) ~next:after

let deploy_change rules ~chain_id ~height next =
  let ( let* ) = Result.bind in
  let priced book = Option.is_some (Option.bind book (fun row -> row.Fee_opening.work)) in
  let capacity graph = G.deploy_capacity ~rules:graph ~chain_id height in
  let* book = Fee_opening.read next in
  let* cap = capacity next in
  if Option.is_none cap || priced book then Ok () else
  let* previous = G.stored_table rules ~epoch:(height - 1) in
  let* old_cap = capacity previous in
  let* old_book = Fee_opening.at rules ~epoch:(height - 1) in
  if cap = old_cap && not (priced old_book) then Ok ()
  else Error "new deployment capacity requires Program pricing"

let deploy_fit graph ~chain_id ~height =
  let ( let* ) = Result.bind in
  let* book = Fee_opening.read graph in
  let* rate = Fee_opening.book_rate ~rules:graph ~chain_id (Int64.of_int height) book in
  if Resource_lanes.deploy_fits rate then Ok () else Error "program deployment capacity exceeds lane"

let change ?circles rules ~directory ~chain_id ~domain ~packet ~height ~prior ~next table =
  let ( let* ) = Result.bind in
  let* stop = Option.to_result ~none:"stopped parent missing" (G.stopped_parent rules) in
  let* successor, _ = decode_table ~circles ~directory ~chain_id ~head:stop.bytes table in
  G.assign_table rules ~chain_id ~domain ~packet ~height ~prior ~next (`Table successor) ~check:(fun next ->
    let* () = lane_change rules ~height next in
    let* () = price_cover next in
    let* () = terms_change rules ~height next in
    let* () = deploy_change rules ~chain_id ~height next in
    deploy_fit next ~chain_id ~height)

let read_catalogs ~circles ~directory ~chain_id ~head ~profile ~table ~ready_config_hash ~encrypt ~decrypt ~renew ~continuation_hash =
  let ( let* ) = Result.bind in
  if String.length profile > 1048576 then Error "opening inputs exceed limit" else
  try
    let* graph, old = decode_table ~circles ~directory ~chain_id ~head table in
    let* assigned = G.bind_balance ~head ~profile ~renew graph ~continuation_hash ~old_head_hash:(digest head)
      ~ready_config_hash ~money_profile_hash:(digest profile) ~encrypt ~decrypt in
    let* () = price_cover assigned in
    let* _ = Set_terms.read assigned in
    let epoch = old.epoch_id + 1 in
    let* () = deploy_fit assigned ~chain_id ~height:epoch in
    let* settlement = G.settle assigned ~epoch |> Result.map_error G.fault_message in
    let* () = if settlement = G.Prior then Ok () else
      if Option.is_none (G.opening_ledger assigned) then Error "work settlement requires a funded opening" else
      let* metering = G.vm_bytes assigned ~epoch |> Result.map_error G.fault_message in
      if metering = G.Active then Ok () else Error "work settlement requires metered VM" in
    if (encrypt || decrypt || renew) && Option.is_none (G.epoch_time_activation assigned) then
      Error "private opening requires timed rewards" else Ok assigned
  with Failure reason | Invalid_argument reason -> Error reason
    | Yojson.Json_error _ | Yojson.Safe.Util.Type_error _ -> Error "invalid opening inputs"

let read_with_directory = read_catalogs ~circles:None
let read = read_with_directory ~directory:None