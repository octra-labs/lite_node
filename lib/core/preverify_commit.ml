(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type t = {
  calls : Rule_graph.mode;
  private_work : int option;
  rate : Resource_lanes.call_rate;
  enhanced_update : bool;
  budgets : (Resource_lanes.lane -> Resource_lanes.budget) option;
  receipts : Preverify_receipt.t list;
  artifacts : (string * Private_ledger.private_artifact) list;
  keys : (string * Private_ledger.key_switch_artifact) list;
}

let create ?(calls = Rule_graph.Prior) ?private_work ?(rate = Resource_lanes.Declared)
    ?(enhanced_update = false) ?budgets receipts = {
  calls;
  private_work;
  rate;
  enhanced_update;
  budgets;
  receipts;
  artifacts = [];
  keys = [];
}

let with_terms (calls, private_work, rate, enhanced_update) gate =
  { gate with calls; private_work; rate; enhanced_update }

let with_artifacts artifacts gate = { gate with artifacts }

let artifact_for_tx gate tx =
  List.assoc_opt (Transaction.hash tx) gate.artifacts

let with_keys keys gate = { gate with keys }

let key_for_tx gate tx =
  List.assoc_opt (Transaction.hash tx) gate.keys

let same_cost a b =
  a.Resource_lanes.txs = b.Resource_lanes.txs
  && a.bytes = b.bytes
  && Z.equal a.ou b.ou
  && a.proof = b.proof

let tx_hash tx =
  Transaction.hash tx

let heavy tx =
  Preverify_queue.needs_preverify tx

module Index = Map.Make (String)

let index_by f xs =
  let rec go seen = function
    | [] -> Ok seen
    | x :: rest ->
      let key = f x in
      if Index.mem key seen then Error key
      else go (Index.add key x seen) rest in
  go Index.empty xs

let dup_by f xs =
  match index_by f xs with Ok _ -> None | Error key -> Some key

let receipt_hash r =
  r.Preverify_receipt.tx_hash

let find_receipt hash receipts =
  match List.filter (fun r -> String.equal (receipt_hash r) hash) receipts with
  | [r] -> Ok r
  | [] -> Error ("missing_receipt:" ^ hash)
  | _ -> Error ("duplicate_receipt:" ^ hash)

let receipt_for_tx gate tx =
  find_receipt (Transaction.hash tx) gate.receipts

let check_receipt ?private_work ?(payment = fun _ -> false) tx r =
  match Preverify_receipt.validate r with
  | Error e -> Error ("invalid_receipt:" ^ e)
  | Ok () ->
    let hash = tx_hash tx in
    let lane = Resource_lanes.of_op tx.Transaction.op_type in
    let cost = Resource_lanes.cost ?private_work tx in
    let input_hash, output_hash =
      match r.Preverify_receipt.state, r.circle with
      | None, None ->
        Preverify_worker.input_hash tx,
        Preverify_worker.output_hash tx "ok"
      | Some state, None ->
        Preverify_worker.state_input_hash tx state,
        Preverify_worker.state_output_hash tx state "ok"
      | None, Some circle ->
        Preverify_worker.circle_input_hash tx circle,
        Preverify_worker.circle_output_hash tx circle "ok"
      | Some _, Some _ ->
        "", ""
    in
    if not (String.equal r.Preverify_receipt.tx_hash hash) then Error "receipt_tx_mismatch"
    else if r.lane <> lane then Error ("receipt_lane_mismatch:" ^ hash)
    else if not r.ok then Error ("receipt_failed:" ^ hash)
    else if (payment tx || Option.is_some private_work && Resource_lanes.private_unit tx.Transaction.op_type)
      && Option.is_none (Option.bind r.state (fun state -> state.transition_hash))
    then Error ("payment_receipt_transition_missing:" ^ hash)
    else if Transaction.bft_crypto_active ()
      && Transaction.bft_crypto_op tx.Transaction.op_type
      && Option.is_none r.state
    then Error ("receipt_state_binding_missing:" ^ hash)
    else if not (String.equal r.input_hash input_hash) then
      Error ("receipt_input_mismatch:" ^ hash)
    else if not (String.equal r.output_hash output_hash) then
      Error ("receipt_output_mismatch:" ^ hash)
    else if not (same_cost r.cost cost) then Error ("receipt_cost_mismatch:" ^ hash)
    else Ok ()

let same_source
    (left : Preverify_receipt.state)
    (right : Preverify_receipt.state) =
  String.equal left.Preverify_receipt.pre_state_hash right.pre_state_hash
  && String.equal left.source_cipher_hash right.source_cipher_hash
  && String.equal left.pvac_key_hash right.pvac_key_hash

let check_state ledger tx r =
  let open Lwt.Syntax in
  match r.Preverify_receipt.state, r.circle with
  | None, None -> Lwt.return_ok ()
  | Some state, None ->
    let* root = Ledger.hash ledger in
    if not (String.equal (Preverify_worker.state_hash root) state.pre_state_hash) then
      Lwt.return_error ("receipt_state_mismatch:" ^ tx_hash tx)
    else
      let* source =
        Preverify_worker.source_binding ledger state.pre_state_hash tx
      in
      begin
        match source with
        | Error e -> Lwt.return_error ("receipt_state_unavailable:" ^ e)
        | Ok expected when same_source expected state -> Lwt.return_ok ()
        | Ok _ ->
          Lwt.return_error ("receipt_source_mismatch:" ^ tx_hash tx)
      end
  | None, Some circle ->
    let* root = Ledger.hash ledger in
    if
      String.equal
        (Preverify_worker.state_hash root)
        circle.Preverify_receipt.snapshot_hash
    then
      Lwt.return_ok ()
    else
      Lwt.return_error ("receipt_state_mismatch:" ^ tx_hash tx)
  | Some _, Some _ ->
    Lwt.return_error ("receipt_binding_conflict:" ^ tx_hash tx)

let add_used used lane cost =
  let current =
    match List.assoc_opt lane used with
    | Some value -> value
    | None -> Resource_lanes.zero in
  let next = Resource_lanes.add current cost in
  if List.mem_assoc lane used then
    List.map (fun (l, u) -> if l = lane then l, next else l, u) used
  else used @ [lane, next]

let reserve gate used lane cost =
  let next = Resource_lanes.add (Option.value (List.assoc_opt lane used) ~default:Resource_lanes.zero) cost in
  let budget = match gate.budgets with
    | Some read -> read lane
    | None -> Resource_lanes.block_budget ~enhanced_update:gate.enhanced_update gate.calls lane in
  match Resource_lanes.over budget next with
  | Some e -> Error ("lane_budget:" ^ Resource_lanes.to_string lane ^ ":" ^ e)
  | None -> Ok (add_used used lane cost)

let check_budget gate used tx =
  let lane = Resource_lanes.of_op tx.Transaction.op_type in
  let cost = match gate.calls, gate.rate, lane with
    | Rule_graph.Active, _, Resource_lanes.Circle_compute | _, Resource_lanes.Signed _, Resource_lanes.Circle_compute ->
      Resource_lanes.work ~rate:gate.rate ~enhanced_update:gate.enhanced_update tx
    | _ -> Resource_lanes.cost ?private_work:gate.private_work tx in
  reserve gate used lane cost

let check_work gate used tx =
  reserve gate used (Resource_lanes.of_op tx.Transaction.op_type)
    (Resource_lanes.work ?private_work:gate.private_work ~rate:gate.rate
       ~enhanced_update:gate.enhanced_update tx)

let member_work gate used = function
  | Transaction.Exact tx -> check_work gate used tx
  | Budgeted order as input -> reserve gate used (Resource_lanes.of_op order.op_type)
    {txs = 1; bytes = String.length (Transaction.request_bytes input); ou = order.ou.vm_budget;
     proof = Resource_lanes.proof_cost order.op_type}

let check_room ~hash ~work gate txs =
  match dup_by hash txs with
  | Some id -> Error ("duplicate_tx:" ^ id)
  | None -> List.fold_left (fun checked tx -> Result.bind checked (fun used -> work gate used tx))
    (Ok []) txs |> Result.map ignore

let check_orphan txs r =
  match Index.find_opt r.Preverify_receipt.tx_hash txs with
  | None -> Error ("orphan_receipt:" ^ r.tx_hash)
  | Some tx ->
    if heavy tx then Ok ()
    else Error ("receipt_for_light_tx:" ^ r.tx_hash)

let inspect ?(payment = fun _ -> false) gate txs finish =
  match index_by tx_hash txs with
  | Error hash -> Error ("duplicate_tx:" ^ hash)
  | Ok tx_index ->
    match index_by receipt_hash gate.receipts with
    | Error hash -> Error ("duplicate_receipt:" ^ hash)
    | Ok receipt_index ->
      let rec receipts = function
        | [] -> Ok ()
        | r :: rest ->
          begin
            match Preverify_receipt.validate r with
            | Error e -> Error ("invalid_receipt:" ^ e)
            | Ok () ->
              match check_orphan tx_index r with
              | Error e -> Error e
              | Ok () -> receipts rest
          end in
      let rec tx_loop used = function
        | [] -> Ok (finish receipt_index used)
        | tx :: rest ->
          if not (heavy tx) then tx_loop used rest
          else
            let hash = tx_hash tx in
            match Index.find_opt hash receipt_index with
            | None -> Error ("missing_receipt:" ^ hash)
            | Some r ->
              match check_receipt ?private_work:gate.private_work ~payment tx r with
              | Error e -> Error e
              | Ok () ->
                match check_budget gate used tx with
                | Error e -> Error e
                | Ok used -> tx_loop used rest in
      match receipts gate.receipts with
      | Error e -> Error e
      | Ok () ->
        tx_loop (List.map (fun lane -> lane, Resource_lanes.zero) Resource_lanes.all) txs

let check_index ?payment gate txs =
  inspect ?payment gate txs (fun index _ -> index)

let check gate txs =
  check_index gate txs |> Result.map (fun _ -> ())

let check_sources ~payment ledger gate txs =
  match check_index ~payment gate txs with
  | Error e -> Lwt.return_error e
  | Ok receipts ->
    Lwt_list.fold_left_s
      (fun result tx ->
        match result with
        | Error _ -> Lwt.return result
        | Ok () when not (heavy tx) -> Lwt.return_ok ()
        | Ok () ->
          begin
            let hash = tx_hash tx in
            match Index.find_opt hash receipts with
            | None -> Lwt.return_error ("missing_receipt:" ^ hash)
            | Some receipt -> check_state ledger tx receipt
          end)
      (Ok ())
      txs

let check_unpaid ledger gate txs =
  check_sources ~payment:(fun _ -> false) ledger gate txs

let check_inputs ~capture ~payment ledger gate txs =
  match gate with
  | None when List.exists payment txs ->
    Lwt.return_error "private payment receipts are missing"
  | None -> Lwt.return_ok ()
  | Some gate ->
    let inputs = if capture then List.filter (fun tx -> tx.Transaction.op_type <> Transaction.CircleCall) txs else txs in
    check_sources ~payment ledger gate inputs

let receipts_of_strings ?hosts raws =
  let rec go acc = function
    | [] -> Ok (List.rev acc)
    | raw :: rest ->
      match Preverify_receipt.of_string ?hosts raw with
      | Ok receipt -> go (receipt :: acc) rest
      | Error e -> Error e in
  go [] raws

let gate_of_strings ?hosts ~required raws =
  match receipts_of_strings ?hosts raws with
  | Error _ as error -> error
  | Ok [] when not required -> Ok None
  | Ok receipts -> Ok (Some (create receipts))

let inspect_strings ?hosts ?calls ?private_work ?rate ?enhanced_update ?budgets ?payment raws txs finish =
  match receipts_of_strings ?hosts raws with
  | Error e -> Error ("receipt_parse:" ^ e)
  | Ok receipts ->
    inspect ?payment (create ?calls ?private_work ?rate ?enhanced_update ?budgets receipts)
      txs (fun _ used -> finish used)

let check_strings ?hosts ?calls ?private_work ?rate ?enhanced_update ?budgets raws txs =
  inspect_strings ?hosts ?calls ?private_work ?rate ?enhanced_update ?budgets raws txs (fun _ -> ())