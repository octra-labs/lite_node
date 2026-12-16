(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module G = Octra_core.Rule_graph
module W = Octra_net.Oce1

let rules ?(timed = false) ?(bytes = true) ?(extra = []) ?tx_domain ?deploy_capacity ?call_stamp ?(factory = false)
    ?stored_programs ?(circle_code = false) ~chain_id ~root settle =
  let stored_programs = match stored_programs with
    | None when factory -> Some ([], fun _ -> None)
    | rows -> rows in
  let plan = G.{anchor_epoch = 7; anchor_state_root = root; activation_epoch = 8} in
  let root_at height = if height = 7 then G.Root root else G.Missing in
  let entries = G.startup_checks (G.create ~chain_id ~root_at)
    |> List.map (fun (row : G.check) ->
      let active = List.mem row.name ["validator_quorum"; "stake"; "seatless"; "standard";
        "math"; "proof_key"; "cipher_migration"] || row.name = "vm_bytes" && bytes || row.name = "settle" && settle
        || row.name = "epoch_time" && timed || row.name = "tx_network" && Option.is_some tx_domain || List.mem row.name extra in
      row.name, if active then Some plan else None)
    |> List.sort compare in
  let round_epoch = Some 8L in
  let table_hash = Octra_net.Hash_domain.hash_encoded_hex "octra:continuation_rules" (fun buf ->
    W.put_string buf chain_id;
    W.put_u64 buf 7L;
    W.put_string buf root;
    W.put_u64 buf 8L;
    W.put_option W.put_u64 buf round_epoch;
    W.put_list (fun buf (name, rule) -> W.put_string buf name; W.put_bool buf (Option.is_some rule)) buf entries;
    Option.iter (fun stamp -> W.put_string buf "program_slots"; W.put_string buf stamp) call_stamp;
    if circle_code then W.put_string buf "circle_code";
    Option.iter (fun n -> W.put_string buf "deploy_capacity"; W.put_u64 buf (Int64.of_int n)) deploy_capacity;
    Option.iter (fun _ -> W.put_string buf "program_calls") call_stamp;
    Option.iter (fun (rows, _) -> W.put_string buf "stored_programs"; W.put_string buf (G.program_directory rows)) stored_programs;
    if factory then W.put_string buf "program_factory";
    Option.iter (fun _ -> W.put_string buf "program_xcalls") call_stamp;
    Option.iter (fun domain -> W.put_string buf "tx_domain"; W.put_string buf domain) tx_domain) in
  match G.open_table ?tx_domain ?deploy_capacity ?slot_stamp:call_stamp ~program_calls:(Option.is_some call_stamp)
    ~program_xcalls:(Option.is_some call_stamp) ~program_factory:factory
    ?stored_programs ~circle_code
    ~chain_id ~table_hash ~root_at entries ~round_epoch with
  | Ok graph -> graph
  | Error reason -> failwith reason

let return_at_expiry ~(backend : Octra_core.Epoch_exec.backend) ~env ~(tx : Octra_core.Transaction.t) ~id =
  let module X = Octra_core.Epoch_exec in
  let module L = Octra_core.Ledger in
  let module D = Octra_core.Compute_funding in
  let open Lwt.Syntax in
  let verify (view : X.backend) =
    let funds who = (L.find view.ledger who).balance in
    let payer = funds tx.from and held = funds D.escrow in
    let* opened = D.read view.store ~id in
    let* () = Octra_core.Store_irmin.begin_epoch_batch view.store in
    let* result = X.process_compute_effect ~backend:view ~env tx in
    let* after = D.read view.store ~id in
    let equal = match result, opened with
      | Ok (X.Rejected_after_fee r), Ok (Some row) ->
        r.reason = "compute deposit has not expired" && r.fee = tx.ou && opened = after
        && row.returned_epoch = None && row.paid = None && funds D.escrow = held
        && (L.find view.ledger tx.from).nonce = tx.nonce && funds tx.from = Z.sub payer tx.ou
      | _ -> false in
    Lwt.return (if equal then Ok () else Error "work return at expiry differs") in
  Octra_core.State_preview.with_preview ?rules:backend.rules ~base_store:backend.store ~base_ledger:backend.ledger
    ~fold:backend.fold ~proof_mode:backend.proof_mode ~epoch_id:env.epoch_id ~proposal_id:"work return at expiry" verify