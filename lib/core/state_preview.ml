(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Lwt.Syntax

let root_matches = Head_record.matches_root

let view base store =
  {
    Store_irmin.repo = base.Store_irmin.repo;
    store;
    batch_tree = None;
    account_mode = Rule_graph.Prior;
    stealth_counter = ref !(base.stealth_counter);
    tags = base.tags;
    split_epoch = base.split_epoch;
    gc_planning = true;
    gc_need = None;
    gc_job = None;
    gc_closed = false;
    tag_lock = Lwt_mutex.create ();
    store_path = base.store_path;
    pvac_dir = base.pvac_dir;
    view_files = Some (ref (Option.fold ~none:Store_irmin.Files.empty ~some:(!) base.view_files));
    state_root_file = base.state_root_file;
  }

let with_parent base_store expected check =
  let module S = Store_irmin.Store in
  let* head = S.Head.find base_store.Store_irmin.store in
  match head with
  | None -> Lwt.return_error "preview_head_missing"
  | Some head ->
    let root = S.Tree.hash (S.Commit.tree head) |> Irmin.Type.to_string S.Hash.t in
    if not (Option.fold ~none:true ~some:(fun want -> root_matches want root) expected) then
      Lwt.return_error "preview_state_changed"
    else
      let* result = check head in
      let* live = S.Head.find base_store.store in
      if Option.fold ~none:false ~some:(fun live -> Irmin.Type.(unstage (equal S.Hash.t))
        (S.Commit.hash live) (S.Commit.hash head)) live then Lwt.return result
      else Lwt.return_error "preview_state_changed"

let detached ?rules base_store base_ledger epoch_id head f =
  let snap = match base_ledger with
    | Some ledger -> Result.map Option.some (Ledger.freeze ledger)
    | None -> Ok None in
  match snap with
  | Error reason -> Lwt.return_error reason
  | Ok snap ->
    let* store = Store_irmin.Store.of_commit head in
    let store = view base_store store in
    let ledger = match snap with
      | Some snap -> Ledger.thaw_owned store snap
      | None ->
        let assigned = Option.bind rules (fun graph ->
          if Rule_graph.table_started graph ~epoch:(Int64.of_int epoch_id) then Some graph else None) in
        Ledger.load ?rules:assigned store in
    f store ledger

let with_state ?rules ~base_store ?base_ledger ~epoch_id ~proposal_id:_ ?expected_prev_root f =
  with_parent base_store expected_prev_root (fun head ->
    detached ?rules base_store base_ledger epoch_id head f)

let for_checks ~base_store ~base_ledger ~epoch_id ~root txs check =
  with_parent base_store (Some root) (fun head ->
    if List.exists Preverify_queue.needs_preverify txs then
      detached base_store (Some base_ledger) epoch_id head (fun _ ledger -> check (Some ledger))
    else match Ledger.clean base_ledger with
      | Error reason -> Lwt.return_error reason
      | Ok () -> check None)

let with_preview ?rules ?compute ?reward_ready ?reward_policy ?private_result_policy ~(base_store : Store_irmin.t) ?base_ledger ~proof_mode ?(math = false)
    ~fold ~epoch_id ~proposal_id
    ?(expected_prev_root : string option) f =
  with_state
    ?rules
    ~base_store
    ?base_ledger
    ~epoch_id
    ~proposal_id
    ?expected_prev_root
    (fun store ledger ->
      let backend = Epoch_exec.{
        store;
        ledger;
        ops = Epoch_exec.ledger_ops ledger;
        compute;
        emission_policy = Emission_policy.of_env Sys.getenv_opt;
        emission_schedule = Emission_schedule.of_env_exn Sys.getenv_opt;
        legacy_total_supply = Emission_policy.legacy_total Sys.getenv_opt;
        private_result_policy = Sender_key_policy.resolve private_result_policy;
        validator_policy = Validator_policy.historical rules Sys.getenv_opt;
        proof_mode;
        math;
        fold;
        begin_batch = (fun mode -> Store_irmin.begin_epoch_batch ~mode store);
        commit_batch = (fun () -> Store_irmin.commit_epoch_batch store "preview");
        flush_dirty = (fun () -> Ledger.flush_dirty_lwt ledger);
        get_head_hash = (fun () -> Store_irmin.get_head_hash store);
        set_meta = (fun key value -> Store_irmin.set_meta store key value);
        execution_profile = (fun ~chain_id:_ ~epoch:_ -> None);
        voting_set = None;
        reward_ready;
        reward_policy;
        rules;
        prices = None;
        closing_source = None;
        closing = None;
        fold_parent = None;
      } in
      f backend)

let cleanup_old_previews ~(base_store : Store_irmin.t) =
  let* branches = Store_irmin.Store.Branch.list base_store.repo in
  let preview_branches = List.filter (fun b ->
    String.length b > 8 && String.sub b 0 8 = "preview_"
  ) branches in
  Lwt_list.iter_s (fun b ->
    Store_irmin.Store.Branch.remove base_store.repo b
  ) preview_branches