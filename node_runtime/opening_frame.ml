(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module G = K.Rule_graph
module S = K.Store_irmin
module H = K.Head_record
module X = K.Epoch_exec

type t = {
  parent : H.t;
  table : string;
  record : string;
  repo : S.Store.repo;
  tree : S.Store.tree;
  prices : K.Fee_state.block option;
  reward : Reward_pool.parent option;
}

let ( let* ) = Lwt_result.bind
let value = Lwt.return
let hash tree = Irmin.Type.to_string S.Store.Hash.t (S.Store.Tree.hash tree)
let root t = hash t.tree
let prices t = t.prices

let same_rules t rules = G.table_hash rules = Some t.table && G.balance_record rules = Some t.record

let prepare ?public_keys ~rules store ~registry ~head ~record ~profile ~amounts =
  match G.opening_ledger rules, G.table_hash rules, G.balance_record rules with
  | Some (parent, row), Some table, Some seal ->
    let epoch = parent.H.epoch_id + 1 in
    let* mode = value (G.account_pack rules ~epoch |> Result.map_error G.fault_message) in
    K.State_preview.with_state ~rules ~base_store:store ~epoch_id:epoch ~proposal_id:"opening"
      ~expected_prev_root:(H.ledger_state_root parent) (fun view _ ->
        Lwt.finalize (fun () ->
          let* () = Lwt_result.ok (S.begin_epoch_batch ~mode view) in
          let* saved = value (S.save_batch view) in
          let* tree = K.Reward_origin.funding_inputs rules saved.tree ~head ~registry ~amounts in
          let* () = value (S.restore_batch view {saved with tree}) in
          let chain_id = G.chain_id rules in
          let* () = K.Reward_origin.install ~rules ?public_keys view ~source:view ~chain_id ~head ~record ~expected:row.money
            ~profile ~amounts ~amounts_hash:row.amounts in
          let* saved = value (S.save_batch view) in
          let* kind = Lwt_result.ok (S.Store.Tree.kind saved.tree ["meta"; X.execution_meta_key]) in
          let* () = if kind = Some `Node then Lwt.return_error ("expected metadata value: " ^ X.execution_meta_key)
            else Lwt.return_ok () in
          let* () = Consensus_profile.check_execution_parent ~rules ~chain_id (fun _ -> None) ~epoch ~store:view ~head:(Some parent) in
          let* () = K.Reward_origin.check_outputs (S.get_meta view) rules in
          let* () = K.Fee_state.check_import view rules in
          if hash saved.tree <> row.ledger then Lwt.return_error "prepared opening root differs"
          else
            let* book = value (K.Fee_opening.at rules ~epoch:(parent.epoch_id + 1)) in
            let* prices = match book with
              | None -> Lwt.return_ok None
              | Some book -> Lwt_result.map Option.some (K.Fee_state.input_block view book parent) in
            let* reward = Reward_pool.opening rules ~chain_id ~epoch:parent.epoch_id view in
            Lwt.return_ok {parent; table; record = seal; repo = store.repo; tree = saved.tree; prices; reward})
        (fun () -> S.abort_epoch_batch view; Lwt.return_unit))
  | _ -> Lwt.return_error "opening ledger is not assigned"

let current t ~rules ~head store =
  if not (same_rules t rules) || store.S.repo != t.repo || head () <> Some t.parent
  then Lwt.return_false else
  let open Lwt.Syntax in
  let+ tip = S.get_commit_hash store in
  Option.is_some tip && tip = t.parent.irmin_commit && head () = Some t.parent

let reward t ~rules ~head store =
  let open Lwt.Syntax in
  let+ stable = current t ~rules ~head store in
  if stable then Ok t.reward else Error "opening reward parent differs"

let wallet_tree t ~rules ~head store =
  let open Lwt.Syntax in
  let+ stable = current t ~rules ~head store in
  if stable then Some t.tree else None

let enter t ~rules ~epoch ~head store =
  if not (same_rules t rules)
  then Lwt.return_error "opening frame rules differ"
  else if epoch <> t.parent.epoch_id + 1 || head () <> Some t.parent
  then Lwt.return_error "opening frame HEAD differs"
  else if store.S.repo != t.repo then Lwt.return_error "opening frame repository differs" else
  let* mode = value (G.account_pack rules ~epoch |> Result.map_error G.fault_message) in
  let* tip = S.capture_read_snapshot store in
  let* batch = value (S.save_batch store) in
  if Some tip.commit_hash <> t.parent.irmin_commit || tip.epoch_id <> Int64.of_int t.parent.epoch_id
    || tip.state_root <> H.ledger_state_root t.parent || hash batch.tree <> tip.state_root
    || store.account_mode <> mode || head () <> Some t.parent
  then Lwt.return_error "opening frame batch differs"
  else value (S.restore_batch store {batch with tree = t.tree})

let inspect t ~rules ~epoch ~head store check =
  K.State_preview.with_state ~rules ~base_store:store ~epoch_id:epoch ~proposal_id:"opening"
    ~expected_prev_root:(H.ledger_state_root t.parent) (fun view _ ->
      let* mode = value (G.account_pack rules ~epoch |> Result.map_error G.fault_message) in
      let* () = Lwt_result.ok (S.begin_epoch_batch ~mode view) in
      Lwt.finalize (fun () ->
        let* () = enter t ~rules ~epoch ~head view in
        let* result = check view in
        if head () = Some t.parent then Lwt.return_ok result else Lwt.return_error "opening frame HEAD differs")
        (fun () -> S.abort_epoch_batch view; Lwt.return_unit))

let preview opening ~rules ~epoch (backend : X.backend) work =
  match opening with
  | None -> work backend
  | Some t when not (same_rules t rules) -> Lwt.return_error "opening frame rules differ"
  | Some t when epoch <> t.parent.epoch_id + 1 -> work backend
  | Some t ->
    let store = backend.store and head = K.Head_manifest.get_cached in
    let* () = match S.Store.status store.store, store.view_files with
      | `Commit _, Some _ -> Lwt.return_ok ()
      | _ -> Lwt.return_error "opening preview requires a detached store" in
    let* mode = value (G.account_pack rules ~epoch |> Result.map_error G.fault_message) in
    let* () = Lwt_result.ok (S.begin_epoch_batch ~mode store) in
    Lwt.finalize (fun () ->
      let* () = enter t ~rules ~epoch ~head store in
      let waiting = ref true in
      let begin_batch chosen =
        if not !waiting || chosen <> mode || not (S.batch_open store)
        then Lwt.fail_with "opening preview batch differs" else
        (waiting := false; Lwt.return_unit) in
      let* result = work {backend with begin_batch} in
      if !waiting || head () <> Some t.parent then Lwt.return_error "opening preview parent changed"
      else Lwt.return_ok result)
      (fun () -> S.abort_epoch_batch store; Lwt.return_unit)