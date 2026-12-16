(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module S = Store_irmin
module T = Reward_time
module R = Reward_cycle
module P = Reward_payout
open Lwt.Syntax

module Head = Head_manifest

let read find key =
  let+ value = find key in
  P.present value

let expect find key value =
  let+ actual = find key in
  P.require ("reward origin differs: " ^ key) (actual = value)

let check_unopened ?(ready = Reward_ready.unopened) find money =
  P.require "reward period already exists" (money.R.period = None && Z.equal money.credit Z.zero);
  let* () = expect find Reward_ready.meta_key (Some ready) in
  let* () = expect find P.shares_key None in
  let* () = expect find Reward_close.meta_key None in
  let* () = expect find Reward_fee_settle.key None in
  let* () = expect find P.absent_key (Some "0") in
  expect find P.burn_key (Some "0")

let digest bytes = Digestif.SHA256.(to_hex (digest_string bytes))

let entry_roster point rules find ~epoch =
  match rules with
  | Some rules when Rule_graph.founder_entry rules && Rule_graph.table_started rules ~epoch:(Int64.of_int epoch) ->
    let stop = Option.to_result ~none:"founder opening is not pinned" (Rule_graph.stopped_parent rules) |> P.unwrap in
    let* time = find Reward_ready.meta_key in
    if time = Some Reward_ready.awaiting_bonds then
      let+ () = expect find Reward_assignment.funding_key None in Some stop.voters
    else
      let raw = Option.to_result ~none:"founder opening profile missing" (Rule_graph.opening_profile rules) |> P.unwrap in
      let terms = Reward_profile.decode ~chain_id:(Rule_graph.chain_id rules) raw |> P.unwrap in
      P.require "founder reward phase differs" (Option.is_some time && time <> Some Reward_ready.unopened);
      let+ first = Reward_assignment.founder_height find ~rules ~clock:terms.context.clock ~epoch in
      if point = `Parent && (epoch = first || Rule_graph.roster_bonds rules ~epoch:(Int64.of_int epoch))
      then Some stop.voters else None
  | _ -> Lwt.return_none

let output_key = "reward_output_origin"

let opening_record ~chain_id = function
  | `List (`String "octra:reward_opening" :: `String network :: `String head ::
      `String funded :: `String opened :: `String terms :: fields) when network = chain_id ->
    let first = match fields with
      | [] -> None
      | [`List [`String "first_output"; `String value]] when chain_id = "octra-mainnet" ->
        let id = Int64.of_string_opt value in
        (match id with
         | Some n when Rule_graph.valid_output n && Int64.to_string n = value -> Some n
         | _ -> failwith "opening output number is invalid")
      | _ -> failwith "reward opening fields differ" in
    head, funded, opened, terms, first
  | _ -> failwith "reward opening fields differ"

let output_record ~head_hash ~height ~first =
  Yojson.Safe.to_string (`List [`String "octra:output_origin"; `String head_hash;
    `Int height; `String (Int64.to_string first)])

let check_outputs ?epoch find rules =
  if not (Option.fold ~none:true ~some:(fun height ->
    Rule_graph.table_started rules ~epoch:(Int64.of_int height)) epoch) then Lwt.return_ok () else
  let expected = Option.map (fun (origin : Rule_graph.output_origin) ->
    output_record ~head_hash:origin.head_hash ~height:origin.height ~first:origin.first) (Rule_graph.output_origin rules) in
  let+ actual = find output_key in
  if actual = expected then Ok () else Error "output origin differs from rule assignment"

let funding_tree ?rules ~origin old funded =
  let module Tree = S.Store.Tree in
  let* old = Opening_state_names.prepare rules old in
  let fill tree name =
    let path = ["meta"; name] in
    let* prior = Tree.find_tree old path in
    if Option.is_some prior then Lwt.return tree else
    let* value = S.read_value funded path in
    match value with
    | None -> Lwt.return tree
    | Some bytes -> Tree.add tree path bytes in
  Lwt_list.fold_left_s fill old
    ["current_epoch"; Validator_registry.meta_key;
      (if Option.is_some origin then Opening_funds.origin else "total_supply"); "emission_remaining"]

let tree_root tree = Irmin.Type.to_string S.Store.Hash.t (S.Store.Tree.hash tree)

let stopped_registry ~(head : Head_record.t) tree ~registry =
  let module Tree = S.Store.Tree in
  let module V = Validator_registry in
  if Head_record.checked_ledger_root head <> Ok (tree_root tree) then
    Lwt.return_error "opening registry parent differs"
  else
    let* height = Tree.find tree ["meta"; "last_epoch"] in
    if height <> Some (string_of_int head.epoch_id) then Lwt.return_error "opening registry height differs" else
    let* prior = Tree.kind tree ["meta"; V.meta_key] in
    match prior, registry with
    | Some `Contents, None -> Lwt.return_ok None
    | Some _, _ -> Lwt.return_error ("opening metadata differs: " ^ V.meta_key)
    | None, offer ->
      let* accounts = Tree.kind tree ["accounts"] in
      if accounts = Some `Contents then Lwt.return_error "opening accounts are unreadable" else
      let account = ["accounts"; V.escrow_address] in
      let* kind = Tree.kind tree account in
      match kind, offer with
      | None, None -> Lwt.return_ok (Some (V.to_string V.empty))
      | None, Some _ -> Lwt.return_error "opening cannot import a registry without bond escrow"
      | Some `Node, _ ->
        let+ data = Tree.kind tree (account @ ["data"]) in
        (match data, offer with
        | Some `Contents, Some _ -> Ok offer
        | Some `Contents, None -> Error ("opening metadata missing: " ^ V.meta_key)
        | _ -> Error "opening bond escrow is unreadable")
      | Some `Contents, _ -> Lwt.return_error "opening bond escrow is unreadable"

let funding_inputs rules tree ~head ~registry ~amounts =
  match Rule_graph.opening_ledger rules with
  | None -> Lwt.return_error "opening ledger is not assigned"
  | Some (parent, row) ->
    Lwt.catch (fun () ->
      let input = Opening_funds.read ~rules ~chain_id:(Rule_graph.chain_id rules)
        ~head_hash:(digest head) ~amounts_hash:row.amounts amounts in
      let* funds = Opening_funds.funding tree ~amounts_hash:row.amounts input in
      let* registry = match Rule_graph.stopped_parent rules with
        | None -> Lwt.return registry
        | Some stop ->
          P.require "opening registry HEAD differs" (stop.bytes = head);
          let+ input = stopped_registry ~head:stop.head tree ~registry in P.unwrap input in
      let fill tree (name, value) =
        let path = ["meta"; name] in
        let* current = S.Store.Tree.find_tree tree path in
        match current, value with
        | None, Some bytes -> S.Store.Tree.add tree path bytes
        | None, None -> Lwt.fail_with ("opening metadata missing: " ^ name)
        | Some leaf, Some bytes when name = "current_epoch" ->
          let+ kind = S.Store.Tree.kind tree path in
          P.require "opening metadata differs: current_epoch"
            (kind = Some `Contents && S.Store.Tree.hash leaf = S.Store.Tree.hash (S.Store.Tree.of_contents bytes));
          tree
        | Some leaf, offer ->
          let* bytes = S.Store.Tree.find leaf [] in
          P.require ("opening metadata differs: " ^ name)
            (Option.is_some bytes && (if name = Validator_registry.meta_key then offer = None else offer = bytes));
          Lwt.return tree in
      let* tree = Opening_state_names.prepare (Some rules) tree in
      let+ funded = Lwt_list.fold_left_s fill tree ([
        "current_epoch", Some (string_of_int (parent.epoch_id + 1)); Validator_registry.meta_key, registry] @ funds) in
      Ok funded)
      (function Failure why | Invalid_argument why -> Lwt.return_error why
        | Yojson.Json_error _ -> Lwt.return_error "invalid opening amounts"
        | error -> Lwt.fail error)

let install ?rules ?public_keys store ~source ~chain_id ~head ~record ~expected ~profile ~amounts ~amounts_hash =
  Lwt.catch (fun () ->
    P.require "reward opening record differs" (String.length record <= 4096 && digest record = expected);
    let head_hash, funded_root, unopened_root, profile_hash, first =
      opening_record ~chain_id (Yojson.Safe.from_string record) in
    P.require "reward opening HEAD differs" (String.length head <= Head.max_record_bytes && digest head = head_hash);
    let head = Head.of_json head in
    Option.iter (fun (old, row) ->
      P.require "prepared opening differs from assignment" (old = head && row.Rule_graph.ledger = unopened_root
        && row.money = expected && row.amounts = amounts_hash)) (Option.bind rules Rule_graph.opening_ledger);
    let height = head.epoch_id and stamp = head.ts in
    P.require "reward opening epoch is out of range" (height < max_int - 1);
    let* snapshot = S.capture_read_snapshot source in
    let old = P.unwrap snapshot in
    P.require "reward opening commit differs" (head.irmin_commit = Some old.commit_hash);
    P.require "reward opening epoch differs" (old.epoch_id = Int64.of_int height);
    P.require "reward opening ledger differs" (Head.ledger_state_root head = old.state_root);
    S.snapshot_matches ?index_root:head.epoch_index_root ~state_root:head.state_root old.state_root |> P.unwrap;
    let check_source () =
      let+ root = S.get_batch_tree_hash store in
      P.require "reward origin source differs" (root = Some funded_root) in
    let* () = check_source () in
    P.require "reward origin profile differs"
      (String.length profile <= 1048576 && digest profile = profile_hash);
    let input = Opening_funds.read ?rules ~chain_id ~head_hash ~amounts_hash amounts in
    let origin = Opening_funds.assigned rules in
    let* _ = Opening_funds.funding old.tree ~amounts_hash input in
    let funded = S.save_batch store |> P.unwrap in
    let* projection = funding_tree ?rules ~origin old.tree funded.tree in
    P.require "reward funding changes prior state" (tree_root projection = funded_root);
    let source = Reward_profile.decode ~chain_id profile |> P.unwrap in
    let clock = source.context.clock in
    let ms = Octra_consensus.Epoch_time.of_seconds stamp |> P.unwrap in
    P.require "reward origin time differs" (Z.equal (T.opening_ms clock Z.zero) (Z.of_int64 ms));
    let find = S.get_meta store in
    let* () = expect find "last_epoch" (Some (string_of_int height)) in
    let* () = expect find "current_epoch" (Some (string_of_int (height + 1))) in
    let* tree = S.read_tree store ["meta"] in
    let* keys = S.Store.Tree.list (Option.get tree) [] in
    P.require "reward origin already exists" (not (List.exists (fun (name, _) ->
      String.starts_with ~prefix:"reward_" name) keys));
    let* retired = S.get_meta store "supply_retired" in
    P.require "reward origin requires supply migration" (retired = None || retired = Some "0");
    let* remaining = read find "emission_remaining" in
    let* () = expect find Opening_funds.origin origin in
    let* money = match input with
      | Measured _ ->
        let+ total = read find "total_supply" in
        R.create source.policy ~supply:(Reward_fee_book.number total)
          ~remaining:(Reward_fee_book.number remaining) ~credit:Z.zero |> P.unwrap
      | From_burns ->
        let+ () = expect find "total_supply" None in
        P.require "stopped issuance room must start at zero" (remaining = "0" && origin = Some amounts_hash);
        R.observed source.policy amounts_hash |> P.unwrap in
    let rows = ref [] in
    let has_cipher = ref false in
    let* () = Store_inventory.accounts funded.tree (fun id item ->
      (match Option.map Pvac_migration.classify_cipher item.encrypted_balance with
      | None | Some Empty -> ()
      | Some (Legacy_hfhe | Proven_cipher | Malformed _) -> has_cipher := true
      | Some Foreign -> failwith "opening account cipher unreadable");
      rows := (id, item) :: !rows) in
    let ledger = Ledger.of_accounts ?rules store !rows in
    let surplus = Option.fold ~none:Z.zero ~some:(fun a -> a.Ledger_types.balance)
      (Ledger.find_opt ledger P.escrow) in
    let counted = Ledger.get_total_supply ledger in
    P.require "reward origin public exceeds total" (Z.leq counted (R.ceiling money));
    let* outputs = Store_inspect.output_book old.tree ~epoch:height in
    (match input with
    | Measured (public, encrypted, notes) ->
      P.require "opening public amount differs" (Z.equal counted public);
      P.require "opening issued amount differs" (Some (Z.add counted (Z.add encrypted notes)) = R.total money);
      P.require "opening encrypted amount has no account" (!has_cipher || Z.equal encrypted Z.zero);
      P.require "opening unclaimed amount has no output" (outputs.pending <> 0 || Z.equal notes Z.zero)
    | From_burns -> ());
    Option.iter (fun id -> P.require "opening output number differs" (id = outputs.first)) first;
    Tx_savepoint.run ~ledger ~store (fun () ->
      let* () = check_source () in
      let write = S.set_meta store in
      let* () = match first with
        | None -> Lwt.return_unit
        | Some first -> write output_key (output_record ~head_hash ~height ~first) in
      let* () = if Z.equal surplus Z.zero then Lwt.return_unit else write P.surplus_key (Z.to_string surplus) in
      let* waiting = match Option.bind rules Rule_graph.stopped_parent with
        | Some stop when not (Ledger.mem ledger Validator_registry.escrow_address) ->
          P.require "stopped reward parent differs" (stop.head = head && digest stop.bytes = head_hash);
          let* selected = stopped_registry ~head old.tree ~registry:None in
          (match P.unwrap selected with
          | Some empty ->
            P.require "unbonded opening requires bonded entry" (Option.is_some (Option.bind rules Rule_graph.bonded_plan));
            P.require "stopped reward voters differ"
              (Octra_consensus.C_types.same_voting_set source.context.validators stop.voters);
            let+ () = expect find Validator_registry.meta_key (Some empty) in true
          | None -> Lwt.return_false)
        | _ -> Lwt.return_false in
      P.require "founder entry requires awaiting bonds"
        (waiting || not (Option.fold ~none:false ~some:Rule_graph.founder_entry rules));
      P.require "unearned burn requires awaiting bonds"
        (waiting || not (Option.fold ~none:false ~some:Rule_graph.unearned_burn rules));
      let* ready = if waiting then Lwt.return Reward_ready.awaiting_bonds else
        let+ () = Reward_assignment.seed store ~ledger ~write ~clock ~epoch:height
          ~epoch_ts:stamp source.context.validators in Reward_ready.unopened in
      let* () = Lwt_list.iter_s (fun (key, value) -> write key value) [
        Reward_profile.key, profile; Reward_ready.meta_key, ready;
        P.money_key, R.encode money; P.absent_key, "0"; P.burn_key, "0";
        "reward_epoch", string_of_int height; Reward_fee_settle.pool_key, "0"] in
      let* () = match public_keys with
        | None -> Lwt.return_unit
        | Some keys ->
          P.require "public keys require a stopped opening" (Option.is_some (Option.bind rules Rule_graph.stopped_parent));
          Opening_keys.install store keys in
      let+ root = S.get_batch_tree_hash store in
      P.require "reward origin output differs" (root = Some unopened_root);
      Ok ())) (function
    | Failure reason | Invalid_argument reason -> Lwt.return_error reason
    | Yojson.Json_error _ | Yojson.Safe.Util.Type_error _ -> Lwt.return_error "reward opening encoding differs"
    | e -> Lwt.fail e)

let stage ~rules store ~funded ~chain_id ~head ~record ~profile ~amounts =
  match Rule_graph.opening_ledger rules, S.save_batch store with
  | None, _ -> Lwt.return_error "opening ledger is not assigned"
  | _, Error why -> Lwt.return_error why
  | Some (parent, row), Ok saved ->
    if tree_root saved.tree <> Head.ledger_state_root parent then Lwt.return_error "opening batch parent differs" else
    let* source = S.capture_read_snapshot funded in
    match source with
    | Error why -> Lwt.return_error why
    | Ok source ->
      let* tree = funding_tree ~rules ~origin:(Opening_funds.assigned (Some rules)) saved.tree source.tree in
      if tree_root tree <> source.state_root then Lwt.return_error "reward funding changes prior state" else
      let restore () = P.unwrap (S.restore_batch store saved) in
      Lwt.try_bind (fun () ->
        P.unwrap (S.restore_batch store {saved with tree});
        install ~rules store ~source:store ~chain_id ~head ~record ~expected:row.money ~profile ~amounts
          ~amounts_hash:row.amounts)
        (fun result -> if Result.is_error result then restore (); Lwt.return result)
        (fun error -> restore (); Lwt.fail error)

let unopened_money ?rules ~ready find ~epoch (source : Reward_profile.t) =
  let* raw = read find P.money_key in
  let origin = Opening_funds.assigned rules in
  let money = R.decode ?origin source.policy raw |> P.unwrap in
  let* () = expect find Opening_funds.origin origin in
  let* () = check_unopened ~ready find money in
  let* retired = find "supply_retired" in
  P.require "reward opening retired supply differs" (R.matches_retired money retired);
  let* () = expect find "total_supply" (Option.map Z.to_string (R.total money)) in
  let* () = expect find "emission_remaining" (Some (Z.to_string money.remaining)) in
  let+ () = expect find "reward_epoch" (Some (string_of_int epoch)) in money

let waiting_money point rules find ~balance ~epoch source =
  let chain_id = T.chain_id source.Reward_profile.context.clock in
  let stop = Reward_wait.pinned (Some rules) ~chain_id ~epoch in
  P.require "reward waiting state requires the stopped parent"
    (Option.fold ~none:false ~some:(fun (stop : Rule_graph.stopped) ->
      (point = `Parent || epoch > stop.head.epoch_id) &&
      Octra_consensus.C_types.same_voting_set source.context.validators stop.voters) stop
    && Rule_graph.opening_profile rules = Some (Reward_profile.encode source));
  let* money = unopened_money ~rules ~ready:Reward_ready.awaiting_bonds find ~epoch source in
  P.require "stopped issuance room must start at zero" (money.origin = None
    || epoch <> (Option.get stop).head.epoch_id || Z.equal money.remaining Z.zero);
  let* free = Reward_assignment.unseeded find in
  P.require "unbonded opening has reward members" free;
  let* () = expect find Reward_assignment.funding_key None in
  let* () = expect find P.backing_key None in
  let* () = expect find Reward_fee_book.scope None in
  let* () = expect find Reward_fee_settle.pool_key (Some "0") in
  let stopped = (Option.get stop).head.epoch_id in
  let* raw = read find Validator_registry.meta_key in
  let* checked = Reward_wait.registry ~stopped ~epoch ~balance raw in
  P.unwrap checked;
  let+ () = match point with
  | `Parent ->
    let* () = if epoch = stopped then expect find P.held_key None else Lwt.return_unit in
    let* protected = P.protected_cash find in
    let+ held = balance P.escrow in
    P.require "reward escrow balance differs" (Z.equal held protected)
  | `Successor -> Lwt.return_unit in
  money

let check_waiting point rules find ~balance ~epoch source =
  Lwt.map (fun _ -> ()) (waiting_money point rules find ~balance ~epoch source)

let unopened_parent ?rules find ~epoch (source : Reward_profile.t) =
  let* money = unopened_money ?rules ~ready:Reward_ready.unopened find ~epoch source in
  let+ members = Reward_assignment.origin_members find ~clock:source.context.clock ~epoch in
  money, members

let start_money find write (source : Reward_profile.t) money validators at_ms seed =
  let clock = source.context.clock in
  let next, time, shares = Reward_share.first_funded ~clock ~at_ms money ~validators |> P.unwrap in
  let credits = Reward_share.credits shares in
  let* () = Lwt_list.iter_s (fun (address, _) -> expect find (P.credit_key address) None) credits in
  let profile = {source with context = {clock; validators}} in
  let* () = seed () in
  let first = T.first_open time in
  let* () = if Z.equal first Z.zero then Lwt.return_unit else
    Reward_fee_settle.save write clock first Reward_fee_settle.zero in
  let* () = Lwt_list.iter_s (fun (address, _) -> write (P.credit_key address) "0") credits in
  let+ () = Lwt_list.iter_s (fun (key, value) -> write key value) [
    P.money_key, R.encode next; P.shares_key, Reward_share.encode shares;
    Reward_ready.meta_key, T.encode time; Reward_close.meta_key, Reward_close.save [];
    Reward_profile.key, Reward_profile.encode profile] in
  profile

let prepare ?rules ?election store ~write ~epoch ~epoch_ts (source : Reward_profile.t) =
  let find = S.get_meta store and clock = source.context.clock in
  let* raw = find Reward_ready.meta_key in
  if raw = Some Reward_ready.awaiting_bonds then
    let rules = Option.to_result ~none:"unbonded opening requires assigned rules" rules |> P.unwrap in
    let* money = waiting_money `Parent rules find ~balance:(S.get_balance store) ~epoch:(epoch - 1) source in
    match election with
    | None -> Lwt.return source
    | Some elected ->
      let stamp = Octra_consensus.Epoch_time.of_seconds epoch_ts |> P.unwrap in
      let saved = S.save_batch store |> P.unwrap in
      Lwt.catch (fun () -> start_money find write source money (Reward_assignment.election_members elected)
        (Z.of_int64 stamp) (fun () -> Reward_assignment.seed_elected store ~write ~rules ~clock ~epoch ~stamp elected))
        (fun e -> P.unwrap (S.restore_batch store saved); Lwt.fail e)
  else if Option.is_some election then Lwt.fail_with "reward election is not awaiting bonds"
  else if raw <> Some Reward_ready.unopened then Lwt.return source else
  let* money, validators = unopened_parent ?rules find ~epoch:(epoch - 1) source in
  let stamp = Octra_consensus.Epoch_time.of_seconds epoch_ts |> P.unwrap in
  let at_ms = T.opening_ms clock Z.zero in
  let order = Z.compare (Z.of_int64 stamp) at_ms in
  P.require "reward block precedes opening" (order >= 0);
  if order = 0 then Lwt.return source else
  start_money find write source money validators at_ms (fun () -> Lwt.return_unit)