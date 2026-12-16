(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Lwt.Syntax

module S = Octra_core.Store_irmin
module Head = Octra_core.Head_manifest

let read_regular = Octra_core.Regular_input.read

let read_hosts path =
  let raw = read_regular "Circle host names" Octra_core.Opening_rules.table_limit path in
  match Octra_core.Circle_host_names.read raw with
  | Ok names -> names | Error why -> invalid_arg why

let read_head source expected =
  if String.length expected <> 64 || not (String.for_all
      (function '0'..'9' | 'a'..'f' -> true | _ -> false) expected) then
    invalid_arg "HEAD digest is invalid";
  let bytes = read_regular "HEAD" Head.max_record_bytes (Head.path source) in
  if Digestif.SHA256.(digest_string bytes |> to_hex) <> expected then failwith "HEAD digest differs";
  Head.of_json bytes

let head_source dir (head : Head.t) =
  let commit = match head.irmin_commit with
    | Some value -> value | None -> invalid_arg "HEAD Irmin commit is missing" in
  let ledger = match Octra_core.Head_record.checked_ledger_root head with Ok root -> root | Error why -> invalid_arg why in
  let path = Filename.concat dir "irmin_store" in
  if (Unix.lstat path).st_kind <> Unix.S_DIR then invalid_arg "source Irmin path is not a directory";
  path, commit, ledger

let metadata tree name =
  let path = ["meta"; name] in
  let* leaf = S.Store.Tree.find tree path in
  match leaf with Some _ -> Lwt.return leaf | None ->
    let+ node = S.Store.Tree.find_tree tree path in
    if Option.is_some node then failwith ("expected metadata value: " ^ name) else None

let historical_profile dir digest expected =
  let module E = Octra_core.Epoch_exec in
  let head = read_head dir digest in
  let path, commit, root = head_source dir head in
  let* store = S.open_store ~readonly:true path in
  Lwt.finalize (fun () ->
    let* view = S.capture_read_snapshot store in
    let view = match view with Ok value -> value | Error reason -> failwith reason in
    if view.commit_hash <> commit || view.state_root <> root || view.epoch_id <> Int64.of_int head.epoch_id
    then failwith "historical profile snapshot differs";
    let read = metadata view.tree in
    let* last = read "last_epoch" in
    let* current = read "current_epoch" in
    let* raw = read E.execution_meta_key in
    let observed = match raw with
      | Some bytes ->
        let row = match E.execution_marker_of_string bytes with Ok value -> value | Error reason -> failwith reason in
        if row.epoch <> head.epoch_id then failwith "execution profile epoch differs";
        Digestif.SHA256.(to_hex (of_raw_string row.profile))
      | None -> "absent" in
    if raw = None && current = None then begin
      if last <> Some (string_of_int head.epoch_id) then failwith "execution profile last epoch differs"
    end else (match E.check_execution_epochs ~epoch:head.epoch_id ~last ~current with
      | Ok () -> () | Error reason -> failwith reason);
    if Option.fold ~none:false ~some:((<>) observed) expected then failwith "historical profile differs";
    let+ tip = S.get_commit_hash store in
    if tip <> Some commit then failwith "source commit differs";
    ignore (read_head dir digest);
    head.epoch_id, observed)
    (fun () -> S.close store)

let check_opening ?assignment ~writer dir funded record_path expected terms chain_id amounts_path amounts_hash =
  let head = read_regular "HEAD" Head.max_record_bytes (Head.path dir) in
  let record = read_regular "opening" 4096 record_path in
  let profile = read_regular "profile" 1048576 terms in
  let amounts = read_regular "opening amounts" 4096 amounts_path in
  let rules = Option.map (fun (path, ready_config_hash, scope, continuation_hash) ->
    let table = read_regular "rule table" Octra_core.Opening_rules.table_limit path in
    let encrypt, decrypt, renew = match scope with
      | "closed" -> false, false, false | "renew" -> false, false, true
      | "encrypt" -> true, false, false | "encrypt+renew" -> true, false, true
      | "decrypt" -> false, true, false | "decrypt+renew" -> false, true, true
      | "both" -> true, true, false | "both+renew" -> true, true, true
      | _ -> invalid_arg "invalid opening directions" in
    match Octra_core.Opening_rules.read ~chain_id ~head ~profile ~table ~ready_config_hash
      ~encrypt ~decrypt ~renew ~continuation_hash with
    | Ok rules -> rules
    | Error reason -> failwith reason) assignment in
  let with_store path f =
    let* store = S.open_store ~readonly:true path in
    Lwt.finalize (fun () -> f store) (fun () -> S.close store) in
  with_store (Filename.concat dir "irmin_store") (fun source -> with_store funded (fun funds ->
    let store, install = match rules, Option.bind rules Octra_core.Rule_graph.opening_ledger with
      | Some graph, Some (_, row) when not writer ->
        source, (fun () ->
          if row.money <> expected || row.amounts <> amounts_hash then Lwt.return_error "prepared opening differs from assignment"
          else Octra_core.Reward_origin.stage ~rules:graph source ~funded:funds ~chain_id ~head ~record ~profile ~amounts)
      | _ -> funds, (fun () -> Octra_core.Reward_origin.install ?rules funds ~source ~chain_id ~head ~record ~expected ~profile
          ~amounts ~amounts_hash) in
    let* () = S.begin_epoch_batch store in
    Lwt.finalize (fun () ->
      let* checked = install () in
      match checked with
      | Error reason -> Lwt.fail_with reason
      | Ok () ->
        let* () = match rules with
          | None -> Lwt.return_unit
          | Some graph ->
            let old = Head.of_json head in
            let batch = match S.save_batch store with Ok value -> value | Error why -> failwith why in
            let* _ = metadata batch.tree Octra_core.Epoch_exec.execution_meta_key in
            let checked = Octra_node_runtime.Consensus_profile.check_execution_parent ~rules:graph ~chain_id
              (fun _ -> None) ~epoch:(old.epoch_id + 1) ~store ~head:(Some old) in
            let checked = Lwt_result.bind checked (fun () -> Octra_core.Reward_origin.check_outputs (S.get_meta store) graph) in
            let* checked = Lwt_result.bind checked (fun () -> Octra_core.Fee_state.check_import store graph) in
            (match checked with Ok () -> Lwt.return_unit | Error reason -> Lwt.fail_with reason) in
        let* result = S.get_batch_tree_hash store in
        let root = match result with Some value -> value | None -> failwith "opening batch is missing" in
        if not writer then Lwt.return root else
        let old = Head.of_json head in
        let* last = S.get_meta store "last_epoch" in
        let last = match Option.bind last int_of_string_opt with
          | Some at when at = old.epoch_id -> at | _ -> failwith "opening parent epoch differs" in
        let parent = Octra_node_runtime.Consensus_epoch_commit.parent_check ~commit_epoch:(last + 1)
          ~pre_state_hash:root ~irmin_last_before_meta:last ~head_before_commit:(Some old) in
        if parent.parent.kind = Octra_core.Epoch_parent.Aligned then Lwt.return root
        else Lwt.fail_with "first block write parent differs")
      (fun () -> S.abort_epoch_batch store; Lwt.return_unit)))

let verify ?head store commit root =
  let* found_commit = S.get_commit_hash store in
  let* found_root = S.get_head_hash store in
  if found_commit <> Some commit then Lwt.fail_with "source commit differs"
  else if found_root <> Some root then Lwt.fail_with "source root differs"
  else match head with
    | None -> Lwt.return_unit
    | Some (source, digest, epoch) ->
      let checked = read_head source digest in
      if checked.Head.epoch_id <> epoch then Lwt.fail_with "source HEAD epoch differs"
      else
        let* value = S.get_meta store "last_epoch" in
        if Option.bind value int_of_string_opt <> Some epoch then
          Lwt.fail_with "source ledger epoch differs"
        else Lwt.return_unit

let copy ?head path target commit root =
  let source = Unix.realpath path in
  let parent = Unix.realpath (Filename.dirname target) in
  let target = Filename.concat parent (Filename.basename target) in
  let roots = source :: (match head with
    | None -> [] | Some (root, _, _) -> [Unix.realpath root]) in
  if List.exists (fun root -> root = target
      || String.starts_with ~prefix:(root ^ "/") target) roots then
    invalid_arg "target is inside source";
  let exists = try ignore (Unix.lstat target); true with
    | Unix.Unix_error (Unix.ENOENT, _, _) -> false in
  if exists then invalid_arg "target already exists";
  let* store = S.open_store ~readonly:true source in
  Lwt.finalize (fun () ->
    let* () = verify ?head store commit root in
    let* result = S.create_compact_store store ~expected_commit:commit ~target in
    match result with
    | Error reason -> Lwt.fail_with reason
    | Ok result ->
      if result.commit_hash <> commit || result.tree_hash <> root then
        Lwt.fail_with "copy identity differs"
      else
        let* () = verify ?head store commit root in
        let* restored = S.open_store ~readonly:true target in
        Lwt.finalize
          (fun () -> verify ?head restored commit root)
          (fun () -> S.close restored))
    (fun () -> S.close store)

let () =
  try
    match Array.to_list Sys.argv with
    | [_; "--receive-stopped-tree"; dir; target; head_pin; sha256; signers] ->
      let receive dest head =
        let path, commit, root = head_source dir head in
        Lwt_main.run (copy ~head:(dir, head_pin, head.epoch_id) path dest commit root) in
      Stopped_journal.run ~source:dir ~target:(Some (target, receive)) ~head_pin ~sha256 ~signers
    | [_; "--check-stopped-journal"; dir; head_pin; sha256; signers] ->
      Stopped_journal.run ~source:dir ~target:None ~head_pin ~sha256 ~signers
    | [_; "--check-frame"; dir; package; pin] ->
      let raw = read_regular "opening" Octra_bootstrap.State_sync_manifest.manifest_limit package in
      let read () = read_regular "HEAD" Head.max_record_bytes (Head.path dir) in
      let head = read () in
      let path, _, _ = head_source dir (Head.of_json head) in
      let root = Lwt_main.run (let* store = S.open_store ~readonly:true path in
        Lwt.finalize (fun () ->
          let+ frame = Octra_node_runtime.Opening_release.frame ~sha256:pin ~head raw store in
          match frame with Ok frame -> Octra_node_runtime.Opening_frame.root frame | Error why -> failwith why)
          (fun () -> S.close store)) in
      if read () <> head then failwith "opening HEAD changed";
      Printf.printf "event = opening_frame status = checked root = %s sha256 = %s readonly = true\n%!" root pin
    | [_; "--read-profile"; dir; digest] | [_; "--check-profile"; dir; digest; _] ->
      let expected = if Array.length Sys.argv = 5 then Some Sys.argv.(4) else None in
      let epoch, value = Lwt_main.run (historical_profile dir digest expected) in
      Printf.printf "event = historical_profile status = %s epoch = %d head = %s profile = %s readonly = true\n%!"
        (if Option.is_some expected then "matched" else "observed") epoch digest value
    | [_; "--program-inventory"; dir; digest]
    | [_; "--program-storage"; dir; digest; _; _] ->
      let head = read_head dir digest in
      let path, commit, ledger = head_source dir head in
      let record = if Array.length Sys.argv = 6 then Some (Sys.argv.(4), Sys.argv.(5)) else None in
      let report = Lwt_main.run (let* store = S.open_store ~readonly:true path in
        Lwt.finalize (fun () -> Program_inventory.read ?record store ~epoch:head.epoch_id ~commit ~ledger ~head:digest)
          (fun () -> S.close store)) in
      ignore (read_head dir digest);
      print_endline (Yojson.Safe.to_string report)
    | [_; ("--program-origin" | "--circle-origin" as operation); dir; digest]
    | [_; ("--circle-origin" as operation); dir; digest; _] ->
      let head = read_head dir digest in
      let path, commit, root = head_source dir head in
      let limit = Octra_bootstrap.State_sync_manifest.manifest_limit in
      let hosts = if Array.length Sys.argv = 5 then Some (read_hosts Sys.argv.(4)) else None in
      let produce = if operation = "--circle-origin" then Octra_core.Circle_origin.produce ?hosts
        else Octra_core.Program_origin.produce in
      let result = Lwt_main.run (let* store = S.open_store ~readonly:true path in
        Lwt.finalize (fun () -> produce store ~limit ~epoch:head.epoch_id ~commit ~root)
          (fun () -> S.close store)) in
      let encoded, _ = match result with Ok pair -> pair | Error why -> failwith why in
      ignore (read_head dir digest);
      print_string encoded
    | [_; ("--check-circle-origin" | "--check-program-origin" as operation); dir; digest; file]
    | [_; ("--check-circle-origin" as operation); dir; digest; file; _]
    | [_; ("--check-program-directory" as operation); dir; digest; file; _] ->
      let head = read_head dir digest in
      let limit = Octra_bootstrap.State_sync_manifest.manifest_limit in
      let circle = operation = "--check-circle-origin" in
      let encoded = read_regular (if circle then "circle origin" else "program origin") limit file in
      let root = match Octra_core.Head_record.checked_ledger_root head with Ok root -> root | Error why -> invalid_arg why in
      let epoch = head.epoch_id in
      let hosts = if circle && Array.length Sys.argv = 6 then Some (read_hosts Sys.argv.(5)) else None in
      let names = if circle then Result.map Octra_core.Circle_origin.addresses
          (Octra_core.Circle_origin.images ?hosts ~limit ~epoch ~root encoded)
        else Octra_core.Program_origin.verify ~limit ~epoch ~root encoded in
      (match names with
       | Error why -> failwith why
       | Ok addresses ->
         if operation = "--check-program-directory" && Octra_core.Rule_graph.program_directory addresses <> Sys.argv.(5)
         then failwith "stored program directory differs";
         ignore (read_head dir digest);
         print_endline (Yojson.Safe.to_string (`List (List.map (fun a -> `String a) addresses))))
    | [_; "--check-parent"; dir; digest; signers] ->
      let head = read_head dir digest in
      let parent = Octra_node_runtime.Opening_parent.check dir head signers in
      let block = Octra_consensus.Finality_log.hex parent.certificate.proposal_id in
      ignore (read_head dir digest);
      Printf.printf "event = opening_parent status = witnessed epoch = %d head = %s signers = %s proposal = %s readonly = true\n%!"
        head.epoch_id digest signers block
    | [_; ("--check-continuation" | "--check-preparation" as mode); dir; funded; record; expected; terms; chain; amounts;
        amounts_hash; table; ready; scope; pin] ->
      let writer = mode = "--check-continuation" in
      let root = Lwt_main.run (check_opening ~assignment:(table, ready, scope, pin) ~writer
        dir funded record expected terms chain amounts amounts_hash) in
      Printf.printf "event = %s status = checked root = %s record = %s\n%!"
        (if writer then "continuation" else "opening_preparation") root pin
    | [_; "--check-opening"; dir; funded; record; expected; terms; chain; amounts; amounts_hash] ->
      let root = Lwt_main.run (check_opening ~writer:false dir funded record expected terms chain amounts amounts_hash) in
      Printf.printf "event = reward_opening status = checked root = %s\n%!" root
    | [_; "--check-opening"; _; _; _; _; _; _] -> invalid_arg "opening amounts and digest required"
    | [_; "--head"; source; target; digest] ->
      let head = read_head source digest in
      let path, commit, root = head_source source head in
      Lwt_main.run (copy ~head:(source, digest, head.epoch_id) path target commit root);
      Printf.printf "event = store_copy status = verified epoch = %d head = %s commit = %s root = %s\n%!"
        head.epoch_id digest commit root
    | [_; source; target; commit; root] ->
      Lwt_main.run (copy source target commit root);
      Printf.printf "event = store_copy status = verified commit = %s root = %s\n%!" commit root
    | _ -> invalid_arg ("usage: store_copy <offline_irmin> <target> <commit> <root>"
        ^ " | --head <offline_data> <target> <head_sha256>"
        ^ " | --receive-stopped-tree <received_data> <new_slot> <head_sha256> <opening_sha256> <set_hash>"
        ^ " | --check-stopped-journal <slot> <head_sha256> <opening_sha256> <set_hash>"
        ^ " | --read-profile <offline_data> <head_sha256> | --check-profile <offline_data> <head_sha256> <historical_hash|absent>"
        ^ " | --check-parent <offline_data> <head_sha256> <historical_set_hash> | --program-inventory <offline_data> <head_sha256>"
        ^ " | --program-storage <offline_data> <head_sha256> <address> <record_root>"
        ^ " | --program-origin <offline_data> <head_sha256> | --check-program-origin <head_dir> <head_sha256> <proof>"
        ^ " | --circle-origin <offline_data> <head_sha256> [host_names] | --check-circle-origin <head_dir> <head_sha256> <proof> [host_names]"
        ^ " | --check-program-directory <head_dir> <head_sha256> <proof> <directory_hash>"
        ^ " | --check-frame <offline_data> <opening> <sha256>"
        ^ " | --check-opening <old_data> <funded_irmin> <record> <record_sha256> <profile> <chain> <amounts> <amounts_sha256>"
        ^ " | <--check-continuation|--check-preparation> <old_data> <funded_irmin> <record> <record_sha256> <profile> <chain> <amounts> <amounts_sha256>"
        ^ " <rule_table> <ready_sha256> <closed|renew|encrypt|decrypt|both|encrypt+renew|decrypt+renew|both+renew> <continuation_sha256>")
  with error ->
    Printf.eprintf "event = store_copy status = refused reason = %S\n%!"
      (Printexc.to_string error);
    exit 2