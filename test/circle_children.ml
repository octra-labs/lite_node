(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Source_case

module D = C.Circle_deploy
module I = C.Circles
module X = Octra_circle_runtime.Circle_exec

let check open_graph closed (image : I.deploy_payload) =
  let parse = D.decode_spawn_payload_json ~check:(fun _ -> raise Lwt.Canceled) in
  need "child check lost cancellation" (match parse "{}" with
    | exception Lwt.Canceled -> true | _ -> false);
  need "child size checked after parsing" (parse (String.make (D.spawn_payload_json_cap + 1) ' ')
    = Error ("malformed_transaction", "circle spawn payload exceeds max size"));
  let code = Option.get image.code_b64 in
  let _, _, caller = identity 127 in
  let base = I.{runtime = Octb; code_b64 = None; privacy_class = Public;
    browser_mode = Native_sealed; resource_mode = Public_resources; policy_hash = None;
    members_root = None; export_policy = None; limits = default_limits} in
  let trial at kind expected = Test_workspace.with_dir "child-group" (fun path ->
    let store = run (S.open_store (Filename.concat path "store")) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      let parent = run (D.apply ~table_mode:R.Prior store (D.Direct {deployer = caller; nonce = 1}) base) |> unwrap in
      let tx_hash = sha "child-set" in
      let child spawn_nonce owner_mode payload =
        let payload_json = C.Json_tree.write (I.yojson_of_deploy_payload payload) in
        let src = D.Spawn {parent; caller; tx_hash; spawn_nonce; owner_mode; payload_json} in
        C.Circle_wasm_host.{circle_id = D.circle_id_of_source src payload; spawn_nonce; owner_mode; payload_json} in
      let first = child 0 I.Spawn_owner_parent base in
      let second = child 1 I.Spawn_owner_caller {image with privacy_class = kind} in
      let empty = X.failed_call_result "" in
      let prior = run (S.load_circle_stable_storage store parent) |> unwrap in
      let storage = Hashtbl.copy prior in
      Hashtbl.replace storage "answer" "2";
      let result = {empty with X.receipt = {empty.receipt with success = true; error = None};
        caller; tx_hash; spawns = [first; second]; storage_tbl = storage; baseline_storage_tbl = prior} in
      let root = run (S.state_hash store) in
      let outcome = run (X.commit_call_result ~at ~table_mode:R.Prior ~proof_mode:R.Prior store parent result) in
      need "child group decision differs" (outcome = expected);
      let info (child : C.Circle_wasm_host.spawn) = run (S.get_circle_info store child.circle_id) in
      let saved = run (S.load_circle_stable_storage store parent) |> unwrap in
      match expected with
      | Error _ ->
        need "refused group changed state" (info first = None && info second = None
          && Hashtbl.find_opt saved "answer" = None && run (S.state_hash store) = root)
      | Ok () ->
        need "child owners differ" ((Option.get (info first)).owner = parent && (Option.get (info second)).owner = caller);
        need "child image differs" (run (S.get_circle_program_code_b64 store second.circle_id) = Some code
          && Hashtbl.find_opt saved "answer" = Some "2" && run (S.state_hash store) <> root))) in
  trial None I.Sealed (Ok ());
  trial (Some (closed, 42L)) I.Sealed (Ok ());
  List.iter (fun epoch ->
    trial (Some (closed, epoch)) I.Public (Error "circle code changes not active");
    trial (Some (open_graph, epoch)) I.Public (Ok ());
    List.iter (fun kind -> trial (Some (open_graph, epoch)) kind (Error "circle image is not explicitly public"))
      I.[Scoped; Sealed; Circle]) [43L; 44L]