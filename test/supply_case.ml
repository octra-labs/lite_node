(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_core
module N = Octra_node_runtime
module S = C.Store_irmin
let run = Lwt_main.run
let ok = function Ok value -> value | Error why -> failwith why
let require why value = if not value then failwith why

let rest ~rules ~data ~dir ~epoch ~parent ~ledger ~validator_set supply =
  let chain_id = C.Rule_graph.chain_id rules in
  let ranges = N.Sync_range_read.create ~rules ~data_dir:dir ~chain_id data in
  let tree_ref = ref (C.Tree.create ~epoch_id:epoch ~parent_commit:parent) in
  Fun.protect ~finally:(fun () -> run (N.Sync_range.shutdown ranges)) (fun () ->
    let response, body = run (N.State_sync_http.handle ~authority:(fun () -> failwith "unexpected certificate read")
      ~data_dir:dir ~ledger ~tree_ref ~validator:"observer" ~chain_id ~validator_set ~current_epoch:(ref (epoch + 1))
      ~ranges ~supply (Cohttp.Request.make (Uri.of_string "/status")) Cohttp_lwt.Body.empty) in
    Cohttp.Response.status response, Yojson.Safe.from_string (run (Cohttp_lwt.Body.to_string body)))

let observed ~rules ~dir ~epoch ~parent ~ledger ~validator_set supply =
  let data = C.Store_chaindata.open_chaindata ~rules (Filename.concat dir "chaindata") in
  Fun.protect ~finally:(fun () -> C.Store_chaindata.close data) (fun () ->
    let result = run (N.Status_read_rpc.node_stats ~ledger ~chaindata:data ~current_epoch:(epoch + 1)
      ~total_confirmed:0 ~supply) in
    require "node stats confused unknown supply with invalid money"
      (result = Error (C.Rpc.err 110 "historical total supply is unknown" None));
    require "REST confused unknown supply with invalid money"
      (rest ~rules ~dir ~epoch ~parent ~ledger ~validator_set ~data supply =
        (`Service_unavailable, N.Rest_view.error_response ~error_type:"unknown_total" ~reason:"historical total supply is unknown")))

let check ~rules ~off ~validator_set dir store = Test_workspace.with_dir "supply-read" (fun work ->
  let db = Filename.concat work "ledger" in
  let before = run (S.get_commit_hash store) |> Option.get in
  ignore (run (S.create_compact_store store ~expected_commit:before ~target:db) |> ok);
  let copy = run (S.open_store db) in
  Fun.protect ~finally:(fun () -> run (S.close copy)) (fun () ->
    let ledger = C.Ledger.create copy in
    let public () = C.Ledger.get_total_supply ledger in
    require "public subtotal differs" (public () = Z.of_int 8473800);
    let data = C.Store_chaindata.open_chaindata ~readonly:true (Filename.concat dir "chaindata") in
    Fun.protect ~finally:(fun () -> C.Store_chaindata.close data) (fun () ->
      let head = C.Head_manifest.load dir |> Option.get in
      require "supply height differs" (head.epoch_id = 12);
      let env = function
        | "OCTRA_EMISSION_GUARD" -> Some "1"
        | "OCTRA_LEGACY_TOTAL_SUPPLY_RAW" -> Some "9990000"
        | _ -> None in
      let reader ?chain ?(height = Some head.epoch_id) rules env =
        let chain_id = Option.value chain ~default:(C.Rule_graph.chain_id rules) in
        N.Supply_read.create ~rules ~chain_id ~head:(fun () -> height) ~public ~read:(S.get_meta copy) env in
      let read = reader rules (fun _ -> failwith "assigned supply read environment") in
      let legacy = C.Rule_graph.create ~chain_id:"history" ~root_at:(fun _ -> C.Rule_graph.Missing) in
      let call read = run (N.Account_read_rpc.supply read) in
      let stats supply = run (N.Status_read_rpc.node_stats ~ledger ~chaindata:data ~current_epoch:13 ~total_confirmed:7 ~supply) in
      let rest = rest ~rules ~data ~dir ~epoch:head.epoch_id ~parent:before ~ledger ~validator_set in
      let denied read =
        call read = Error C.Rpc.supply_violation && stats read = Error C.Rpc.supply_violation &&
        let status, body = rest read in
        require "status did not refuse incomplete money" (status = `Service_unavailable
          && body = N.Rest_view.error_response ~error_type:"supply_violation" ~reason:"supply unavailable");
        true in
      let amount result = match result with
        | Ok json -> Yojson.Safe.Util.(json |> member "total_supply_raw" |> to_string)
        | Error _ -> failwith "public supply refused" in
      let good () = List.iter (fun result -> require "reported total differs" (amount result = "9073800")) [call read; stats read] in
      good ();
      require "absent head supplied money" (denied (reader ~height:None rules env));
      require "another network supplied money" (denied (reader ~chain:"other" rules env));
      let change key value = run (match value with Some raw -> S.set_meta copy key raw
        | None -> S.remove_path copy ["meta"; key]) in
      let trial key value inspect =
        let original = run (S.get_meta copy key) in
        change key value;
        Fun.protect ~finally:(fun () -> change key original) inspect;
        good () in
      trial "total_supply" None (fun () ->
        require "missing supply used environment" (denied (reader rules env) && denied (reader off env));
        require "legacy supply differs" (amount (call (reader ~height:None legacy env)) = "9990000");
        require "historical supply refused" (amount (call (reader ~height:(Some 10) rules env)) = "9990000"));
      List.iter (fun (key, value) ->
        trial key value (fun () -> require ("incomplete money accepted: " ^ key) (denied read))) [
        "emission_remaining", None; "emission_remaining", Some "0"; C.Reward_payout.money_key, None;
        C.Reward_epoch.epoch_key, Some "11"; C.Emission_schedule.retired_key, Some "1"];
      trial "emission_remaining" (Some "-1") (fun () ->
        let prior = reader ~height:(Some 10) rules env in
        require "invalid historical reserve accepted" (call prior = Error C.Rpc.supply_violation);
        require "historical statistics lost supply" (amount (stats prior) = "9073800"));
      let reserve = Z.sub C.Denomination.max_supply (Z.of_int 9073801) in
      trial "total_supply" (Some "9073801") (fun () ->
        let original = run (S.get_meta copy "emission_remaining") in
        change "emission_remaining" (Some (Z.to_string reserve));
        Fun.protect ~finally:(fun () -> change "emission_remaining" original) (fun () ->
          require "adjusted columns changed reward money" (denied read)));
      require "supply test changed parent" (run (S.get_commit_hash store) = Some before))))