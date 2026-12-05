(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module R = Recovery_case
module N = Octra_node_runtime
module X = Octra_core.Epoch_exec

let get = function Ok value -> value | Error reason -> failwith reason

let price_rows graph state =
  match Octra_core.Fee_opening.read graph |> get with
  | None -> []
  | Some book ->
    let row (t : Octra_core.Fee_policy.tariff) =
      let lane = Octra_core.Resource_lanes.to_string t.priced.lane in
      let key = "work_price:" ^ lane in
      let amount = if state = "price_floor" && lane = "pvac" then "8" else "7" in
      let height = if state = "price_height" && lane = "pvac" then "2" else "1" in
      let slot = if state = "price_slot" && lane = "pvac" then "1" else "0" in
      let id = if state = "price_series" && lane = "pvac" then (List.hd book.tariffs).priced.id else t.priced.id in
      if state = "omit_" ^ lane then None else Some (key, String.concat " " [id; height; slot; amount; "0"]) in
    List.filter_map row book.tariffs

let reserve_prices dir packet =
  let raw = R.read packet in
  let graph = N.Opening_release.store_rules ~sha256:Digestif.SHA256.(to_hex (digest_string raw)) raw |> get in
  let json = Yojson.Safe.from_string raw in
  let field key = Yojson.Safe.Util.(member key json |> to_string) in
  let chain = Octra_core.Rule_graph.chain_id graph in
  let set = (Octra_core.Reward_profile.decode ~chain_id:chain (field "profile") |> get).context.validators in
  let head = Option.get (R.HM.load dir) in
  if head.epoch_id <> 1 || head.commit_id <> "phase-forward" || Option.is_none (get (Octra_core.Fee_opening.read graph))
  then failwith "expected local priced store";
  let trust = N.Sync_cert.{chain; rules = Some graph; config = field "config"; validators = set; exporters = set} in
  match N.Startup_store_shell.reserve_restart ~trust ~env:Sys.getenv_opt ~lock_wait:0. dir with
  | grant -> N.Startup_store_shell.release_restart grant; print_endline "event = price_store restart = checked"
  | exception Octra_core.Startup_recovery.Refused reason -> prerr_endline reason; exit 2

let next ~offline dir packet state =
  let head = Option.get (R.HM.load dir) in
  if head.epoch_id <> 0 || head.commit_id <> "wal-phase" || Sys.file_exists (Filename.concat dir "wallet.json")
  then failwith "expected test opening";
  let graph = if offline then
    let raw = R.read packet in N.Opening_release.store_rules ~sha256:Digestif.SHA256.(to_hex (digest_string raw)) raw |> get
    else Option.get (get (Lazy.force N.Opening_release.assigned)).rules in
  let rules = Some graph and chain_id = Octra_core.Rule_graph.chain_id graph in
  let read = N.Consensus_profile.execution_reader rules Sys.getenv_opt |> get in
  let profile = Option.get (read ~chain_id ~epoch:1) in
  let marker = X.execution_marker_to_string {epoch = 1; profile} |> get in
  if offline && state = "valid" then Printf.printf "event = prepared_profile hash = %s\n%!" (N.Text.raw_to_hex profile);
  let module Core = Octra_core in
  let raw = Yojson.Safe.Util.(Yojson.Safe.from_file packet |> member "profile" |> to_string) in
  let terms = Core.Reward_profile.decode_at rules ~chain_id ~epoch:1 raw |> get in
  let keys = List.init 4 (fun i -> Mirage_crypto_ec.Ed25519.priv_of_octets (String.make 32 (Char.chr (65 + i)))
    |> Result.get_ok) in
  R.advance dir head ~populate:(fun store ->
    let money, note = Restart_money.prepare store terms ~keys ~height:0 ~stamp:0. in
    note 1 0.;
    let key = Core.Reward_payout.money_key in
    let supply, remaining = Z.to_string (Option.get (Octra_core.Reward_cycle.total money)), Z.to_string money.remaining in
    let rows = [
      X.execution_meta_key, marker; Core.Reward_profile.key, raw; "emission_remaining", remaining;
      key, Core.Reward_cycle.encode money; Core.Reward_ready.meta_key, Core.Reward_ready.unopened;
      Core.Reward_payout.absent_key, "0"; Core.Reward_payout.burn_key, "0"; Core.Reward_epoch.epoch_key, "1";
      "total_supply", supply; Core.Reward_epoch.pool_key, "0"] in
    let rows = match state with
      | "valid" -> rows
      | "price_floor" | "price_slot" | "price_height" | "price_series"
      | "omit_circle_compute" | "omit_pvac" | "omit_fhe" -> rows
      | "fee_pool" -> (Core.Reward_epoch.pool_key, "1") :: List.remove_assoc Core.Reward_epoch.pool_key rows
      | "saved_funds" -> (Core.Reward_payout.backing_key, "1") :: rows
      | "deposits" -> (Core.Reward_payout.surplus_key, "1") :: rows
      | "no_pool" -> List.remove_assoc Core.Reward_epoch.pool_key rows
      | "no_marker" -> List.remove_assoc X.execution_meta_key rows
      | "profile" | "mark_epoch" ->
        let epoch, profile = if state = "profile" then 1, String.map (fun c -> Char.chr (Char.code c lxor 1)) profile
          else 0, profile in
        (X.execution_meta_key, get (X.execution_marker_to_string {epoch; profile})) :: List.remove_assoc X.execution_meta_key rows
      | "next_epoch" -> ("current_epoch", "1") :: rows
      | "height" -> (Core.Reward_epoch.epoch_key, "0") :: List.remove_assoc Core.Reward_epoch.epoch_key rows
      | "no_money" -> List.remove_assoc Core.Reward_profile.key (List.remove_assoc key rows)
      | "missing" -> List.remove_assoc key rows
      | "reserve" -> ("emission_remaining", Z.to_string (Z.pred money.remaining)) :: List.remove_assoc "emission_remaining" rows
      | "supply" -> ("total_supply", "0" ^ supply) :: List.remove_assoc "total_supply" rows
      | "sum" ->
        let total = Z.to_string (Z.succ (Option.get (Octra_core.Reward_cycle.total money))) in
        let fields = Yojson.Safe.Util.to_assoc (Yojson.Safe.from_string (Core.Reward_cycle.encode money)) in
        let bytes = Yojson.Safe.to_string (`Assoc (("supply", `String total) :: List.remove_assoc "supply" fields)) in
        (key, bytes) :: ("total_supply", total) :: List.remove_assoc key (List.remove_assoc "total_supply" rows)
      | "terms" ->
        let clock = terms.context.clock in
        let policy = Core.Reward_cycle.timed_policy ~clock ~scale:(Z.of_int 11) ~year_seconds:(Z.of_int 240)
          ~stake_rate:(Z.one, Z.one) ~capacity_rate:(Z.one, Z.one) |> get in
        let changed = Core.Reward_cycle.create policy ~supply:(Option.get (Octra_core.Reward_cycle.total money)) ~remaining:money.remaining ~credit:Z.zero |> get in
        (key, Core.Reward_cycle.encode changed) :: (Core.Reward_profile.key, Core.Reward_profile.encode {terms with policy})
          :: List.remove_assoc key (List.remove_assoc Core.Reward_profile.key rows)
      | _ -> failwith "unknown restart case" in
    List.iter (fun (name, value) -> Lwt_main.run (R.SI.set_meta store name value)) (price_rows graph state @ rows));
  if R.recover dir <> Unix.WEXITED 0 then failwith "test HEAD not published";
  if offline then begin
    if (Option.get (R.HM.load dir)).epoch_id <> 1 then failwith "expected next HEAD";
    R.with_stores dir (fun _ store -> Lwt_main.run (R.SI.tag_epoch store 1));
    R.Marker.clear_recovery dir
  end else
  let file = Filename.concat dir "wallet.json" in
  Mirage_crypto_rng_unix.use_default ();
  ignore (Octra_core.Crypto.Wallet.ensure file);
  Unix.chmod file 0o600

let () = ignore (Unix.umask 0o077); match Array.to_list Sys.argv with
  | [_; "parent"; dir] when not (Sys.file_exists dir) -> Unix.mkdir dir 0o700; ignore (R.prepare dir)
  | [_; "tagged"; dir] when not (Sys.file_exists dir) ->
    Unix.mkdir dir 0o700; ignore (R.prepare dir);
    R.with_stores dir (fun _ store -> Lwt_main.run (R.SI.tag_epoch store 0))
  | [_; "next"; dir; packet] -> next ~offline:false dir packet "valid"
  | [_; "next"; dir; packet; state] -> next ~offline:false dir packet state
  | [_; "offline"; dir; packet; state] -> next ~offline:true dir packet state
  | [_; "reserve-prices"; dir; packet] -> reserve_prices dir packet
  | _ -> failwith "expected restart store and step"