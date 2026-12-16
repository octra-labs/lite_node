(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module X = Octra_core.Epoch_exec
module S = Octra_core.Store_irmin
module L = Octra_core.Ledger
module T = Octra_core.Reward_time
module R = Octra_core.Reward_cycle
module P = Octra_core.Reward_payout
module F = Octra_core.Reward_epoch
module Tx = Octra_core.Transaction

let z = Z.of_int
let ok = function Ok value -> value | Error reason -> failwith reason
let need reason value = if not value then failwith reason
let run = Lwt_main.run

let settlement_quote (pay : Tx.t) =
  let module Pool = Octra_core.Tx_staging in
  let module Rpc = Octra_node_runtime.Rest_read_rpc in
  let raw = Option.get pay.message in
  let fuel, _ = Octra_core.Compute_bill.decode_request raw |> ok in
  let base = z (4194304 + 10000 + fuel + 2 * String.length raw) in
  let params rest = `List (`String "compute_settle" :: rest) in
  let quote fields = run (Rpc.recommended_fee ~params:(params fields) ~stealth_floor:Z.zero) in
  let value row key = Yojson.Safe.Util.(row |> member key |> to_string) |> Z.of_string in
  let input = `Assoc ["message", `String raw] in
  let saved = !(Pool.total_ou) in
  Fun.protect ~finally:(fun () -> Pool.total_ou := saved) (fun () ->
    List.iter (fun (usage, factor, advice) ->
      Pool.total_ou := Z.cdiv (Z.mul Pool.max_ou (z usage)) (z 100);
      let row = quote [input] |> Result.get_ok in
      let minimum = Z.mul base (z factor) in
      need "settlement quote ignored signed message" (value row "base_fee" = base);
      need "settlement load price differs" (value row "minimum" = minimum
        && Pool.min_relay_fee pay = minimum && value row "recommended" = Z.mul base (z advice)))
      [0, 1, 1; 49, 1, 1; 50, 1, 2; 79, 1, 2; 80, 2, 5; 94, 2, 5; 95, 5, 5];
    need "operation estimate changed" (value (quote [] |> Result.get_ok) "base_fee" = z 10000000);
    List.iter (fun args -> match quote args with
      | Error error -> need "wrong settlement parameter error" (error.code = -32602)
      | Ok _ -> failwith "invalid settlement message quoted")
      [[`Assoc ["message", `String ""]]; [`Assoc ["message", `Null]]; [`Assoc ["message", `String raw; "message", `String raw]]])

let check ~block ~store ~ledger ~fold ~compute ~(env : X.env) ~leader_key ~provider ~(pay : Tx.t)
    ~(signed : Tx.t -> Tx.t) ~signing ~held ~charged ~bill ~directory =
  settlement_quote pay;
  let origin = if Option.is_some block then 199000 else 180000 in
  let clock = T.schedule ~chain_id:env.chain_id ~origin_ms:(z origin) ~window_ms:(z 60000)
    ~grace_ms:(z 120000) ~skew_ms:(z 2000) ~windows:4 |> ok in
  let clock = if Option.is_some block then T.finalized_clock clock else clock in
  let policy = R.timed_policy ~clock ~scale:Z.one ~year_seconds:(z 240)
    ~stake_rate:(Z.one, Z.one) ~capacity_rate:(Z.one, Z.one) |> ok in
  let module C = Octra_consensus.C_types in
  let module E = Mirage_crypto_ec.Ed25519 in
  let key = E.priv_of_octets leader_key |> Result.get_ok in
  let keys = if Option.is_none block then [key] else key :: List.init 3 (fun i ->
    E.priv_of_octets (String.make 32 (Char.chr (i + 31))) |> Result.get_ok) in
  let members = List.map (fun key ->
    let pubkey = E.pub_of_priv key |> E.pub_to_octets in
    let address = Octra_core.Crypto.Address.address_from_pubkey (Base64.encode_exn pubkey) in
    C.{address; pubkey}, key) keys in
  let weight = z (4 / List.length keys) in
  let validators = C.make_weighted_validator_set (List.map (fun (member, _) -> member, weight) members) |> ok in
  let context = Octra_core.Reward_ready.{clock; validators} in
  let module V = Octra_core.Validator_registry in
  let registry = List.fold_left (fun prior ((m : C.validator_info), key) ->
    Compute_window_case.bond ~chain_id:env.chain_id ~address:m.address ~key ~pubkey:m.pubkey ~stake:weight prior)
    V.empty members in
  run (S.begin_epoch_batch store);
  L.add_account ledger V.escrow_address validators.total_weight |> ok;
  run (L.flush_dirty_lwt ledger);
  let supply = Z.add (L.get_total_supply ledger) (z 37) in
  let reserve = Z.sub Octra_core.Denomination.max_supply supply in
  let money = R.create policy ~supply ~remaining:reserve ~credit:Z.zero |> ok
    |> fun state -> R.start_period state ~id:0L ~stake:validators.total_weight |> ok in
  let time = T.create clock ~period:0L ~first:0 ~opening:(Option.get money.period).opening ~validators |> ok in
  let credits = List.map (fun ((m : C.validator_info), _) -> m.address, Z.zero) members in
  let shares = Octra_core.Reward_share.start ~carry:Z.zero money ~validators ~credits |> ok in
  List.iter (fun (name, value) -> run (S.set_meta store name value)) [
    F.epoch_key, string_of_int (env.epoch_id - 1); F.pool_key, "0"; P.money_key, R.encode money;
    "total_supply", Z.to_string supply; "emission_remaining", Z.to_string reserve;
    Octra_core.Reward_ready.meta_key, T.encode time; V.meta_key, V.to_string registry;
    P.burn_key, "0"; P.absent_key, "0"; P.credit_key env.proposer_addr, "0"; P.shares_key, Octra_core.Reward_share.encode shares];
  let stamp = if Option.is_none block then 0. else begin
    let module Profile = Octra_core.Reward_profile in
    let rules = Compute_table_case.rules ~timed:true ~chain_id:env.chain_id ~root:(Option.get block) true in
    let read = Octra_node_runtime.Consensus_profile.execution_reader (Some rules) Sys.getenv_opt |> ok in
    let profile = read ~chain_id:env.chain_id ~epoch:199 |> Option.get in
    List.iter (fun (k, v) -> run (S.set_meta store k v)) [
      X.execution_meta_key, (X.execution_marker_to_string {epoch = 199; profile} |> ok);
      Profile.key, Profile.encode {context; policy}; "last_epoch", "199"; "current_epoch", "200"];
    199.
  end in
  run (Octra_core.Reward_assignment.seed store ~ledger ~write:(S.set_meta store) ~clock
    ~epoch:(env.epoch_id - 1) ~epoch_ts:stamp validators);
  run (S.commit_epoch_batch store "funded work reward opening");
  let k = Z.succ (Z.div pay.ou (z 50)) in
  let pay = signed {pay with ou = Z.succ (Z.mul (z 50) k)} in
  let repeat = signed {pay with nonce = pay.nonce + 1; ou = Z.add pay.ou (z 50)} in
  List.iter (fun tx -> Octra_core.Tx_signature.check signing tx |> ok) [pay; repeat];
  let units = Z.succ (Z.mul (z 2) k) in
  let burn = Z.add (Z.mul (z 10) units) (z 2) in
  let leader = Z.mul (z 4) units and security = Z.mul (z 36) units in
  let total_fee = Z.add pay.ou repeat.ou in
  let balance ledger who = Option.fold ~none:Z.zero ~some:(fun (a : L.account) -> a.balance)
    (L.find_opt ledger who) in
  let parties = [pay.from; provider; env.proposer_addr] |> List.sort_uniq String.compare in
  let opening = List.map (fun who -> who, balance ledger who) parties in
  let escrow = Octra_core.Compute_funding.escrow in
  let locked = balance ledger escrow in
  let check_state store ledger =
    let read name = run (S.get_meta store name) in
    let left = Z.sub supply burn in
    let money = R.decode policy (Option.get (read P.money_key)) |> ok in
    need "work payment supply differs" ((Option.get (Octra_core.Reward_cycle.total money)) = left && read "total_supply" = Some (Z.to_string left)
      && Z.sub left (L.get_total_supply ledger) = z 37);
    need "work payment capacity differs" (money.remaining = Z.add reserve burn
      && read "emission_remaining" = Some (Z.to_string money.remaining));
    need "work payment pool differs" (read F.pool_key = Some (Z.to_string security)
      && balance ledger P.escrow = security);
    need "work payment reserve differs" (balance ledger escrow = Z.sub locked held);
    let id, receipt = bill in
    let deposit = run (Octra_core.Compute_funding.read store ~id) |> ok |> Option.get in
    need "work deposit receipt differs" (deposit.paid = Some (Int64.of_int env.epoch_id, receipt)
      && deposit.returned_epoch = None);
    let flows = [pay.from, Z.sub (Z.sub held charged) total_fee; provider, charged; env.proposer_addr, leader] in
    List.iter (fun (who, before) ->
      let after = List.fold_left (fun value (target, delta) ->
        if who = target then Z.add value delta else value) before flows in
      need "work recipient balance differs" (balance ledger who = after)) opening;
    need "work payer nonce differs" ((L.find ledger pay.from).nonce = repeat.nonce) in
  let execute store ledger =
    let open Lwt.Syntax in
    let backend = X.make_live_backend ~voting_set:(env.epoch_id, validators) ~fold ~compute
      ~reward_ready:context ~reward_policy:policy store ledger in
    let* () = S.begin_epoch_batch store in
    L.begin_journal ledger |> ok;
    let paid = ref [] and total = ref Z.zero in
    let charge = Octra_node_runtime.Consensus_epoch_apply_sender.charge ~total ~paid in
    let* () = Octra_node_runtime.Consensus_epoch_apply_shared.run {
      process = X.apply_compute_effect ~backend ~env;
      confirm = (fun tx ~fee -> need "work fee confirmation differs" (tx = pay && fee = pay.ou); charge fee);
      reject = (fun _ ~error_type:_ ~reason -> failwith reason);
      reject_after_fee = (fun tx ~fee ~error_type:_ ~reason ->
        need "work fee refusal differs"
          (tx = repeat && fee = repeat.ou && reason = "compute payment has no unpaid work"); charge fee);
    } [pay; repeat] in
    need "work fee receipt total differs" (!total = total_fee);
    let* result = X.settle_timed_epoch ~backend ~env ~paid:(List.rev !paid) in
    need "work fee allocation differs" (result.issued = Z.zero && result.burned = burn
      && result.amounts = [env.proposer_addr, leader] && result.fees.security = security);
    let* () = L.flush_dirty_lwt ledger in
    let* () = S.commit_epoch_batch store "work payment fees" in
    L.commit_journal ledger |> ok;
    let+ root = S.state_hash store in Ok root in
  match block with
  | Some anchor ->
    let unpaid = signed {repeat with nonce = repeat.nonce + 1; ou = Z.succ supply} in
    Compute_paid_block.check ~anchor ~store ~ledger ~env ~members ~validators ~pay ~repeat ~unpaid
      ~fees:total_fee ~check_state ~directory
  | None ->
  let before = run (S.state_hash store) in
  Compute_window_case.closed ~store ~ledger ~env ~pay;
  let compact = Filename.concat directory "payment-fees" in
  let expected_commit = run (S.get_commit_hash store) |> Option.get in
  run (S.create_compact_store store ~expected_commit ~target:compact) |> ok |> ignore;
  let preview = run (Octra_core.State_preview.with_state ~base_store:store ~base_ledger:ledger
    ~epoch_id:env.epoch_id ~proposal_id:"work-fees" execute) |> ok in
  need "work fee preview changed base" (run (S.state_hash store) = before
    && List.for_all (fun (who, value) -> balance ledger who = value) opening);
  need "work fee preview root differs" (run (execute store ledger) |> ok = preview);
  check_state store ledger;
  let opened action =
    let store = run (S.open_store compact) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () -> action store (L.create_from_store store)) in
  opened (fun store ledger ->
    need "work fee replay starts elsewhere" (run (S.state_hash store) = before);
    need "work fee replay result differs" (run (execute store ledger) |> ok = preview));
  opened (fun store ledger ->
    need "work fee reopen root differs" (run (S.state_hash store) = preview);
    check_state store ledger);
  List.iter (Compute_window_case.roll ~store ~ledger ~env ~context ~policy ~key ~security ~payment:pay ~directory)
    [false; true]