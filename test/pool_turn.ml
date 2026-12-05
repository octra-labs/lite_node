(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module N = Octra_node_runtime
module R = N.Node_rest_facade
module T = K.Transaction
module Q = K.Tx_staging
module A = Opening_payment

let run = Lwt_main.run
let need = A.require

let name (tx : T.t) = tx.from, tx.nonce

let order () = Q.get_epoch_txs ~capacity:Q.max_ou_per_epoch |> List.map name

let shown rows = String.concat "," (List.map (fun (from, nonce) -> String.sub from (String.length from - 2) 2 ^ ":" ^ string_of_int nonce) rows)

let filler = Printf.sprintf "oct%044d" 5

let padding = T.{from = filler; to_ = filler; amount = Z.zero; nonce = 1; ou = Z.one; timestamp = 0.; signature = "fill";
  public_key = None; message = None; op_type = StealthOp; encrypted_data = None}

let fill () = Result.map ignore (Q.add_smart ~lookup:(fun _ -> Some (Z.pow (Z.of_int 10) 15, 0)) padding)

let staged state ledger book txs =
  List.map (fun tx -> run (R.stage_tx ~fees:book ~bft_mode:true state ledger tx)) txs

let node state ledger book (early : T.t) (late : T.t) =
  let floor = "OCTRA_STEALTH_MIN_OU" in
  let prior = Sys.getenv_opt floor in
  Fun.protect ~finally:(fun () -> Q.clear (); Unix.putenv floor (Option.value prior ~default:"")) (fun () ->
    Q.clear ();
    Unix.putenv floor "9600000000";
    need "pool fill refused" (fill () = Ok ());
    Unix.putenv floor (Option.value prior ~default:"");
    need "restored environment differs" (prior <> None || T.stealth_min_ou_of Sys.getenv_opt = T.stealth_min_ou_default);
    need ("pool fill differs: " ^ string_of_int (Q.staging_usage_pct ()))
      (Q.staging_usage_pct () >= 95 && Z.gt (Q.min_relay_fee early) early.ou);
    let check = N.Tx_view.staging_submit_check ~min_ou:(N.Rest_read_rpc.stealth_floor ()) ~min_relay_fee:(Q.min_relay_fee early) early in
    need ("unpriced submit check differs: " ^ Result.fold ~ok:(fun () -> "ok") ~error:Fun.id check)
      (check = Error "fee too low (min: 5000)");
    let results = staged state ledger book [early; late] in
    need ("priced stage refused: " ^ String.concat "," (List.map (function Ok _ -> "ok" | Error why -> why) results))
      (List.for_all Result.is_ok results);
    let rows = order () |> List.filter (fun (from, _) -> from <> filler) in
    need ("node arrival order differs: " ^ shown rows) (rows = List.map name [early; late]);
    need "node arrival turns differ" (match Q.turn_of (T.hash early), Q.turn_of (T.hash late) with
      | Some first, Some second -> 0 < first && first < second
      | _ -> false))

let blocked state ledger book (tx : T.t) =
  let floor = "OCTRA_STEALTH_MIN_OU" in
  let prior = Sys.getenv_opt floor in
  Fun.protect ~finally:(fun () -> Q.clear (); Unix.putenv floor (Option.value prior ~default:"")) (fun () ->
    Q.clear ();
    Unix.putenv floor (Z.to_string (Z.succ (Z.sub Q.max_ou (T.ou_cost tx))));
    need "pool fill refused" (fill () = Ok ());
    Unix.putenv floor (Option.value prior ~default:"");
    let results = staged state ledger book [tx] in
    need ("full pool refused an entry over one under the price: " ^ String.concat "," (List.map (function Ok _ -> "ok" | Error why -> why) results))
      (List.for_all Result.is_ok results);
    need "full pool kept an entry under the price" (Q.find_by_hash (T.hash padding) = None
      && Q.find_by_hash (T.hash tx) = Some tx && Q.lookup_dropped (T.hash padding) <> None))

let seats registry address =
  let module V = Octra_core.Validator_registry in
  let exited = Result.bind registry (V.request_exit ~epoch:3L ~address) in
  let seated ?(voters = Ok []) ?(registry = registry) other = V.seated ~voters ~registry other in
  need "set membership differs" (seated address = Ok true && seated ~registry:exited address = Ok true
    && seated ~voters:(Ok ["voter"]) "voter" = Ok true && seated "other" = Ok false
    && seated ~voters:(Error "voters unread") "other" = Error "voters unread"
    && seated ~voters:(Error "voters unread") address = Ok true
    && seated ~voters:(Ok ["voter"]) ~registry:(Error "registry unread") "voter" = Ok true
    && seated ~registry:(Error "registry unread") address = Error "registry unread")