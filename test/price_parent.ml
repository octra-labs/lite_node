(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module F = K.Fee_policy
module S = K.Fee_state
module H = K.Head_record
module B = Fee_store_case
module I = Fee_input
module Read = Octra_node_runtime.Fee_read_rpc

let claim = `List [`String "claim"]
let cell size = `List [`String "circle_balance_cell_put"; `Assoc ["asset_wire_bytes", `Int size]]

let reader graph store head =
  Read.create ~rules:graph ~chain_id:Opening_pair.chain store ~head
    ~prior:(fun _ -> Lwt.return_ok (`Int (K.Tx_staging.staging_size ()))) |> B.ok

let quoted read (parent : H.t) params minimum premium =
  let reply = B.run (read params) |> Result.get_ok in
  let field name = Yojson.Safe.Util.member name reply in
  let amount n = `String (string_of_int n) in
  B.need "RPC quoted another fee" (field "minimum" = amount (minimum + premium)
    && field "recommended" = field "minimum" && field "fast" = field "minimum"
    && field "base_fee" = amount minimum && field "surcharge" = amount premium
    && field "parent_epoch" = `Int parent.epoch_id && field "parent_root" = `String parent.state_root);
  reply

let pool_prices graph store first hot =
  let current parent usage =
    let prior params = Lwt.return (Octra_node_runtime.Rest_view.recommended_fee_response ~params
      ~is_heavy:(fun _ -> false) ~stealth_floor:Z.zero ~jitter:(fun () -> 0)
      ~staging_ou:(Z.of_int usage) ~capacity:(Z.of_int 100) ~usage_pct:usage ~staging_size:usage
      |> Result.map_error K.Rpc.invalid_params) in
    let read = Read.create ~rules:graph ~chain_id:Opening_pair.chain store ~head:(fun () -> Some parent) ~prior |> B.ok in
    B.run (read claim) |> Result.get_ok in
  let before = {first with H.epoch_id = first.H.epoch_id - 1} in
  let minimum json = Yojson.Safe.Util.member "minimum" json in
  B.need "local prices did not distinguish pool loads"
    (minimum (current before 0) = `String "3000" && minimum (current before 100) = `String "15000");
  let empty = current hot 0 in
  B.need "local pressure changed the assigned fee" (minimum empty = `String "18" && current hot 100 = empty)

let post read params =
  let module N = Octra_node_runtime in
  let unused _ () = failwith "unexpected fee route" in
  let routes = N.Rest_read_rpc.dispatch {ledger_chaindata_params_read = (fun _ -> unused);
    chain_chaindata_params_read = (fun _ -> unused); no_params = (fun _ -> unused);
    epoch_current = unused; epoch_list = unused; recommended_fee = (fun args () -> read args)} in
  let query = `Assoc ["id", `Int 53; "jsonrpc", `String "2.0"; "method", `String "octra_recommendedFee"; "params", params] in
  let req = Cohttp.Request.make ~meth:`POST (Uri.of_string "/rpc") in
  let process meta body = N.Rpc_dispatch.process_body meta body () routes in
  let resp, body = B.run (N.Rpc_http.handle_rpc_post ~process req (Cohttp_lwt.Body.of_string (Yojson.Safe.to_string query))) in
  let value = Yojson.Safe.from_string (B.run (Cohttp_lwt.Body.to_string body)) in
  B.need "fee response envelope differs" (Cohttp.Response.status resp = `OK && Yojson.Safe.Util.member "id" value = `Int 53);
  value

let changed_head graph store (parent : H.t) next =
  let current = ref (Some parent) in
  let head () = let seen = !current in current := next; seen in
  let reply = post (reader graph store head) claim in
  let open Yojson.Safe.Util in
  B.need "fee RPC returned a price after HEAD changed"
    (member "result" reply = `Null && (member "error" reply |> member "code") = `Int K.Rpc.service_unavailable.code)

let signed_quote store book parent premium =
  let module T = K.Transaction in
  let module Sig = K.Tx_signature in
  let module E = Mirage_crypto_ec.Ed25519 in
  let key = E.priv_of_octets (String.make 32 'q') |> Result.get_ok in
  let pub = Base64.encode_exn (E.pub_to_octets (E.pub_of_priv key)) in
  let scope = Sig.Scoped (Opening_pair.chain, "rehearsal.price") in
  let block = B.run (S.block store book ~parent) |> B.ok in
  let quote op cap =
    let tx = {(I.offer op 0) with T.from = K.Crypto.Address.address_from_pubkey pub; public_key = Some pub;
      ou = T.{max_fee = Z.of_int cap; vm_budget = Z.zero}} in
    let signature = Base64.encode_exn (E.sign ~key (Sig.order_bytes scope tx |> B.ok)) in
    let order = Sig.read_order scope (T.wire T.limit_fields {tx with signature}) |> B.ok in
    S.order_quote block order in
  let required = 17 + premium in
  List.iter (fun cap ->
    let fee = quote T.ClaimOp cap |> B.ok in
    B.need "signed maximum changed the market charge" (fee.required = Z.of_int required && fee.minimum_fee = Z.of_int 17
      && fee.surcharge = Z.of_int premium)) [required; 8200];
  B.need "market quote ignored the signed maximum" (quote T.ClaimOp (required - 1) = Error "fee order exceeds maximum");
  B.need "unpriced Program received a capped quote" (quote T.ProgramExec 8200 = Error "fee order tariff is not assigned");
  Printf.printf "event = fee_order_quote parent = %d max_raw = 8200 required_raw = %d short_cap = refused\n%!"
    parent.epoch_id required

let cold dir ~for_head first hot =
  let graph = for_head first in
  B.open_store ~readonly:true dir (fun store ->
    let read = reader graph store (fun () -> Some hot) in
    signed_quote store (K.Fee_opening.read graph |> B.ok |> Option.get) hot 1;
    let result = quoted read hot claim 17 1 in
    B.need "RPC method lost confirmed price" (Yojson.Safe.Util.member "result" (post read claim) = result);
    let missing = post read (`List [`String "circle_balance_cell_put"]) in
    B.need "RPC method lost size refusal" (Yojson.Safe.Util.(member "error" missing |> member "code") = `Int (-32602));
    ignore (quoted read hot (cell 5464) 10000 0);
    print_endline "event = parent_price reader = reopened status = passed")

let write ?(before_commit = fun () -> ()) graph store book (parent : H.t) ts count =
  let height = parent.epoch_id + 1 in
  let txs = List.init count (fun i -> I.offer ~nonce:(i + 1) EncryptOp 3000) |> K.Transaction.consensus_order in
  let wire = List.map (fun tx -> I.receipt tx) txs |> K.Preverify_worker.json_of_receipts in
  let demand = S.demand ~rules:graph ~height:(Int64.of_int height) ~parent_root:parent.state_root ~confirmed:txs wire |> B.ok in
  B.batch store (fun () ->
    List.iter (fun (tariff : F.tariff) ->
      ignore (B.run (S.stage store tariff.priced ~parent ~epoch_ts:ts demand) |> B.ok)) book.K.Fee_opening.tariffs;
    before_commit (); B.finish store height ts)

let check ~package ~for_head (sample : H.t) =
  Test_workspace.with_dir "parent-price" (fun dir ->
    let first, hot = B.open_store dir (fun store ->
      let wallet = Cipher_payment.wallet 'a' 'b' in
      let deposit = Cipher_payment.deposit ~fee:1300 ~timestamp:1. wallet (Cipher_payment.seed 'e') (Cipher_payment.seed 'i') in
      let first = B.batch store (fun () -> Price_queue.funds store wallet; B.finish store sample.epoch_id sample.ts) in
      let graph = for_head first in
      let deposit = K.Tx_signature.sign (K.Tx_signature.of_graph graph) deposit wallet.signing in
      let book = K.Fee_opening.read graph |> B.ok |> Option.get in
      let at p = reader graph store (fun () -> Some p) in
      let unavailable read = B.need "RPC quoted without its parent" (B.run (read claim) = Error K.Rpc.service_unavailable) in
      unavailable (reader graph store (fun () -> None));
      let other = for_head {first with state_root = String.make 64 'c'} in
      unavailable (reader other store (fun () -> Some first));
      let earlier = {first with epoch_id = first.epoch_id - 1} in
      B.need "RPC changed historical price" (B.run (at earlier claim) = Ok (`Int (K.Tx_staging.staging_size ())));
      let read = at first in
      ignore (quoted read first claim 17 0);
      ignore (quoted read first (cell 5460) 5000 0);
      ignore (quoted read first (cell 5464) 10000 0);
      List.iter (fun params -> B.need "RPC quoted an unknown cell size"
        (match B.run (read params) with Error e -> e.code = -32602 | Ok _ -> false))
        [`List [`String "circle_balance_cell_put"]; cell (-1); cell max_int];
      let signed_fee parent premium =
        signed_quote store book parent premium;
        ignore (quoted (at parent) parent (`List [`String "encrypt"]) 1300 premium);
        let parent = {parent with irmin_commit = B.run (K.Store_irmin.get_commit_hash store)} in
        Price_queue.check graph book store parent deposit wallet.signing premium in
      signed_fee first 0;
      let active = S.execution store ~rules:(Some graph) ~chain_id:Opening_pair.chain ~epoch:(Int64.of_int (first.epoch_id + 1)) in
      let block = B.run (active ~head:(fun () -> Some first) ~root:first.state_root [K.Transaction.Exact deposit]) |> B.ok |> Option.get in
      B.need "execution accepted an unrelated parent" (B.run (active ~head:(fun () -> Some first)
        ~root:(String.make 32 'x') []) = Error "verification fee parent differs");
      B.batch store (fun () ->
        let close paid = B.run (S.close store block ~rules:graph ~epoch_ts:first.ts ~paid []) in
        B.need "price collection accepted another debit" (close [deposit, Z.succ deposit.ou] = Error "verification fee debit differs");
        B.run (K.Store_irmin.set_meta store "work_price:fhe" "occupied");
        B.need "partial price close accepted" (close [] = Error "fee write parent differs");
        B.need "failed close wrote another lane" (B.run (K.Store_irmin.get_meta store "work_price:circle_compute") = None
          && B.run (K.Store_irmin.get_meta store "work_price:pvac") = None));
      let busy = write graph store book first first.ts 4 in
      let hot = write graph store book busy (first.ts +. 60.) 0 in
      signed_fee hot 1;
      let quiet = write graph store book hot (hot.ts +. 60.) 0 in
      signed_fee quiet 0;
      changed_head graph store busy (Some hot);
      changed_head graph store hot (Some quiet);
      changed_head graph store hot (Some {hot with generation = hot.generation + 1});
      changed_head graph store hot None;
      Price_selection.check graph book store first hot quiet deposit wallet.signing;
      let check_fee parent delta =
        let read = at parent in
        let reply = quoted read parent claim 17 delta in
        let op = I.offer ClaimOp (17 + delta) in
        let tariff = K.Fee_opening.select book parent op.op_type |> B.ok |> Option.get in
        let fee = B.run (S.check store tariff ~parent op) |> B.ok in
        B.need "RPC price and signed offer differ" (fee.required = op.ou &&
          B.run (S.check store tariff ~parent (I.offer ClaimOp (16 + delta))) = Error "verification fee is insufficient");
        reply in
      ignore (check_fee quiet 0);
      pool_prices graph store first hot;
      let empty = check_fee hot 1 in
      let staged = I.offer Standard 5000 in
      let size = K.Tx_staging.staging_size () in
      ignore (K.Tx_staging.add_smart ~lookup:(fun _ -> Some (Z.of_int 1000000, 0)) staged |> B.ok);
      Fun.protect ~finally:(fun () -> ignore (K.Tx_staging.remove_by_hash (K.Transaction.hash staged))) (fun () ->
        B.need "test pool did not change" (K.Tx_staging.staging_size () = size + 1);
        B.need "pool changed the RPC price" (check_fee hot 1 = empty));
      unavailable (at {hot with state_root = quiet.state_root});
      let missing = write graph store book quiet (quiet.ts +. 1.) 0 ~before_commit:(fun () ->
        B.run (K.Store_irmin.remove_path store ["meta"; "work_price:pvac"])) in
      unavailable (at missing);
      B.need "proposal used an absent price row" (B.run (S.block store book ~parent:missing) = Error "fee window missing");
      first, hot) in
    let exe = Unix.realpath Sys.executable_name in
    let args = [|exe; "--read-parent-price"; package; dir; H.to_json first; H.to_json hot|] in
    B.need "RPC price changed after reopening" (B.run (Lwt_process.exec (exe, args)) = Unix.WEXITED 0);
    print_endline "event = opening_prices lanes = 3 status = passed")