(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module V = Octra_vm
module R = Octra_core.Rule_graph
module T = Octra_core.Transaction
module S = Octra_core.Store_irmin
module Circle = Octra_core.Circles
module Shell = Octra_node_runtime.Consensus_epoch_vm_shell
module Gcm = Mirage_crypto.AES.GCM

let source = {|
program Mailbox {
  state { body: string }
  public fn put(packet: string): bool {
    self.body = packet
    return true
  }
  payable fn pay(packet: string): bool {
    self.body = packet
    return true
  }
  view fn get(): string { return self.body }
}
|}

let run = Lwt_main.run
let need reason yes = if not yes then failwith reason
let caller = "oct111111111111111111111111111111111111BURN"

let commit store journal =
  run (S.begin_epoch_batch store);
  V.Program_store.stage store journal;
  run (S.commit_epoch_batch store "message")

let with_store path f =
  let store = run (S.open_store path) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () -> f store)

let fee_calls path address ctx =
  let opened f = with_store path f in
  let module K = Octra_core in
  let module E = Mirage_crypto_ec.Ed25519 in
  let secret = E.priv_of_octets (String.make 32 'm') |> Result.get_ok in
  let public = E.pub_to_octets (E.pub_of_priv secret) |> Base64.encode_exn in
  let payer = K.Crypto.Address.address_from_pubkey public in
  let scope = K.Tx_signature.Scoped ("octra-mainnet", "rehearsal.program") in
  let initial = Z.of_int 12_000_000 and budget = 2_000_000 in
  let z = Z.of_int in
  let module B = Fee_store_case in
  let module M = K.Fee_state in
  let src = Yojson.Safe.from_file Sys.argv.(1) in
  let field name = Yojson.Safe.Util.(member name src |> to_string) in
  let h = K.Head_record.of_json (field "head") in
  let finish store height stamp =
    let head = B.finish store height stamp in
    {head with irmin_commit = run (S.get_commit_hash store)} in
  let first = opened (fun store ->
    let ledger = K.Ledger.create store in
    run (S.begin_epoch_batch store);
    K.Ledger.add_account_with_pubkey ledger payer initial public |> Result.get_ok;
    run (S.save_program_abi store payer "[]");
    run (S.save_program_abi store address "[]");
    run (K.Ledger.flush_dirty_lwt ledger);
    finish store h.epoch_id h.ts) in
  let circle, pvac, fhe, raw = Price_opening.terms "2" in
  let number v = `String (string_of_int v) in
  let prices = raw [circle; pvac "17"; fhe; `List [`String "program_work";
    `List (List.map number [10000; 40000; 8; 2; 9]); number budget; number 17; number 41]] in
  let wire ?directory ?(deploys = true) ~result head = Opening_pair.table ~extra:((if result then ["program_result"] else []) @
    ["program_source"; "tx_envelope"; "vm_bytes"; "proof_exec"; "scalar_work"; "private_payload"; "tx_network"; "circle"; "wasm_compute"])
    head ^ Octra_net.Oce1.encode (fun buf ->
      let module W = Octra_net.Oce1 in
      if result && deploys then begin W.put_string buf "deploy_capacity"; W.put_u64 buf (Int64.of_int R.vm_floor) end;
      W.put_string buf "program_calls";
      Option.iter (fun rows -> W.put_string buf "stored_programs"; W.put_string buf (R.program_directory rows)) directory;
      W.put_string buf "private_work"; W.put_u64 buf 8123L;
      List.iter (W.put_string buf) ["verification_prices"; prices; "tx_domain"; "rehearsal.program"]) in
  let assigned = Price_opening.assigned ~ready:(field "ready") ~profile:(field "profile") in
  let without = wire ~result:false and ready = field "ready" and profile = field "profile" in
  let pin = Opening_pair.payment_record first ~wire:without ~ready ~profile ~payments:true in
  need "opening priced refusals without active Program results" (K.Opening_rules.read ~chain_id:Opening_pair.chain
    ~head:(K.Head_record.to_json first) ~profile ~table:(without first) ~ready_config_hash:ready ~encrypt:true
    ~decrypt:true ~renew:false ~continuation_hash:pin = Error "Program prices require paid results");
  let limit = Octra_bootstrap.State_sync_manifest.manifest_limit in
  let proof, rows = opened (fun store -> run (K.Program_origin.produce store ~limit ~epoch:first.epoch_id
    ~commit:(Option.get first.irmin_commit) ~root:(K.Head_record.ledger_state_root first)) |> B.ok) in
  need "stored payment target absent" (rows = [address]);
  let root = K.Head_record.ledger_state_root first in
  let origin = K.Program_origin.images ~limit ~epoch:first.epoch_id ~root proof |> B.ok in
  let mode, image = opened (fun store ->
    (Option.get (run (S.get_program_meta store address))).check, Option.get (run (S.load_bytecode store address))) in
  need "opening image absent" (K.Program_origin.addresses origin = rows && K.Program_origin.matches origin ~address ~mode image);
  need "replacement image matched opening" (not (K.Program_origin.matches origin ~address ~mode (Base64.encode_exn "replacement")));
  need "different address matched opening" (not (K.Program_origin.matches origin ~address:payer ~mode image));
  need "different image mode matched opening" (not (K.Program_origin.matches origin ~address ~mode:(mode ^ "x") image));
  need "different ledger matched opening" (Result.is_error (K.Program_origin.images ~limit ~epoch:first.epoch_id ~root:"" proof));
  let issued = wire ~directory:rows ~result:true in
  let rules = K.Opening_rules.read_with_directory ~directory:(Some (limit, proof)) ~chain_id:Opening_pair.chain
    ~head:(K.Head_record.to_json first) ~profile ~table:(issued first) ~ready_config_hash:ready ~encrypt:true
    ~decrypt:true ~renew:false ~continuation_hash:(Opening_pair.payment_record first ~wire:issued ~ready ~profile ~payments:true) |> B.ok in
  let book = K.Fee_opening.read rules |> B.ok |> Option.get in
  let prior_rules = assigned (Price_opening.wire ~domain:"rehearsal.program" (raw [circle; pvac "17"; fhe])) first in
  let prior_book = K.Fee_opening.read prior_rules |> B.ok |> Option.get in
  let exact = Fee_input.offer ProgramExec 2000 in
  let legacy = {exact with op_type = T.LegacyCall} in
  need "historical call offer changed" (K.Fee_opening.floors prior_book ~epoch:(first.epoch_id+1) [legacy] = Ok ());
  need "call priced before its epoch" (K.Fee_opening.floors book ~epoch:first.epoch_id [legacy] = Ok ());
  need "stored call kept an exact fee" (K.Fee_opening.floors book ~epoch:(first.epoch_id+1) [legacy] = Error "signed Program fee order required");
  need "historical Program offer changed" (prior_book.work = None && K.Fee_opening.floors prior_book ~epoch:(first.epoch_id+1) [exact] = Ok ());
  need "exact fee used under metered table" (K.Fee_opening.floors book ~epoch:(first.epoch_id+1) [exact] = Error "signed Program fee order required");
  opened (fun store -> B.batch store (fun () ->
    let epoch = Int64.succ (Int64.of_int first.epoch_id) in
    let at = Some (rules, epoch) in
    need "exact Program fee passed acceptance" (run (M.pin store (Some book) ~head:(fun () -> Some first) ~at exact)
      = Error "signed Program fee order required");
    let block = run (M.input_block store book first) |> B.ok in
    need "exact Program fee passed block close" (run (M.close store block ~rules ~epoch_ts:first.ts ~paid:[exact, exact.ou] [])
      = Error "signed Program fee order required");
    let changed = {first with irmin_commit = Some (String.make 128 '1')} in
    need "unrelated parent commit accepted" (run (M.input_block store book changed) = Error "fee parent commit differs")));
  let head = ref first and history = ref [] and last_pay = ref None in
  let rpc store graph get params =
    let prior params = Lwt.return (Octra_node_runtime.Rest_view.recommended_fee_response ~params
      ~is_heavy:(fun _ -> false) ~stealth_floor:Z.zero ~jitter:(fun () -> 0)
      ~staging_ou:Z.zero ~capacity:(z 100) ~usage_pct:0 ~staging_size:0 |> Result.map_error K.Rpc.invalid_params) in
    let read = Octra_node_runtime.Fee_read_rpc.create ~rules:graph ~chain_id:Opening_pair.chain store ~head:get ~prior |> B.ok in
    Price_parent.post read params in
  let args ?target op n = `List [`String op; `Assoc (["vm_budget", `String (string_of_int n)]
    @ Option.to_list (Option.map (fun v -> "to_", `String v) target))] in
  let field key value = Yojson.Safe.Util.member key value in
  let quote store parent op at floor price =
    let target = if op = "call" then Some address else None in
    let answer = rpc store rules (fun () -> Some parent) (args ?target op at) |> field "result" in
    let raw n = `String (string_of_int n) in
    let held = max floor (price * at) in
    need "Program reservation missing from fee RPC" (field "fee_format" answer = `String "measured_program"
      && field "operation" answer = `String op && field "reservation_raw" answer = raw held && field "operation_floor_raw" answer = raw floor
      && field "unit_price_raw" answer = raw price && field "vm_budget" answer = raw at
      && field "parent_epoch" answer = `Int parent.K.Head_record.epoch_id && field "parent_root" answer = `String parent.state_root
      && field "minimum" answer = `Null && field "recommended" answer = `Null);
    field "reservation_raw" answer |> Yojson.Safe.Util.to_string |> Z.of_string in
  let code json = match field "error" json with `Assoc _ as error -> field "code" error | _ -> `Null in
  opened (fun store ->
    need "stored aliases quoted different prices" (quote store first "call" 1 17 2 = quote store first "program_exec" 1 17 2);
    ignore (quote store first "program_deploy" 1 41 2);
    let read = rpc store rules (fun () -> Some first) in
    List.iter (fun params -> need "invalid Program budget received a quote" (code (read params) = `Int (-32602)))
      [args "call" 1; args ~target:payer "call" 1;
       `List [`String "program_exec"]; args "program_exec" 0; args "program_deploy" (budget + 1); args "claim" 1;
       `List [`String "program_exec"; `Assoc ["vm_budget", `String "01"]];
       `List [`String "program_exec"; `Assoc ["vm_budget", `String "1"; "vm_budget", `String "2"]]];
    let prior = rpc store prior_rules (fun () -> Some first) in
    need "unassigned Program market quoted work" (code (prior (args "program_exec" 1)) = `Int (-32602));
    need "historical Program estimate missing" (field "minimum" (field "result" (prior (`List [`String "program_exec"]))) <> `Null);
    let seen = ref false in
    let moving () = if !seen then None else (seen := true; Some first) in
    need "Program quote outlived its head" (code (rpc store rules moving (args "program_exec" 1)) = `Int K.Rpc.service_unavailable.code));
  let idle () = opened (fun store -> B.batch store (fun () ->
    let parent = !head in
    let ts = parent.ts +. 180. in
    let block = run (M.input_block store book parent) |> B.ok in
    run (M.close store block ~rules ~epoch_ts:ts ~paid:[] []) |> B.ok;
    head := finish store (parent.epoch_id + 1) ts;
    let row = run (M.read store (Option.get book.work).series !head) |> B.ok in
    need "empty Program window counted work" (row.work = Z.zero);
    history := (!head.state_root, !head.ledger_state_root, row.next_price, row.work) :: !history)) in
  let cold () = opened (fun store ->
    let a = run (S.get_account store payer) |> Option.get in
    a.balance, a.nonce, run (S.get_meta store "program_payment_attempt")) in
  let check_members store (parent : K.Head_record.t) order =
    let module Bundle = Octra_node_runtime.Consensus_bundle_validation in
    let signed mode tx =
      let bytes = B.ok (K.Tx_signature.order_bytes mode tx) in
      T.Budgeted {tx with signature = Base64.encode_exn (E.sign ~key:secret bytes)} in
    let pay = signed scope order in
    let ordinary = K.Tx_signature.sign scope {(Fee_input.offer Standard 1000) with to_ = payer; amount = Z.one}
      (Base64.encode_exn (String.make 32 'T')) in
    need "ordinary member signature differs" (K.Tx_signature.check scope ordinary = Ok ());
    let decode members =
      let hashes = List.map T.request_id members in
      let wires = List.map (fun v -> Yojson.Safe.to_string (T.request_wire v)) members in
      Bundle.members ~hashes wires in
    let price ?(graph = Some rules) ?(height = Int64.of_int (parent.epoch_id + 1))
        ?(root = parent.state_root) ?(head = fun () -> Some parent) members =
      run (M.execution store ~rules:graph ~chain_id:"octra-mainnet" ~epoch:height ~root ~head members) in
    let read ?graph ?height ?root ?head members = match decode members with
      | Error _ as error -> error
      | Ok members -> price ?graph ?height ?root ?head members in
    let baseline = run (S.get_commit_hash store), run (S.get_account store payer) in
    let approved = function Ok (Some block) -> M.parent block = parent | _ -> false in
    let original = [T.Exact ordinary; pay] in
    let decoded = B.ok (decode original) in
    let alternate request =
      let bytes = Yojson.Safe.to_string (T.request_wire request) ^ " " in
      Bundle.members ~hashes:[T.request_id request] [bytes] in
    need "signed bundle differs from cold index encoding" (alternate pay = Error "transaction encoding mismatch");
    need "historical bundle encoding changed" (alternate (T.Exact ordinary) = Ok [T.Exact ordinary]);
    need "signed block order differs" (List.map T.request_id decoded = List.map T.request_id original);
    let priced = price decoded in
    need "priced block did not accept signed members" (approved priced);
    need "priced block depends on input order" (approved (read [pay; T.Exact ordinary]));
    need "inactive market priced signed members" (Result.is_error (read ~graph:None [pay])
      && read ~graph:None [T.Exact ordinary] = Ok None && Result.is_error (read ~graph:(Some prior_rules) [pay]));
    need "wrong parent priced a member" (Result.is_error (read ~root:(String.make 64 '0') [pay])
      && Result.is_error (read ~height:(Int64.of_int parent.epoch_id) [pay]));
    let first = ref true in
    let moving () = if !first then (first := false; Some parent) else None in
    need "price accepted after parent moved" (read ~head:moving [pay] = Error "verification fee parent differs");
    let other = K.Tx_signature.Scoped ("octra-mainnet", "rehearsal.other") in
    need "other fee domain priced" (read [T.Exact ordinary; pay; signed other order] = Error "fee order signature differs");
    need "new address accepted as a stored Program" (read [signed scope {order with op_type = T.LegacyCall; to_ = payer}]
      = Error "call target absent from opening");
    need "old Program member priced" (read [T.Exact exact] = Error "signed Program fee order required");
    need "underfunded ceiling priced" (read [signed scope {order with ou = {order.ou with max_fee = Z.one}}]
      = Error "fee cap exceeded");
    need "too much work priced" (Result.is_error (read [signed scope {order with ou = {order.ou with vm_budget = z (budget + 1)}}]));
    need "priced a valued deployment" (read [signed scope {order with op_type = T.ProgramDeploy}] = Error "Program deployment value must be zero");
    need "price check changed payer or parent" ((run (S.get_commit_hash store), run (S.get_account store payer)) = baseline
      && not (S.batch_open store));
    match priced, decoded with
    | Ok (Some block), [T.Exact _; (T.Budgeted signed_order as member)] ->
      let module Pool = K.Tx_staging in
      let module Submit = Octra_node_runtime.Submit_rpc in
      let head () = Some parent and hash = T.request_id member in
      let saved = ref 0 in
      let intake ?(fees = Some book) ?(read = head) ?(role = fun () -> "bft") ?(time = order.timestamp)
          ?(rpc = false) ?(available = fun () -> true) () =
        Octra_node_runtime.Node_rest_facade.program_intake ~rpc ~available ~now:(fun () -> time)
          ~mode:(fun () -> Octra_node_runtime.Consensus_mode.of_inputs ~cli_observer:false ~env_mode:(Some (role ())))
          ~window:(fun () -> 1) ~opening:(fun () -> None) ~head:read ~rules ~fees
          ~saved:(fun _ -> incr saved) store in
      let program = Option.get (intake ()) in
      let validate _ = failwith "Program order entered the exact-fee path" in
      let rpc program method_ params =
        let module N = Octra_node_runtime in
        let routes = N.Rpc_effect_dispatch.submission ~program ~validate
          |> List.map (fun (name, handle) -> name, (fun params () -> handle params)) in
        let raw = Yojson.Safe.to_string (`Assoc ["jsonrpc", `String "2.0"; "id", `Int 7; "method", `String method_; "params", params]) in
        let req = Cohttp.Request.make ~meth:`POST (Uri.of_string "http://127.0.0.1/rpc") in
        let response, body = run (N.Rpc_http.handle_rpc_post
          ~process:(fun meta raw -> N.Rpc_dispatch.process_body meta raw () routes) req (Cohttp_lwt.Body.of_string raw)) in
        need "submission HTTP status differs" (Cohttp.Response.status response = `OK);
        let answer = Yojson.Safe.from_string (run (Cohttp_lwt.Body.to_string body)) in
        need "submission reply identity differs" (field "id" answer = `Int 7);
        match field "error" answer with `Null -> Ok (field "result" answer)
        | error -> Error (Yojson.Safe.Util.to_int (field "code" error), Yojson.Safe.Util.to_string (field "message" error)) in
      let one ?program member = rpc program "octra_submit" (`List [T.request_wire member]) in
      let batch members = rpc (Some program) "octra_submitBatch" (`List [`List (List.map T.request_wire members)]) |> Result.get_ok in
      let a = Option.get (snd baseline) in
      let confirmed_nonce sender = if sender = payer then Some a.nonce else None in
      let capacity = Z.add order.ou.vm_budget (z 100_000) in
      let account = {K.Ledger.empty_account with balance = a.balance; nonce = a.nonce; public_key = a.public_key} in
      let adapters ?(fees = Some block) = Price_archive.author_queue ~rules ~fees ~capacity ~account ~payer
        ~public:(Option.get order.public_key) in
      let pick tip = (adapters tip).proposal_members () in
      let hold = quote store parent (T.op_type_to_string order.op_type) budget 17 2 in
      let left = Z.sub (Z.sub a.balance order.amount) hold in
      Pool.clear ();
      Fun.protect ~finally:Pool.clear (fun () ->
        need "unwired RPC accepted a Program order" (Result.is_error (one member));
        need "unfunded principal reached staging"
          (Result.is_error (one ~program (signed scope {order with amount = a.balance})));
        need "unassigned fee order reached staging" (Result.is_error (run (Pool.stage_program
          ~store ~rules:prior_rules ~block ~head (T.request_wire member))));
        need "changed price parent reached staging" (Result.is_error (run (Pool.stage_program
          ~store ~rules ~block ~head:(fun () -> None) (T.request_wire member))));
        need "refusal retained queue entries" (Pool.staging_size () = 0);
        let refuse ?code accept request = need "refused fee order reserved funds or reported another error"
          ((match one ?program:accept request with Ok _ -> false | Error (value, _) -> Option.fold ~none:true ~some:((=) value) code)
          && Pool.staging_size () = 0 && !saved = 0) in
        refuse (intake ~fees:None ()) member;
        refuse ~code:117 (intake ~role:(fun () -> "observer") ()) member;
        refuse ~code:116 (intake ~role:(fun () -> "single") ()) member;
        let initial = ref true in
        let role () = if !initial then (initial := false; "bft") else "observer" in
        refuse ~code:117 (intake ~role ()) member;
        refuse ~code:105 (intake ~time:(order.timestamp +. Octra_node_runtime.Node_rest_facade.max_timestamp_drift +. 1.) ()) member;
        refuse ~code:110 (intake ~read:(fun () -> None) ()) member;
        refuse ~code:101 (Some program) (signed other order);
        refuse ~code:103 (Some program) (signed scope {order with nonce = a.nonce + 2});
        refuse ~code:104 (Some program) (signed scope {order with amount = a.balance});
        refuse ~code:113 (Some program) (signed scope {order with ou = {order.ou with max_fee = Z.one}});
        refuse ~code:105 (Some program) (signed scope {order with message = Some "[\"<script>\"]"});
        let checked = ref false and seen = ref (Some parent) in
        let inspect ~held:_ _ = checked := true; seen := None; Lwt.return_ok () in
        let staged item = run (Pool.stage_program ~window:1 ~inspect ~store ~rules ~block ~head:(fun () -> !seen)
          (T.request_wire item)) in
        need "unfunded order started content checks" (Result.is_error (staged (signed scope {order with amount = a.balance}))
          && not !checked);
        need "parent changed during content checks" (staged member = Error "Program check parent differs"
          && !checked && Pool.staging_size () = 0);
        let accepted = match one ~program member with Ok row -> row | Error (_, e) -> failwith ("stock Program intake: " ^ e) in
        need "accepted fee order was not announced locally" (!saved = 1);
        Test_workspace.with_dir "pending-payment" (fun dir ->
          let module N = Octra_node_runtime in
          let db = K.Store_chaindata.open_chaindata ~rules dir in
          Fun.protect ~finally:(fun () -> K.Store_chaindata.close db) (fun () ->
            let params = `List [`String hash] in
            let lookup head = First_wallet.with_head head (fun () -> run (N.History_read_rpc.transaction
              ~find_drop:(fun _ -> None) ~account_nonce:confirmed_nonce db ~params)) in
            let current = lookup parent in
            need "staged payment missing from transaction RPC" (Result.is_ok current);
            let pending = Result.get_ok current in
            let terms row = field "max_fee" row = `String (Z.to_string order.ou.max_fee)
              && field "vm_budget" row = `String (Z.to_string order.ou.vm_budget)
              && not (List.mem_assoc "ou" (Yojson.Safe.Util.to_assoc row))
              && not (List.mem_assoc "fee_charged_raw" (Yojson.Safe.Util.to_assoc row)) in
            need "pending order changed economic terms" (terms pending && field "tx_hash" pending = `String hash
              && field "status" pending = `String "pending" && field "stage_status" pending = `String "ready");
            let moved = Result.get_ok (lookup {parent with state_root = String.make 64 '0'}) in
            need "expired price advertised as ready" (terms moved && field "status" moved = `String "pending"
              && field "stage_status" moved = `String "waiting_price");
            let view = run (N.Rest_read_rpc.staging_view ()) |> Result.get_ok in
            let rows = field "transactions" view |> Yojson.Safe.Util.to_list in
            need "pending order missing from pool view" (field "total" view = `Int 1 && match rows with
              | [row] -> field "hash" row = `String hash && terms row | _ -> false);
            let search = run (N.Rest_read_rpc.search (K.Ledger.create store) db ~params) |> Result.get_ok in
            need "search omitted the pending payment" (field "status" search = `String "pending" && terms (field "data" search));
            let stats = run (N.Rest_read_rpc.staging_stats ()) |> Result.get_ok in
            need "pending funds differ from reservation" (field "sample_size" stats = `Int 1
              && match field "by_sender" stats |> Yojson.Safe.Util.to_list with
              | [row] -> field "address" row = `String payer && field "total_value" row =
                  `String (K.Denomination.format_balance (Z.add order.amount hold)) | _ -> false);
            let work = run (N.Rest_read_rpc.staging_estimate_ou ()) |> Result.get_ok in
            need "pending work counted the fee ceiling" (field "sample_size" work = `Int 1
              && field "p50" work = `String (Z.to_string order.ou.vm_budget))));
        need "stock intake changed fee order" (field "tx_hash" accepted = `String hash
          && field "max_fee" accepted = `String (Z.to_string order.ou.max_fee) && field "ou_cost" accepted = `Null
          && Pool.find_member hash = Some member && Pool.find_by_hash hash = None);
        need "queue debited the ceiling or lost principal" (Pool.check_virtual_balance payer left
          && not (Pool.check_virtual_balance payer (Z.succ left)) && Pool.staging_total_ou () = order.ou.vm_budget);
        need "higher ceiling bought priority" (Result.is_error (one ~program
          (signed scope {order with ou = {order.ou with max_fee = Z.succ order.ou.max_fee}})));
        let later = K.Tx_signature.sign scope {order with ou = z 1000; nonce = order.nonce + 1;
          encrypted_data = None; message = None; amount = Z.one; op_type = Standard}
          (Base64.encode_exn (String.make 32 'm')) in
        let lookup sender = if sender = payer then Some (a.balance, a.nonce) else None in
        need "ignored pending Program reserve" (Result.is_error (Pool.pending_balance_check
          ~balance:a.balance ~confirmed:a.nonce {later with amount = left}));
        ignore (Pool.add_smart ~lookup later |> B.ok);
        let position ?fee_parent () = Pool.queue_state ?fee_parent ~confirmed:a.nonce (T.hash later) in
        need "successor advertised ahead of its fee parent" (match position ~fee_parent:parent (), position (),
          position ~fee_parent:{parent with state_root = String.make 64 '0'} () with
          | Some (Pool.Ready _), Some (Pool.Wait_price _), Some (Pool.Wait_price _) -> true | _ -> false);
        need "old or superseded selector skipped a nonce" (Pool.ready_epoch_txs ~accept:(fun _ -> true) ~capacity ~confirmed_nonce = []
          && Pool.get_ordered_txs () = [] && pick {parent with state_root = String.make 64 '0'} = []);
        need "unpriced author released a signed nonce" ((adapters ~fees:None parent).proposal_members () = []
          && (adapters parent).staging_epoch_txs () = []);
        let first_read = ref true in
        let read () = if !first_read then (first_read := false; Some parent) else None in
        need "author kept payments after head moved" ((adapters ~read parent).proposal_members () = []);
        let selected = match pick parent with
          | [first; T.Exact next] as ready when first = member && next = later ->
            let module Room = Octra_node_runtime.Proposal_budget in
            let limits = Price_archive.transfer_room signed_order later in
            let keep limits items = Room.select ~limits ~member:Fun.id items in
            let kept, skipped, totals = keep limits ready in
            need "proposal counted a fee ceiling as work" (kept = ready && skipped = 0 &&
              totals.ou = limits.max_ou && totals.bytes = limits.max_bytes && totals.count = 2);
            List.iter (fun limits ->
              let kept, skipped, _ = keep limits ready in
              need "proposal did not respect the remaining room" (kept = [first] && skipped = 1))
              [{limits with max_txs = 1}; {limits with max_ou = Z.pred limits.max_ou};
               {limits with max_bytes = limits.max_bytes - 1}];
            let kept, skipped, _ = keep {limits with max_ou = Z.pred order.ou.vm_budget} (ready @ [T.Exact ordinary]) in
            need "skipped sender took another sender's room" (kept = [T.Exact ordinary] && skipped = 2);
            T.request_wire first
          | _ -> failwith "queued Program did not precede its successor" in
        let notifications = ref 0 in
        let remove key =
          let pub = E.pub_to_octets (E.pub_of_priv key) |> Base64.encode_exn in
          let signature = E.sign ~key (Octra_node_runtime.Tx_view.staging_remove_message hash) |> Base64.encode_exn in
          run (Submit.staging_remove ~notify:(fun () -> incr notifications)
            (`List [`String hash; `String signature; `String pub])) in
        let neighbor = Z.add later.amount later.ou in
        let exact_left amount = Pool.check_virtual_balance payer amount && not (Pool.check_virtual_balance payer (Z.succ amount)) in
        let other_key = E.priv_of_octets (String.make 32 'q') |> Result.get_ok in
        need "another payer removed a pending payment" (Result.is_error (remove other_key) && !notifications = 0
          && pick parent = [member; T.Exact later] && exact_left (Z.sub left neighbor));
        need "owner cancellation changed the successor" (Result.is_ok (remove secret) && !notifications = 1
          && Pool.find_member hash = None && Pool.find_member (T.hash later) = Some (T.Exact later)
          && Pool.staging_total_ou () = K.Transaction.ou_cost later && exact_left (Z.sub a.balance neighbor)
          && (match position ~fee_parent:parent () with Some (Pool.Wait_nonce {expected; _}) -> expected = order.nonce | _ -> false)
          && pick parent = [] && Result.is_error (remove secret) && !notifications = 1);
        Pool.remove_processed [T.hash later];
        let answer = batch [signed other order; member; member] in
        need "batch did not isolate the signed Program" (field "accepted" answer = `Int 1
          && field "total" answer = `Int 3 && pick parent = [member] && !saved = 2);
        Pool.clear ();
        let sent = ref [] and offered = ref [] in
        let announce wire = sent := wire :: !sent in
        let route ?(role = "observer") ?available rpc =
          let module P = Octra_node_runtime.P2p_tx_handler in
          let route = Octra_node_runtime.Submit_relay.{
            mode = (fun () -> Octra_node_runtime.Consensus_mode.of_inputs ~cli_observer:false ~env_mode:(Some role));
            available = Option.value ~default:(fun () -> true) available;
            offer = (fun h -> offered := h :: !offered; Pool.Notices.offer h)} in
          Option.map (fun stage -> Octra_node_runtime.Node_rest_facade.program_submit ~route ~announce P.{find = (fun _ -> None); stage})
            (intake ~rpc ?available ~role:(fun () -> role) ()) in
        let denied accept item code =
          need "Program refusal changed queue or reason"
            ((match one ?program:accept item with Error (actual, _) -> actual = code | Ok _ -> false)
             && Pool.staging_size () = 0 && !saved = 2 && !sent = [] && !offered = []) in
        begin
          denied (route ~available:(fun () -> false) true) member 110;
          let first = ref true in
          denied (route ~available:(fun () -> let ready = !first in first := false; ready) true) member 110;
          denied (route false) member 117;
          denied (route ~role:"single" true) member 116;
          denied (route true) (signed other order) 101;
          let received = one ?program:(route true) member in
          let module G = Octra_net.P2p_tx_gossip in
          need "observer did not forward signed Program payment"
            (received = Ok accepted && Pool.find_member hash = Some member && !saved = 3
             && !sent = [] && !offered = [hash]);
          let ids = snd (Pool.relay_page ~after:None ~now:order.timestamp ~drift:300.
            ~duty:(fun _ -> false) ~limit:G.max_hashes) in
          need "reserved payment missing from repeat" (ids = [hash]);
          let module P = Octra_node_runtime.P2p_tx_handler in
          let handle ~source payload =
            let sent = ref [] in
            let send msg = sent := msg :: !sent in
            let orders = P.{stage = program; find = (fun id -> if source then
              match Pool.find_member id with Some (T.Budgeted order) -> Some order | _ -> None else None)} in
            run (P.handle ~orders ~bft_mode:true P.{guard = Octra_net.P2p_tx_gossip_guard.create ();
              peer_id = "priced-peer"; payload; now = (fun () -> order.timestamp); max_drift = 300.;
              timed = (fun () -> false); signing = (fun () -> scope); sender_pk = (fun _ -> None);
              find_account = (fun _ -> None); has_tx = (fun _ -> false); find_tx = (fun _ -> None);
              add_tx = (fun _ -> failwith "fee order entered fixed payment queue");
              send_payload = send; send_batch = List.iter (fun build -> Option.iter (fun (_, p) -> send p) (build ()));
              broadcast_payload = send; close_peer = (fun () -> failwith "peer closed"); report_bad_peer = failwith});
            match !sent with [frame] -> frame | _ -> failwith "expected one fee order frame" in
          let request = handle ~source:false (G.encode (G.Inv ids)) in
          need "voter did not request fee order" (G.decode request = Get [hash]);
          let frame = handle ~source:true request in
          need "fee order bytes changed" (G.decode frame = Tx {hash; tx_json = T.request_bytes member});
          Pool.clear ();
          need "voter did not retain fee order" (G.decode (handle ~source:false frame) = Inv [hash]
            && Pool.find_member hash = Some member && !saved = 4)
        end;
        need "acceptance mutated the priced ledger" ((run (S.get_commit_hash store), run (S.get_account store payer)) = baseline);
        block, selected)
    | _ -> failwith "priced Program member missing" in
  let send ?(op = T.ProgramExec) ?(amount = Z.zero) ?(mode = scope) ?(price = 2) ?(step = 0.) ?(past_parent = false) ?(old = false) ?(interrupt = false) ?(over = false) ?(at = budget) ~minimum ~cap nonce method_name =
    let message = Yojson.Safe.to_string (`List [`String ("paid packet " ^ string_of_int nonce)]) in
    let order = T.{from = payer; to_ = address; amount; nonce; timestamp = 1.; op_type = op;
      encrypted_data = Some method_name; message = Some message; signature = ""; public_key = Some public;
      ou = {vm_budget = z at; max_fee = z cap}} in
    let body = K.Tx_signature.order_bytes mode order |> Result.get_ok in
    let signature = Base64.encode_exn (E.sign ~key:secret body) in
    let wire = T.wire T.limit_fields {order with signature} in
    opened (fun store ->
      let priced = if Z.sign amount > 0 && nonce = 1 && K.Resource_lanes.direct_program op
        then Some (check_members store !head order) else None in
      let ledger = K.Ledger.create store in
      let cash () = (K.Ledger.find ledger payer).balance in
      let received () = Option.fold ~none:Z.zero ~some:(fun a -> a.K.Ledger_types.balance) (K.Ledger.find_opt ledger address) in
      let before = cash () and custody = received () in
      let hold = if past_parent || old then None else Some (quote store !head (T.op_type_to_string op) at minimum price) in
      run (S.begin_epoch_batch store);
      let staged () = S.Store.Tree.hash (B.ok (S.save_batch store)).tree, cash (), received (), (K.Ledger.find ledger payer).nonce in
      let baseline = staged () in
      let execute (tx : T.fee_order) ~limit =
        let open Lwt.Syntax in
        need "past tagged Program invoked VM" (not past_parent);
        need "VM allowance changed with maximum fee" (limit = at);
        need "Program principal missing at VM entry" (received () = Z.add custody amount);
        need "payer could spend the reserved fee" (hold = Some Z.(before - cash () - amount)
          && Z.sub (Z.sub before amount) (cash ()) = z (max minimum (price * at)));
        let* () = S.set_meta store "program_payment_attempt" (string_of_int nonce) in
        if interrupt then raise Exit;
        let journal = V.Program_journal.create () in
        let params = Yojson.Safe.from_string (Option.get tx.message) |> Yojson.Safe.Util.to_list in
        let epoch = !head.epoch_id + 1 in
        let byte_work = match R.vm_bytes rules ~epoch with
          | Ok R.Prior -> None | Ok Active -> Some (V.Byte_work.create V.Byte_work.consensus_limits)
          | Error fault -> failwith (R.fault_message fault) in
        let ctx = {ctx with V.Program_vm.current_epoch = epoch; byte_work} in
        let call table journal = Octra_node_runtime.Program_spawn.call ~table:(Some table)
          ~trust:V.Program_trust.empty ~journal store tx ~method_name:(Option.get tx.encrypted_data) ~ctx ~limit ~params in
        let* () = match priced with
          | None -> Lwt.return_unit
          | Some _ ->
            let+ denied = call prior_rules (V.Program_journal.create ()) in
            need "unassigned Program target ran" (not denied.success && denied.error = Some "program calls not assigned"
              && denied.storage_writes = 0) in
        let+ receipt = call rules journal in
        V.Program_store.stage store journal;
        if over then {receipt with effort_used = limit + 1} else receipt in
      Fun.protect ~finally:(fun () -> if S.batch_open store then S.abort_epoch_batch store) (fun () ->
        let parent = if past_parent then first else !head in
        let rules, book = if old then prior_rules, prior_book else rules, book in
        let prior_window = match book.work with
          | Some terms when parent.epoch_id > first.epoch_id -> Some (run (M.read store terms.series parent) |> B.ok)
          | _ -> None in
        let block, wire = match priced with
          | Some pair -> pair
          | None -> B.ok (run (M.input_block store book parent)), wire in
        let result = try run (Octra_node_runtime.Program_payment.run ~ledger ~rules ~parent ~block wire execute)
          with Exit -> Error "test execution interrupted" in
        Result.iter_error (fun _ -> need "refused order changed staged funds or work" (staged () = baseline)) result;
        Result.iter (fun ((receipt : V.Program.exec_result), payment) ->
          if at = budget && receipt.effort_used > 0 then
            need "spent capacity reserved again" (run (M.program_reserve store block ~rules ~parent wire) = Error "Program fee order terms differ");
          let ts = parent.ts +. step in
          run (M.close store block ~rules ~epoch_ts:ts ~paid:[] []) |> B.ok;
          run (K.Ledger.flush_dirty_lwt ledger);
          head := finish store (parent.epoch_id + 1) ts;
          if receipt.success && Z.sign amount > 0 then last_pay := Some (!head, wire, receipt, payment, price, minimum);
          let window = run (M.read store (Option.get book.work).series !head) |> B.ok in
          let carried = match prior_window with
            | Some old when old.at.index = window.at.index -> old.work
            | _ -> Z.zero in
          need "Program window did not measure actual VM work" (Z.sub window.work carried = z receipt.effort_used);
          run (M.check_saved rules ~read:(S.get_meta store) ~epoch:!head.epoch_id ~stamp:ts) |> B.ok;
          let saved name change = run (M.check_saved rules ~epoch:!head.epoch_id ~stamp:ts
            ~read:(fun key -> Lwt.map (fun raw -> if key = name then change raw else raw) (S.get_meta store key))) in
          let padded raw = match String.split_on_char ' ' raw with
            | [id; height; slot; price; work] -> String.concat " " [id; height; slot; "0" ^ price; work]
            | _ -> failwith "price window fields differ" in
          List.iter (fun (series : K.Fee_policy.series) ->
            let name = "work_price:" ^ K.Resource_lanes.to_string series.lane in
            need "missing price window accepted" (saved name (fun _ -> None) = Error ("fee window missing: " ^ name));
            need "altered price window accepted" (saved name (Option.map padded) = Error ("stored fee window differs: " ^ name)))
            (List.map (fun (table : K.Fee_policy.tariff) -> table.priced) book.tariffs @ [(Option.get book.work).series]);
          history := (!head.state_root, !head.ledger_state_root, window.next_price, window.work) :: !history) result;
        result)) in
  let start = cold () in
  need "unassigned Program market accepted" (send ~old:true ~minimum:17 ~cap:7_000_000 1 "put" = Error "Program price is not assigned");
  need "fee order accepted below reserve" (send ~minimum:17 ~cap:(2 * budget - 1) 1 "put" = Error "fee cap exceeded");
  need "fee order accepted in another domain" (send ~mode:(K.Tx_signature.Network "octra-mainnet")
    ~minimum:17 ~cap:7_000_000 1 "put" = Error "fee order signature differs");
  need "unaccepted order changed the account" (start = (initial, 0, None) && cold () = start);
  let module Pool = K.Tx_staging in
  let future = T.{from = payer; to_ = address; amount = Z.zero; nonce = 3; timestamp = 1.;
    op_type = ProgramExec; encrypted_data = Some "put"; message = Some "[\"next\"]"; signature = "";
    public_key = Some public; ou = {vm_budget = z budget; max_fee = z (3 * budget)}} in
  let short_order = {future with nonce = future.nonce + 1; ou = {future.ou with max_fee = z (2 * budget)}} in
  let sign_order tx =
    let bytes = B.ok (K.Tx_signature.order_bytes scope tx) in
    T.Budgeted {tx with signature = Base64.encode_exn (E.sign ~key:secret bytes)} in
  let withdrawn = sign_order {future with nonce = future.nonce + 2; ou = {vm_budget = Z.one; max_fee = z 17}} in
  let future = sign_order future and short_order = sign_order short_order in
  let submit_pending order = opened (fun store ->
    let block = run (M.input_block store book !head) |> B.ok in
    run (Pool.stage_program ~store ~rules ~block ~head:(fun () -> Some !head) (T.request_wire order))) in
  Pool.clear ();
  need "future Program could not reserve at opening" (submit_pending future = Ok (T.request_id future, [])
    && Pool.check_virtual_balance payer (Z.sub initial (z (2 * budget))));
  let expiry () = match Pool.queue_state ~fee_parent:!head ~confirmed:2 (T.request_id future) with
    | Some (Pool.Ready {expires_at}) | Some (Pool.Wait_price {expires_at})
    | Some (Pool.Wait_preview {expires_at; _}) -> expires_at
    | _ -> failwith "waiting Program lost its original expiry" in
  let expires = expiry () in
  let first_height = Int64.of_int !head.epoch_id in
  ignore (B.ok (Pool.Preview.send (Hold {head = first_height; epoch = Int64.succ first_height; hash = T.request_id future})));
  List.iter (fun item -> need "second pending Program did not enter" (submit_pending item = Ok (T.request_id item, [])))
    [short_order; withdrawn];
  let receipt, payment = send ~minimum:17 ~cap:7_000_000 1 "put" |> Result.get_ok in
  let charge = z (2 * receipt.effort_used) in
  need "Program payment differs from metered write" (receipt.success && receipt.storage_writes > 0
    && receipt.effort_used > 9 && receipt.effort_used < budget && payment.charged = charge
    && payment.refund = Z.sub (z (2 * budget)) charge);
  let after = Z.sub initial charge in
  need "cold Program debit differs" (cold () = (after, 1, Some "1"));
  need "owner retry extended Program expiry" (submit_pending future = Ok (T.request_id future, []) && expiry () = expires);
  let value () = opened (fun store -> (V.Program.execute_view_call ~ctx store address "get" [] payer).return_value) in
  need "paid Program write missing" (value () = Some (V.Program_vm.VString "paid packet 1"));
  need "repeated Program payment accepted" (send ~minimum:17 ~cap:7_000_000 1 "put" = Error "Invalid nonce");
  let short, second = send ~step:60. ~at:1 ~minimum:17 ~cap:7_000_000 2 "put" |> Result.get_ok in
  need "paid refusal did not preserve the minimum" (not short.success && short.effort_used = 1 && second.charged = z 17
    && second.refund = Z.zero);
  need "refused Program retained effects or changed cold debit" (cold () = (Z.sub after (z 17), 2, Some "1"));
  let ready () = Pool.ready_members ~parent:!head ~accept:(fun _ -> true) None ~capacity:(z budget)
    ~confirmed_nonce:(fun who -> if who = payer then Some 2 else None) in
  let free = Z.sub (Z.sub after (z 17)) (z (3 * budget)) in
  need "old price survived a committed parent" (ready () = []);
  opened (fun store -> Price_wake.check ~store ~rules ~book ~tip:!head ~ready ~future ~short_order ~withdrawn);
  need "renewed signature lost its identity or funds" (ready () = [future] && Pool.staging_size () = 1
    && Pool.staging_total_ou () = z budget && Pool.check_virtual_balance payer free
    && not (Pool.check_virtual_balance payer (Z.succ free)));
  need "price refresh extended Program expiry" (expiry () = expires);
  opened (fun store ->
    let tip = !head and hash = T.request_id future in
    let block = run (M.block store book ~parent:tip) |> B.ok in
    let account = {K.Ledger.empty_account with balance = Z.sub after (z 17); nonce = 2; public_key = Some public} in
    let view = Price_archive.author_queue ~rules ~fees:(Some block) ~capacity:(z budget) ~account ~payer ~public tip in
    let height = Int64.of_int tip.epoch_id in
    need "author lost renewed Program" (view.proposal_members () = [future]);
    ignore (B.ok (Pool.Preview.send (Hold {head = height; epoch = Int64.succ height; hash})));
    need "author returned held Program" (view.proposal_members () = [] && Pool.find_member hash = Some future);
    need "price update reset preview history" (match Pool.queue_state ~head:height ~fee_parent:tip ~confirmed:2 hash with
      | Some (Pool.Wait_preview {attempts = 2; after; expires_at}) -> after = Int64.add height 2L && expires_at = expires
      | _ -> false));
  Printf.printf "event = program_price_refresh initial_raw = %d next_raw = %d available_raw = %s expiry = unchanged preview_count = 2 snapshots = matched\n%!"
    (2 * budget) (3 * budget) (Z.to_string free);
  Pool.remove_processed [T.request_id future];
  let prior = cold () in
  need "interrupted Program changed cold state" (send ~price:3 ~interrupt:true ~minimum:17 ~cap:7_000_000 3 "put"
    = Error "test execution interrupted" && cold () = prior);
  need "invalid meter persisted execution" (send ~price:3 ~over:true ~minimum:17 ~cap:7_000_000 3 "put"
    = Error "execution work exceeded" && cold () = prior && value () = Some (V.Program_vm.VString "paid packet 1"));
  opened (fun store -> need "past tagged parent returned a Program quote"
    (code (rpc store rules (fun () -> Some first) (args "program_exec" 1)) = `Int K.Rpc.service_unavailable.code));
  need "old tagged parent could charge" (send ~past_parent:true ~minimum:17 ~cap:7_000_000 3 "put" = Error "Program work parent differs" && cold () = prior);
  let missed, third = send ~step:60. ~price:3 ~minimum:17 ~cap:20_000_000 3 "absent" |> Result.get_ok in
  let missed_fee = z (3 * missed.effort_used) in
  need "paid failure lost its refund" (not missed.success && missed_fee > z 17 && third.charged = missed_fee
    && third.refund = Z.sub (z (3 * budget)) missed_fee && Z.sign third.refund > 0
    && cold () = (Z.sub (Z.sub after (z 17)) missed_fee, 3, Some "1"));
  need "failed call changed Program storage" (value () = Some (V.Program_vm.VString "paid packet 1"));
  idle ();
  let rows = !history and final = cold () in
  need "Program rate did not rise and recover" (List.rev_map (fun (_, _, rate, _) -> rate) rows = List.map z [2; 3; 3; 2]);
  opened (fun store -> run (S.rollback_to_epoch store first.epoch_id) |> B.ok);
  head := first; history := [];
  ignore (send ~minimum:17 ~cap:7_000_000 1 "put" |> B.ok);
  ignore (send ~step:60. ~at:1 ~minimum:17 ~cap:7_000_000 2 "put" |> B.ok);
  ignore (send ~step:60. ~price:3 ~minimum:17 ~cap:20_000_000 3 "absent" |> B.ok);
  idle ();
  need "cold Program replay differs" (!history = rows && cold () = final);
  let rewind () = opened (fun store -> run (S.rollback_to_epoch store first.epoch_id) |> B.ok); head := first; history := [] in
  let sign tx = K.Tx_signature.sign scope tx (Base64.encode_exn (E.priv_to_octets secret)) in
  let stored op =
    rewind ();
    let balance () = opened (fun store -> run (S.get_balance store address)) in
    let start = balance () and amount = z 37 in
    let receipt, payment = send ~op ~amount ~minimum:17 ~cap:7_000_000 1 "pay" |> B.ok in
    let head, wire, _, _, price, minimum = Option.get !last_pay in
    if op = T.LegacyCall then Price_archive.check ~rules ~prior_rules ~scope ~price ~minimum ~sign head wire receipt payment;
    let order = K.Tx_signature.read_order scope wire |> B.ok in
    let other = if op = T.ProgramExec then T.LegacyCall else T.ProgramExec in
    need "stored operation not covered by signature" (order.op_type = op &&
      K.Tx_signature.read_order scope (T.wire T.limit_fields {order with op_type = other}) = Error "fee order signature differs");
    let account = cold () and received = balance () and root = opened (fun store -> run (S.state_hash store)) in
    need "stored Program payment missing" (receipt.success && receipt.effort_used > 0 &&
      payment.charged = Z.max (z minimum) (Z.mul (z price) (z receipt.effort_used)) &&
      account = (Z.sub (Z.sub initial amount) payment.charged, 1, Some "1") && received = Z.add start amount &&
      root = K.Head_record.ledger_state_root head);
    receipt.effort_used, payment, account, received, root in
  let direct = stored T.ProgramExec in
  need "stored call changed execution or payment" (stored T.LegacyCall = direct);
  let effort, bill, _, _, _ = direct in
  Printf.printf "event = stored_payment first_operation = call second_operation = program_exec work = %d charged_raw = %s returned_raw = %s ledger = matched\n%!"
    effort (Z.to_string bill.charged) (Z.to_string bill.refund);
  let pay () =
    rewind ();
    let custody () = opened (fun store -> run (S.get_balance store address)) in
    let start = custody () and amount = z 3123457 in
    let result, payment = send ~amount ~minimum:17 ~cap:7_000_000 1 "pay" |> B.ok in
    let left = Z.(initial - amount - payment.charged) in
    need "cold payable balances differ" (result.success && cold () = (left, 1, Some "1") && custody () = Z.add start amount);
    let failed, bill = send ~amount:(z 91) ~at:1 ~minimum:17 ~cap:7_000_000 2 "pay" |> B.ok in
    let kept = cold () and funds = custody () and root = !head.state_root in
    need "refusal retained principal" (not failed.success && kept = (Z.sub left bill.charged, 2, Some "1")
      && bill.charged = z 17 && funds = Z.add start amount);
    need "order spent reserved funds twice" (send ~amount:Z.(left - bill.charged - of_int 16) ~at:1 ~minimum:17 ~cap:1000 3 "pay" = Error "Insufficient balance");
    need "valued deployment ran" (send ~op:T.ProgramDeploy ~amount:Z.one ~at:1 ~minimum:41 ~cap:1000 3 "pay" = Error "Program deployment value must be zero");
    need "interrupted payable call persisted" (send ~amount:(z 51) ~interrupt:true ~at:50_000 ~minimum:17 ~cap:100_000 3 "pay"
      = Error "test execution interrupted");
    need "invalid usage persisted payable call" (send ~amount:(z 51) ~over:true ~at:50_000 ~minimum:17 ~cap:100_000 3 "pay"
      = Error "execution work exceeded");
    need "invalid funding changed cold state" (cold () = kept && custody () = funds && !head.state_root = root);
    !history, kept, funds in
  let paid = pay () in
  need "payable cold replay differs" (pay () = paid);
  let block, signed, executed, bill, price, minimum = Option.get !last_pay in
  Price_archive.check ~rules ~prior_rules ~scope ~price ~minimum ~sign block signed executed bill;
  let rejected = B.ok (K.Tx_signature.read_order scope signed) in
  let rejected = {rejected with amount = z 91; ou = {rejected.ou with vm_budget = Z.one}} in
  let bytes = B.ok (K.Tx_signature.order_bytes scope rejected) in
  let refused = {rejected with signature = Base64.encode_exn (E.sign ~key:secret bytes)} in
  let transfer = sign {refused with op_type = T.Standard; nonce = 2; amount = z 37;
    ou = z 1000; message = None; encrypted_data = None} in
  let mixed ~success (order : T.fee_order) reference = opened (fun store ->
    let body = {order with message = Some "{\"params\":[],\"program_create\":\"child\"}"} in
    let signature = Base64.encode_exn (E.sign ~key:secret (B.ok (K.Tx_signature.order_bytes scope body))) in
    let non_method = T.request_wire (T.Budgeted {body with signature}) in
    Price_archive.mixed store ~scope ~profile ~rules ~book ~non_method ~parent:first ~order ~transfer ~success reference) in
  let attempt = mixed ~success:false refused in
  let snapshot () = opened (fun store -> run (S.get_balance store address), run (S.state_hash store)), cold () in
  rewind ();
  let (custody, _), _ = snapshot () in
  let original_value = value () in
  let header, (hashes, wires, notes as raw) = B.ok (attempt None) in
  let expected = snapshot () in
  let (received, _), (balance, nonce, _) = expected in
  need "paid refusal or transfer cold balances differ" (nonce = 2 && balance = Z.sub initial (z 1054)
    && received = Z.add custody (z 37) && value () = original_value);
  let module Bundle = Octra_node_runtime.Consensus_bundle_validation in
  let module Notes = K.Tx_outcome.Signed in
  let decoded = B.ok (Notes.split notes) in
  need "refusal wire omitted signed fee or charge" (match decoded.rejections with
    | [row] -> row.position = 0 && row.charged && row.tx = T.Budgeted refused | _ -> false);
  let stored = {refused with op_type = T.LegacyCall} in
  let body = B.ok (K.Tx_signature.order_bytes scope stored) in
  let stored = {stored with signature = Base64.encode_exn (E.sign ~key:secret body)} in
  let check_stored = mixed ~success:false stored in
  rewind ();
  let stored_header, (stored_hashes, _, stored_notes as stored_raw) = B.ok (check_stored None) in
  need "stored refusal changed its successor or balances" (snapshot () = expected && stored_hashes = hashes
    && stored_header.receipt_root <> header.receipt_root && match (B.ok (Notes.split stored_notes)).rejections with
    | [row] -> row.charged && row.position = 0 && row.tx = T.Budgeted stored | _ -> false);
  rewind ();
  need "reopened stored refusal differs" (B.ok (check_stored (Some (stored_header, stored_raw))) = (stored_header, stored_raw)
    && snapshot () = expected);
  Price_archive.historical_outcomes ();
  let changed = Notes.encode [] (List.map (fun (r : _ K.Tx_outcome.refused) -> {r with charged = false}) decoded.rejections) in
  need "changed outcome shared its old header" (Bundle.read_requests ~header (hashes, wires, changed) = Error "bundle receipt_root mismatch");
  need "missing confirmed transaction was reconstructed" (Result.is_error (Bundle.read_requests ~header (hashes, [], notes)));
  rewind ();
  let before = snapshot () in
  let altered change =
    let notes = Notes.encode [] (List.map change decoded.rejections) in
    let header = {header with receipt_root = Octra_consensus.C_hash.receipt_root notes} in
    let limits = Price_archive.transfer_room refused transfer in
    opened (fun store -> run (Bundle.priced_inputs store ~rules ~limits ~head:(fun () -> Some first)
      ~header (hashes, wires, notes))) in
  let different = {refused with ou = {refused.ou with max_fee = Z.succ refused.ou.max_fee}} in
  need "rebound receipt hid an unsigned ceiling" (altered (fun row -> {row with tx = T.Budgeted different})
    = Error "fee order signature differs");
  let foreign = K.Tx_signature.Scoped ("octra-mainnet", "rehearsal.other") in
  let other = K.Tx_signature.sign foreign transfer (Base64.encode_exn (E.priv_to_octets secret)) in
  let deploy nonce =
    let tx = {refused with op_type = T.ProgramDeploy; amount = Z.zero; nonce} in
    {tx with signature = Base64.encode_exn (E.sign ~key:secret (B.ok (K.Tx_signature.order_bytes scope tx)))} in
  opened (fun store -> Price_archive.receiver store ~rules ~parent:first ~header ~call:refused ~transfer
    ~other ~repeat:(sign {transfer with nonce = refused.nonce}) ~deploy ~sign);
  let calls_only = assigned (wire ~result:true ~deploys:false) first in
  opened (fun store ->
    let rules = calls_only and head () = Some first in
    let book = K.Fee_opening.read rules |> B.ok |> Option.get in
    let block = run (M.input_block store book first) |> B.ok in
    let order = T.Budgeted (deploy 1) in
    let raw = T.request_wire order and size = K.Tx_staging.staging_size () in
    let refused () = Error "program deployment capacity not assigned" in
    let deploy_quote = rpc store rules head (args "program_deploy" 1) in
    need "wallet quoted an unassigned deployment" (code deploy_quote = `Int (-32602)
      && field "data" (field "error" deploy_quote) = `String "program deployment capacity not assigned"
      && field "reservation_raw" (field "result" (rpc store rules head (args "program_exec" 1))) = `String "17");
    need "price alone admitted a deployment" (run (K.Tx_staging.stage_program ~store ~rules ~block ~head raw) = refused ()
      && K.Tx_staging.staging_size () = size);
    need "price alone verified a deployment" (run (M.execution store ~rules:(Some rules) ~chain_id:(R.chain_id rules)
      ~epoch:header.epoch_id ~root:first.state_root ~head [order]) = refused ());
    B.batch store (fun () -> need "price alone executed a deployment"
      (run (M.program_reserve store block ~rules ~parent:first raw) = refused ())));
  need "unassigned deployment changed the parent" (snapshot () = before);
  let bytes = B.ok (K.Tx_signature.order_bytes foreign refused) in
  let other_scope = {refused with signature = Base64.encode_exn (E.sign ~key:secret bytes)} in
  need "refusal verified in the wrong domain" (altered (fun row -> {row with tx = T.Budgeted other_scope})
    = Error "fee order signature differs");
  need "rebound receipt moved the refusal past its successor" (altered (fun row -> {row with position = 1})
    = Error "bundle outcome: outcome_order_invalid");
  need "unassigned refusal billed the sender" (altered (fun row -> {row with error_type = "program_call_unused"})
    = Error "charged outcome not active");
  let other = {header with receipt_root = Octra_consensus.C_hash.receipt_root changed} in
  need "rebuilt header changed the billed outcome" (attempt (Some (other, (hashes, wires, changed))) = Error "preview_rejection_mismatch"
    && snapshot () = before);
  need "reopened refusal changed its header, principal or fees" (B.ok (attempt (Some (header, raw))) = (header, raw) && snapshot () = expected);
  rewind ();
  let successful = B.ok (K.Tx_signature.read_order scope signed) in
  let accept = mixed ~success:true successful in
  let authored = B.ok (accept None) in
  let after = snapshot () in
  let (received, _), (balance, nonce, _) = after in
  Printf.printf "event = method_balances debit_raw = %s custody_delta_raw = %s nonce = %d reference_fee_raw = %s\n%!"
    (Z.to_string (Z.sub initial balance)) (Z.to_string (Z.sub received custody)) nonce (Z.to_string bill.charged);
  need "authored payable balances differ" (nonce = transfer.nonce &&
    balance = Z.(initial - successful.amount - bill.charged - transfer.amount - transfer.ou) &&
    received = Z.(custody + successful.amount + transfer.amount));
  need "authored payable lost its VM write" (value () = Some (V.Program_vm.VString "paid packet 1"));
  rewind ();
  need "receiver changed payable header, roots or balances" (B.ok (accept (Some authored)) = authored && snapshot () = after
    && value () = Some (V.Program_vm.VString "paid packet 1"));
  Printf.printf "event = authored_payment confirmed = 2 principal_raw = %s program_fee_raw = %s transfer_raw = %s transfer_fee_raw = %s cold = passed\n%!"
    (Z.to_string successful.amount) (Z.to_string bill.charged) (Z.to_string transfer.amount) (Z.to_string transfer.ou);
  let room = Price_archive.transfer_room refused transfer in
  Printf.printf "event = proposal_room inputs = %d bytes = %d work = %s max_fee = %s\n%!"
    room.max_txs room.max_bytes (Z.to_string room.max_ou) (Z.to_string refused.ou.max_fee);
  Printf.printf "event = refused_order replay = matched charged_raw = 17 principal_returned = 91 confirmed_value = 37 total_debit = 1054 nonce = 2\n%!";
  Printf.printf "event = program_value principal = 3123457 refused_value = 91 paid_refusal = 17 cold = passed\n%!";
  Printf.printf "event = program_payment replay = 4 first_rate = 2 second_rate = 3 third_rate = 3 fourth_rate = 2 work = %d paid = %s returned = %s floor_paid = %s missed_work = %d missed_paid = %s missed_returned = %s nonce = 3\n%!"
    receipt.effort_used (Z.to_string charge) (Z.to_string payment.refund) (Z.to_string second.charged)
    missed.effort_used (Z.to_string missed_fee) (Z.to_string third.refund)

let () =
  let fields = match run (V.Program_rpc.compile_aml_with ~compiler:V.Program_package.Preview
    ~point_ops:true ~loops:false ~program:true ~source) with
    | Ok (`Assoc fields) -> fields
    | Error error -> failwith error.Octra_core.Rpc.message
    | _ -> failwith "compile reply differs" in
  let encoded = List.assoc "deploy_payload" fields |> Yojson.Safe.Util.to_string in
  let tx = T.{from = caller; to_ = ""; amount = Z.zero; nonce = 1; ou = Z.of_int 1_000_000;
    timestamp = 0.; signature = ""; public_key = None; message = None; op_type = ProgramDeploy;
    encrypted_data = Some encoded} in
  let package = match run (Shell.prepare_program_package ~scalar_work:true ~metered:true
    ~preview:R.Active ~proof_exec:R.Active ~records:R.Active ~overlap:false
    ~program_mode:R.Active ~point_ops:true tx) with
    | Ok value -> value | Error reason -> failwith reason in
  let unsigned = Base64.encode_exn package.envelope in
  let data = Circle.{runtime = Octb; privacy_class = Public; browser_mode = Native_sealed;
    resource_mode = Public_resources; code_b64 = Some unsigned; policy_hash = None;
    members_root = None; export_policy = None; limits = default_limits} in
  let key = Gcm.of_secret (String.make 32 'a') and nonce = String.make 12 'b' in
  let message = "test\000packet\255" in
  let sealed = Gcm.authenticate_encrypt ~key ~nonce message in
  let packet = Base64.encode_exn sealed in
  Test_workspace.with_dir "message-store" (fun dir ->
    let path = Filename.concat dir "store" in
    let opened f = with_store path f in
    let ctx = V.Program_vm.{default_ctx with point_ops = true; scalar_work = true} in
    let address = opened (fun store ->
      let target = Circle.circle_id_of_deploy ~deployer:caller ~nonce:1 data in
      let message = Yojson.Safe.to_string (Circle.yojson_of_deploy_payload data) in
      let create = T.{tx with op_type = CircleDeploy; to_ = target; encrypted_data = None; message = Some message} in
      let circle = run (Octra_node_runtime.Consensus_circle_code_check.admit
        ~scalar_work:true ~store ~point_ops:true ~program_trust:V.Program_trust.empty create) in
      need "unsigned Circle refusal differs" (circle = Error ("circle_program_invalid",
        "Circle source package required"));
      let journal = V.Program_journal.create () in
      let address, receipt = V.Program.deploy ~ctx ~journal ~admitted:package.program
        store caller "CUSTOM" [||] package.envelope 1 in
      need ("source deploy refused: " ^ Option.value ~default:"" receipt.error) receipt.success;
      commit store journal;
      let journal = V.Program_journal.create () in
      let receipt = V.Program.execute_call ~ctx ~journal store address "put" [`String packet] caller Z.zero in
      need "packet write refused" (receipt.success && receipt.storage_writes > 0);
      commit store journal;
      address) in
    let value = opened (fun store ->
      let read = V.Program.execute_view_call ~ctx store address "get" [] caller in
      match read.success, read.return_value with
      | true, Some (V.Program_vm.VString text) -> Base64.decode_exn text
      | _ -> failwith "packet read refused") in
    need "stored packet differs" (value = sealed);
    need "client decrypt differs" (Gcm.authenticate_decrypt ~key ~nonce value = Some message);
    let other = Gcm.of_secret (String.make 32 'c') in
    need "wrong reader key accepted" (Gcm.authenticate_decrypt ~key:other ~nonce value = None);
    fee_calls path address ctx)