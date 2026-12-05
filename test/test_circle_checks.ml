(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_core
module M = Octra_vm.Check_meter
module L = C.Resource_lanes
module W = C.Pvac_verify_worker
module K = C.Proof_keeper
module T = C.Circle_hfhe_transcript
module H = C.Circle_wasm_host
module P = Circle_proposal
module Checks = Octra_circle_runtime.Circle_checks

let need reason value = if not value then failwith ("test_circle_checks: " ^ reason)

let sample path =
  In_channel.with_open_bin path (fun input ->
    let field () = really_input_string input (input_binary_int input) in
    let keys = Array.init 3 (fun _ -> field ()) in
    let cipher = field () in
    let point = field () in
    let proofs = Array.init 4 (fun _ -> Array.init 3 (fun _ -> field ())) in
    need "unexpected sample bytes" (pos_in input = in_channel_length input);
    let cipher = Pvac_ffi.deserialize_cipher (Bytes.of_string cipher) |> C.Crypto.FheBalance.encode_cipher in
    let proof = C.Crypto.FheBalance.zero_proof_prefix ^ Base64.encode_exn proofs.(2).(1) in
    let commitment = Base64.encode_exn point in
    let case pubkey =
      let request = C.Circle_wasm_codec.encode_request ~method_name:"fhe_verify_bound"
        [`String (Base64.encode_exn pubkey); `String cipher; `String proof; `String commitment] |> P.unwrap in
      request, W.with_rules ~keyed:true ~math:true (W.P.Claim {pubkey; cipher; proof; commitment; strict = true}) in
    keys.(0), case keys.(0), case keys.(1))

let worker () =
  let path = Option.get (W.worker_path ()) in
  W.start_prepared ~workers:1 ();
  let owner = Option.get (K.current path) in
  let deadline = Unix.gettimeofday () +. 120. in
  let rec ready () = match K.phase owner with
    | C.Proof_warm.Ready _ -> ()
    | C.Proof_warm.Closed -> failwith "circle proof worker closed"
    | _ when Unix.gettimeofday () >= deadline -> failwith "circle proof worker not ready"
    | _ -> Thread.delay 0.01; ready () in
  ready ();
  owner

let price = 3000
let grant ou = 6_000_000 + 100 * Z.to_int ou
let limit = grant (Z.of_int (2 * price))

let meter ?(slot = fun () -> true) ?(grant = grant) ou =
  M.create ~work:L.check_work ~price:(Z.of_int price) ~ou:(Z.of_int ou) ~grant ~slot

let host ?(seen = ref []) ~meter ~mode ~call ~code storage_tbl =
  let work, start = Checks.budget meter in
  let check = Some (work, fun fuel -> seen := fuel :: !seen; start fuel) in
  Lwt_main.run (Checks.with_receipt "circle-checks" (fun () ->
    H.execute_checked ~check ~call ~table_mode:Active ~inspect_mode:Active ~proof_mode:Active
    ~code_b64:(Base64.encode_exn code) ~export_name:"octra_update"
    ~request_bytes:(C.Circle_wasm_codec.encode_request ~method_name:"check" [] |> P.unwrap)
    ~storage_tbl ~storage_cache_key:None ~caller:"caller" ~address:"circle" ~tx_hash:"circle-checks"
    ~current_epoch:1 ~hfhe_caps:["fhe_verify_bound"] ~hfhe_pubkeys:[] ~hfhe_active_key:None ~hfhe_strict:true
    ~keyed:true ~math:true ~float_mode:Active ~hfhe_mode:mode ~public_reads:[] ~fuel_limit:limit
    ~is_view:false ~update_policy:true))

let execute ?(session = false) ?seen ~meter ~mode requests =
  let request = List.hd requests in
  let code = P.host_code ~checked:true ~stored:true ~request ~following:(List.tl requests) () in
  let storage = P.host_inputs (String.concat "" requests) |> List.to_seq |> Hashtbl.of_seq in
  let call = if session then Some (fun _ -> failwith "unexpected nested call") else None in
  host ?seen ~meter ~mode ~call ~code storage

let result = function Ok value -> value | Error error -> failwith (H.error_message error)
let used owner = let s = K.stats owner in s.prepared + s.reused + s.rechecked

let guest_refusal () =
  let reason = "circle check receipt mismatch" and m = meter price in
  let refuse query =
    let id = Yojson.Safe.Util.member "id" query in
    Lwt.return (`Assoc ["id", id; "error", `String reason]) in
  let ordinary = host ~meter:m ~mode:(T.Consume []) ~call:(Some (Checks.subcall m refuse))
    ~code:(P.callback_code ()) (Hashtbl.create 0) |> result in
  need "guest refusal promoted to block error"
    (not ordinary.success && ordinary.error = Some reason && ordinary.hfhe_transcript = [] && M.count m = 0);
  let same = Lwt_main.run (Checks.with_receipt "circle-checks" (fun () ->
    H.decode_execution ~storage_tbl:(Hashtbl.create 0) (Error (H.Rejected reason)))) in
  need "host refusal promoted by text" (same = Error (H.Rejected reason))

let key_reads key =
  let module B = C.Circle_wasm_hfhe_backend in
  let slot = ref None and wire = Base64.encode_exn key in
  let read inputs raw = B.next_key slot ~inputs ["pubkey_b64", `String raw] in
  let first = read true wire |> P.unwrap in
  need "validated key decoded again" (read false wire |> P.unwrap |> (==) first);
  need "key reused more than once" (read false wire |> P.unwrap |> (!=) first);
  ignore (read true wire |> P.unwrap);
  need "different wire used old key" (Result.is_error (read false (Base64.encode_exn "not a key")) && !slot = None);
  ignore (read true wire |> P.unwrap);
  ignore (B.call_json_using ~key:slot ~start:(fun _ -> B.error_json M.reason) "{\"check_fuel\":0}");
  need "refused check kept key" (!slot = None)

let bad_key () =
  let request = C.Circle_wasm_codec.encode_request ~method_name:"fhe_verify_bound"
    [`String (Base64.encode_exn "not a key"); `String ""; `String ""; `String ""] |> P.unwrap in
  let run mode =
    let m = meter price and seen = ref [] in
    let rejected = execute ~seen ~meter:m ~mode [request] |> result in
    need "invalid key took a slot or produced a receipt" (not rejected.success && rejected.hfhe_transcript = []
      && M.count m = 0 && M.refusal m = None && !seen = []);
    rejected.error in
  let capture = run T.Capture in
  need "invalid key became a receipt mismatch" (capture <> None && run (T.Consume []) = capture)

let exercise owner request =
  let twice = [request; request] in
  let before = K.stats owner in
  let watch = ref [] and paid = meter (2 * price) in
  let both = execute ~seen:watch ~meter:paid ~mode:T.Capture twice |> result in
  let entries = both.hfhe_transcript in
  need "two paid proofs" (both.success && M.count paid = 2 && M.cut paid = 200 * price
    && List.length entries = 2 && List.for_all (fun e -> e.T.result = Some true) entries);
  let after = K.stats owner in
  need "warm proof path" (after.prepared + after.reused = before.prepared + before.reused + 2
    && after.reused > before.reused);
  let direct = meter (2 * price) in
  let single = execute ~meter:direct ~mode:T.Direct [request] |> result in
  need "direct verdict or unit differs" (single.success && M.count direct = 1 && single.hfhe_transcript = []);
  let middle = used owner in
  let replay = meter (2 * price) and seen = ref [] in
  let same = execute ~seen ~meter:replay ~mode:(T.Consume entries) twice |> result in
  need "replay charged or verified twice" (same.success && same.hfhe_transcript = entries && M.count replay = 2
    && M.cut replay = M.cut paid && !seen = !watch && same.effort_used = both.effort_used && used owner = middle);
  let flat = meter ~grant:(fun _ -> limit) (2 * price) and base = ref [] in
  let full = execute ~seen:base ~meter:flat ~mode:(T.Consume entries) twice |> result in
  need "fee cut not applied to guest fuel" (match !base, !seen with
    | [second; first], [paid_second; paid_first] ->
      first = paid_first && second - paid_second = 100 * price && full.effort_used = same.effort_used
    | _ -> false);
  let short = meter (2 * price - 1) in
  let refused = execute ~meter:short ~mode:T.Capture twice |> result in
  need "second check dispatched after refusal" (not refused.success && M.count short = 1
    && M.refusal short = Some M.reason && refused.hfhe_transcript = [List.hd entries] && used owner = middle + 1);
  let module E = Octra_circle_runtime.Circle_exec in
  let denied = E.failed_call_result M.reason in
  let link transcript = {denied.hfhe_binding with circle_id = "recipient"; transcript} in
  let binding flag checks entries =
    (E.bind_refusal ~program_result:flag ~checks link entries denied).hfhe_binding in
  let prefix = refused.hfhe_transcript in
  need "priced refusal lost completed checks" (binding false (Some short) prefix = link prefix);
  need "historical refusal binding changed" (binding false None prefix = denied.hfhe_binding
    && binding false (Some short) [] = denied.hfhe_binding && binding true None [] = link []);
  List.iter (fun session ->
    let prefix = refused.hfhe_transcript and second = List.nth entries 1 in
    let replay = meter (2 * price - 1) and before = K.stats owner in
    let replayed = execute ~session ~meter:replay ~mode:(T.Consume prefix) twice |> result in
    need "missing unpaid suffix changed refusal" (not replayed.success && replayed.hfhe_transcript = prefix
      && M.count replay = 1 && M.refusal replay = Some M.reason && M.cut replay = M.cut short);
    List.iter (fun bad ->
      match execute ~session ~meter:(meter (2 * price)) ~mode:(T.Consume bad) twice with
      | exception Octra_vm.Direct_exec.Receipt_mismatch "circle-checks" -> ()
      | _ -> failwith "affordable check accepted a missing or changed entry")
      [prefix; prefix @ [{second with response_hash = String.make 64 '0'}];
       prefix @ [{second with request_hash = String.make 64 '1'}]];
    let poor = meter (price - 1) in
    let no = execute ~session ~meter:poor ~mode:T.Direct [request] |> result in
    need "unpaid first check" (not no.success && M.count poor = 0 && M.refusal poor = Some M.reason);
    let busy = meter ~slot:(fun () -> false) (2 * price) in
    (match execute ~session ~meter:busy ~mode:T.Capture [request] with
    | exception C.Private_slots.Full -> ()
    | _ -> failwith "private slot exhaustion became a receipt");
    need "refusal changed prepared worker" (K.stats owner = before && M.count busy = 0 && M.refusal busy = None))
    [false; true]

let () =
  let key, (request, proof), (other, wrong) = sample Sys.argv.(1) in
  key_reads key;
  bad_key ();
  guest_refusal ();
  let path = Option.get (W.worker_path ()) in
  need "fresh verifier refused sample" (W.classified_outcome_result (W.run_process path proof) = Ok ());
  need "fresh verifier did not reject other key"
    (match W.classified_outcome_result (W.run_process path wrong) with Error (W.Proof_rejected _) -> true | _ -> false);
  let owner = worker () in
  exercise owner request;
  let charged = meter price in
  let no = execute ~meter:charged ~mode:T.Capture [other] |> result in
  need "warm false verdict" (not no.success && M.count charged = 1 && M.refusal charged = None
    && List.map (fun e -> e.T.result) no.hfhe_transcript = [Some false]);
  let before = K.stats owner and replay = meter price in
  let same = execute ~meter:replay ~mode:(T.Consume no.hfhe_transcript) [other] |> result in
  need "false verdict replayed as worker failure" (not same.success && same.error = no.error
    && same.hfhe_transcript = no.hfhe_transcript && M.count replay = 1 && M.refusal replay = None && K.stats owner = before);
  print_endline "status = pass test = circle_checks"