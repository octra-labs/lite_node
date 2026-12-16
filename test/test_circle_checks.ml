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
      let request = C.Circle_wasm_codec.encode_request ~method_name:"fhe_verify_keyed"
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
let grant ou = 10_000_000 + 100 * Z.to_int ou
let limit = grant (Z.of_int (2 * price))

let meter ?(slot = fun () -> true) ?(grant = grant) ou =
  M.create ~work:L.check_work ~price:(Z.of_int price) ~ou:(Z.of_int ou) ~grant ~slot

let host ?(seen = ref []) ~meter ~mode ~call ~code storage_tbl =
  let work, start = Checks.budget meter in
  let check = Some (work, fun fuel -> seen := fuel :: !seen; start fuel) in
  Lwt_main.run (Checks.with_receipt "circle-checks" (fun () ->
    H.execute_checked ~enhanced_update:false ~host_name:None ~check ~call ~table_mode:Active ~inspect_mode:Active ~proof_mode:Active
    ~code_b64:(Base64.encode_exn code) ~export_name:"octra_update"
    ~request_bytes:(C.Circle_wasm_codec.encode_request ~method_name:"check" [] |> P.unwrap)
    ~storage_tbl ~storage_cache_key:None ~caller:"caller" ~address:"circle" ~tx_hash:"circle-checks"
    ~current_epoch:1 ~hfhe_caps:["fhe_verify_keyed"] ~hfhe_pubkeys:[] ~hfhe_active_key:None ~hfhe_strict:true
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
  let request = C.Circle_wasm_codec.encode_request ~method_name:"fhe_verify_keyed"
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
  Printf.printf "event = circle_checks effort = %d limit = %d\n%!" both.effort_used limit;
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

let deterministic_refusals () =
  let module F = Pvac_ffi in
  let module B = C.Crypto.FheBalance in
  let seed = Bytes.make 32 '\064' in
  let pk, sk = F.keygen_from_seed (F.default_params ()) seed in
  let public = F.serialize_pubkey pk |> Bytes.to_string |> Base64.encode_exn in
  let secret = F.serialize_seckey sk |> Bytes.to_string |> Base64.encode_exn in
  let active = Some ("test", public, secret) in
  let cipher = F.enc_value_seeded pk sk 1L seed in
  let overflow = F.ct_add_const ~math:true pk cipher Int64.max_int 0L in
  let multi = F.enc_values_seeded pk sk [|1L; 2L|] seed in
  let request method_name args = C.Circle_wasm_codec.encode_request ~method_name args |> P.unwrap in
  let run ?(mode = T.Direct) wire =
    let code = P.host_code ~request:wire () in
    let storage = Hashtbl.create 1 in
    let answer = Lwt_main.run (H.execute_checked ~enhanced_update:false ~host_name:None
      ~check:None ~call:None ~table_mode:Active ~inspect_mode:Active ~proof_mode:Active
      ~code_b64:(Base64.encode_exn code) ~export_name:"octra_update"
      ~request_bytes:(request "check" []) ~storage_tbl:storage ~storage_cache_key:None
      ~caller:"caller" ~address:"circle" ~tx_hash:"circle-refusal"
      ~current_epoch:1 ~hfhe_caps:["fhe_encrypt"; "fhe_decrypt"; "fhe_pedersen"]
      ~hfhe_pubkeys:[] ~hfhe_active_key:active ~hfhe_strict:true
      ~keyed:true ~math:true ~float_mode:Active ~hfhe_mode:mode
      ~public_reads:[] ~fuel_limit:20_000_000 ~is_view:false ~update_policy:true) in
    answer, storage in
  let valid = request "fhe_pedersen"
    [`Int 1; `String (Base64.encode_exn (Bytes.to_string seed))] in
  let rejected = [
    "encrypt_negative", "fhe_encrypt", "invalid amount", request "fhe_encrypt"
      [`Int (-1); `String (Base64.encode_exn (Bytes.to_string seed))];
    "pedersen_negative", "fhe_pedersen", "invalid amount", request "fhe_pedersen"
      [`Int (-1); `String (Base64.encode_exn (Bytes.to_string seed))];
    "decrypt_overflow", "fhe_decrypt", "hfhe operation rejected",
      request "fhe_decrypt" [`String (B.encode_cipher overflow)];
    "decrypt_slots", "fhe_decrypt", "hfhe slot count mismatch",
      request "fhe_decrypt" [`String (B.encode_cipher multi)];
  ] in
  List.iter (fun (name, method_name, reason, wire) ->
    let answer, storage = run wire in
    (match answer with
    | Ok result ->
      need (Printf.sprintf "%s result differs success = %b error = %s storage = %b"
        name result.success (Option.value ~default:"none" result.error)
        (Option.is_some (Hashtbl.find_opt result.storage_tbl "counter")))
        (not result.success && Option.fold ~none:false
          ~some:(String.ends_with ~suffix:reason) result.error)
    | Error error -> failwith (name ^ " became " ^ H.error_message error));
    need (name ^ " changed input storage") (Hashtbl.find_opt storage "counter" = None);
    let replay mode = match fst (run ~mode wire) with
      | Ok result -> result
      | Error error -> failwith (name ^ ": " ^ H.error_message error) in
    let captured = replay T.Capture in
    let entries = captured.hfhe_transcript in
    need (name ^ " refusal entry missing") (match entries with
      | [e] -> e.method_name = method_name && e.result = None | _ -> false);
    let applied = replay (T.Consume entries) in
    need (name ^ " refusal replay differs") (not applied.success && not captured.success
      && captured.error = Some ("wasm export trapped: " ^ reason) && applied.error = captured.error
      && applied.hfhe_transcript = entries && applied.effort_used = captured.effort_used);
    let following, _ = run valid in
    match following with
    | Ok result -> need (name ^ " blocked the following call: "
      ^ Option.value ~default:"none" result.error) result.success
    | Error error -> failwith (name ^ " blocked the following call: " ^ H.error_message error))
    rejected;
  let module S = C.Store_irmin in
  let module E = Octra_circle_runtime.Circle_exec in
  let module VM = Octra_vm.Program_vm in
  Test_workspace.with_dir "circle-hfhe-refusals" (fun root ->
  let store = Lwt_main.run (S.open_store (Filename.concat root "irmin")) in
  Fun.protect ~finally:(fun () -> Lwt_main.run (S.close store)) (fun () ->
    let ctx = {VM.default_ctx with
      current_epoch = 1_663_000; proof_exec = Active; proof_key = Active;
      fhe_work = Active; math = true; circle_hfhe_key_id = Some "test";
      get_fhe_keypair = (fun _ -> Some (C.Fhe_image.of_key pk, Bytes.to_string (F.serialize_seckey sk)));
      fhe_memory = Some (Octra_vm.Fhe_memory.create ())} in
    List.iteri (fun index (name, method_name, reason, wire) ->
      let circle = "octHFHE_REFUSAL_" ^ string_of_int index in
      ignore (P.install store "caller" circle C.Circles.Wasm (P.host_code ~request:wire ()));
      let runtime = Lwt_main.run (E.load_runtime_hfhe_ctx ctx store circle "caller") |> P.unwrap in
      let caps = E.wasm_hfhe_caps_of_runtime_ctx
        ~has_active_keypair:(Option.is_some (E.wasm_active_key runtime.exec_ctx)) runtime.exec_ctx in
      need (name ^ " missing HFHE policy: " ^ String.concat "," caps)
        (List.mem "fhe_encrypt" caps && List.mem "fhe_decrypt" caps
         && List.mem "fhe_pedersen" caps);
      let before = Lwt_main.run (S.get_tree_hash_at_path store ["circles"; circle]) in
      let result = Lwt_main.run (E.execute_call ~ctx ~limit:20_000_000
        store circle method_name [] "caller" Z.zero) in
      need (name ^ " did not return a Circle refusal")
        (not result.receipt.success && Option.fold ~none:false
          ~some:(String.ends_with ~suffix:reason) result.receipt.error
         && result.receipt.effort_used > 0);
      need (name ^ " changed Circle state")
        (Lwt_main.run (S.get_tree_hash_at_path store ["circles"; circle]) = before))
      rejected;
    let circle = "octHFHE_FOLLOWING" in
    ignore (P.install store "caller" circle C.Circles.Wasm (P.host_code ~request:valid ()));
    let following = Lwt_main.run (E.execute_call ~ctx ~limit:20_000_000
      store circle "fhe_pedersen" [] "caller" Z.zero) in
    need ("following Circle call refused: "
      ^ Option.value ~default:"none" following.receipt.error) following.receipt.success))

let () =
  if Array.length Sys.argv = 2 && Sys.argv.(1) = "--deterministic" then begin
    deterministic_refusals ();
    print_endline "status = pass test = circle_hfhe_refusals"
  end else begin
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
  end