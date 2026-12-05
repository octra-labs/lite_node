(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_core
module V = Octra_vm
module VM = V.Program_vm
module M = V.Check_meter
module W = C.Pvac_verify_worker
module K = C.Proof_keeper
module L = C.Resource_lanes
module S = C.Private_slots
module T = C.Transaction

let need reason value = if not value then failwith ("test_check_meter: " ^ reason)

let read path =
  let input = open_in_bin path in
  Fun.protect ~finally:(fun () -> close_in input) (fun () ->
    let field () = really_input_string input (input_binary_int input) in
    let keys = Array.init 3 (fun _ -> field ()) in
    let cipher = field () in
    let point = field () in
    let proofs = Array.init 4 (fun _ -> Array.init 3 (fun _ -> field ())) in
    need "sample bytes" (pos_in input = in_channel_length input);
    [keys.(0); cipher; proofs.(2).(1); point])

let grant left = Z.to_int (L.granted L.Program left)

let price = Z.of_int 3000

let expected ou = List.filter_map (fun k ->
  let left = ou - k * 3000 in
  if left < 0 then None else Some (min 10_000_000 (max 1_000_000 (1000 * left)))) (List.init 8 (fun k -> k + 1))

let decisions () =
  let step ~ou ~count ~limit ~used ~frame () =
    M.next ~price ~ou:(Z.of_int ou) ~grant ~count ~limit ~used ~frame in
  let series ou =
    let rec walk count limit found =
      if count = 8 then List.rev found
      else match step ~ou ~count ~limit ~used:0 ~frame:limit () with
        | M.Started {count; limit; _} -> walk count limit (limit :: found)
        | M.Refused _ -> List.rev found in
    walk 0 (grant (Z.of_int ou)) [] in
  List.iter (fun ou -> need ("grant series ou = " ^ string_of_int ou) (series ou = expected ou))
    [5999; 6000; 10_000; 20_000; 24_000];
  need "fee refusal" (step ~ou:5999 ~count:1 ~limit:2_999_000 ~used:0 ~frame:2_999_000 () = M.Refused M.reason);
  need "work refusal" (step ~ou:10_000 ~count:0 ~limit:10_000_000 ~used:7_000_001 ~frame:10_000_000 () = M.Refused M.reason);
  need "work at the grant" (step ~ou:10_000 ~count:0 ~limit:10_000_000 ~used:7_000_000 ~frame:10_000_000 ()
    = M.Started {count = 1; limit = 7_000_000; cut = 3_000_000});
  let closed = M.closed ~work:L.check_work in
  need "closed meter started" (not (M.start closed ~used:0 ~frame:10_000_000) && M.count closed = 0
    && M.refusal closed = Some M.unpriced && M.counted closed = None && M.cut closed = 0)

let tx from op_type = T.{from; to_ = from; public_key = None; amount = Z.zero; nonce = 1; ou = Z.zero;
  timestamp = 0.; signature = ""; op_type; message = None; encrypted_data = None}

let slots () =
  let take slots tx = S.reserve slots tx in
  let split = S.create ~keys:S.fhe_units {fhe = S.pvac_units; stealth = S.pvac_units} in
  let a = tx "a" T.EncryptOp and b = tx "b" T.EncryptOp and c = tx "c" T.EncryptOp in
  let two = Option.get (take (Option.get (take split a)) b) in
  need "third pvac unit" (take two c = None);
  need "key unit beside pvac" (Option.is_some (take two (tx "d" T.KeySwitch)));
  let keyed = Option.get (take split (tx "d" T.KeySwitch)) in
  need "second key unit" (take keyed (tx "e" T.KeySwitch) = None && take keyed (tx "e" T.CircleBalanceCellPut) = None);
  need "key unit takes no pvac" (Option.is_some (take (Option.get (take keyed a)) b));
  let prior = Option.get (take (Option.get (take (S.create {fhe = 2; stealth = 2}) a)) b) in
  need "prior cell unit" (Option.is_some (take prior (tx "e" T.CircleBalanceCellPut)));
  need "prior key unit" (take prior (tx "e" T.KeySwitch) = None)

let program checks suffix =
  Array.concat [[|VM.FHE_DESER_PK (5, 1); VM.FHE_DESER (6, 2)|]; Array.make checks (VM.FHE_VERIFY_BOUND (0, 5, 6, 3, 4)); suffix]

let ending = [|VM.LDI (0, VM.VBool true); VM.STOP|]

let context ?checks async = {VM.default_ctx with math = true; async_exec = async; proof_key = C.Rule_graph.Active;
  proof_exec = C.Rule_graph.Active; fhe_work = C.Rule_graph.Active; checks}

let state ?(limit = 40_000_000) ~ctx inputs =
  let st = VM.create_state ~ctx ~limit ~caller:"caller" ~origin:"caller" ~address:"program" ~value:Z.zero
    ~storage:(Hashtbl.create 1) () in
  List.iteri (fun index value -> st.regs.(index + 1) <- VM.VBytes (Base64.encode_exn value)) inputs;
  st

let execute st code = Lwt_main.run (VM.run_async ~view_seconds:(W.timeout_seconds ()) st code)

let meter ?(ou = 1_000_000) () = M.create ~work:L.check_work ~price ~ou:(Z.of_int ou) ~grant ~slot:(fun () -> true)

let effort ?checks inputs checks_run =
  let st = state ~ctx:(context ?checks true) inputs in
  need "effort run failed" (execute st (program checks_run ending) && not st.reverted);
  st.effort_used

let counts inputs =
  List.iter (fun checks ->
    let m = meter () in
    let st = state ~ctx:(context ~checks:m true) inputs in
    need "checked program failed" (execute st (program checks [|VM.STOP|]) && not st.reverted);
    need ("count differs = " ^ string_of_int (M.count m)) (M.count m = checks);
    need "checked verdict" (checks = 0 || st.regs.(0) = VM.VBool true)) [0; 1; 2];
  let m = meter () in
  let st = state ~ctx:(context ~checks:m true) inputs in
  need "revert after check" (not (execute st (program 1 [|VM.REVERT|])) && M.count m = 1 && M.refusal m = None);
  let m = meter () in
  let base = context ~checks:m true in
  let rec ctx = {base with VM.call_async = (fun _ _ _ _ (scope : VM.call_scope) ->
    let child = VM.create_state ~ctx ~depth:scope.depth ~limit:(Option.value scope.limit ~default:1_000_000)
      ~caller:"program" ~origin:"caller" ~address:"child" ~value:Z.zero ~storage:(Hashtbl.create 1) () in
    List.iteri (fun index value -> child.regs.(index + 1) <- VM.VBytes (Base64.encode_exn value)) inputs;
    Lwt.map (fun ok -> if ok && not child.reverted
      then Ok VM.{return_value = child.regs.(0); effort_used = child.effort_used; events = []}
      else Error "child failed") (VM.run_async child (program 1 [|VM.STOP|])))} in
  let st = state ~ctx inputs in
  let nested = program 1 [|VM.LDI (7, VM.VString "child"); VM.LDI (8, VM.VString "run");
    VM.XCALL (9, 7, 8, 0, 0); VM.STOP|] in
  need "nested program failed" (execute st nested && not st.reverted);
  need ("nested count differs = " ^ string_of_int (M.count m)) (M.count m = 2);
  let prior = effort inputs 1 - effort inputs 0 in
  let metered = effort ~checks:(meter ()) inputs 1 - effort ~checks:(meter ()) inputs 0 in
  need ("prior check work differs = " ^ string_of_int prior) (prior = 5_000_000);
  need ("metered check work differs = " ^ string_of_int metered) (metered = L.check_work);
  let m = meter ~ou:5999 () in
  let st = state ~limit:(grant (Z.of_int 5999)) ~ctx:(context ~checks:m true) inputs in
  need "fee refusal run" (not (execute st (program 2 ending)) && M.count m = 1 && M.refusal m = Some M.reason);
  let linear left = 1000 * Z.to_int left in
  let m = M.create ~work:L.check_work ~price ~ou:(Z.of_int 3001) ~grant:linear ~slot:(fun () -> true) in
  let st = state ~limit:(linear (Z.of_int 3001)) ~ctx:(context ~checks:m true) inputs in
  need "work refusal run" (not (execute st (program 1 ending)) && M.count m = 0 && M.refusal m = Some M.reason);
  let work = effort ~checks:(meter ()) inputs 2 in
  let quoted = 2 * 3000 + (if work <= 1_000_000 then 0 else (work + 999) / 1000) in
  let run ou =
    let m = meter ~ou () in
    let st = state ~limit:(grant (Z.of_int ou)) ~ctx:(context ~checks:m true) inputs in
    let passed = execute st (program 2 ending) && not st.reverted in
    passed, M.count m, M.refusal m in
  let fits = run quoted and short = run (quoted - 1) in
  let shown (passed, count, reason) = Printf.sprintf "%b %d %s" passed count (Option.value reason ~default:"none") in
  need ("quoted run differs work = " ^ string_of_int work ^ " quoted = " ^ shown fits ^ " short = " ^ shown short)
    (fits = (true, 2, None));
  need "short run differs" (short = (false, 1, Some M.reason));
  let _, count, reason = short in
  Printf.printf "event = check_counts work = %d quoted = %d prior = %d metered = %d short_count = %d short_reason = %s\n%!"
    work quoted prior metered count (Option.value reason ~default:"work")

let copied inputs =
  let heavy = [|VM.LDI (10, VM.VInt Z.zero); VM.LDI (11, VM.VInt (Z.of_int 100_000)); VM.LDI (12, VM.VInt Z.one);
    VM.ADD (10, 10, 12); VM.LT (13, 10, 11); VM.JIF (13, 6); VM.LDI (0, VM.VBool true); VM.STOP|] in
  let whole = effort ~checks:(meter ()) inputs 1 in
  let work =
    let st = state ~ctx:(context ~checks:(meter ()) true) inputs in
    need "heavy run failed" (execute st (program 1 heavy) && not st.reverted);
    st.effort_used in
  let after = work - whole in
  let run ou =
    let m = meter ~ou () in
    let st = state ~limit:(grant (Z.of_int ou)) ~ctx:(context ~checks:m false) inputs in
    let st = {st with VM.ctx = {st.VM.ctx with async_exec = true}} in
    let passed = execute st (program 1 heavy) && not st.reverted in
    passed, M.count m, M.refusal m in
  let quoted = 3000 + (work + 999) / 1000 in
  let fits = run quoted and short = run (quoted - 1) in
  need ("work after the check differs after = " ^ string_of_int after ^ " work = " ^ string_of_int work)
    (after >= 1000 && work > 1_000_000);
  need ("copied frame quoted run differs work = " ^ string_of_int work) (fits = (true, 1, None));
  need ("copied frame kept its grant work = " ^ string_of_int work) (short = (false, 1, None));
  let m = M.closed ~work:L.check_work in
  let st = state ~ctx:(context ~checks:m true) inputs in
  let closed = not (execute st (program 1 ending)) && M.count m = 0 && M.refusal m = Some M.unpriced in
  need "closed meter check ran" closed;
  Printf.printf "event = check_copy work = %d after = %d quoted = %d closed = %b\n%!" work after quoted closed

let grown inputs =
  let m () = meter ~ou:20_000 () in
  let adds count = Array.make count (VM.FHE_ADD (6, 5, 6, 6)) in
  let measure count suffix =
    let st = state ~ctx:(context ~checks:(m ()) true) inputs in
    let ok = execute st (program 0 (Array.append (adds count) suffix)) in
    st, ok in
  let rec find count =
    if count > 14 then failwith "test_check_meter: large cipher not reached" else
    let st, ok = measure count [|VM.STOP|] in
    need ("grown cipher run failed count = " ^ string_of_int count) (ok && not st.reverted);
    let cipher = Option.get (VM.to_cipher st.regs.(6)) in
    let shape = VM.fhe_view_shape cipher and words = C.Fhe_image.cipher_words cipher in
    let copy = Option.get (V.Fhe_view_policy.work V.Fhe_view_policy.Copy ~base:0 ~left_words:words ~right_words:words
      ~product_words:0 ~sample_work:0 ~left:shape ~right:shape) in
    if copy > L.check_work then count, st.effort_used, copy else find (count + 1) in
  let count, before, copy = find 0 in
  let st, _ = measure count [|VM.FHE_VERIFY_BOUND (0, 5, 6, 3, 4); VM.STOP|] in
  let charged = st.effort_used - before + 1 in
  need ("grown cipher check work differs charged = " ^ string_of_int charged ^ " copy = " ^ string_of_int copy)
    (st.reverted && charged = copy);
  Printf.printf "event = check_copy_work adds = %d copy = %d charged = %d\n%!" count copy charged

let wait_ready owner =
  let deadline = Unix.gettimeofday () +. 120. in
  let rec loop () = match K.phase owner with
    | C.Proof_warm.Ready _ -> ()
    | C.Proof_warm.Closed -> failwith "test_check_meter: proof slot closed"
    | _ when Unix.gettimeofday () >= deadline -> failwith "test_check_meter: proof slot not ready"
    | _ -> Thread.delay 0.01; loop () in
  loop ()

let slot () =
  W.start_prepared ~workers:1 ();
  let owner = Option.get (K.current (Option.get (W.worker_path ()))) in
  wait_ready owner;
  owner

let warm owner inputs =
  let run async =
    let m = meter () in
    let st = state ~ctx:(context ~checks:m async) inputs in
    let code = program 1 ending in
    need "warm run failed" ((if async then execute st code else VM.run st code) && not st.reverted);
    st.regs.(0), M.count m in
  let before = K.stats owner in
  let sync = run false in
  let middle = K.stats owner in
  let async = run true in
  let after = K.stats owner in
  need "sync check skipped the warm slot" (middle.prepared + middle.reused > before.prepared + before.reused);
  need "async check skipped the warm slot" (after.reused = middle.reused + 1);
  need "warm verdict differs" (sync = async && fst sync = VM.VBool true && snd sync = 1);
  Printf.printf "event = check_warm prepared = %d reused = %d count = %d\n%!" after.prepared after.reused (snd async)

let clock owner inputs samples =
  let st = state ~ctx:(context true) inputs in
  need "clock keys failed" (execute st (program 0 [|VM.STOP|]));
  let key = st.regs.(5) and cipher = st.regs.(6) in
  let once () =
    let check = state ~ctx:(context ~checks:(meter ()) true) inputs in
    check.regs.(5) <- key;
    check.regs.(6) <- cipher;
    let started = Unix.gettimeofday () in
    need "clock check failed" (execute check [|VM.FHE_VERIFY_BOUND (0, 5, 6, 3, 4); VM.STOP|]);
    need "clock verdict differs" (check.regs.(0) = VM.VBool true);
    (Unix.gettimeofday () -. started) *. 1000. in
  ignore (once ());
  let before = K.stats owner in
  let times = List.sort compare (List.init samples (fun _ -> once ())) in
  let after = K.stats owner in
  need "clock checks were not reused" (after.reused - before.reused = samples);
  let median = List.nth times (samples / 2) in
  let work = int_of_float (Float.ceil (median *. 1_400_000. /. 190.)) in
  Printf.printf "event = check_clock samples = %d median_ms = %.3f min_ms = %.3f max_ms = %.3f work = %d\n%!"
    samples median (List.hd times) (List.nth times (samples - 1)) work

let () =
  match Array.to_list Sys.argv with
  | [_; path] ->
    let inputs = read path in
    decisions ();
    slots ();
    let owner = slot () in
    counts inputs;
    copied inputs;
    grown inputs;
    warm owner inputs;
    print_endline "status = pass test = check_meter"
  | [_; path; "--clock"; count] ->
    let samples = int_of_string count in
    need "sample count" (samples >= 20 && samples mod 2 = 1);
    clock (slot ()) (read path) samples
  | _ -> failwith "test_check_meter: sample path required"