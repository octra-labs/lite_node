(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module T = Octra_core.Transaction
module Q = Octra_core.Tx_staging

let need reason value = if not value then failwith reason
let z = Z.of_int

let sender index = Printf.sprintf "oct%044d" index

let entry ?(op_type = T.Standard) fee from nonce = T.{from; to_ = sender 99; amount = Z.zero; nonce; ou = z fee;
  timestamp = 0.; signature = from ^ string_of_int nonce; public_key = None; message = None; op_type; encrypted_data = None}

let lookup ?(used = []) from = Some (Z.pow (z 10) 15, Option.value ~default:0 (List.assoc_opt from used))

let put ?(priced = true) ?head ?tx_limit ?seated ?market ?used tx =
  Result.map ignore (Q.add_smart ?head ~priced ?seated ?market ?tx_limit ~lookup:(lookup ?used) tx)

let present tx = Option.is_some (Q.find_by_hash (T.hash tx))

let market required = Q.Read (fun (tx : T.t) -> Z.geq tx.ou (z required))

let dropped tx = Option.fold ~none:"kept" ~some:(fun (_, detail, _, _, _, _, _, _) -> detail) (Q.lookup_dropped (T.hash tx))

let full = "staging full (insufficient evictable capacity)"

let blocked = "cannot enter the next block"

let order () = Q.get_epoch_txs ~capacity:Q.max_ou_per_epoch |> List.map (fun (tx : T.t) -> tx.from, tx.nonce)

let name (tx : T.t) = tx.from, tx.nonce

let shown rows = String.concat "," (List.map (fun (from, nonce) -> String.sub from (String.length from - 2) 2 ^ ":" ^ string_of_int nonce) rows)

let selection required =
  Fun.protect ~finally:Q.clear (fun () ->
    Q.clear ();
    let early = entry required (sender 1) 1 and late = entry (10 * required) (sender 2) 1 in
    let mark = entry ~op_type:T.ValidatorReady 99900 (sender 3) 1 in
    need "priced entries refused" (List.for_all (fun tx -> put tx = Ok ()) [early; late; mark]);
    need ("arrival order differs: " ^ shown (order ())) (order () = List.map name [mark; early; late]);
    let turn tx = Option.value ~default:(-1) (Q.turn_of (T.hash tx)) in
    let first = turn early in
    need "arrival turns differ" (0 < first && first < turn late && turn mark = 0);
    let raised = entry (2 * required) (sender 1) 1 in
    need "replacement refused" (put raised = Ok ());
    need ("replacement moved: " ^ shown (order ())) (order () = List.map name [mark; raised; late] && turn raised = first);
    Q.clear ();
    need "full pool entries refused" (put ~tx_limit:2 early = Ok () && put ~tx_limit:2 late = Ok ());
    let third = entry (50 * required) (sender 4) 1 in
    let refused = put ~tx_limit:2 third in
    need "full pool took an ordinary entry" (refused = Error "staging full (insufficient evictable capacity)");
    need "full pool refused a mark" (put ~tx_limit:2 mark = Ok ());
    need ("mark eviction differs: " ^ shown (order ())) (order () = List.map name [mark; early]
      && Q.find_by_hash (T.hash late) = None);
    Q.clear ();
    need "unpriced entries refused" (List.for_all (fun tx -> put ~priced:false tx = Ok ()) [early; late; mark]);
    need ("unpriced order differs: " ^ shown (order ())) (order () = List.map name [mark; late; early]
      && List.for_all (fun tx -> Q.turn_of (T.hash tx) = Some 0) [early; late; mark]);
    Q.clear ();
    need "unpriced full pool refused" (put ~priced:false ~tx_limit:2 early = Ok () && put ~priced:false ~tx_limit:2 late = Ok ());
    need ("unpriced eviction differs: " ^ shown (order ()))
      (put ~priced:false ~tx_limit:2 third = Ok () && order () = List.map name [third; late]
      && Q.find_by_hash (T.hash early) = None))

let classes required =
  Fun.protect ~finally:Q.clear (fun () ->
    Q.clear ();
    let turn tx = Option.value ~default:(-1) (Q.turn_of (T.hash tx)) in
    let early = entry required (sender 1) 1 and late = entry required (sender 2) 1 in
    need "class entries refused" (put early = Ok () && put late = Ok ());
    need "arrival count did not restart" (turn early = 1 && turn late = 2);
    let marked = entry ~op_type:T.ValidatorReady 99900 (sender 1) 1 in
    need "mark replacement refused" (put marked = Ok ());
    need ("mark replacement kept an arrival turn: " ^ shown (order ())) (turn marked = 0 && order () = List.map name [marked; late]);
    let plain = entry 120000 (sender 1) 1 in
    need "ordinary replacement refused" (put plain = Ok ());
    need ("ordinary replacement kept the mark turn: " ^ shown (order ())) (turn plain = 3 && order () = List.map name [late; plain]);
    Q.clear ();
    need "unpriced fill refused" (put ~priced:false ~tx_limit:2 early = Ok () && put ~priced:false ~tx_limit:2 late = Ok ());
    let mark = entry ~op_type:T.ValidatorReady 99900 (sender 3) 1 in
    need "mark refused by entries staged before the table" (put ~tx_limit:2 mark = Ok ());
    let kept = List.filter (fun tx -> Option.is_some (Q.find_by_hash (T.hash tx))) [early; late] in
    need ("mark eviction before the table differs: " ^ shown (order ()))
      (List.length kept = 1 && order () = List.map name (mark :: kept)))

let row ?(duty = false) turn (tx : T.t) =
  let wire_size = lazy (String.length (T.request_bytes (T.Exact tx))) in
  {Q.tx = Q.fixed tx; ou = tx.ou; key = tx.from ^ string_of_int tx.nonce; added_at = 0.;
   hash = T.hash tx; bytes = 100; wire_size; usage = Octra_core.Staging_bytes.{regular = 100; duty = 0}; turn; duty; preview = None}

let plan required =
  Fun.protect ~finally:Q.clear (fun () ->
    Q.clear ();
    let limits = Result.get_ok Q.byte_config and confirmed from = if from = sender 7 then 1 else 0 in
    let ready = row 1 (entry required (sender 1) 1) and gapped = row 2 (entry required (sender 2) 3)
    and cheap = row 3 (entry (required - 1) (sender 3) 1) and stray = row 4 (entry ~op_type:T.ValidatorReady 99900 (sender 6) 1)
    and seat = row ~duty:true 0 (entry ~op_type:T.ValidatorReady 99900 (sender 4) 2) and used = row 5 (entry required (sender 7) 1) in
    let rows = [ready; gapped; cheap; stray; seat; used] in
    let index = List.fold_left (fun index (entry : Q.entry) -> Q.Index.add (Q.index_key entry) entry index) Q.Index.empty rows in
    let pool : Q.pool = {index; size = List.length rows; cost = z (6 * required); space = Octra_core.Staging_bytes.{regular = 600; duty = 0}} in
    let stuck = Q.stuck ~confirmed (market required) index in
    let keys = List.map (fun (entry : Q.entry) -> entry.hash) in
    need "stuck entries differ" (keys stuck = keys [stray; cheap; gapped]);
    let plan ?(from = sender 5) ?(nonce = 1) tx_limit = Q.plan limits ~tx_limit ~ou_limit:Q.max_ou ~confirmed ~blocked:(lazy stuck) pool
      (Q.fixed (entry required from nonce)) ~ou:(z required) ~usage:Octra_core.Staging_bytes.{regular = 100; duty = 0} in
    need "plan victims differ" (Result.map keys (plan 6) = Ok [stray.hash] && Result.map keys (plan 5) = Ok [stray.hash; cheap.hash]
      && Result.map keys (plan 4) = Ok [stray.hash; cheap.hash; gapped.hash] && plan 3 = Error full && Result.map keys (plan 7) = Ok []);
    need "plan took an own entry" (Result.map keys (plan ~from:(sender 6) ~nonce:2 5) = Ok [cheap.hash; gapped.hash]);
    need "plan changed the pool" (Q.staging_size () = 0))

let room required =
  Fun.protect ~finally:Q.clear (fun () ->
    Q.clear ();
    let push ?used tx = put ~tx_limit:3 ~market:(market required) ?used tx in
    let ready = entry required (sender 21) 1 and gapped = entry required (sender 2) 2 and cheap = entry (required - 1) (sender 3) 1 in
    need "room entries refused" (List.for_all (fun tx -> push tx = Ok ()) [ready; gapped; cheap]);
    let first = entry required (sender 4) 1 and second = entry required (sender 5) 1 and third = entry required (sender 6) 1 in
    need ("entry under the price kept: " ^ shown (order ())) (push first = Ok () && not (present cheap) && present gapped);
    need ("gapped entry kept: " ^ shown (order ())) (push second = Ok () && not (present gapped));
    need "full pool of includable entries took an entry" (push third = Error full);
    need ("used nonce evicted: " ^ shown (order ())) (push ~used:[sender 21, 1] third = Error full && present ready);
    need ("drop reason differs: " ^ dropped cheap) (List.for_all (fun tx -> dropped tx = blocked) [gapped; cheap] && dropped ready = "kept");
    Q.clear ();
    need "unreached pool evicted an entry" (List.for_all (fun tx -> put ~tx_limit:3 tx = Ok ()) [ready; gapped; cheap]
      && put ~tx_limit:3 first = Error full))

let keeps required =
  Fun.protect ~finally:Q.clear (fun () ->
    Q.clear ();
    let push ?seated tx = put ~tx_limit:3 ~market:(market required) ?seated tx in
    let mark = entry ~op_type:T.ValidatorReady 99900 (sender 8) 2 and early = entry required (sender 1) 1 and late = entry required (sender 2) 1 in
    need "duty pool entries refused" (push ~seated:true mark = Ok () && push early = Ok () && push late = Ok ());
    need ("ordinary entry evicted a duty entry: " ^ shown (order ())) (push (entry required (sender 3) 1) = Error full && present mark);
    Q.clear ();
    let cheap = entry (required - 1) (sender 3) 1 and second = entry required (sender 9) 2 and third = entry required (sender 9) 3 in
    need "own pool entries refused" (List.for_all (fun tx -> push tx = Ok ()) [cheap; second; third]);
    need ("own later nonce evicted: " ^ shown (order ())) (push (entry required (sender 9) 1) = Ok ()
      && present second && present third && not (present cheap) && dropped cheap = blocked))

let future required =
  Fun.protect ~finally:Q.clear (fun () ->
    Q.clear ();
    let market = market required and next nonce = entry required (sender 7) nonce in
    need "gapped entries refused" (List.for_all (fun nonce -> put ~market (next nonce) = Ok ()) (List.init 16 (( + ) 2)));
    need "seventeenth gapped entry staged" (put ~market (next 18) = Error "too many future nonces from the sender");
    need "missing nonce refused" (put ~market (next 1) = Ok () && put ~market (next 18) = Ok ());
    Q.clear ();
    need "unpriced pool limited future nonces" (List.for_all (fun nonce -> put ~priced:false ~market (next nonce) = Ok ())
      (List.init 17 (( + ) 2))))

let seats required =
  Fun.protect ~finally:Q.clear (fun () ->
    Q.clear ();
    let put ?seated tx = put ~tx_limit:3 ~market:(market required) ?seated tx in
    let turn tx = Option.value ~default:(-1) (Q.turn_of (T.hash tx)) in
    let ready ?(nonce = 1) index = entry ~op_type:T.ValidatorReady 99900 (sender index) nonce in
    let pulse = ready 4 and cheap = entry (required - 1) (sender 1) 1 and late = entry required (sender 2) 1 in
    need "seat entries refused" (put ~seated:false pulse = Ok () && put cheap = Ok () && put late = Ok ());
    need "pulse outside the set got duty terms" (turn pulse = 1 && (Q.staging_bytes ()).duty = 0);
    let plain = entry required (sender 6) 1 in
    need ("pulse outside the set kept: " ^ shown (order ())) (put plain = Ok () && not (present pulse) && present cheap
      && dropped pulse = blocked);
    let mark = ready 3 in
    need "seated mark refused" (put ~seated:true mark = Ok () && turn mark = 0 && (Q.staging_bytes ()).duty > 0);
    need ("seated mark evicted an includable entry: " ^ shown (order ())) (not (present cheap) && present late && present plain
      && dropped cheap = blocked);
    let other = ready 5 in
    need ("seated mark without stuck entries refused: " ^ shown (order ())) (put ~seated:true other = Ok () && not (present plain)
      && dropped plain = "evicted by duty transaction"))

let orders required =
  Fun.protect ~finally:Q.clear (fun () ->
    Q.clear ();
    let ready = entry required (sender 1) 1 and cheap = entry (required - 1) (sender 3) 1 in
    let reserved = {(entry required (sender 9) 1) with ou = Q.Reserved {limits = T.{max_fee = z required; vm_budget = z 10};
      held = z required; parent = "parent"}} in
    let stage ?market () = Q.stage ~priced:true ?market ~tx_limit:2 ~hash:"order" ~bytes:100 ~ou:(z required)
      ~accept:(fun () -> Ok ()) ~lookup reserved in
    need "order pool entries refused" (put ~tx_limit:2 ready = Ok () && put ~tx_limit:2 cheap = Ok ());
    need "order without the price view took a full pool" (Result.map ignore (stage ()) = Error full);
    need ("order kept an entry under the price: " ^ shown (order ())) (Result.is_ok (stage ~market:(market required) ())
      && not (present cheap) && present ready && dropped cheap = blocked))

let queue required =
  Fun.protect ~finally:Q.clear (fun () ->
    Q.clear ();
    let ready = entry required (sender 1) 1 and cheap = entry (required - 1) (sender 3) 1 in
    need "queue entries refused" (put ready = Ok () && put cheap = Ok ());
    let fits (tx : T.t) = Z.geq tx.ou (z required) in
    let state tx = Q.queue_state ~fits ~confirmed:0 (T.hash tx) in
    need "queue state under the price differs" (match state cheap, state ready, Q.queue_state ~confirmed:0 (T.hash cheap) with
      | Some (Q.Wait_price _), Some (Q.Ready _), Some (Q.Ready _) -> true | _ -> false))

let memo required =
  Fun.protect ~finally:Q.clear (fun () ->
    Q.clear ();
    let push tx = put ~head:7L ~tx_limit:3 ~market:(market required) tx in
    let early = entry required (sender 1) 1 and late = entry required (sender 2) 1 and next = entry required (sender 3) 1 in
    need "memo entries refused" (List.for_all (fun tx -> push tx = Ok ()) [early; late; next]);
    need "memo pool took an entry" (push (entry required (sender 4) 1) = Error full);
    let cheap = entry (required - 1) (sender 5) 1 in
    need "memo replacement refused" (Q.remove_by_hash (T.hash next) && push cheap = Ok ());
    need ("memo kept the old stuck list: " ^ shown (order ())) (push (entry required (sender 4) 1) = Ok () && not (present cheap));
    Q.clear ();
    let floor = "OCTRA_STEALTH_MIN_OU" in
    let prior = Sys.getenv_opt floor in
    Unix.putenv floor (Z.to_string (Z.sub Q.max_ou (z 1500)));
    let wide = put (entry ~op_type:T.StealthOp 1 (sender 6) 1) in
    Unix.putenv floor (Option.value prior ~default:"");
    need "wide entry refused" (wide = Ok ());
    need "room check differs" (Q.spare (entry required (sender 7) 1) && not (Q.spare (entry ~op_type:T.EncryptOp 3000 (sender 7) 1))))

let sized required =
  Fun.protect ~finally:Q.clear (fun () ->
    Q.clear ();
    let zero = Q.fixed (entry required (sender 1) 1) in
    need "entry without bytes staged" (match Q.stage ~priced:false ~hash:"zero" ~bytes:0 ~ou:(z required)
      ~accept:(fun () -> Ok ()) ~lookup zero with
      | exception Invalid_argument _ -> true
      | _ -> false))

let () =
  selection 1062;
  classes 1062;
  plan 1062;
  room 1062;
  keeps 1062;
  future 1062;
  seats 1062;
  orders 1062;
  queue 1062;
  memo 1062;
  sized 1062;
  print_endline "event = pool_turn order = arrival mark = first replacement = kept classes = turned plan = pure early_entries = evicted full = refused_ordinary unpriced = rate room = blocked_evicted kept = duty_own future = 16 seats = members orders = evicted queue = wait_price memo = renewed sized = refused"