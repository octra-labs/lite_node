(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_core
module L = C.Ledger
module S = C.Store_irmin

let require why value = if not value then failwith why
let ok = function Ok value -> value | Error why -> failwith why
let run = Lwt_main.run

let temp_dir () =
  let path = Filename.temp_file "ledger_thaw_owned" "" in
  Sys.remove path;
  Unix.mkdir path 0o700;
  path

let account_text (a : L.account) = Yojson.Safe.to_string (L.account_to_yojson a)

let dump l =
  L.fold (fun addr a acc -> (addr ^ "=" ^ account_text a) :: acc) l []

let summary l =
  (dump l, Z.to_string (L.get_total_supply l), L.active_count l, L.length l)

let addr i = Printf.sprintf "octThawTest%05d" i

let result_text = function
  | Ok () -> "ok"
  | Error why -> "error:" ^ why

let transfer_text = function
  | Ok () -> "ok"
  | Error (L.Debit_rejected why) -> "debit:" ^ why
  | Error (L.Credit_rejected why) -> "credit:" ^ why

let apply l ~accounts rnd =
  let pick () = addr (Random.State.int rnd (accounts + 8)) in
  let amount () = Z.of_int (Random.State.int rnd 5_000) in
  let current_nonce a = match L.find_opt l a with Some x -> x.L.nonce | None -> 0 in
  match Random.State.int rnd 11 with
  | 0 -> "credit " ^ result_text (L.credit l (pick ()) (amount ()))
  | 1 ->
    let a = pick () in
    let cipher = if Random.State.bool rnd then Some "hfhe_v1test" else None in
    "credit_enc " ^ result_text (L.credit ?encrypted_balance:cipher l a (amount ()))
  | 2 ->
    let a = pick () in
    let nonce = current_nonce a + (if Random.State.int rnd 5 = 0 then 2 else 1) in
    "debit " ^ result_text (L.debit l a (amount ()) nonce)
  | 3 | 4 ->
    let from = pick () and to_ = pick () in
    let nonce = current_nonce from + (if Random.State.int rnd 6 = 0 then 0 else 1) in
    "transfer " ^ transfer_text
      (L.transfer l ~from ~to_ ~amount:(amount ()) ~fee:(Z.of_int (Random.State.int rnd 10)) nonce)
  | 5 -> "add " ^ result_text (L.add_account l (pick ()) (amount ()))
  | 6 -> L.register_public_key l (pick ()) "pk-test"; "register"
  | 7 -> "debit_only " ^ result_text (L.debit_amount_only l (pick ()) (amount ()))
  | 8 -> "begin " ^ result_text (L.begin_journal l)
  | 9 ->
    if Random.State.bool rnd then "abort " ^ result_text (L.abort_journal l)
    else "commit " ^ result_text (L.commit_journal l)
  | _ ->
    let a = pick () in
    "read " ^ Option.fold ~none:"none" ~some:account_text (L.find_opt l a)

let flushed_root store l =
  run (S.begin_epoch_batch store);
  run (L.flush_dirty_lwt l);
  run (S.commit_epoch_batch store "thaw_owned_test");
  run (S.state_hash store)

let detached_view base head = C.State_preview.view base (run (S.Store.of_commit head))

let () =
  let accounts = 300 in
  let dir = temp_dir () in
  let base = run (S.open_store ~sync:false (Filename.concat dir "irmin")) in
  Fun.protect ~finally:(fun () ->
    run (S.close base);
    ignore (Sys.command ("rm -rf " ^ Filename.quote dir))) (fun () ->
    let ledger = L.create base in
    run (S.begin_epoch_batch base);
    for i = 0 to accounts - 1 do
      ok (L.add_account ledger (addr i) (Z.of_int (1 + (i * 7919) mod 100_000)))
    done;
    run (L.flush_dirty_lwt ledger);
    run (S.commit_epoch_batch base "thaw_owned_seed");
    let head = Option.get (run (S.Store.Head.find base.S.store)) in
    let base_before = summary ledger in
    let base_root = run (S.state_hash base) in
    let applied = ref 0 and total = ref 0 and roots = Hashtbl.create 256 in
    for trial = 1 to 200 do
      let ops = 1 + (trial * 37) mod 120 in
      let play l = let rnd = Random.State.make [| trial |] in
        List.init ops (fun _ -> apply l ~accounts rnd) in
      let old_store = detached_view base head in
      let old_ledger = L.thaw old_store (ok (L.freeze ledger)) in
      let old_trace = play old_ledger in
      while L.journal_active old_ledger do ignore (L.commit_journal old_ledger) done;
      let new_store, new_ledger = ok (run (C.State_preview.detached base (Some ledger) 0 head
        (fun store l -> Lwt.return_ok (store, l)))) in
      let new_trace = play new_ledger in
      while L.journal_active new_ledger do ignore (L.commit_journal new_ledger) done;
      require (Printf.sprintf "trial %d: operation results differ" trial) (old_trace = new_trace);
      require (Printf.sprintf "trial %d: ledger contents differ" trial)
        (summary old_ledger = summary new_ledger);
      let old_root = flushed_root old_store old_ledger in
      let new_root = flushed_root new_store new_ledger in
      require (Printf.sprintf "trial %d: state root differs" trial) (old_root = new_root);
      require (Printf.sprintf "trial %d: root not advanced" trial) (old_root <> base_root || ops < 3);
      Hashtbl.replace roots new_root ();
      List.iter (fun t -> incr total;
        if String.length t > 3 && String.sub t (String.length t - 3) 3 = " ok" then incr applied) new_trace;
      require (Printf.sprintf "trial %d: base ledger changed" trial) (summary ledger = base_before);
      require (Printf.sprintf "trial %d: base root changed" trial) (run (S.state_hash base) = base_root)
    done;
    let a = L.thaw base (ok (L.freeze ledger)) and b = L.thaw_owned base (ok (L.freeze ledger)) in
    require "direct thaw_owned differs" (summary a = summary b);
    require "too few successful operations" (!applied * 4 > !total);
    Printf.printf "status = pass check = ledger_thaw_owned trials = 200 operations = %d successful = %d roots = %d\n%!"
      !total !applied (Hashtbl.length roots))
