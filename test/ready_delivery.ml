(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module A = Octra_node_runtime.Ready_actor
module W = Octra_node_runtime.Ready_sender
module P = Octra_core.Tx_staging
module Tx = Octra_core.Transaction

let check ~directory ~runtime ~ledger tx =
  let run = Lwt_main.run in
  let need reason value = if not value then failwith reason in
  let rec pump n = if n = 0 then Lwt.return_unit else Lwt.bind (Lwt.pause ()) (fun () -> pump (n - 1)) in
  let save, restore = W.outbox ~directory ~chain_id:"reward-retry" ~address:tx.Tx.from in
  let attempts = ref 0 and loads = ref 0 and writes = ref 0 and checks = ref 0 in
  let timers = ref [] and refusals = ref [] in
  let wait seconds =
    let job, finish = Lwt.task () in
    timers := (seconds, job, finish) :: List.filter (fun (_, job, _) -> Lwt.is_sleeping job) !timers;
    job in
  let send item =
    incr attempts;
    need "saved duty not checked before send" (!checks = 2 * !attempts - 1);
    let open Lwt.Syntax in
    let+ row = restore () in
    need "delivery differs from saved bytes" (row = Ok (Some tx) && item = tx);
    match Octra_node_runtime.Node_rest_facade.add_tx_to_staging ~relay:false ~bft_mode:true runtime ledger item with
    | Ok hash -> need "delivered hash differs" (hash = Tx.hash tx); Ok ()
    | Error reason -> refusals := reason :: !refusals; Error reason in
  let used = P.staging_total_ou () in
  let usage percent = P.total_ou := Z.(div (mul P.max_ou (of_int percent)) (of_int 100)) in
  usage 80;
  let actor = A.create {load = (fun () -> incr loads; Lwt.return_ok (Some tx)); restore;
    save = (fun item -> incr writes; save item); status = (fun _ -> incr checks; Lwt.return A.Current);
    send; wait; warn = ignore} in
  Fun.protect ~finally:(fun () -> run (A.shutdown actor); P.clear (); P.total_ou := used) (fun () ->
    for attempt = 1 to 20 do
      run (pump 8);
      need "missing fee refusal" (!attempts = attempt && List.hd !refusals =
        (if attempt <= 10 then "fee too low (min: 2000)" else "fee too low (min: 5000)"));
      need "saved duty not checked after refusal" (!checks = 2 * attempt);
      need "refused duty entered pool" (P.staging_size () = 0);
      for _ = 1 to 12 do ignore (A.wake actor) done;
      run (pump 8);
      need "wake bypassed delivery delay" (!attempts = attempt);
      let seconds, _, finish = match List.filter (fun (_, p, _) -> Lwt.is_sleeping p) !timers with
        | [timer] -> timer | _ -> failwith "delivery timer count differs" in
      let expected = match attempt with 1 -> 3. | 2 -> 6. | 3 -> 12. | _ -> 24. in
      need "delivery delay differs" (seconds = expected);
      if attempt = 10 then usage 95 else if attempt = 20 then P.total_ou := used;
      Lwt.wakeup_later finish ()
    done;
    run (pump 8);
    need "saved duty did not recover" (A.running actor && !attempts = 21 && !loads = 1 && !writes = 1
      && !checks = !attempts + List.length !refusals && List.length !refusals = 20 && P.staging_size () = 1
      && P.find_by_hash (Tx.hash tx) = Some tx))