(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module S = K.Tx_staging
module T = K.Transaction
module P = Octra_node_runtime.Pool_prices

let need label value = if not value then failwith label
let run = Lwt_main.run

let check ~store ~rules ~book ~tip ~ready ~future ~short_order ~withdrawn =
  let height = tip.K.Head_record.epoch_id and seen = ref (Some tip) in
  let head () = !seen in
  let read = K.Fee_state.input_block store book in
  let zero () = failwith "changed head updated pending funds" in
  let entered, mark = Lwt.wait () and proceed, release = Lwt.wait () in
  let delayed parent = Lwt.wakeup mark (); Lwt.bind proceed (fun () -> read parent) in
  let interrupted = P.create ~store ~rules ~head ~block:delayed ~changed:zero ~warn:failwith in
  let attempt = interrupted (Head height) in
  run entered;
  seen := None;
  Lwt.wakeup release ();
  run attempt;
  run (interrupted Stop);
  seen := Some tip;
  need "previous head released signed orders" (ready () = []);
  let price = run (read tip) |> Result.get_ok in
  let current = ref true in
  let id = T.request_id withdrawn in
  let pass = S.refresh_orders ~store ~rules ~block:price ~head ~current:(fun () -> !current) in
  let delivered = T.request_id future in
  S.Notices.offer delivered;
  S.Notices.stop delivered;
  current := false;
  need "cancelled price pass changed the queue" (run pass = 0 && S.find_member id = Some withdrawn && ready () = []);
  let updates = ref 0 and reads = ref 0 and unavailable = ref true and errors = ref [] in
  let priced, mark_price = Lwt.wait () in
  let block parent =
    incr reads;
    if !unavailable then Lwt.return_error "no price" else
    let open Lwt.Syntax in
    let+ result = read parent in Lwt.wakeup_later mark_price (); result in
  let worker = P.create ~store ~rules ~head ~block
    ~changed:(fun () -> incr updates) ~warn:(fun why -> errors := why :: !errors) in
  run (worker (Head (height - 1)));
  need "another height read the price" (!reads = 0);
  run (worker (Head height));
  need "missing block released an order" (!errors = ["no price"] && !updates = 0 && ready () = []);
  unavailable := false;
  let active = Lwt.join [worker (Head height); worker (Head height)] in
  run priced;
  need "could not remove order during price check" (Lwt.is_sleeping active && S.remove_by_hash id);
  run active;
  run (worker (Head height));
  need "head notification did not reprice the signed Program" (!reads = 2 && !updates = 1 && ready () = [future]);
  S.Notices.offer delivered;
  need "price change announced a delivered order" (not (List.mem delivered (S.Notices.due ~now:0. ~limit:64)));
  need "price above the signed maximum reached the queue" (match S.queue_state ~fee_parent:tip ~confirmed:3
    (T.request_id short_order) with Some (S.Wait_price _) -> true | _ -> false);
  run (worker Stop);
  run (worker (Head height));
  need "stopped worker read a price" (!reads = 2 && S.find_member id = None);
  need "short order lost before removal" (S.remove_by_hash (T.request_id short_order))