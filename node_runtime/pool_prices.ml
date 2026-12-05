(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module H = K.Head_record
module S = K.Tx_staging

type event = Head of int | Stop

let create ~head ~block ~store ~rules ~changed ~warn =
  let open Lwt.Syntax in
  let asked = ref None and seen = ref None and stopped = ref false in
  let work = ref Lwt.return_unit in
  let rec visit () = match !asked with
    | Some tip when not !stopped && !seen <> Some tip ->
      seen := Some tip;
      let current () = not !stopped && !asked = Some tip && head () = Some tip in
      let* result = Lwt.catch (fun () ->
        if not (current () && S.has_orders ()) then Lwt.return_ok 0 else
        let open Lwt_result.Syntax in
        let* price = block tip in
        if K.Fee_state.parent price <> tip then Lwt.return_error "Program price parent changed"
        else Lwt_result.ok (S.refresh_orders ~store ~rules ~block:price ~head ~current))
        (function Lwt.Canceled -> Lwt.fail Lwt.Canceled | error -> Lwt.return_error (Printexc.to_string error)) in
      (match result with Ok n when n > 0 -> changed () | _ -> ());
      (match result with
      | Error why when current () -> seen := None; warn why; Lwt.return_unit
      | _ -> visit ())
    | _ -> Lwt.return_unit in
  function
  | Stop -> stopped := true; asked := None; !work
  | Head height ->
    (match head () with
    | Some tip when not !stopped && tip.H.epoch_id = height ->
      asked := Some tip;
      if !seen <> Some tip && not (Lwt.is_sleeping !work) then
        work := Lwt.bind (Lwt.pause ()) visit
    | _ -> ());
    !work