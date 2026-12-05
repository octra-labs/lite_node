(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type fact = Material | Offered | Wire | Current

type slot = fact * string * string

type turns = {mutable recent : (slot, unit) Hashtbl.t; mutable earlier : (slot, unit) Hashtbl.t}

let room = 512

let empty () = {recent = Hashtbl.create room; earlier = Hashtbl.create room}

let material = empty ()

let offered = empty ()

let wire = empty ()

let current = empty ()

let turns = function
  | Material -> material
  | Offered -> offered
  | Wire -> wire
  | Current -> current

let slot fact ~address ~digest = fact, address, digest

let known ((fact, _, _) as slot) =
  let held = turns fact in
  Hashtbl.mem held.recent slot || Hashtbl.mem held.earlier slot

let keep ((fact, _, _) as slot) =
  let held = turns fact in
  if not (Hashtbl.mem held.recent slot) then begin
    if Hashtbl.length held.recent >= room then begin
      let full = held.recent in
      Hashtbl.reset held.earlier;
      held.recent <- held.earlier;
      held.earlier <- full
    end;
    Hashtbl.replace held.recent slot ()
  end

let count fact =
  let held = turns fact in
  Hashtbl.length held.recent + Hashtbl.length held.earlier