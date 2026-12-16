(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type turns = {
  mutable recent : (string, bool) Hashtbl.t;
  mutable earlier : (string, bool) Hashtbl.t;
  mutable learned : (string * bool) list;
}

let room = 512

let learned_room = 64

let wallet = "wallet"

let historical = "historical"

let lock = Mutex.create ()

let held = {recent = Hashtbl.create room; earlier = Hashtbl.create room; learned = []}

let locked action =
  Mutex.lock lock;
  Fun.protect ~finally:(fun () -> Mutex.unlock lock) action

let digest ~profile raw =
  Digestif.SHA256.(digestv_string [profile; "\000"; raw] |> to_raw_string)

let find digest = locked (fun () ->
  match Hashtbl.find_opt held.recent digest with
  | Some _ as found -> found
  | None -> Hashtbl.find_opt held.earlier digest)

let keep digest verdict = locked (fun () ->
  if not (Hashtbl.mem held.recent digest) then begin
    if Hashtbl.length held.recent >= room then begin
      let full = held.recent in
      Hashtbl.reset held.earlier;
      held.recent <- held.earlier;
      held.earlier <- full
    end;
    Hashtbl.replace held.recent digest verdict
  end)

let verdict ~profile raw check =
  let digest = digest ~profile raw in
  match find digest with
  | Some verdict -> verdict
  | None ->
    let verdict = check () in
    keep digest verdict;
    locked (fun () ->
      held.learned <- List.filteri (fun index _ -> index < learned_room) ((digest, verdict) :: held.learned));
    verdict

let learned () = locked (fun () ->
  let found = List.rev held.learned in
  held.learned <- [];
  found)