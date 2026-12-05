(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Hash = Digestif.SHA256

let with_source path size f =
  let fd = Unix.openfile path [Unix.O_RDONLY; Unix.O_NONBLOCK; Unix.O_CLOEXEC] 0 in
  let channel = Unix.in_channel_of_descr fd in
  Fun.protect ~finally:(fun () -> close_in_noerr channel) (fun () ->
    let stat = Unix.LargeFile.fstat fd in
    if stat.st_kind <> Unix.S_REG || size <= 0L || stat.st_size <> size then
      failwith "saved snapshot parent file size differs";
    f channel)

let reader ~size ~sha256 path =
  let width = State_sync_limits.chunk_min in
  let parts = lazy (with_source path size (fun channel ->
    let buf = Bytes.create width in
    let rec loop left state rev =
      if left = 0L then begin
        if Hash.(to_hex (get state)) <> sha256 then failwith "saved snapshot parent file hash differs";
        List.rev rev
      end else
        let n = Int64.to_int (Int64.min left (Int64.of_int width)) in
        really_input channel buf 0 n;
        let part = Hash.digest_bytes ~off:0 ~len:n buf in
        loop (Int64.sub left (Int64.of_int n)) (Hash.feed_bytes state ~off:0 ~len:n buf) ((n, part) :: rev) in
    ref (loop size (Hash.init ()) []))) in
  let current = ref "" and pos = ref 0 and next = ref 0L in
  let refill () =
    let remaining = Lazy.force parts in
    match !remaining with
    | [] -> failwith "saved snapshot parent record missing"
    | (n, hash) :: rest ->
      let raw = with_source path size (fun channel ->
        LargeFile.seek_in channel !next; really_input_string channel n) in
      if not (Hash.equal hash (Hash.digest_string raw)) then failwith "saved snapshot parent chunk differs";
      current := raw; pos := 0; next := Int64.add !next (Int64.of_int n); remaining := rest in
  fun n ->
    let out = Bytes.create n in
    let rec fill at =
      if at < n then begin
        if !pos = String.length !current then refill ();
        let take = min (n - at) (String.length !current - !pos) in
        Bytes.blit_string !current !pos out at take;
        pos := !pos + take;
        fill (at + take)
      end in
    fill 0; Bytes.unsafe_to_string out