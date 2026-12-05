(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type action = Inspect | First | Resume | Restore of int * C_types.vote_type * string * string
  | Resume_vote of int * C_types.vote_type * string * string
type history = {digest : string; action : action}
type position = {latest : C_types.vote; locked : C_types.vote option}
type preserve = C_types.validator_set -> C_types.vote -> C_types.propose ->
  (string list * string list * string list) -> (unit, string) result Lwt.t

type t = {
  input : Lwt_io.input_channel;
  output : Lwt_unix.file_descr;
  timeout : float;
  preserve : preserve;
  mutable writing : unit Lwt.t;
  mutable closed : bool;
  mutable member : (int64 * string * position option) option;
}

let create ~preserve ~timeout ~input ~output =
  let pipe fd = (Unix.fstat (Lwt_unix.unix_file_descr fd)).st_kind = Unix.S_FIFO in
  if not (Float.is_finite timeout && timeout > 0. && pipe input && pipe output)
    || Lwt_unix.unix_file_descr input = Lwt_unix.unix_file_descr output then
    invalid_arg "opening signer requires two pipes and a finite deadline";
  Lwt_unix.set_blocking output false;
  {input = Lwt_io.of_fd ~mode:Lwt_io.Input input; output;
   timeout; preserve; writing = Lwt.return_unit; closed = false; member = None}

let close t =
  if t.closed then Lwt.protected t.writing else begin
    t.closed <- true;
    t.member <- None;
    Lwt.join [Lwt_io.abort t.input; Lwt_unix.close t.output; Lwt.protected t.writing]
  end

let write t raw =
  if Octra_net.Pipe_write.part (Lwt_unix.unix_file_descr t.output) raw 0 (String.length raw) <> String.length raw
  then failwith "opening signer request was not written"

let read t size =
  let open Lwt.Syntax in
  let reply = Bytes.create size in
  let* () = Lwt_io.read_into_exactly t.input reply 0 size in
  Lwt.return (Bytes.unsafe_to_string reply)

exception Receipt_mismatch

let exchange ?check_receipt t ~size raw =
  let open Lwt.Syntax in
  if t.closed then Lwt.return_error "opening signer is closed" else
  let run () =
    write t raw;
    let pending = read t size in
    let* reply = Lwt.catch (fun () -> Lwt_unix.with_timeout t.timeout (fun () -> Lwt.protected pending))
      (fun error -> match error, check_receipt with
        | Lwt_unix.Timeout, Some check when not t.closed -> Lwt_unix.with_timeout t.timeout (fun () -> check pending)
        | _ -> Lwt.fail error) in
    Lwt.return_ok reply in
  Lwt.catch run
    (fun error ->
      let* () = close t in
      Lwt.return_error (match error with
        | Receipt_mismatch -> "opening signer decision receipt differs"
        | Lwt_unix.Timeout when Option.is_some check_receipt -> "opening signer decision receipt timed out"
        | _ -> "opening signer did not return a signature"))

let sign t ~members ~proposal ~bundle ~current (v : C_types.vote) =
  let module O = Octra_net.Oce1 in
  let open Lwt.Syntax in
  let* ready = if t.closed then Lwt.return_error "opening signer is closed"
    else if v.vote_type <> C_types.Precommit || Octra_net.Hash_domain.is_nil v.proposal_id then Lwt.return_ok ()
    else match proposal, bundle v.proposal_id with
    | Some p, Some contents ->
      let task = Lwt.catch (fun () -> t.preserve members v p contents)
        (fun _ -> Lwt.return_error "opening proposal write failed") in
      t.writing <- Lwt.map (fun _ -> ()) task;
      Lwt.protected task
    | _ -> Lwt.return_error "opening precommit requires its complete proposal" in
  match ready with
  | Error why -> Lwt.return_error why
  | Ok () when t.closed -> Lwt.return_error "opening signer is closed"
  | Ok () when not (current ()) -> Lwt.return_ok None
  | Ok () ->
    let row step = O.encode (fun buf ->
      O.put_u32_int buf v.round; O.put_u8 buf step; O.put_hash32 buf v.proposal_id) in
    let kind = C_types.vote_type_to_u8 v.vote_type in
    let check_receipt pending =
      let nonce = Octra_net.P2p_handshake.random_nonce () in
      write t (row (kind lor 64) ^ nonce);
      let* vote = pending in
      let* signature = read t 64 in
      let msg = Digestif.SHA256.(to_raw_string (digest_string ("octra:opening:decision-receipt\x00" ^ C_hash.vote_sign_bytes v ^ nonce))) in
      if Option.fold ~none:false ~some:(fun pubkey_raw -> C_hash.verify_ed25519 ~pubkey_raw ~msg ~signature)
          (C_types.pubkey_of_addr members v.validator) then Lwt.return vote
      else Lwt.fail Receipt_mismatch in
    Lwt_result.map Option.some (exchange ~check_receipt t ~size:64 (row kind))

external descriptor : int -> bool -> Unix.file_descr = "octra_opening_descriptor"

external keep_owner : int -> unit = "octra_opening_owner"

let inherited ~input ~output ~owner =
  keep_owner owner;
  let fd number write = Lwt_unix.of_unix_file_descr ~blocking:false (descriptor number write) in
  let input = fd input false and output = fd output true in
  fun ~preserve -> create ~preserve ~timeout:30. ~input ~output

let permits t ~height ~pubkey_raw ~restored =
  not t.closed && match t.member with
  | Some (epoch, pub, position) -> epoch = height && pub = pubkey_raw && Option.fold ~none:true ~some:restored position
  | None -> false

let confirm t ~binding ~pubkey_raw ~height ~device ~check =
  let module O = Octra_net.Oce1 in
  let open Lwt.Syntax in
  let request = binding ^ Octra_net.P2p_handshake.random_nonce () in
  t.member <- None;
  let* reply = exchange t ~size:197 request in
  let refuse () = let* () = close t in Lwt.return_error "opening signer did not confirm the local state" in
  match reply with
  | Error _ -> refuse ()
  | Ok raw ->
    let body = String.sub raw 0 133 in
    let msg = Digestif.SHA256.(to_raw_string (digest_string ("octra:opening:history\x00" ^ request ^ body))) in
    if not (C_hash.verify_ed25519 ~pubkey_raw ~msg ~signature:(String.sub raw 133 64)) then refuse () else
    let row = String.sub body 32 101 in
    try
      let digest = String.sub body 0 32 in
      let slot = String.sub row 0 37 in
      let action = if row = String.make 101 '\x00' then Inspect
        else if slot = String.make 37 '\x00' then First
        else if slot = "resume" ^ String.make 31 '\x00' then Resume
        else O.decode (fun c ->
          let round = C_codec.get_round c in
          let kind = O.get_u8 c in
          let step = C_types.vote_type_of_u8 (kind land 127) in
          let pid = O.get_hash32 c in
          let sig64 = O.get_sig64 c in
          if kind land 128 = 0 then Restore (round, step, pid, sig64)
          else Resume_vote (round, step, pid, sig64)) row in
      let signed material =
        let msg = Digestif.SHA256.(to_raw_string (digest_string material)) in
        Option.fold ~none:false ~some:(fun pub ->
          pub <> pubkey_raw && C_hash.verify_ed25519 ~pubkey_raw:pub ~msg ~signature:(String.sub row 37 64)) device in
      let valid = match action with
        | First -> signed ("octra:opening:first-use\x00" ^ request ^ digest)
        | Resume -> signed ("octra:opening:resume\x00" ^ request ^ digest)
        | Resume_vote _ -> signed ("octra:opening:repair\x00" ^ request ^ digest ^ slot)
        | Inspect | Restore _ -> true in
      let accept action = try match action, check {digest; action} with
        | First, None -> t.member <- Some (height, pubkey_raw, None); Lwt.return_ok ()
        | (Resume | Resume_vote _), Some position -> t.member <- Some (height, pubkey_raw, Some position); Lwt.return_ok ()
        | (Inspect | Restore _), None -> Lwt.return_ok ()
        | _ -> refuse ()
        with Failure why -> let* () = close t in Lwt.return_error why in
      if not valid then refuse () else match action with
      | Resume_vote (round, step, pid, _) ->
        let prefix = Digestif.SHA256.(to_raw_string (digest_string ("octra:opening:recorded-vote\x00" ^ request ^ body))) in
        let* vote = exchange t ~size:64 (prefix ^ Octra_net.P2p_handshake.random_nonce ()) in
        (match vote with Error _ -> refuse () | Ok signature -> accept (Resume_vote (round, step, pid, signature)))
      | _ -> accept action
    with Failure why -> let* () = close t in Lwt.return_error why