(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Octra_consensus
module P = C_opening_pipe
module C = C_types

let raw hex = Digestif.SHA256.(to_raw_string (of_hex hex))

let ordering () =
  let members = C_engine.make_validator_set [] in
  let hash = String.make 32 'a' in
  let header = C.{proto_version = C_protocol.version_for_epoch 11L; chain_id = "octra-mainnet"; epoch_id = 11L;
    prev_state_root = hash; tx_list_hash = hash; receipt_root = hash; proposed_state_root = hash;
    parent_commit_hash = Octra_net.Hash_domain.nil_hash; creator_addr = "member"; txid_hi = 0L; ts = 1.} in
  let proposal = C.{chain_id = header.chain_id; epoch_id = header.epoch_id; round = 2; valid_round = None; header;
    tx_hashes = []; parent_commit = None; proposer = "member"; signature = ""} in
  let vote = C.{chain_id = header.chain_id; epoch_id = header.epoch_id; round = 2; vote_type = Precommit;
    proposal_id = C_hash.proposal_id header; validator = "member"; signature = ""} in
  List.iter (fun mode ->
    let gate, release = Lwt.wait () in
    let input, writer = Lwt_unix.pipe ~cloexec:true () and reader, output = Lwt_unix.pipe ~cloexec:true () in
    let fd = Lwt_unix.unix_file_descr reader in
    let entered = ref false in
    let preserve set v p bundle =
      if set != members || v <> vote || p <> proposal || bundle <> ([], [], []) then failwith "different inputs prepared";
      entered := true; gate in
    let pipe = P.create ~preserve ~timeout:4. ~input ~output in
    Fun.protect ~finally:(fun () -> Lwt_main.run (Lwt.join [P.close pipe; Lwt_unix.close reader; Lwt_unix.close writer])) (fun () ->
      let run = P.sign pipe ~members ~proposal:(Some proposal) ~bundle:(fun _ -> Some ([], [], []))
        ~current:(fun () -> mode <> `Moved) vote in
      if not !entered || Unix.select [fd] [] [] 0. <> ([], [], []) then begin
        Lwt.wakeup release (Error "interrupted");
        failwith "signer requested the vote before storage"
      end;
      let closing = if mode = `Closed then Some (P.close pipe) else None in
      if Option.fold ~none:false ~some:(fun p -> not (Lwt.is_sleeping p)) closing then begin
        Lwt.wakeup release (Error "interrupted"); failwith "closed with a pending write"
      end;
      Lwt.wakeup release (if mode = `Failed then Error "storage refused" else Ok ());
      if mode = `Saved then begin
        let row = Bytes.create 37 in
        let stream = Lwt_io.of_fd ~mode:Lwt_io.Input ~close:(fun () -> Lwt.return_unit) reader in
        Lwt_main.run (Lwt_unix.with_timeout 4. (fun () -> Lwt_io.read_into_exactly stream row 0 37));
        if Bytes.get_int32_be row 0 <> 2l || Bytes.get_uint8 row 4 <> 2 || Bytes.sub_string row 5 32 <> vote.proposal_id
        then failwith "signer received a different prepared decision";
        let answer = Bytes.make 64 's' in
        if Lwt_main.run (Lwt_unix.write writer answer 0 64) <> 64 || Lwt_main.run run <> Ok (Some (Bytes.to_string answer))
        then failwith "signer did not return its prepared decision"
      end else begin
        let result = Lwt_main.run run in
        if (if mode = `Moved then result <> Ok None else Result.is_ok result) then failwith "unexpected signer result";
        Lwt_main.run (P.close pipe);
        if Unix.read fd (Bytes.create 1) 0 1 <> 0 then failwith "unavailable decision reached signer"
      end)) [`Saved; `Failed; `Moved; `Closed];
  print_endline "event = opening_request ordered = 4"

let run binding pub device digest pid =
  Mirage_crypto_rng_unix.use_default ();
  let preserve _ _ _ _ = Lwt.fail_with "unexpected preparation" in
  let stream = Lwt_unix.of_unix_file_descr ~blocking:false in
  let pipe = P.create ~preserve ~timeout:5. ~input:(stream Unix.stdin) ~output:(stream Unix.stdout) in
  let pubkey_raw = Base64.decode_exn pub and height = 11L in
  let check (history : P.history) =
    if history.digest <> raw digest then failwith "retained digest differs";
    match history.action with
    | Resume_vote (2, C.Precommit, proposal_id, signature) when proposal_id = raw pid ->
      let v = C.{chain_id = "octra-mainnet"; epoch_id = height; round = 2; vote_type = Precommit;
        proposal_id; validator = Octra_net.P2p_handshake.node_id_of_pubkey pubkey_raw; signature} in
      if not (C_hash.verify_vote ~pubkey_raw v) then failwith "recorded vote signature differs";
      Some P.{latest = v; locked = Some v}
    | _ -> failwith "recorded decision differs" in
  match Lwt_main.run (P.confirm pipe ~binding:(raw binding) ~height ~pubkey_raw ~device:(Some (Base64.decode_exn device)) ~check) with
  | Error why -> prerr_endline why; 2
  | Ok () ->
    let permits restored = P.permits pipe ~height ~pubkey_raw ~restored in
    if permits (fun _ -> false) || not (permits (fun p -> p.locked = Some p.latest)) then failwith "resume position omitted";
    0

let receipt pub pid =
  Mirage_crypto_rng_unix.use_default ();
  let pubkey = Base64.decode_exn pub in
  let address = Octra_net.P2p_handshake.node_id_of_pubkey pubkey in
  let members = C_engine.make_validator_set [C.{address; pubkey}] in
  let preserve _ _ _ _ = Lwt.fail_with "prevote requested block storage" in
  let stream = Lwt_unix.of_unix_file_descr ~blocking:false in
  let pipe = P.create ~preserve ~timeout:0.75 ~input:(stream Unix.stdin) ~output:(stream Unix.stdout) in
  let vote = C.{chain_id = "octra-mainnet"; epoch_id = 11L; round = 2; vote_type = Prevote;
    proposal_id = raw pid; validator = address; signature = ""} in
  let reply = Lwt_main.run (P.sign pipe ~members ~proposal:None ~bundle:(fun _ -> None) ~current:(fun () -> true) vote) in
  Lwt_main.run (P.close pipe);
  match reply with
  | Ok (Some signature) when C_hash.verify_vote ~pubkey_raw:pubkey {vote with signature} -> 0
  | _ -> 2

let () = match Array.to_list Sys.argv with
  | [_; "--ordering"] -> ordering ()
  | [_; "--receipt"; pub; pid] -> exit (receipt pub pid)
  | [_; binding; pub; device; digest; pid] -> exit (run binding pub device digest pid)
  | _ -> invalid_arg "expected binding, validator, device, decision digest and block"