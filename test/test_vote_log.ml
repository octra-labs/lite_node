(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Octra_consensus

let fail check =
  failwith ("test_vote_log: " ^ check)

let expect check condition =
  if not condition then fail check

let value check = function
  | Ok result -> result
  | Error reason -> fail (check ^ ": " ^ reason)

let refused check = function
  | Ok _ -> fail check
  | Error _ -> ()

let rec remove_tree path =
  if Sys.file_exists path then
    if Sys.is_directory path then begin
      Sys.readdir path
      |> Array.iter (fun name ->
        remove_tree (Filename.concat path name));
      Unix.rmdir path
    end else
      Unix.unlink path

let work_dir () =
  let root = Filename.concat (Sys.getcwd ()) "runtime_data" in
  if not (Sys.file_exists root) then Unix.mkdir root 0o755;
  let name =
    Printf.sprintf "vote-log-unit-%d-%.0f"
      (Unix.getpid ())
      (Unix.gettimeofday () *. 1_000_000.)
  in
  let path = Filename.concat root name in
  Unix.mkdir path 0o700;
  path

let vote ~epoch_id ~round ~vote_type ~proposal_id ~signature =
  C_types.{
    chain_id = "octra-test-vote-log";
    epoch_id;
    round;
    vote_type;
    proposal_id;
    validator = "octVoteLog";
    signature;
  }

let round_of check = function
  | Some value -> value
  | None -> fail check

let check_storage data_dir (ballot : C_types.vote) =
  let module J = C_vote_log in
  let live = Filename.concat data_dir "member" and offline = Filename.concat data_dir "unmounted" in
  Unix.mkdir live 0o700;
  let store = J.disk ~data_dir:live in
  let lookup () = J.find_statement store ~chain_id:ballot.chain_id ~validator:ballot.validator
    ~epoch_id:ballot.epoch_id ~round:ballot.round ~vote_type:ballot.vote_type ~proposal_id:ballot.proposal_id in
  let votes () = J.round_votes store ~chain_id:ballot.chain_id ~validator:ballot.validator
    ~epoch_id:ballot.epoch_id ~round:ballot.round in
  let highest () = J.max_round store ~chain_id:ballot.chain_id ~validator:ballot.validator ~epoch_id:ballot.epoch_id in
  let floor = Int64.pred ballot.epoch_id in
  expect "absent journal not reported empty" (J.floor store = Ok None && J.round_mark store = Ok None
    && votes () = Ok [] && highest () = Ok None && lookup () = Ok None
    && J.prune store ~through_epoch:floor = Ok () && Sys.readdir live = [||]);
  value "save storage floor" (J.set_floor store ~through_epoch:floor);
  value "save storage round" (J.set_round_mark store ~epoch_id:ballot.epoch_id ~round:ballot.round);
  ignore (value "save storage vote" (J.keep store ballot));
  Unix.rename live offline;
  close_out (open_out_bin live);
  let outcomes = Fun.protect ~finally:(fun () -> Unix.unlink live; Unix.rename offline live) (fun () ->
    ["floor", Result.is_error (J.floor store); "round mark", Result.is_error (J.round_mark store);
     "statement", Result.is_error (lookup ()); "round votes", Result.is_error (votes ());
     "highest round", Result.is_error (highest ()); "prune", Result.is_error (J.prune store ~through_epoch:floor)]) in
  let missed = List.filter_map (fun (name, refused) -> if refused then None else Some name) outcomes in
  expect ("lookup error treated as absence: " ^ String.concat ", " missed) (missed = []);
  expect "returned journal changed" (J.floor store = Ok (Some floor)
    && J.round_mark store = Ok (Some (ballot.epoch_id, ballot.round)) && votes () = Ok [ballot]
    && highest () = Ok (Some ballot.round) && lookup () = Ok (Some ballot))

let check_prune_position data_dir (old : C_types.vote) =
  let module J = C_vote_log in
  let dir = Filename.concat data_dir "rotation" in
  Unix.mkdir dir 0o700;
  let journal () = J.disk ~data_dir:dir in
  let next = {old with epoch_id = Int64.succ old.epoch_id} in
  let log = Filename.concat dir "vote_log" in
  List.iter (fun vote -> ignore (value "rotation vote" (J.keep (journal ()) vote))) [old; next];
  let saved vote =
    let wire = C_codec.encode_vote vote in
    let contents p = In_channel.with_open_bin p In_channel.input_all in
    let paths = Sys.readdir log |> Array.to_list |> List.map (Filename.concat log) in
    List.find (fun p -> contents p = wire) paths, wire in
  let past, a = saved old and future, b = saved next in
  let write path raw = Out_channel.with_open_bin path (fun ch -> output_string ch raw) in
  let prune () = J.prune (journal ()) ~through_epoch:old.epoch_id in
  let refused_pair left right =
    write past left;
    write future right;
    let result = prune () in
    Result.is_error result && List.for_all (fun (path, raw) ->
      Sys.file_exists path && In_channel.with_open_bin path In_channel.input_all = raw)
      [past, left; future, right] in
  let misplaced = refused_pair b a in
  let incomplete = refused_pair a (String.sub b 0 (String.length b / 2)) in
  write past a;
  write future b;
  value "restored rotation" (prune ());
  expect "restored rotation lost successor" (not (Sys.file_exists past)
    && J.round_votes (journal ()) ~chain_id:next.chain_id ~validator:next.validator
      ~epoch_id:next.epoch_id ~round:next.round = Ok [next]);
  expect "misplaced vote accepted or removed during pruning" misplaced;
  expect "incomplete vote accepted or removed during pruning" incomplete

let () =
  let data_dir = work_dir () in
  Fun.protect
    ~finally:(fun () -> remove_tree data_dir)
    (fun () ->
      let store = C_vote_log.disk ~data_dir in
      let first =
        vote
          ~epoch_id:41L
          ~round:4
          ~vote_type:C_types.Prevote
          ~proposal_id:(String.make 32 '\x11')
          ~signature:(String.make 64 '\x21')
      in
      check_storage data_dir first;
      check_prune_position data_dir first;
      let stored = value "first write" (C_vote_log.keep store first) in
      expect "first signature preserved"
        (String.equal stored.signature first.signature);
      let restored = value "read saved round" (C_vote_log.round_votes store
        ~chain_id:first.chain_id ~validator:first.validator
        ~epoch_id:first.epoch_id ~round:first.round) in
      expect "saved round preserves exact vote" (restored = [first]);
      let replay = {
        first with
        signature = String.make 64 '\x22';
      } in
      let replayed = value "same statement replay" (C_vote_log.keep store replay) in
      expect "replay uses stored wire"
        (String.equal replayed.signature first.signature);
      let conflict = {
        first with
        proposal_id = String.make 32 '\x12';
        signature = String.make 64 '\x23';
      } in
      refused "conflicting statement is refused" (C_vote_log.keep store conflict);
      let second =
        vote
          ~epoch_id:42L
          ~round:1
          ~vote_type:C_types.Precommit
          ~proposal_id:(String.make 32 '\x31')
          ~signature:(String.make 64 '\x41')
      in
      ignore (value "next epoch write" (C_vote_log.keep store second));
      let found =
        C_vote_log.find_statement
          store
          ~chain_id:second.chain_id
          ~validator:second.validator
          ~epoch_id:second.epoch_id
          ~round:second.round
          ~vote_type:second.vote_type
          ~proposal_id:second.proposal_id
        |> value "exact statement lookup"
      in
      expect "exact statement survives reload" (found = Some second);
      let other =
        C_vote_log.find_statement
          store
          ~chain_id:second.chain_id
          ~validator:second.validator
          ~epoch_id:second.epoch_id
          ~round:second.round
          ~vote_type:second.vote_type
          ~proposal_id:(String.make 32 '\x32')
        |> value "different statement lookup"
      in
      expect "different statement is not returned" (other = None);
      let first_round =
        C_vote_log.max_round
          store
          ~chain_id:first.chain_id
          ~validator:first.validator
          ~epoch_id:first.epoch_id
        |> value "first round"
        |> round_of "first round missing"
      in
      expect "first maximum round" (first_round = 4);
      let second_round =
        C_vote_log.max_round
          store
          ~chain_id:second.chain_id
          ~validator:second.validator
          ~epoch_id:second.epoch_id
        |> value "second round"
        |> round_of "second round missing"
      in
      expect "second maximum round" (second_round = 1);
      ignore (value "prune finalized epoch" (C_vote_log.prune store ~through_epoch:41L));
      let removed =
        value "pruned epoch lookup"
          (C_vote_log.max_round
             store
             ~chain_id:first.chain_id
             ~validator:first.validator
             ~epoch_id:first.epoch_id)
      in
      expect "finalized record removed" (removed = None);
      let retained =
        C_vote_log.find_statement
          store
          ~chain_id:second.chain_id
          ~validator:second.validator
          ~epoch_id:second.epoch_id
          ~round:second.round
          ~vote_type:second.vote_type
          ~proposal_id:second.proposal_id
        |> value "retained statement lookup"
      in
      expect "next epoch statement is retained" (retained = Some second);
      let corrupt =
        Filename.concat
          (Filename.concat data_dir "vote_log")
          "00000000000000000042_00000003_bad.vote"
      in
      let channel = open_out_bin corrupt in
      Fun.protect
        ~finally:(fun () -> close_out_noerr channel)
        (fun () -> output_string channel "bad");
      refused "corrupt record holds local voting"
        (C_vote_log.max_round
           store
           ~chain_id:second.chain_id
           ~validator:second.validator
           ~epoch_id:second.epoch_id);
      Printf.printf "status = pass test = vote_log\n%!")