(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_consensus.C_types
module N = Octra_node_runtime
module H = Octra_core.Head_manifest
module P = Opening_pair
module S = Snapshot_votes
module J = Yojson.Safe
module W = Octra_net.Oce1

let digest = Opening_chain.digest
let ok = Opening_chain.get
let need = Opening_chain.require
let write file raw = Out_channel.with_open_bin file (fun ch -> output_string ch raw)

let () =
  (match Array.to_list Sys.argv with
   | [_; "--wal-frame"; dir; epoch; raw] -> Opening_publish.write_frame dir (int_of_string epoch) raw; exit 2
   | [_; "--receive-parent"; dir; packet; pin; set] -> Opening_publish.receive_parent dir packet pin set; exit 0
   | [_; ("--publish" | "--signed-parent" | "--rewind" | "--resume-next" as mode); dir; pin; set] ->
     (try (match mode with "--publish" -> Opening_publish.resume | "--resume-next" -> Opening_publish.resume_next
        | _ -> Opening_publish.parent ~rewind:(mode = "--rewind")) dir pin set; exit 0 with
      | Octra_core.Startup_recovery.Refused why | Octra_core.Recovery_index.Refused why
      | Octra_core.Aux_index.Refused why | Octra_core.Trim_index.Refused why -> prerr_endline why; exit 2)
   | _ -> ());
  let tool = Sys.argv.(1) and data = J.from_file Sys.argv.(2) in
  let field name = J.Util.(member name data |> to_string) in
  let old = H.of_json (field "head") in
  let head = {old with state_root = String.make 128 'c'; irmin_commit = Some (String.make 128 'd');
    txlog_seg = Some 1; txlog_off = Some 20; epochlog_off = Some 300} in
  let keys = List.init 7 (fun i ->
    let key = String.make 32 (Char.chr (32 + i)) in
    let module E = Mirage_crypto_ec.Ed25519 in
    let pubkey = E.priv_of_octets key |> Result.get_ok |> E.pub_of_priv |> E.pub_to_octets in
    let address = Octra_core.Crypto.Address.address_from_pubkey (Base64.encode_exn pubkey) in
    C.{address; pubkey}, key) in
  let roster weight = ok (C.make_weighted_validator_set (List.mapi (fun i (member, _) ->
    member, Z.of_int (if i = 0 then weight else 1)) keys)) in
  let voters = roster 1 in
  let pack ?(money = "funds") ?(set = voters) ?(extra = []) head =
    let wire h = P.table ~extra h ^ W.encode (fun b -> List.iter (W.put_string b)
      ["opening_ledger"; String.make 128 'f'; digest money; digest "amounts"]) in
    let module R = Octra_core.Reward_profile in
    let terms = ok (R.decode ~chain_id:P.chain (field "profile")) in
    let profile = R.encode {terms with context = {terms.context with validators = set}} in
    let raw = P.snapshot ~wire head ~ready:(field "ready") ~profile ~config:(field "config") ~validators:set ~exporters:voters in
    let fields = J.Util.to_assoc (J.from_string raw) in
    J.to_string (`Assoc (("predecessor", `String "stopped_ledger") :: ("funding",
      `Assoc ["money", `String money; "amounts", `String "amounts"; "registry", `Null]) :: fields)) in
  let packet = pack head in
  let binding raw = digest ("octra:stopped_ledger\000" ^ digest raw) in
  let seal = binding packet in
  let first = Int64.succ (Int64.of_int head.epoch_id) in
  let sign ?(epoch = first) ?parent ?(before = seal) n =
    S.sign voters epoch before (digest "next") parent (List.filteri (fun i _ -> i < n) keys) in
  let full = sign 5 in
  let test ?(raw = packet) ?(disk = head) ?(stored = voters) label final reason =
    Test_workspace.with_dir label (fun dir ->
      let package = Filename.concat dir "opening.json" in
      let bytes = H.to_json disk in
      write package raw;
      write (H.path dir) bytes;
      Option.iter (N.Consensus_finality_journal.persist_certificate dir ~validator_set:stored) final;
      let args = [|tool; "--opening-votes"; dir; package; digest raw|] in
      let status, output = Lwt_main.run (Lwt_process.with_process_full ~timeout:20. (tool, args) (fun child ->
        let open Lwt.Syntax in
        let* out, err = Lwt.both (Lwt_io.read child#stdout) (Lwt_io.read child#stderr) in
        let+ status = child#status in status, out ^ err)) in
      let code, message = match reason with
        | Some why -> 2, Printf.sprintf "event = opening_votes status = refused reason = %S\n" why
        | None ->
          let f = Option.get final in
          0, Printf.sprintf "event = opening_votes epoch = %Ld signers = %d proposal = %s\n" first
            (List.length f.precommits) (Octra_consensus.Finality_log.hex f.proposal_id) in
      need (label ^ ": " ^ output) (status = Unix.WEXITED code && output = message);
      need "HEAD changed during votes check" (H.contents dir = bytes)) in
  test "first-signed" (Some full) None;
  test "first-missing" None (Some "opening successor certificate missing");
  let ordinary = J.to_string (`Assoc (List.remove_assoc "predecessor" (J.Util.to_assoc (J.from_string packet)))) in
  test ~raw:ordinary "first-not-assigned" (Some full) (Some "opening release fields differ");
  need "stopped package opened historical path" (Result.is_error (N.Opening_release.funding
    ~sha256:(digest packet) ~head:(H.to_json head) packet));
  let incomplete h label =
    test ~disk:h ~raw:(pack h) label (Some full) (Some "opening requires a stopped ledger with journal positions") in
  incomplete {head with irmin_commit = None} "first-missing-tree";
  incomplete {head with epochlog_off = None} "first-missing-position";
  incomplete {head with quorum_cert_hash = Some (digest "prior")} "first-already-certified";
  let differs = Some "opening successor predecessor differs" in
  let wrong = {head with state_root = String.make 64 'c' ^ String.make 64 'b'} in
  test ~disk:wrong ~raw:(pack wrong) "first-full-root" (Some full) differs;
  let moved = {head with txlog_off = Some 21} in
  test ~disk:moved ~raw:(pack moved) "first-log-position" (Some full) differs;
  test ~disk:moved "first-head-bytes" (Some full) (Some "opening HEAD bytes differ");
  test ~raw:(pack ~money:"other" head) "first-table" (Some full) differs;
  test ~raw:(pack ~set:(roster 2) head) "first-members" (Some full) (Some "finality journal validator set mismatch");
  test "first-next-height" (Some (sign ~epoch:(Int64.succ first) 5)) differs;
  let earlier h label =
    let raw = pack h in
    test ~disk:h ~raw label (Some (sign ~before:(binding raw) 5)) (Some "opening successor precedes the stopped ledger") in
  earlier {head with txid_hi = 1L} "first-backward-cursor";
  earlier {head with ts = 12.} "first-backward-time";
  let prior = C.{certificate = certificate_of_finalize (sign ~epoch:(Int64.pred first) 7); validator_set = voters} in
  test "first-extra-parent" (Some (sign ~parent:prior 5)) differs;
  let duty = pack ~extra:["set_fold"; "set_fold_cap"; "duty_marks"] head in
  let rules = ok (N.Opening_release.stopped ~sha256:(digest duty) ~head:(H.to_json head) duty) in
  let other = C.{certificate = certificate_of_finalize full; validator_set = voters} in
  Test_workspace.with_dir "opening-duty" (First_signers.duty rules voters prior other (sign ~before:(binding duty) 5));
  test "first-short-vote" (Some (sign 4)) (Some "finality qc quorum");
  let weighted = roster 8 in
  let raw = pack ~set:weighted head in
  let cast keys = Some (S.sign weighted first (binding raw) (digest "next") None keys) in
  let rules = ok (N.Opening_release.stopped ~sha256:(digest raw) ~head:(H.to_json head) raw) in
  First_signers.head_voters rules weighted;
  let module R = N.Consensus_reward_attribution in
  let final = Option.get (cast (List.filteri (fun i _ -> i < 3) keys)) in
  let proposer = final.header.creator_addr in
  let preview at address parent = R.resolve_for_epoch ~rules ~chain_id:P.chain ~epoch_id:at
    ~proposer_addr:address ~validator_pubkeys:[] parent in
  let reward = ok (preview first proposer None) in
  let source = ok (R.to_source reward) in
  need "first reward weights differ" (List.length source.reward_members = 7 &&
    List.for_all (fun (v, _) -> List.exists (fun m -> m.C.reward_address = v.C.address &&
      m.reward_public_key = Some v.pubkey && m.reward_weight = (if v = fst (List.hd keys) then Z.of_int 8 else Z.one))
      source.reward_members) keys && source.reward_proposer_addr = proposer &&
    source.reward_proposer_public_key = C.pubkey_of_addr weighted proposer);
  need "first reward accepted another predecessor" (Result.is_error (preview first proposer (Some prior)));
  need "first reward accepted another author" (Result.is_error (preview first "unknown" None));
  need "next reward accepted no parent" (Result.is_error (preview (Int64.succ first) proposer None));
  let history final set saved =
    R.range_source ~rules ~chain_id:P.chain ~epoch_id:first ~historical:(fun () -> failwith "old reward path")
      Octra_consensus.C_codec.{validator_set = set; finalize = final}
      {Octra_core.Epochlog.empty_epoch_header with id = Int64.to_int first; reward_source = saved} in
  need "first reward proof differs" (history final weighted (Some source) = Ok source);
  let other_packet = S.sign weighted first (binding (pack ~set:weighted ~money:"other" head)) (digest "next") None keys in
  let next f = preview (Int64.succ first) proposer (Some C.{certificate = certificate_of_finalize f; validator_set = weighted}) in
  need "next reward lost first certificate" (Result.bind (next final) R.to_source = Ok source);
  need "next reward accepted another opening" (Result.is_error (next other_packet));
  need "next reward accepted minority" (Result.is_error (next (Option.get (cast (List.tl keys)))));
  need "first reward accepted another opening" (Result.is_error (history other_packet weighted (Some source)));
  let wire = ok (R.of_source source) in
  let finish state address = N.Consensus_epoch_apply_finish_shell.finalized_reward ~rules state ~chain_id:P.chain
    ~consensus_mode:true ~epoch_id:(Int64.to_int first) ~proposer_addr:address ~validator_pubkeys:[] in
  let state f =
    let saved = N.Consensus_finality_state.create () in
    N.Consensus_finality_state.store_finalized_with_set saved (Int64.to_int first) weighted f;
    saved in
  need "applied reward differs" (finish (state final) proposer = Ok wire);
  need "applied reward accepted absent signatures" (Result.is_error (finish (N.Consensus_finality_state.create ()) proposer));
  need "applied reward accepted other signer" (List.for_all (fun ((v : C.validator_info), _) ->
    v.address = proposer || Result.is_error (finish (state final) v.address)) keys);
  need "applied reward accepted another opening" (Result.is_error (finish (state other_packet) proposer));
  let origins f r = [R.bind_finality ~rules ~validator_set:weighted f r; R.prove_finality ~rules ~validator_set:weighted f r] in
  need "signed reward differs" (List.for_all ((=) (Ok wire)) (origins final wire));
  need "signed reward used another opening" (List.for_all Result.is_error (origins other_packet wire));
  need "signed reward accepted other weights" (List.for_all Result.is_error
    (origins final {wire with validators = List.tl wire.validators}));
  let recovered ~accept (f : C.finalize) =
    let module K = N.Consensus_catchup_shell in
    let module Wire = Octra_consensus.C_codec in
    let h = f.header and chain_id = P.chain and start_txid = Int64.succ head.txid_hi in
    let record = Wire.{epoch_id = f.epoch_id; prev_state_root = h.prev_state_root; state_root = h.proposed_state_root;
      tx_list_hash = h.tx_list_hash; tx_hashes = []; txs_json = []; receipts_json = []; receipt_root = h.receipt_root;
      epoch_ts = h.ts; creator_addr = h.creator_addr; commit_round = f.commit_round; reward_source = Some source;
      finality = Some {finalize = f; validator_set = weighted}} in
    let hash = Octra_consensus.C_config.validator_set_hash weighted in
    let physical = N.Text.hex_to_raw32_lossy head.state_root in
    let connected local root = K.range_continuity ~rules (fun () -> local) ~records:[record]
      ~from_epoch:first ~prev_root:root in
    let altered = {head with state_root = String.sub head.state_root 0 64 ^ String.make 64 'a'} in
    need "stopped range continuity differs" (Result.is_ok (connected (Some head) physical) = accept);
    need "range accepted another physical ledger" (List.for_all Result.is_error [
      connected None physical; connected (Some altered) physical; connected (Some head) h.prev_state_root]);
    let served previous =
      let module L = Octra_core.Epochlog in
      let module Read = N.Consensus_catchup_read in
      let row = L.{empty_epoch_header with id = Int64.to_int first; start_txid; prev_state_root = previous;
        state_root = N.Text.raw_to_hex h.proposed_state_root; finalized_at = h.ts; finalized_by = proposer;
        proposer = {creator_addr = proposer; commit_round = f.commit_round}; reward_source = Some source} in
      let saved = Read.{chain_id; get_epoch_json = (fun i -> if i = row.id then Some (L.epoch_to_json row) else None);
        epoch_time = (fun _ -> Some h.ts); read_finality = (fun _ -> record.finality); read_receipts = (fun _ -> []);
        root_to_raw32 = N.Text.hex_to_raw32_lossy; get_tx_by_txid = (fun _ -> failwith "empty range read a transaction");
        reward_source = (fun _ _ -> failwith "opening range read old rewards")} in
      match Read.range ~rules saved ~from_epoch:first ~max_epochs:1 with
      | `NotFound -> false | `Internal why -> failwith why | `Ok (rows, _) -> need "range changed signed data" (rows = [record]); true in
    need "range publisher used the wrong ledger" (served head.state_root = accept && not (served altered.state_root));
    let range = K.check_qcs ~rules ~chain_id ~expected_validator_set_hash:(fun _ -> Ok hash) ~start_txid [record] in
    let checked = Result.bind (K.validate_record ~rules ~chain_id ~expected_validator_set_hash:hash
      ~prev_eic:Octra_core.Epoch_index_commitment.genesis_root ~start_txid ~head_before_record:head.epoch_id record)
      (fun row -> K.bind_finality row f) in
    range = Ok [record], Result.map (fun (row : K.validated_record) -> row.reward) checked in
  need "catchup lost opening terms" (recovered ~accept:true final = (true, Ok wire));
  let listed, checked = recovered ~accept:false other_packet in
  need "catchup accepted other funding" (not listed && Result.is_error checked);
  need "first reward accepted missing record" (Result.is_error (history final weighted None));
  need "first reward accepted missing member" (Result.is_error (history final weighted
    (Some {source with reward_members = List.tl source.reward_members})));
  need "first reward accepted other funding" (Result.is_error (history full voters (Some source)));
  need "first reward accepted minority" (Result.is_error (history (Option.get (cast (List.tl keys))) weighted (Some source)));
  test ~raw ~stored:weighted "first-weight-ten" (cast (List.filteri (fun i _ -> i < 3) keys)) None;
  test ~raw ~stored:weighted "first-weight-six" (cast (List.tl keys)) (Some "finality qc quorum");
  let vote = List.hd full.precommits in
  test "first-repeated-vote" (Some {full with precommits = vote :: full.precommits}) (Some "finality qc duplicate_validator");
  let changed = {vote with signature = String.make 64 'x'} in
  test "first-changed-vote" (Some {full with precommits = changed :: List.tl full.precommits}) (Some "finality qc signature");
  Test_workspace.with_dir "first-proposal" (fun dir ->
    let module D = Octra_core.Store_chaindata in
    let module Q = Octra_consensus.C_hash in
    let module F = Octra_consensus.Finality_log in
    let module Journal = N.Consensus_finality_journal in
    let data = Filename.concat dir "chaindata" in
    let db = D.open_chaindata data in
    let disk = Fun.protect ~finally:(fun () -> D.close db) (fun () ->
      List.iter (fun id ->
        D.begin_batch db;
        D.set_epoch db {Octra_core.Epochlog.empty_epoch_header with id; start_txid = D.next_txid db;
          state_root = head.state_root; finalized_at = head.ts};
        D.commit_batch db) (List.init head.epoch_id succ);
      D.fsync db;
      let segment, offset = D.txlog_position db in
      {head with txid_hi = Int64.pred (D.next_txid db); txlog_seg = Some segment;
        txlog_off = Some offset; epochlog_off = Some (D.epochlog_offset db)}) in
    let packet = pack disk and bytes = H.to_json disk in
    let pin = digest packet in
    write (Filename.concat dir "opening.json") packet;
    write (H.path dir) bytes;
    let boot = Unix.realpath Sys.argv.(4) in
    need "opening health process failed"
      (Lwt_main.run (Lwt_process.exec (boot, [|boot; "--opening-health"; dir; pin|])) = Unix.WEXITED 0);
    let child = if Filename.is_relative Sys.argv.(3) then Filename.concat (Sys.getcwd ()) Sys.argv.(3) else Sys.argv.(3) in
    let status = Lwt_main.run (Lwt_process.exec (child, [|child; "--first-proposal"; dir; pin|])) in
    need "first proposal process failed" (status = Unix.WEXITED 0);
    let header = In_channel.with_open_bin (Filename.concat dir "header") In_channel.input_all
      |> W.decode Octra_consensus.C_codec.decode_epoch_header in
    let proposal_id = Q.proposal_id header in
    let rules = ok (N.Opening_release.stopped ~head:bytes ~sha256:pin packet) in
    let final = First_signers.certify dir rules voters keys header in
    First_signers.before_write rules disk voters (roster 2) final;
    let module Parent = N.Consensus_parent_commit in
    let with_source run =
      let db = D.open_chaindata ~readonly:true data in
      Fun.protect ~finally:(fun () -> D.close db) (fun () ->
      let source_for rules = ok (Parent.create ~rules ~chain_id:P.chain ~data_dir:dir ~chaindata:db (fun _ -> None)) in
      run source_for (source_for rules)) in
    with_source (fun source_for source ->
      write (H.path dir) (bytes ^ "\n");
      need "changed HEAD was accepted" (Result.is_error (Parent.proposal source ~epoch_id:first));
      let moved = {disk with epochlog_off = Option.map succ disk.epochlog_off} in
      let other = pack moved and changed = H.to_json moved in
      write (H.path dir) changed;
      let other = ok (N.Opening_release.stopped ~head:changed ~sha256:(digest other) other) |> source_for in
      need "different physical position was accepted" (Result.is_error (Parent.proposal other ~epoch_id:first));
      write (H.path dir) bytes;
      ignore (Journal.stage dir ~rules ~chain_id:P.chain ~validator_set:voters ~bundle:{tx_hashes = []; txs = []; receipts_json = []} final);
      need "pending votes were ignored" (Result.is_error (Parent.proposal source ~epoch_id:first)));
    let predecessor = `Stopped (F.hex (Octra_consensus.C_config.validator_set_hash voters)) in
    let trust, _ = ok (N.Opening_release.sealed ~predecessor ~sha256:pin ~head:bytes packet) in
    let resume () = N.Opening_forward.signed dir rules trust disk predecessor in
    let join () = Journal.resume_join ~rules ~chain_id:P.chain
      ~set_hash:(fun _ -> Ok (Octra_consensus.C_config.validator_set_hash voters))
      ~head:disk.epoch_id ~root:(N.Text.hex_to_raw32_lossy disk.state_root) ~txid:disk.txid_hi dir in
    join ();
    let changed = String.sub disk.state_root 0 64 ^ String.make 64 '0' in
    write (H.path dir) (H.to_json {disk with state_root = changed});
    need "join accepted changed second half of parent" (match join () with
      | exception Failure why -> why = "finality journal previous root mismatch" | () -> false);
    write (H.path dir) bytes;
    join ();
    let same () = need "restart lost signed successor" (resume () = (None, header, [])) in
    same ();
    let entry = F.of_finalize final in
    F.write dir {entry with height = disk.epoch_id};
    F.write dir entry;
    need "restart accepted older history" (match resume () with
      | exception Octra_core.Startup_recovery.Refused "opening restart history differs" -> true | _ -> false);
    write (F.path dir) (F.line entry ^ "\n");
    same ();
    Journal.promote_applied ~rules dir ~epoch:first ~state_root:header.proposed_state_root;
    with_source (fun source_for source ->
      let next = Int64.succ first in
      let parent = ok (Parent.proposal source ~epoch_id:next) |> Option.get in
      need "following proposal lost the signed parent" (parent.certificate.proposal_id = proposal_id
        && Parent.verify source ~epoch_id:next (Some parent) = Ok () && Result.is_error (Parent.verify source ~epoch_id:next None));
      List.iter (fun other ->
        let source = ok (N.Opening_release.stopped ~head:bytes ~sha256:(digest other) other) |> source_for in
        need "following proposal accepted another opening" (Result.is_error (Parent.proposal source ~epoch_id:next)))
        [pack ~money:"other" disk; pack ~set:(roster 2) disk]));
  List.iter (fun nonempty -> Opening_publish.check ~nonempty (fun h -> pack h) head voters keys) [false; true];
  Opening_publish.check ~wal:true ~nonempty:true (fun h -> pack h) head voters keys;
  print_endline "event = first_votes signed = 5 members = 7 status = passed"