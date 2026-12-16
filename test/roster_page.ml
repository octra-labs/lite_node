(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_consensus.C_types
module D = Octra_core.Store_chaindata
module S = Octra_core.Store_irmin
module U = Octra_core.Validator_set_update

let run = Lwt_main.run
let get result = Result.fold ~ok:Fun.id ~error:failwith result
let require reason value = if not value then failwith reason

let schedule store set =
  let members = C.weights_of_set set |> List.map (fun ((v : C.validator_info), weight) ->
    Octra_core.Validator_entry.{address = v.address; pubkey = v.pubkey; weight}) in
  let update = U.make_weighted ~source_epoch:11L ~activate_epoch:13L members |> get in
  run (S.set_meta store U.pending_meta_key (U.to_string update))

let marked store index height root mark author =
  let open Octra_core in
  let path = ["meta"; Reward_ready.meta_key] in
  let proof = run (S.merkle_proof_at_epoch store height path) |> get in
  let ledger_state_root = proof.ledger_state_root in
  let folded = Epoch_index_commitment.folded_state_root ~ledger_state_root ~epoch_index_root:index in
  require "reward proof root differs" (folded = root);
  let bytes = S.verify_merkle_proof_det ~ledger_state_root ~path ~proof:proof.proof |> get |> Option.get in
  match Yojson.Safe.from_string bytes with
  | `List [_; _; _; `String period; _; _; `List rows] ->
    period = Int64.to_string mark.Reward_ready.period && List.exists (function
      | `List [`Int slot; `List names] | `List [`Int slot; `String _; `List names] ->
        slot = mark.window && List.mem (`String author) names
      | _ -> false) rows
  | _ -> failwith "reward state encoding differs"

let blocks ?requests ?payment ~cash ~quorum ~payout ~address ~public path last root =
  let module N = Octra_node_runtime in
  let module F = N.Consensus_finality_journal in
  let module T = Octra_core.Transaction in
  let chain_id = "octra-mainnet" in
  let opening = N.Opening_release.for_chain ~chain_id |> get in
  let weights = List.mapi (fun key weight -> (address key, public key), Z.of_int weight)
    [120000; 100000; 100000; 80000] |> List.sort compare in
  let store = D.open_chaindata ~readonly:true (Filename.concat path "chaindata") in
  let ledger = run (S.open_store ~readonly:true (Filename.concat path "irmin_store")) in
  Fun.protect ~finally:(fun () -> run (S.close ledger); D.close store) (fun () ->
    let marks = ref 0 and closes = ref 0 and counted = ref 0 in
    let earned = ref [] in
    let paid = ref false in
    let money = ref (Roster_money.read ledger store 13) and counts = ref Roster_money.zero in
    let previous_ms = ref None in
    require "money anchor differs" (!money.root = root);
    if payout then begin
      let h = D.get_epoch_header store 13 |> Option.get in
      require "circle payment not present" (h.tx_count = 1);
      let hash, raw = D.get_tx_by_txid store h.start_txid |> Option.get in
      let tx = T.of_yojson (Yojson.Safe.from_string raw) |> get in
      require "circle payment identity differs" (T.hash tx = hash && tx.op_type = T.CircleCall && tx.from = address 12);
      let receipts = Octra_core.Preverify_receipt_store.read path ~epoch_id:13 |> Option.get in
      let record = match F.read_committed_epoch ?rules:opening.rules ~chain_id ~epoch:13L path with
        | Valid r -> r | Missing -> failwith "circle certificate missing" | Invalid reason -> failwith reason in
      require "circle root differs" (record.finalize.header.proposed_state_root = N.Consensus_epoch_apply_guard.raw32_of_pre_root root);
      F.validate_bundle ?rules:opening.rules record.finalize {txs = [T.Exact tx]; tx_hashes = [hash]; receipts_json = receipts} |> get;
      Option.iter (fun (first, second) -> require "range requests repeat" (first <> second)) requests;
      Proof_request.checked ?request:(Option.map fst requests) hash (Octra_core.Preverify_commit.receipts_of_strings receipts |> get);
      Roster_money.image ~address ledger store 13
    end;
    for height = 14 to last do
      let epoch = Int64.of_int height in
      let record = match F.read_committed_epoch ?rules:opening.rules ~chain_id ~epoch path with
        | Valid r -> r | Missing -> failwith ("committed certificate missing at " ^ string_of_int height) | Invalid reason -> failwith reason in
      let roster = C.weights_of_set record.validator_set |> List.map (fun ((v : C.validator_info), weight) ->
        (v.address, v.pubkey), weight) |> List.sort compare in
      require "finality roster differs" (roster = weights);
      let header = D.get_epoch_header store height |> Option.get in
      let ms = Octra_consensus.Epoch_time.of_seconds record.finalize.header.ts |> get in
      let wire = List.init header.tx_count (fun i ->
        let hash, raw = D.get_tx_by_txid store (Int64.add header.start_txid (Int64.of_int i)) |> Option.get in
        let tx = T.of_yojson (Yojson.Safe.from_string raw) |> get in
        require "stored transaction hash differs" (T.hash tx = hash);
        hash, tx) in
      let rows = List.map (fun (hash, (tx : T.t)) ->
        if tx.op_type = T.ValidatorReady then begin
          require "ready author differs" (List.exists (fun ((who, _), _) -> who = tx.from) weights);
          Octra_core.Tx_signature.check (Octra_core.Tx_signature.Network chain_id) tx |> get;
          if Octra_core.Reward_close.is_close tx.message then begin
            ignore (Octra_core.Reward_close.scoped tx.message |> get);
            incr closes
          end else begin
            let mark = Octra_core.Reward_ready.decode tx.message |> get in
            let parent = D.get_epoch_header store (Int64.to_int mark.head.height) |> Option.get in
            require "ready parent differs" (mark.head.height < epoch && parent.state_root = mark.head.root);
            let index = D.get_epoch_index_commitment store height |> snd |> Option.get in
            if marked ledger index height header.state_root mark tx.from then begin
              let prior = D.get_epoch_header store (height - 1) |> Option.get in
              let before = D.get_epoch_index_commitment store (height - 1) |> snd |> Option.get in
              if not (marked ledger before (height - 1) prior.state_root mark tx.from) then begin
                incr counted;
                let scope = mark.period, mark.window in
                let owners = Option.value ~default:[] (List.assoc_opt scope !earned) in
                require "work counted twice" (not (List.mem tx.from owners));
                earned := (scope, tx.from :: owners) :: List.remove_assoc scope !earned;
                if payout then print_endline (Yojson.Safe.to_string (`Assoc ["mark", `String tx.from; "height", `Int height;
                  "period", `String (Int64.to_string mark.period); "slot", `Int mark.window]))
              end
            end;
            incr marks
          end
        end else if tx.op_type = T.CircleCall && payment = Some hash then begin
          require "second circle payment differs" (not !paid && !counted > 0 && tx.nonce = 2 && tx.from = address 12
            && tx.to_ = Proof_request.circle && tx.ou = Z.of_int 19_000_000 && tx.amount = Z.of_int 11);
          Octra_core.Tx_signature.check (Octra_core.Tx_signature.Network chain_id) tx |> get;
          let receipts = Octra_core.Preverify_receipt_store.read path ~epoch_id:height |> Option.get in
          let tx_hashes, txs = List.split wire in
          let verify receipts_json = F.validate_bundle ?rules:opening.rules record.finalize {txs = List.map (fun tx -> T.Exact tx) txs; tx_hashes; receipts_json} in
          verify receipts |> get;
          let earlier = Octra_core.Preverify_receipt_store.read path ~epoch_id:13 |> Option.get in
          require "previous circle receipt accepted" (verify earlier = Error "bundle receipt_root mismatch");
          Proof_request.checked ?request:(Option.map snd requests) hash (Octra_core.Preverify_commit.receipts_of_strings receipts |> get);
          Option.iter (fun (first, second) -> Printf.printf "case = paid_range height = %d first = %s second = %s\n%!"
            height first second) requests;
          print_endline (Yojson.Safe.to_string (`Assoc ["call", `String hash; "height", `Int height;
            "elapsed_ms", `Intlit (Int64.to_string (Int64.sub ms (Option.get !previous_ms)));
            "payer", `String tx.from; "recipient", `String tx.to_; "amount", `String (Z.to_string tx.amount)]));
          paid := true
        end else failwith "unexpected operation in signed roster history";
        if payout then print_endline (Yojson.Safe.to_string (`Assoc ["charge", `String tx.from; "hash", `String hash; "fee", `String (Z.to_string tx.ou);
          "creator", `String record.finalize.header.creator_addr; "ms", `Intlit (Int64.to_string ms)]));
        hash, tx.ou) wire in
      let hashes, fees = List.split rows in
      let signed = record.finalize.header in
      let raw = N.Consensus_epoch_apply_guard.raw32_of_pre_root in
      require "certified block differs" (signed.prev_state_root = raw !money.root && signed.proposed_state_root = raw header.state_root
        && signed.tx_list_hash = Octra_consensus.C_engine.tx_list_hash_for_header hashes);
      let next = Roster_money.read ledger store height in
      let fast = Option.fold ~none:false ~some:(fun prior ->
        require "certified window time decreased" (ms >= prior);
        Int64.sub ms prior < 10_000L) !previous_ms in
      counts := Roster_money.block ~fast !money next header fees !counts;
      previous_ms := Some ms;
      money := next;
      Printf.printf "epoch = %d root = %s transactions = %d\n" height header.state_root (List.length hashes)
    done;
    require "second circle receipt missing" (!paid = Option.is_some payment);
    if payout then Roster_money.image ~address ledger store last;
    if cash then Roster_money.finish !counts else begin
      require "no period vote after downtime" (!closes > 0);
      require "no recorded window participation" (!counted > 0)
    end;
    if quorum then begin
      let total = List.fold_left (fun sum (_, weight) -> Z.add sum weight) Z.zero weights in
      let enough = List.filter_map (fun ((period, slot), owners) ->
        let weight = List.fold_left (fun sum ((who, _), amount) ->
          if List.mem who owners then Z.add sum amount else sum) Z.zero weights in
        if Z.gt (Z.mul (Z.of_int 3) weight) (Z.mul (Z.of_int 2) total) then Some (period, slot, weight) else None) !earned in
      require "window work quorum missing" (enough <> []);
      List.iter (fun (period, slot, weight) -> Printf.printf "period = %Ld window = %d work_weight = %s total = %s\n"
        period slot (Z.to_string weight) (Z.to_string total)) enough
    end;
    Printf.printf "window_marks = %d period_votes = %d proven_marks = %d\n%!" !marks !closes !counted)

let pace ?(single = false) ~address ~public path root =
  let module N = Octra_node_runtime in
  let module F = N.Consensus_finality_journal in
  let chain_id = "octra-mainnet" in
  let opening = N.Opening_release.for_chain ~chain_id |> get in
  let set = List.mapi (fun i w -> C.{address = address i; pubkey = public i}, Z.of_int w)
    [120000; 100000; 100000; 80000] |> C.make_weighted_validator_set |> get in
  let raw = N.Consensus_epoch_apply_guard.raw32_of_pre_root in
  let db = D.open_chaindata ~readonly:true (Filename.concat path "chaindata") in
  Fun.protect ~finally:(fun () -> D.close db) (fun () ->
    let anchor = D.get_epoch_header db 13 |> Option.get in
    require "pace anchor differs" (anchor.state_root = root);
    let rec read height parent first prior =
      if single && height = 15 then ()
      else if height > 21 then require "signed time floor not excluded" (Int64.sub prior first < 70_000L)
      else
        let epoch = Int64.of_int height in
        let record = match F.read_committed_epoch_validated ?rules:opening.rules ~chain_id ~validator_set:set ~epoch path with
          | Valid r -> r | Missing -> failwith "pace certificate missing" | Invalid reason -> failwith reason in
        let h = record.finalize.header and stored = D.get_epoch_header db height |> Option.get in
        let ms = Octra_consensus.Epoch_time.of_seconds h.ts |> get in
        require "certified pace block differs" (h.epoch_id = epoch && h.prev_state_root = raw parent
          && h.proposed_state_root = raw stored.state_root && ms >= prior);
        if single then
          require "interrupted member did not sign the committed proposal"
            (List.exists (fun (vote : C.vote) -> vote.validator = address 3 &&
              Octra_consensus.C_hash.verify_vote ~pubkey_raw:(public 3) vote) record.finalize.precommits);
        let id = Digestif.SHA256.(of_raw_string record.finalize.proposal_id |> to_hex) in
        Printf.printf "epoch = %d proposal = %s root = %s time_ms = %Ld\n" height id stored.state_root ms;
        read (height + 1) stored.state_root (if height = 14 then ms else first) ms
    in
    read 14 root 0L 0L)

let pair ~address ~public path key root epoch_id =
  let module N = Octra_node_runtime in
  let module F = N.Consensus_finality_journal in
  let module V = Octra_consensus.C_vote_log in
  let chain_id = "octra-mainnet" in
  require "missing four member block" (epoch_id > 14L);
  require "unexpected wallet index" (key = 1 || key = 2);
  let opening = N.Opening_release.for_chain ~chain_id |> get in
  let prior = match F.read_committed_epoch ?rules:opening.rules ~chain_id ~epoch:13L path with
    | Valid record -> record | Missing -> failwith "parent certificate missing" | Invalid reason -> failwith reason in
  require "signed parent differs" (prior.finalize.header.proposed_state_root = N.Consensus_epoch_apply_guard.raw32_of_pre_root root);
  let parent = match F.read_committed_epoch ?rules:opening.rules ~chain_id ~epoch:(Int64.pred epoch_id) path with
    | Valid record -> record | Missing -> failwith "last certificate missing" | Invalid reason -> failwith reason in
  require "two signers finalized" (F.read_committed_epoch ?rules:opening.rules ~chain_id ~epoch:epoch_id path = Missing);
  let set = parent.validator_set and validator = address key in
  let members = [address 1; address 2] in
  let policy = Option.bind opening.rules Octra_core.Rule_graph.table_quorum in
  require "voting weights differ" (set.weighted && List.length set.validators = 4 && set.total_weight = Z.of_int 400000
    && List.for_all (fun who -> C.weight_of_addr set who = Some (Z.of_int 100000)) members
    && not (C.has_quorum_at ?policy ~chain_id ~epoch_id set members)
    && C.has_quorum_at ?policy ~chain_id ~epoch_id set (address 0 :: members));
  let module Q = Octra_consensus.C_qc in
  let verify_vote (vote : C.vote) = C.pubkey_of_addr set vote.validator
    |> Option.fold ~none:false ~some:(fun pubkey_raw -> Octra_consensus.C_hash.verify_vote ~pubkey_raw vote) in
  let check = Q.validate_persisted_finalize ?policy ~chain_id ~validator_set:set ~verify_vote in
  let signed = parent.finalize in
  let precommits = List.filter (fun (vote : C.vote) -> List.mem vote.validator members) signed.precommits in
  require "full certificate differs" (check signed = Q.Valid);
  require "missing member signatures" (precommits <> [] && List.for_all verify_vote precommits);
  require "two members certified" (check { signed with precommits } = Q.Invalid "quorum");
  let voter = List.find (fun (v : C.validator_info) -> v.address = validator) set.validators in
  require "voter key differs" (voter.pubkey = public key);
  let journal = V.disk ~data_dir:path in
  require "voting floor differs" (V.floor journal |> get = Some (Int64.pred epoch_id));
  let last = V.max_round journal ~chain_id ~validator ~epoch_id |> get |> Option.get in
  require "voting rounds outside test range" (last >= 0 && last < 256);
  let rounds = List.init (last + 1) Fun.id |> List.filter (fun round ->
    let votes = V.round_votes journal ~chain_id ~validator ~epoch_id ~round |> get in
    List.iter (fun vote -> require "persisted vote not signed by member"
      (Octra_consensus.C_hash.verify_vote ~pubkey_raw:voter.pubkey vote)) votes;
    votes <> []) in
  require "member vote missing" (rounds <> []);
  let db = D.open_chaindata ~readonly:true (Filename.concat path "chaindata") in
  let hash = Fun.protect ~finally:(fun () -> D.close db) (fun () ->
    let header = D.get_epoch_header db (Int64.to_int epoch_id - 1) |> Option.get in
    require "last root differs" (N.Consensus_epoch_apply_guard.raw32_of_pre_root header.state_root = parent.finalize.header.proposed_state_root);
    require "unexpected next index" (D.get_epoch_index_commitment db (Int64.to_int epoch_id) = (None, None));
    header.state_root) in
  print_endline (Yojson.Safe.to_string (`List [`String hash; `List (List.map (fun r -> `Int r) rounds)]))

let inspect ~address path height index root =
  require "unexpected roster height" (height = 12 || height = 13);
  let store = run (S.open_store ~readonly:true (Filename.concat path "irmin_store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    require "roster ledger differs" (run (S.state_hash store) = root);
    require "roster height differs" (run (S.get_meta store "last_epoch") = Some (string_of_int height));
    let read key = run (S.get_meta store key) |> Option.get |> U.of_string |> get in
    let check key start member =
      let u = read key in
      let weights = List.map (fun (v : U.validator_entry) -> v.address, v.weight) u.validators in
      let expected = List.map (fun (id, weight) -> address id, Z.of_int weight)
        [member, 120000; 1, 100000; 2, 100000; 3, 80000] in
      require "committed roster differs" (u.weighted && u.activate_epoch = start
        && List.sort compare weights = List.sort compare expected) in
    if height = 12 then begin
      check U.active_meta_key 11L 4;
      check U.pending_meta_key 13L 0
    end else check U.active_meta_key 13L 0);
  let chain = D.open_chaindata ~readonly:true (Filename.concat path "chaindata") in
  Fun.protect ~finally:(fun () -> D.close chain) (fun () ->
    let hash, stored = D.get_epoch_index_commitment chain height in
    require "roster index differs" (Option.is_some hash && stored = Some index);
    require "unexpected next index" (D.get_epoch_index_commitment chain (height + 1) = (None, None)))