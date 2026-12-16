(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module T = K.Transaction
module I = K.Circles
module S = K.Store_irmin
module H = K.Head_manifest
module V = Octra_node_runtime.Consensus_proposal_preview_shell
module C = Octra_consensus.C_types
module N = Octra_node_runtime
module Pool = K.Tx_staging

let run = Lwt_main.run
let need = Opening_chain.require
let ok = Opening_chain.get
let price = 700000
let roles = I.[Spawn_owner_parent; Spawn_owner_caller]

let terms file owner =
  let raw = In_channel.with_open_bin file In_channel.input_all in
  let code = Base64.encode_exn raw in
  let policy = Circle_page.policy code in
  let parent = I.circle_id_of_deploy ~deployer:owner ~nonce:3 policy in
  let payload = K.Json_tree.write (I.yojson_of_deploy_payload policy) in
  parent, code, I.sha256_hex raw, payload

let arguments payload role = K.Json_tree.write (`List [`String payload; `String (I.string_of_spawn_owner role)])

let signed file key owner stamp =
  let parent, code, _, payload = terms file owner in
  let signer = key 2 in
  let public = Mirage_crypto_ec.Ed25519.(pub_of_priv signer |> pub_to_octets) |> Base64.encode_exn in
  let sign nonce op_type fee encrypted_data message =
    let tx = T.{from = owner; to_ = parent; amount = Z.zero; nonce; op_type; ou = Z.of_int fee; timestamp = stamp;
      encrypted_data; message = Some message; public_key = Some public; signature = ""} in
    K.Tx_signature.sign Proof_request.signing tx (Mirage_crypto_ec.Ed25519.priv_to_octets signer |> Base64.encode_exn) in
  sign 3 T.CircleDeploy (16 * String.length code) None payload ::
  List.mapi (fun i role -> sign (4 + i) T.CircleCall price (Some "spawn_media") (arguments payload role)) roles

let bindings parent image calls receipts =
  let parsed = K.Preverify_commit.receipts_of_strings receipts |> ok in
  need "factory receipt count differs" (List.length parsed = List.length calls);
  List.iter (fun tx ->
    let row = List.find (fun (r : K.Preverify_receipt.t) -> r.tx_hash = T.hash tx) parsed in
    K.Preverify_commit.check_receipt tx row |> ok;
    need "factory receipt image differs" (match row.circle with
      | Some c -> c.circle_id = parent && c.code_hash = image
      | None -> false)) calls

let verify ~shared file store owner prior author last txs receipts =
  let parent, code, image, payload = terms file owner in
  let check addr who =
    let row = run (S.get_circle_info store addr) |> Option.get in
    need "finalized factory owner differs" (row.owner = who);
    need "finalized factory image differs" (row.version = 1L && row.code_hash = image
      && run (S.get_circle_program_code_b64 store addr) = Some code) in
  let deploy, calls = match txs with [d; a; b] -> d, [a; b] | _ -> failwith "factory block size differs" in
  List.iter (fun tx -> K.Tx_signature.check Proof_request.signing tx |> ok;
    need "factory payment destination differs" (tx.from = owner && tx.to_ = parent && tx.amount = Z.zero)) txs;
  let cost = 16 * String.length code in
  need "factory deployment differs" (deploy.nonce = 3 && deploy.op_type = T.CircleDeploy && deploy.message = Some payload
    && deploy.ou = Z.of_int cost && deploy.encrypted_data = None);
  check parent owner;
  List.iteri (fun i (role, (tx : T.t)) ->
    need "factory call differs" (tx.nonce = 4 + i && tx.op_type = T.CircleCall && tx.encrypted_data = Some "spawn_media"
      && tx.message = Some (arguments payload role) && tx.ou = Z.of_int price);
    let child = I.circle_id_of_spawn ~parent ~caller:owner ~tx_hash:(T.hash tx) ~spawn_nonce:0 ~owner_mode:role ~payload_json:payload in
    check child (match role with I.Spawn_owner_parent -> parent | I.Spawn_owner_caller -> owner)) (List.combine roles calls);
  bindings parent image calls receipts;
  let fees = cost + 2 * price in
  let burn fee = (fee + 4) / 5 in
  let burned = burn cost + 2 * burn price in
  let tip who value = if who = owner then value else 0 in
  let payer = Option.get (run (S.get_account store owner)) in
  let in_first = if shared then 2 else 1 in
  let share n = n * (price - burn price) in
  need "finalized factory debit differs" (payer.nonce = 5 && payer.balance = Z.of_int
    (2023000 + tip prior 480 - fees + tip author ((cost - burn cost + share in_first) / 10)
      + tip last (share (2 - in_first) / 10)));
  let meta name = run (S.get_meta store name) |> Option.get |> Z.of_string in
  let supply = Z.of_int (9073800 - burned) in
  need "finalized factory backing differs" (meta "total_supply" = supply && meta "emission_remaining" = Z.sub K.Denomination.max_supply supply
    && Z.add (run (S.sum_balances store)) (Z.of_int 600000) = supply)

let price_windows ~shared ~rules (first : N.Consensus_join_rpc.record) second third =
  let module F = K.Fee_policy in
  let module Time = K.Reward_time in
  let origin = Octra_consensus.Epoch_time.of_seconds first.finality.finalize.header.ts |> ok in
  let clock = Time.schedule ~chain_id:first.finality.finalize.chain_id ~origin_ms:(Z.of_int64 origin)
    ~window_ms:(Z.of_int 2000) ~skew_ms:Z.zero ~grace_ms:Z.zero ~windows:1 |> ok |> Time.finalized_clock in
  let sample (record : N.Consensus_join_rpc.record) =
    let header = record.finality.finalize.header in
    let at = Time.fee_slot clock ~epoch_ts:header.ts |> ok in
    let confirmed = List.map (fun raw -> T.of_yojson (Yojson.Safe.from_string raw) |> ok) record.txs_json in
    let observed = K.Fee_state.demand ~rules ~height:header.epoch_id ~parent_root:record.prev_state_root
      ~confirmed record.receipts_json |> ok in
    let work = K.Fee_state.units observed Circle_compute in
    header.epoch_id, at, work in
  let terms = F.market ~target:Z.one ~capacity:(Z.of_int 2) ~speed:(Z.of_int 8)
    ~floor:(Z.of_int 7) ~ceiling:(Z.of_int 50) |> ok in
  let height, at, work = sample first in
  let series = F.series terms ~budget:32 ~activation:12L ~lane:Circle_compute ~clock |> ok in
  let parent = F.open_window series ~height ~at ~work |> ok in
  let apply state block = let height, at, work = sample block in F.observe state ~height ~at ~work |> ok in
  let middle = apply parent second in
  let last = apply middle third in
  need "certified work price differs" (parent.work = Z.zero && middle.next_price = Z.of_int 7
    && middle.work = Z.of_int (if shared then 2 else 1) && Z.equal last.at.index Z.one
    && last.next_price = Z.of_int (if shared then 8 else 7) && last.work = Z.of_int (if shared then 0 else 1))

let priced_calls store (head : H.t) signer txs =
  let module F = K.Fee_policy in
  let origin = Octra_consensus.Epoch_time.of_seconds head.ts |> ok in
  let clock = K.Reward_time.schedule ~chain_id:Proof_request.chain ~origin_ms:(Z.of_int64 origin) ~window_ms:(Z.of_int 2000)
    ~skew_ms:Z.zero ~grace_ms:Z.zero ~windows:1 |> ok |> K.Reward_time.finalized_clock in
  let terms = F.market ~target:Z.one ~capacity:(Z.of_int 2) ~floor:(Z.of_int 7) ~speed:(Z.of_int 8) ~ceiling:(Z.of_int 50) |> ok in
  let series = F.series terms ~budget:32 ~lane:Circle_compute ~clock ~activation:(Int64.of_int (head.epoch_id + 1)) |> ok in
  let rows = {|[["circle_call","700000"]]|} in
  let tariff = F.tariff series ~expected:(F.tariff_id series rows) rows |> ok in
  let check tx = run (K.Fee_state.check store tariff ~parent:head tx) in
  let calls = List.filter (fun tx -> tx.T.op_type = T.CircleCall) txs in
  need "signed price samples missing" (List.length calls = 2);
  List.iter (fun tx ->
    K.Tx_signature.check Proof_request.signing tx |> ok;
    let fee = check tx |> ok in
    let low = K.Tx_signature.sign Proof_request.signing {tx with T.ou = Z.pred tx.ou}
      (Base64.encode_exn (Mirage_crypto_ec.Ed25519.priv_to_octets signer)) in
    K.Tx_signature.check Proof_request.signing low |> ok;
    need "signed call first price differs" (fee.required = tx.ou && fee.surcharge = Z.zero
      && check low = Error "verification fee is insufficient")) calls;
  tariff.priced

let history ?nodes file ~shared ~key ~address ~sign ~dir ~path ~rules ~store ~ledger ~environment ~members ~(head : H.t)
    ~(parent : C.parent_commit) ~record ~binary ~script ~worker ~voters =
  let owner = address 2 and chain = Proof_request.chain in
  let prior = parent.certificate.header.creator_addr in
  let txs = signed file key owner (head.ts +. 1.) in
  let series = priced_calls store head (key 2) txs in
  let step (head : H.t) (parent : C.parent_commit) (previous : N.Consensus_join_rpc.record) expected =
    let height = head.epoch_id + 1 and stamp = head.ts +. 1. in
    let set = members height in
    let shell, input = Proof_request.request ~dir rules store ledger set (Some parent) head stamp [] in
    let parent_txs header = if header <> parent.certificate.header then None else
      Some (List.map (fun raw -> T.of_yojson (Yojson.Safe.from_string raw) |> ok) previous.txs_json) in
    let header, txs, body = Proof_offer.choose ~ordinary:T.CircleDeploy ~parent_txs rules ledger head shell input in
    need "factory pool selection differs" (txs = expected);
    let request = {input with txs} in
    let prepare = V.prepare_at ~mode:(K.Rule_graph.circle_batch rules) shell (Int64.of_int height) |> ok |> Option.get in
    let prepared = run (prepare request) |> ok in
    List.iter (fun (r : K.Epoch_exec.tx_reject) -> failwith r.reason) prepared.execution.artifacts.rejected;
    need "factory preview omitted transaction" (List.map fst prepared.execution.artifacts.confirmed = txs);
    let receipts = Proof_request.receipt prepared in
    if shared && height = 13 then begin
      let call = List.find (fun tx -> tx.T.op_type = T.CircleCall) txs in
      need "history accepted absent call receipts"
        (Octra_bootstrap.State_sync.check_outcome ~rules ~chain_id:chain ~epoch_id:height [] txs
          = Error ("missing_receipt:" ^ T.hash call))
    end;
    let after = Proof_request.next head height stamp prepared.execution.post_state_root txs in
    let execute (p : C.propose) =
      let checked = run (V.run shell ~catch_exn:true {request with preverify = prepared.preverify}) |> ok in
      checked.artifacts.rejected = [] && List.map fst checked.artifacts.confirmed = txs
      && checked.post_state_root = H.ledger_state_root after && run (S.state_hash store) = H.ledger_state_root head
      && p.header.proposed_state_root = Opening_payment.raw after.state_root
      && p.header.receipt_root = Octra_consensus.C_hash.receipt_root receipts in
    let precommit = Factory_vote.write ~dir ~rules set txs receipts in
    let cert : C.parent_commit = sign ~precommit ~execute ~receipts ~stamp (Some parent) height set head.state_root after.state_root txs in
    Opening_payment.verify ~receipts rules set (Some parent) height head.state_root cert txs;
    let c = cert.certificate in
    need "factory offered block differs" (header = c.header && body = receipts);
    if c.epoch_id = series.activation then begin
      let work = K.Fee_state.demand ~rules ~height:c.epoch_id ~parent_root:head.state_root ~confirmed:txs receipts |> ok in
      run (S.begin_epoch_batch store);
      Fun.protect ~finally:(fun () -> S.abort_epoch_batch store) (fun () ->
        let written = run (K.Fee_state.stage store series ~parent:head ~epoch_ts:stamp work) |> ok in
        need "certified fee input differs" (written.work = Z.of_int (if shared then 2 else 1)));
      need "fee check changed certified parent" (run (S.state_hash store) = H.ledger_state_root head)
    end;
    let final = C.{chain_id = chain; epoch_id = c.epoch_id; commit_round = c.commit_round; header = c.header;
      proposal_id = c.proposal_id; precommits = c.precommits; parent_commit = Some parent} in
    Epoch_archive_case.stage ~receipts ~rules dir set final txs;
    let author = c.header.creator_addr in
    let env = environment head author stamp set in
    let reward = N.Consensus_reward_attribution.resolve_for_epoch ~rules ~chain_id:chain ~epoch_id:c.epoch_id
      ~proposer_addr:author ~validator_pubkeys:env.K.Epoch_exec.validator_pubkeys (Some parent) |> ok in
    let written, plan = run (Reward_journal.apply_close ~certified:c.header.proposed_state_root ~receipts ~dir ~head
      ~rules ~store ~ledger ~reward ~parent:(Some parent) ~env ~set ~proposer:{creator_addr = author; commit_round = c.commit_round} txs) in
    let burn = List.fold_left (fun sum (tx : T.t) -> Z.add sum (Z.cdiv tx.ou (Z.of_int 5))) Z.zero txs in
    need "signed factory close differs" (written.state_root = after.state_root && plan.reward_burned = burn && plan.base_reward = Z.zero);
    N.Consensus_finality_journal.promote_applied ~rules dir ~epoch:c.epoch_id ~state_root:c.header.proposed_state_root;
    let saved = Reward_journal.read_close ~dir ~rules ~chain_id:chain written in
    need "factory archive differs" (saved.finality.finalize = final && saved.tx_hashes = List.map T.hash txs && saved.receipts_json = receipts);
    need "factory stored receipts differ" (K.Preverify_receipt_store.read dir ~epoch_id:height = Some receipts);
    Pool.remove_processed saved.tx_hashes;
    written, cert, saved in
  let deploy, a, b = match txs with [d; a; b] -> d, a, b | _ -> failwith "factory inputs missing" in
  need "factory pool not empty at start" (Pool.staging_size () = 0);
  Proof_offer.insert ledger head.epoch_id txs;
  need "factory inputs not staged" (Pool.staging_size () = 3);
  let first, next = if shared then txs, [] else [deploy; a], [b] in
  let middle, proof, second = step head parent record first in
  need "pending factory call differs" (Pool.find_by_hash (T.hash b) = List.nth_opt next 0 && Pool.staging_size () = List.length next);
  let last, _, third = step middle proof second next in
  price_windows ~shared ~rules record second third;
  need "factory inputs still staged" (Pool.staging_size () = 0);
  verify ~shared file store owner prior second.creator_addr third.creator_addr txs (second.receipts_json @ third.receipts_json);
  let page = Epoch_archive_case.page dir in
  let first_page = page head record and middle_page = page middle second and last_page = page last third in
  let mode = if shared then "shared" else "factory" in
  let args = ["python3"; "-B"; script; binary; worker; path; voters; mode; Unix.realpath Sys.executable_name;
    prior; second.creator_addr] @ first_page @ middle_page @ [file] @ last_page in
  need "factory cold replay failed" (run (Lwt_process.exec ("python3", Array.of_list args)) = Unix.WEXITED 0);
  Option.iter (fun (script, node, plain, pin, stopped, serve, config) ->
    let invoke script args = need "shared node process failed"
      (run (Lwt_process.exec ("python3", Array.of_list ("python3" :: "-B" :: script :: args))) = Unix.WEXITED 0) in
    let home = Filename.dirname path in
    let source = Filename.concat home "shared-source" and receiver = Filename.concat home "shared-receiver" in
    let pending = Filename.concat home "shared-pending" in
    invoke script ["seed"; path; source; receiver; pending];
    let wallet = Filename.concat receiver "wallet.json" in
    let key = key 2 in
    let output = open_out_gen [Open_creat; Open_excl; Open_wronly; Open_binary] 0o600 wallet in
    Fun.protect ~finally:(fun () -> close_out output) (fun () ->
      Yojson.Safe.to_channel output (`Assoc ["address", `String owner;
        "pub", `String (Mirage_crypto_ec.Ed25519.pub_of_priv key |> Mirage_crypto_ec.Ed25519.pub_to_octets |> Base64.encode_exn);
        "priv", `String (Mirage_crypto_ec.Ed25519.priv_to_octets key |> Base64.encode_exn)]));
    let phase height (head : H.t) packet =
      invoke script [string_of_int height; node; plain; pin; worker; source; receiver; config; voters; head.state_root;
        Int64.to_string head.txid_hi; packet] in
    serve 11 pending [record];
    serve 11 source [record; second];
    invoke (Filename.concat (Filename.dirname script) "resume.py")
      [node; worker; source; pending; config; voters; List.hd middle_page; Unix.realpath Sys.executable_name; path; stopped];
    let read path =
      let module F = N.Consensus_finality_journal in
      let at height = match F.read_committed_epoch_validated ~rules ~chain_id:chain
        ~validator_set:(members height) ~epoch:(Int64.of_int height) path with
        | F.Valid row -> row.finalize | F.Invalid reason -> failwith reason | F.Missing -> failwith "shared quorum missing" in
      let first = at 13 and next = at 14 in
      need "shared quorum parent differs" (first = second.finality.finalize
        && next.header.prev_state_root = first.header.proposed_state_root
        && Option.fold ~none:false ~some:(fun (p : C.parent_commit) -> p.certificate.proposal_id = first.proposal_id) next.parent_commit);
      let signers = List.map (fun (v : C.vote) -> v.validator) next.precommits |> List.sort_uniq compare in
      need "shared quorum signers differ" (signers = (List.map address [4; 1; 2] |> List.sort compare));
      let module Q = Octra_consensus.C_qc in
      let set = members 14 in
      let verify_vote (vote : C.vote) = Option.fold ~none:false
        ~some:(fun pubkey_raw -> Octra_consensus.C_hash.verify_vote ~pubkey_raw vote) (C.pubkey_of_addr set vote.validator) in
      let check = Q.validate_persisted_finalize ?policy:(K.Rule_graph.table_quorum rules) ~chain_id:chain ~validator_set:set ~verify_vote in
      let others = List.filter (fun (v : C.vote) -> v.validator <> address 4) next.precommits in
      need "shared quorum accepted two signers" (check next = Q.Valid && check {next with precommits = others} = Q.Invalid "quorum");
      let hex value = Digestif.SHA256.(of_raw_string value |> to_hex) in
      let exe = Unix.realpath Sys.executable_name in
      let args = [|exe; "--shared-roots"; path; hex first.header.prev_state_root;
        hex first.header.proposed_state_root; hex next.header.proposed_state_root|] in
      need "shared voter store differs" (run (Lwt_process.exec (exe, args)) = Unix.WEXITED 0);
      next.proposal_id in
    let quorum = List.map (fun i -> read (Filename.concat home (Printf.sprintf "shared-member-%d/data" i))) [4; 1; 2] in
    need "shared quorum proposals differ" (List.for_all ((=) (List.hd quorum)) quorum);
    Printf.printf "event = shared_quorum epoch = 14 signers = 3 proposal = %s\n%!"
      (Digestif.SHA256.(of_raw_string (List.hd quorum) |> to_hex));
    phase 13 middle (List.hd middle_page);
    serve 13 source [third];
    phase 14 last (List.hd last_page);
    let args = [Unix.realpath Sys.executable_name; "--shared-accounts"; receiver; prior; second.creator_addr;
      H.ledger_state_root last; file; List.hd middle_page; List.hd last_page] in
    need "shared node accounts differ" (run (Lwt_process.exec (List.hd args, Array.of_list args)) = Unix.WEXITED 0)) nodes

let check_roots dir prior first next =
  let module D = K.Store_chaindata in
  let head = H.load_to_cache dir |> Option.get in
  need "shared voter head is behind" (head.epoch_id >= 14 && (head.epoch_id <> 14 || head.state_root = next));
  let db = D.open_chaindata ~readonly:true (Filename.concat dir "chaindata") in
  Fun.protect ~finally:(fun () -> D.close db) (fun () ->
    List.iter (fun (height, parent, root) ->
      let block = match D.checked_epoch_header db height with
        | Ok row -> row | Error reason -> failwith (Printf.sprintf "shared stored epoch %d: %s" height reason) in
      need "shared committed block differs" (block.id = height && block.prev_state_root = parent && block.state_root = root))
      [13, prior, first; 14, first, next])

let check_head dir height root owner nonce =
  let store = run (S.open_store ~readonly:true (Filename.concat dir "irmin_store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let payer = run (S.get_account store owner) |> Option.get in
    need "shared stored payer differs" (payer.nonce = nonce && run (S.state_hash store) = root
      && run (S.get_meta store "last_epoch") = Some (string_of_int height)));
  let module D = K.Store_chaindata in
  let data = D.open_chaindata ~readonly:true (Filename.concat dir "chaindata") in
  Fun.protect ~finally:(fun () -> D.close data) (fun () ->
    let head = H.load dir |> Option.get in
    let block = D.get_epoch_header data height |> Option.get in
    need "shared stored height differs" (head.epoch_id = height && block.state_root = head.state_root
      && H.ledger_state_root head = root && D.next_txid data = Int64.succ head.txid_hi
      && Option.is_none (D.get_epoch_header data (height + 1))))

let inspect ~shared file dir owner prior author root pages =
  let module J = Octra_node_runtime.Consensus_join_rpc in
  let record epoch page = match J.parse_range ~from_epoch:epoch (Yojson.Safe.from_file page) with
    | J.Records [r] -> r | _ -> failwith "factory page missing" in
  let a, b = pages in
  let a = record 13L a and b = record 14L b in
  let txs = List.map (fun s -> T.of_yojson (Yojson.Safe.from_string s) |> ok) (a.txs_json @ b.txs_json) in
  let store = run (S.open_store ~readonly:true (Filename.concat dir "irmin_store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    need "replayed factory root differs" (run (S.state_hash store) = root);
    verify ~shared file store owner prior author b.creator_addr txs (a.receipts_json @ b.receipts_json))