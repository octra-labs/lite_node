(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Rpc = Octra_core.Rpc
module Tx = Octra_core.Transaction
module N = Octra_node_runtime

let write path value =
  let staged = path ^ ".staged" in
  let file = open_out_gen [Open_wronly; Open_creat; Open_excl; Open_binary] 0o600 staged in
  Fun.protect ~finally:(fun () -> close_out file) (fun () ->
    Yojson.Safe.to_channel file value; output_char file '\n');
  Unix.rename staged path

let certificate dir (block : Octra_consensus.C_types.parent_commit) =
  let height = block.certificate.epoch_id in
  let wire = Octra_consensus.C_codec.encode_parent_commit block in
  write (Filename.concat dir (Printf.sprintf "certificate-%Ld.json" height))
    (`Assoc ["height", `Intlit (Int64.to_string height); "parent_commit", `String (Base64.encode_exn wire)])

let request dir index =
  let name prefix = Filename.concat dir (Printf.sprintf "%s-%04d.json" prefix index) in
  let path = name "request" and until = Unix.gettimeofday () +. 25. in
  while not (Sys.file_exists path) do
    if Unix.gettimeofday () >= until then failwith "operator request timed out";
    Unix.sleepf 0.01
  done;
  if (Unix.lstat path).st_size > 65536 then failwith "oversized operator request";
  let req = match Rpc.parse_single (Yojson.Safe.from_file path) with
    | Ok req -> req | Error err -> failwith err.message in
  let respond result = write (name "reply") (Rpc.response_json (match result with
    | Ok value -> Rpc.Result (value, req.id) | Error err -> Rpc.Error_ (err, req.id))) in
  req, respond

let refused reply msg = reply (Error (Rpc.malformed_tx msg)); failwith msg

let receive dir ~parent ~(head : Octra_core.Head_manifest.t) ~snapshot ~store ~ledger ~account ~pubkey ~address =
  let status = `Assoc (N.Rpc_view.head_fields (Some head)) in
  let balance () = N.Rpc_view.balance ~addr:address ~account
    ~pending_nonce:(Octra_core.Tx_staging.pending_nonce address account.nonce) in
  let enrollment = Lwt_main.run (N.Status_read_rpc.validator_enrollment ~rules:None
    ~snapshot:(Ok snapshot) ~validator_address:address ~validator_pubkey:pubkey) in
  if head.epoch_id <> 23 || head.txid_hi <> 0L || head.irmin_commit = None
    || snapshot.entry <> None || account.nonce <> 0 then failwith "unexpected operator parent";
  Operator_pool.history dir (fun db -> if Operator_pool.Data.next_txid db <> head.txid_hi
    || Operator_pool.Pool.staging_size () <> 0 then failwith "operator history or pool not empty");
  let validate = Operator_pool.validator ~parent ~chain_id:snapshot.chain_id ~head ~store ledger in
  write (Filename.concat dir "parent.json") status;
  let rec serve index missing =
    let req, reply = request dir index in
    let read answer = reply answer; serve (index + 1) missing in
    match req.method_, req.params with
    | "node_status", `List [] -> read (Ok status)
    | "octra_runtimeVersion", `List [] ->
      let mode, domain = Octra_core.Tx_signature.report (Network snapshot.chain_id) in
      read (Ok (`Assoc ["chain_id", `String snapshot.chain_id;
        "profile_epoch", `Int head.epoch_id; "tx_signing", `Assoc ["mode", `String mode; "domain", `String domain]]))
    | "octra_balance", `List [`String who] when who = address -> read (Ok (balance ()))
    | "octra_validatorEnrollment", `List [] -> read enrollment
    | "octra_transaction", `List [`String hash] when missing = None ->
      let result = Operator_pool.lookup dir ledger req.params in
      reply result;
      (match result with Error err when err.code = 112 -> serve (index + 1) (Some hash)
       | _ -> failwith "expected absent operator transaction")
    | "octra_submit", `List [wire] ->
      let response = Lwt_main.run (N.Submit_rpc.submit ~validate req.params) in
      let accepted = match response with Ok value -> value | Error err ->
        reply (Error err); failwith ("operator payment refused: " ^ err.message) in
      let field = Yojson.Safe.Util.member in
      let admitted = field "tx_hash" accepted |> Yojson.Safe.Util.to_string in
      let tx = Option.get (Operator_pool.Pool.find_by_hash admitted) in
      let hash = Tx.hash tx in
      if hash <> admitted || Tx.of_network_yojson wire <> Ok tx || missing <> Some hash
        || tx.from <> address || tx.public_key <> Some pubkey
        || tx.to_ <> Octra_core.Validator_registry.escrow_address || tx.op_type <> Tx.ValidatorBond
        || tx.amount <> Octra_core.Validator_policy.min_bond || tx.ou <> Tx.ou_cost tx
        || tx.nonce <> account.nonce + 1 || tx.encrypted_data <> None
        || not (Float.is_finite tx.timestamp && tx.timestamp > head.ts
          && tx.timestamp <= Unix.gettimeofday () && tx.timestamp -. head.ts < 15.)
      then refused reply "operator payment scope differs";
      write (Filename.concat dir "receipt.json") (`Assoc ["tx_hash", `String hash; "tx", Tx.to_yojson tx]);
      reply response;
      let poll_at at status =
        let poll, answer = request dir at in
        if poll.method_ <> "octra_transaction" || poll.params <> `List [`String hash]
        then refused answer "operator confirmation scope differs";
        let result = Operator_pool.lookup dir ledger poll.params in
        (match result with Ok row when field "tx_hash" row = `String hash
          && field "status" row = `String status
          && field "epoch" row = (if status = "pending" then `Null else `Int 24) -> answer result
         | _ -> refused answer "operator history did not corroborate phase") in
      poll_at (index + 1) "pending";
      let complete (block : Octra_consensus.C_types.parent_commit) records =
        Operator_pool.persist dir ~epoch:(Int64.to_int block.certificate.epoch_id) ~hash
          ~txid:block.certificate.header.txid_hi records;
        poll_at (index + 2) "confirmed" in
      tx, complete
    | _ -> refused reply "unexpected operator method or parameters"
  in serve 1 None