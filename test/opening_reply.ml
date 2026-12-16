(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_core
module N = Octra_node_runtime
module Pool = N.Consensus_private_preverify

let pool ~registered ~keyed ~field_policy ~strict ~math ledger =
  Pool.create ~registered ~keyed ~field_policy ~strict ~math
    ~result_policy:(fun () -> C.Private_result_policy.Recoverable) ledger

let request_hash (term : N.Set_rule.policy) ledger (tx : C.Transaction.t) =
  let fields = Yojson.Safe.from_string (Option.get tx.encrypted_data) in
  let field name = Yojson.Safe.Util.member name fields |> Yojson.Safe.Util.to_string in
  let pubkey = Lwt_main.run (C.Ledger.get_pvac_pubkey ~registered:term.registered ledger tx.from) |> Option.get in
  let request = C.Pvac_verify_protocol.Encrypt {pubkey; amount = tx.amount; cipher = field "cipher";
    proof = field "zero_proof"; commitment = field "amount_commitment"; blinding = field "blinding";
    strict = term.standard_mode = C.Rule_graph.Active} in
  let expected = C.Pvac_verify_worker.with_rules ~keyed:(term.proof_key = C.Rule_graph.Active) ~math:term.math request in
  C.Pvac_verify_protocol.request_hash expected

let check_reply ?(reason = "") path hash =
  let bytes = In_channel.with_open_bin path In_channel.input_all in
  let reply = C.Pvac_verify_protocol.response_of_string bytes |> Opening_payment.ok in
  if reply.accepted <> (reason = "") || reply.reason <> reason || reply.request_hash <> hash then failwith "verified proof reply differs"

let wait_hash ?reason path hash =
  let rec saved () = if Sys.file_exists path then Lwt.return_unit else
    Lwt.bind (Lwt_unix.sleep 0.02) saved in
  Lwt_main.run (Lwt_unix.with_timeout 45. saved);
  check_reply ?reason path hash

let wait path term ledger tx = wait_hash path (request_hash term ledger tx)

let observe ~dir ~helper hash apply =
  let path = Filename.concat dir and native = Sys.getenv "OCTRA_PVAC_VERIFY_WORKER" in
  Unix.mkdir dir 0o700;
  Unix.symlink (Unix.realpath native) (path "native");
  Unix.symlink (Unix.realpath helper) (path "observe");
  Fun.protect ~finally:(fun () -> Unix.putenv "OCTRA_PVAC_VERIFY_WORKER" native) (fun () ->
    Unix.putenv "OCTRA_PVAC_VERIFY_WORKER" (path "observe");
    let value = apply () in
    if not (Sys.file_exists (path hash)) then failwith "native verification missing";
    check_reply (path hash) hash;
    value)

let for_height graph height ledger =
  let ok = Opening_payment.ok in
  let term () = N.Set_rule.policy graph !height |> ok in
  let fields () = C.Private_ledger.fields_at graph ~epoch:!height |> Result.map_error C.Rule_graph.fault_message |> ok in
  pool ~registered:(fun () -> (term ()).registered) ~keyed:(fun () -> (term ()).proof_key = C.Rule_graph.Active)
    ~field_policy:fields ~strict:(fun () -> (term ()).standard_mode = C.Rule_graph.Active) ~math:(fun () -> (term ()).math) ledger

let completed graph height ledger (owner : Cipher_payment.wallet) tx =
  let pool = for_height graph height ledger and run = Lwt_main.run in
  let current () = (C.Ledger.find ledger owner.address).encrypted_balance |> Option.get in
  let read cipher = C.Crypto.FheBalance.decode_cipher ~strict:true cipher |> Opening_payment.ok |> Pvac_ffi.dec_value owner.pk owner.sk in
  let plan = match run (Pool.await pool tx) with
    | C.Preverify_availability.Ready (C.Private_ledger.Prepared_encrypt plan) -> plan
    | _ -> failwith "prior credit not ready" in
  Opening_payment.require "prior credit funds differ" (plan.current_cipher = current () && read plan.next_cipher = 600010L);
  let entry = match run (Pool.collect pool [tx]) with
    | [hash, artifact] when hash = C.Transaction.hash tx -> artifact
    | _ -> failwith "completed credit missing" in
  fun () ->
    Opening_payment.require "debit did not precede credit" (read (current ()) = 599995L && current () <> plan.current_cipher);
    let cached = run (Pool.collect pool [tx]) in
    Opening_payment.require "completed credit was replaced" (match cached with
      | [hash, artifact] -> hash = C.Transaction.hash tx && artifact == entry
      | _ -> false);
    cached

let changed ~dir ~helper ~graph ~store ~ledger ~jobs ~height ~(owner : Cipher_payment.wallet) tx ~commit =
  let ok = Opening_payment.ok and require = Opening_payment.require and run = Lwt_main.run in
  let path = Filename.concat dir and completed = (Pool.stats jobs).ready in
  Unix.mkdir dir 0o700;
  require "pending credit differs" (tx.C.Transaction.op_type = C.Transaction.EncryptOp && tx.from = owner.address
    && tx.to_ = owner.address && tx.nonce = 2 && tx.amount = Z.of_int 10);
  C.Tx_signature.check (Network Opening_payment.chain) tx |> ok;
  let current () = (C.Ledger.find ledger owner.address).encrypted_balance |> Option.get in
  let original = Sys.getenv "OCTRA_PVAC_VERIFY_WORKER" and before = current () in
  Unix.symlink (Unix.realpath original) (path "native");
  Unix.symlink (Unix.realpath helper) (path "relay");
  let release () = Out_channel.with_open_bin (path "release") (fun _ -> ()) in
  Fun.protect ~finally:(fun () -> release (); Unix.putenv "OCTRA_PVAC_VERIFY_WORKER" original) (fun () ->
    Unix.putenv "OCTRA_PVAC_VERIFY_WORKER" (path "relay");
    require "late credit was not admitted" (Pool.admit jobs tx = C.Preverify_availability.Pending);
    wait (path "waiting") (N.Set_rule.policy graph !height |> ok) ledger tx;
    Unix.putenv "OCTRA_PVAC_VERIFY_WORKER" original;
    commit ();
    height := 14;
    let closing = run (C.Store_irmin.state_hash store) and cipher = current () in
    require "signed debit missed pending credit" (cipher <> before && (Pool.stats jobs).running = 1);
    let values = Pool.collect jobs [tx] and required = Pool.await jobs tx in
    require "held credit returned early" (Lwt.is_sleeping values && Lwt.is_sleeping required
      && Pool.artifacts jobs [tx] = []);
    release ();
    let values, result = run (Lwt_unix.with_timeout 45. (fun () -> Lwt.both values required)) in
    require "previous credit reached collector" (values = []);
    let next = match result with
      | C.Preverify_availability.Ready (C.Private_ledger.Prepared_encrypt plan) when plan.current_cipher = cipher -> plan.next_cipher
      | _ -> failwith "current credit not prepared" in
    let stats = Pool.stats jobs in
    require "current credit cache differs" (stats.pending = 0 && stats.ready = completed + 1 && stats.invalid = 0
      && List.map fst (Pool.artifacts jobs [tx]) = [C.Transaction.hash tx]);
    let amount raw = C.Crypto.FheBalance.decode_cipher ~strict:true raw |> ok |> Pvac_ffi.dec_value owner.pk owner.sk in
    require "fresh credit used other funds" (amount cipher = 599995L && amount next = 600005L);
    require "worker wrote a payment" ((C.Ledger.find ledger owner.address).nonce = 1 && current () = cipher
      && run (C.Store_irmin.state_hash store) = closing);
    Printf.printf "event = work_reply height = %d prior = %Ld next = %Ld\n%!" !height (amount cipher) (amount next))