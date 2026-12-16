(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Owner_migration

module PL = C.Private_ledger
module MC = C.Pvac_migration_check
module W = C.Pvac_verify_worker

let check historical graph (control, control_height) =
  let height, signing, _ = entry_scope graph in
  let epoch = Int64.to_int height and chain_id = G.chain_id graph in
  let p = get (N.Set_rule.policy graph epoch) in
  let cipher_mode = rule (G.cipher_migration graph ~epoch) in
  let field_policy = rule (PL.fields_at graph ~epoch) in
  let keyed = p.proof_key = G.Active and math = p.math and strict = p.standard_mode = G.Active in
  need "unassigned proof profile" (p.registered && keyed && math && strict && cipher_mode = G.Active);
  let secret = Bytes.to_string (seed 's') in
  let public = E.priv_of_octets secret |> Result.get_ok |> E.pub_of_priv |> E.pub_to_octets |> Base64.encode_exn in
  let address = C.Crypto.Address.address_from_pubkey public in
  let old, sk = P.keygen_from_seed (P.default_params ()) (seed 'o') in
  historical old sk;
  let new_pk, owner = P.keygen_from_seed (P.default_params ()) (seed 'w') in
  let old_wire = raw_key old and next_wire = raw_key new_pk in
  let pk = C.Pvac_registry.read_wallet_key next_wire |> Option.get in
  need "wallet profile" (not (P.pubkey_supports_alias_rejection old) && P.pubkey_supports_alias_rejection pk &&
    C.Pvac_registry.read_wallet_key old_wire = None &&
    C.Pvac_migration.classify_key (Some old_wire) = Historical);
  let amount = 17L and blind = seed 'b' in
  let source = F.encode_cipher (P.enc_value_seeded old sk amount (seed 'c')) in
  let f = fields ~keyed ~math address old sk source pk owner amount in
  let field k = List.assoc k f in
  let dst = field "new_cipher" and commitment = field "amount_commitment" in
  need "owner values" (F.get_balance old sk source = Ok (Z.of_int64 amount) &&
    F.get_balance pk owner dst = Ok (Z.of_int64 amount) && source <> dst);
  let verify request = need "worker proof rejected or unavailable"
    (run (W.classified_result ~keyed ~math ~priority:W.Required request) = Ok ()) in
  need "source proof rejected or unavailable"
    (run (W.verify_historical_migration_claim_classified_with_priority ~keyed ~math W.Required ~strict
      ~pubkey:old_wire ~cipher:source ~proof:(field "old_zero_proof") ~commitment) = Ok ());
  verify (C.Pvac_verify_protocol.Range_keyed {pubkey=next_wire;cipher=dst;proof=field "new_range_proof";commitment;strict});
  let target = F.decode_cipher ~strict dst |> get in
  let ordinary = P.make_zero_proof_amount ~keyed ~math pk owner target amount blind |> F.encode_zero_proof in
  let history mode =
    ["migration_mode",mode; "new_pubkey",field "new_pubkey"; "aes_kat",field "aes_kat";
     "new_cipher",dst; "new_zero_proof",ordinary; "amount_commitment",commitment;
     "owner_cipher",field "owner_cipher"; "owner_proof",field "owner_proof"] @
     (if mode="public_history" then ["amount_blinding",b64 blind] else []) in
  let sign fs =
    let payload = Yojson.Safe.to_string (`Assoc (List.map (fun (n,v)->n,`String v) fs)) in
    let tx = T.{from=address;to_=address;amount=Z.zero;ou=Z.of_int 6000;nonce=1;timestamp=1.;
      public_key=Some public;signature="";op_type=KeySwitch;message=None;encrypted_data=Some payload} in
    let wire = get (T.of_yojson (T.to_yojson (C.Tx_signature.sign signing tx (Base64.encode_exn secret)))) in
    get (C.Tx_signature.check signing wire);
    need "wrong signing domain" (Result.is_error (C.Tx_signature.check (Network chain_id) wire));
    need "migration payload not admitted" (Result.is_ok (C.Tx_payload.admit wire));
    wire in
  Test_workspace.with_dir "opening_only_switch" (fun dir ->
    let use ro action =
      let s=run (S.open_store ~readonly:ro (Filename.concat dir "store")) in
      Fun.protect ~finally:(fun () -> run (S.close s)) (fun () -> action s (L.create s)) in
    let before = use false (fun s l ->
      get (L.add_account_with_pubkey l address (Z.of_int 1000000) public);
      get (L.update_enc_balance l address source);
      run (L.flush_dirty_lwt l);
      run (S.store_opening_key s ~address ~digest:(S.pvac_hash old_wire) old_wire);
      run (S.state_hash s)) in
    let state s l =
      let row = Option.get (L.find_opt l address) in
      need "published/registered key mismatch" (run (S.program_pubkey s address)=Some old_wire &&
        run (L.get_pvac_pubkey ~registered:true l address)=None && run (L.get_pvac_key_hash l address)=None);
      let reader = Option.get (C.Wallet_material.reader (Some graph) ~epoch s) in
      need "opening publication enabled wallet debit" (run (C.Wallet_material.check reader address) = Error C.Wallet_material.absent);
      need "account or root changed" (row.nonce=0 && Z.equal row.balance (Z.of_int 1000000) &&
        row.encrypted_balance=Some source && run (S.state_hash s)=before) in
    let checks = get (MC.load_env ~chain_id ~data_dir:dir ~getenv:(fun _->None)) in
    need "unexpected migration record" (MC.root checks=None && MC.entry_count checks=0);
    let history_read = MC.decision checks ~epoch in
    use false (fun s l ->
      state s l;
      let wallet = Cipher_payment.{address; public; signing=Base64.encode_exn secret; pk=old; sk} in
      let signed_debit graph height =
        let chain_id = G.chain_id graph and epoch = Int64.to_int height in
        let signing = get (C.Tx_signature.assigned (Some graph) ~chain_id ~epoch:height) in
        let debit = Cipher_payment.withdraw ~public:(rule (G.public_debit graph ~epoch) = G.Active)
        ~fee:5000 ~timestamp:1. ~nonce:1 wallet ~opening:(get (F.decode_cipher ~strict source))
        ~balance:amount amount 'd' 'j' 'r' in
        let debit = C.Tx_signature.sign signing {debit with signature=""} wallet.signing in
        let debit = get (T.of_yojson (T.to_yojson debit)) in
        get (C.Tx_signature.check signing debit);
        get (C.Tx_payload.admit debit);
        get (C.Tx_envelope.check_epoch ~rules:graph ~chain_id ~epoch:height [debit]);
        let reader = Option.get (C.Wallet_material.reader (Some graph) ~epoch s) in
        need "signed decrypt wallet source" (run (C.Wallet_material.check reader debit.from) = Error C.Wallet_material.absent);
        debit in
      ignore (signed_debit graph height);
      let debit = signed_debit control control_height in
      let at = Int64.to_int control_height and chain = G.chain_id control in
      let policy = get (N.Set_rule.policy control at) in
      let parent = C.Head_record.{schema_version=3; generation=1; epoch_id=at-1; state_root=before;
        ledger_state_root=Some before; irmin_commit=run (S.get_commit_hash s); txid_hi=0L; txlog_seg=None;
        txlog_off=None; epochlog_off=None; commit_id="opening switch"; ts=0.; quorum_cert_hash=None;
        epoch_index_hash=None; epoch_index_root=None} in
      let prices = get (run (C.Fee_state.execution s ~rules:(Some control) ~chain_id:chain ~epoch:control_height
        ~root:before ~head:(fun () -> Some parent) [T.Exact debit])) in
      let backend = C.Epoch_exec.make_live_backend ~rules:control ~math:policy.math ~proof_mode:policy.standard_mode s l in
      let env = C.Epoch_exec.{chain_id=chain; epoch_id=at; proposer_addr=address; validator_addrs=[];
        validator_pubkeys=[]; prev_state_root=before; epoch_ts=debit.timestamp; ready_state_root_at=None; ready_max_lag=0} in
      let route = C.Private_transition.create ~rules:(Some control) ~ledger:l ~epoch_id:at
        ~registered:policy.registered ~preverify:None ~legacy_replay:(fun ~epoch:_ ~address:_ ~cipher:_ -> failwith "unexpected history read")
        ~owner_migration_mode:(rule (G.owner_migration control ~epoch:at)) ~cipher_mode:(rule (G.cipher_migration control ~epoch:at))
        ~proof_mode:policy.standard_mode ~keyed:(policy.proof_key=G.Active) ~math:policy.math
        ~field_policy:(rule (PL.fields_at control ~epoch:at)) ~result_policy:C.Private_result_policy.Recoverable ~limits:{max_fhe=1;max_stealth=1} in
      need "decrypt without registered source" (run (C.Private_transition.process route
        ~backend:{backend with prices} ~env debit) = Error C.Wallet_material.absent);
      run (L.flush_dirty_lwt l); state s l;
      Printf.printf "decrypt = %s amount_raw = %Ld opening_key_check = %d execution_control = %d root_unchanged = true\n%!"
        (fst C.Wallet_material.absent) amount epoch at;
      List.iter (fun (name,fs,want) ->
        let tx = sign fs in
        let ingress = N.Tx_view.bft_op_check ~at:(graph,height) ~bft_mode:true tx in
        let block = C.Tx_envelope.check_payment_rules ~rules:graph ~chain_id ~epoch [tx] in
        let pre = run (C.Preverify_worker.run ~registered:p.registered ~keyed ~math ~cipher_mode ~field_policy ~strict
          ~ledger:l ~legacy_replay:history_read tx) in
        let pre = match pre with C.Preverify_worker.Skip why -> why | Defer why -> failwith why | Ready _ -> failwith "unexpected receipt" in
        let plan = run (PL.key_switch_plan ~registered:p.registered ~keyed ~math ~cipher_mode ~field_policy ~strict ~history:history_read l tx) in
        let why = match plan with Error r when PL.failure_action r=PL.Reject -> r.reason | _ -> failwith "unexpected plan" in
        need "preverify or plan reason" (why=want && pre=want);
        let action = run (PL.apply_key_switch ~registered:p.registered ~keyed ~math ~cipher_mode ~field_policy ~strict ~history:history_read l tx) in
        (match action with PL.Key_switch_rejected r -> need "apply rejection differs"
          (not r.consume_nonce && PL.failure_action r.failure=PL.Reject && r.failure.reason=want)
        | Key_switch_applied _ -> failwith "unexpected application");
        run (L.flush_dirty_lwt l); state s l;
        let gate = function Ok ()->"allowed" | Error s->s in
        Printf.printf "mode = %s ingress = %S block = %S preverify = %S plan_apply = %S root_unchanged = true\n%!"
          name (gate (Result.map_error snd ingress)) (gate block) pre why)
        ["cipher_proof",f,"cipher migration requires a proven balance and historical registered key";
         "public_history",history "public_history",MC.(lookup_message Unavailable);
         "commitment_history",history "commitment_history",MC.(lookup_message Unavailable)]);
    use true state;
    Printf.printf "epoch = %d table = %s known_raw = 17 source_profile = historical target_typed = wallet owner_registration = false records = 0 strict = true keyed = true math = true old_worker = ok target_range_worker = ok public_balance = 1000000 nonce = 0 fee = 0 cold_root = %s\n%!"
      epoch (Option.get (G.table_hash graph)) before)