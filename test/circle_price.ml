(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Source_case

let resource_right rules closed =
  let module Circle = C.Circles in
  let key, public, owner = identity 125 in
  let chain_id = R.chain_id rules and epoch = 43 in
  let env = {(environment 1800000000. owner) with E.chain_id; epoch_id = epoch} in
  let policy = Circle.{runtime = Octb; privacy_class = Sealed; browser_mode = Native_sealed;
    resource_mode = Sealed_read; code_b64 = None; policy_hash = None; members_root = None;
    export_policy = None; limits = default_limits} in
  let addr = Circle.circle_id_of_deploy ~deployer:owner ~nonce:1 policy in
  let sign height nonce op_type data json =
    let tx = T.{from = owner; to_ = addr; nonce; op_type; timestamp = env.epoch_ts;
      amount = Z.zero; ou = Z.of_int 750000; public_key = Some public; signature = "";
      encrypted_data = data; message = Some (C.Json_tree.write json)} in
    C.Tx_signature.sign (C.Tx_signature.Network chain_id) tx key in
  let payload note = Circle.{path = Some "/memo"; slot_ref = None; state_ref = None;
    content_type = "application/octet-stream"; encoding = None; key_id = "test-key"; plaintext_hash = sha note;
    padding_class = None; activate_after_epoch = None; expire_after_epoch = None; metadata_mode = Some Metadata_opaque} in
  let write height nonce body note =
    sign height nonce T.CircleAssetPutEncrypted (Some (Base64.encode_exn body))
      (Circle.yojson_of_encrypted_asset_put_payload (payload note)) in
  let expected = "circle operation not assigned" in
  let operations = T.[CircleAssetPut; CircleAssetPutEncrypted; CircleSealedSlotPut; CircleSlotPolicyPut;
    CircleStateDescriptorPut; CircleBalanceCellPut; CircleRegisterCellPut; CircleTransportPolicyPut;
    CircleHfhePolicyPut; CircleKeyPolicyPut; CircleKeyGrant; CircleKeyExtend; CircleKeyRevoke;
    CircleKeyErase; CircleOutboxOpen; CircleRelayClaim; CircleRelayCancel; CircleIngressCommit] in
  List.iter (fun graph -> List.iter (fun op ->
    let permits at = C.Tx_envelope.permits ~rules:graph ~chain_id ~epoch:at op in
    need "historical Circle policy differs" (permits 42L = T.bft_consensus_admits_op op);
    need "unassigned Circle right accepted" (not (permits 43L || permits 44L))
  ) operations) [rules; closed];
  Test_workspace.with_dir "circle-resource" (fun dir ->
    let path = Filename.concat dir "store" in
    let store = run (S.open_store path) in
    let _, path_key = Circle.path_key_of_raw_path "/memo" |> unwrap in
    let read store =
      let meta = Option.get (run (S.get_circle_asset_meta store addr path_key)) in
      need "historical Circle metadata differs" (meta.plaintext_hash = Some (sha "old-note")
        && run (S.get_circle_asset_ciphertext_b64 store addr path_key) = Some (Base64.encode_exn "first-packet")) in
    let root = Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      let ledger = C.Ledger.create store in
      C.Ledger.add_account_with_pubkey ledger owner initial public |> unwrap;
      run (C.Ledger.flush_dirty_lwt ledger);
      let backend = E.make_live_backend ~rules ~fold:(Set_rule.resolve rules ~chain_id ~parent:None) store ledger in
      let old = write 42 2 "first-packet" "old-note" in
      let deploy = sign 42 1 T.CircleDeploy None (Circle.yojson_of_deploy_payload policy) in
      run (backend.begin_batch R.Prior);
      List.iter (fun tx -> C.Tx_signature.check (Network chain_id) tx |> unwrap;
        need "historical Circle write refused" (run (E.process_circle_operation_tx ~backend ~current_epoch:42 tx)
          = Ok tx.T.ou)) [deploy; old];
      run (backend.flush_dirty ()); run (backend.commit_batch ()); read store;
      let root = run (S.state_hash store) in
      let tx = write epoch 3 "second-packet" "new-note" in
      C.Tx_signature.check (Network chain_id) tx |> unwrap;
      need "Circle record entered non-BFT route" (Result.is_error (Tx_view.bft_op_check ~at:(rules, 43L) ~bft_mode:false tx));
      C.Tx_staging.clear ();
      need "Circle record entered staging" ((match ingress ~rules ~at:epoch ~now:(fun () -> env.epoch_ts) ledger tx with
        | Error error -> error = C.Rpc.malformed_tx expected | Ok _ -> false) && C.Tx_staging.find_by_hash (T.hash tx) = None);
      need "Circle proposal selected unassigned write"
        (Consensus_proposal.first_disabled_bft_tx ~rules ~chain_id ~epoch:43L [tx] = Some tx);
      need "Circle bundle accepted unassigned write" (match bundle ~rules ledger env [tx] with
        | Error (Consensus_proposal.Invalid_tx_envelope reason) -> reason = expected
        | Error (Disabled_operation {op_type; _}) -> op_type = T.op_type_to_string tx.op_type
        | _ -> false);
      let receipt = C.Tx_outcome.encode_rejection {position = 0; tx; charged = false;
        error_type = "unsupported_operation"; reason = expected} in
      let check rows receipts = C.Tx_envelope.check_outcome ~rules ~chain_id ~epoch:43L ~receipts rows in
      need "archived Circle write accepted" (check [tx] [] = Error expected && check [] [receipt] = Error expected);
      run (backend.begin_batch R.Prior);
      let result = false, expected in
      List.iter (fun op ->
        let cell = sign epoch 3 op tx.encrypted_data (`Assoc []) in
        let module Cell = Consensus_circle_cell_preverify in
        let runtime = Cell.{store; ledger; rules; env = (fun ~pre_state_root ->
          {env with prev_state_root = pre_state_root})} in
        need "closed cell reached preparation" (run (Cell.run runtime ~pre_state_hash:(C.Preverify_worker.state_hash root)
          ~pre_state_root:root cell) = Error (`Invalid expected));
        need "closed cell requested a receipt" (fst (validator backend env cell) = result)
      ) T.[CircleBalanceCellPut; CircleRegisterCellPut];
      need "Circle sender wrote resource" (fst (sender ~rules dir backend env tx) = result);
      need "Circle validator wrote resource" (fst (validator backend env tx) = result);
      run (backend.flush_dirty ()); run (backend.commit_batch ());
      let account = Option.get (run (S.get_account store owner)) in
      need "Circle refusal changed payer" (account.nonce = 2 && account.balance = Z.sub initial (Z.add deploy.ou old.ou));
      need "Circle refusal changed historical root" (run (S.state_hash store) = root);
      root) in
    let store = run (S.open_store ~readonly:true path) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      need "reopened Circle resource differs" (run (S.state_hash store) = root); read store))

let install_class rules code =
  let module Circle = C.Circles in
  let key, public, owner = identity 117 in
  let chain_id = R.chain_id rules in
  let env = {(environment 1800000000. owner) with E.chain_id; epoch_id = 43} in
  let message privacy_class code_b64 change =
    let runtime = if Option.is_some code_b64 then Circle.Wasm else Circle.Octb in
    let policy = Circle.{runtime; privacy_class; code_b64; browser_mode = Native_sealed;
      resource_mode = Sealed_read; policy_hash = None; members_root = None; export_policy = None;
      limits = default_limits} in
    let target = Circle.circle_id_of_deploy ~deployer:owner ~nonce:1 policy in
    let json = match Circle.yojson_of_deploy_payload policy with
      | `Assoc fields -> `Assoc (change fields)
      | _ -> failwith "Circle declaration not an object" in
    C.Tx_signature.sign (Network chain_id) T.{from = owner; to_ = target; nonce = 1; op_type = CircleDeploy;
      timestamp = env.epoch_ts; amount = Z.zero; ou = Z.of_int 2000000; public_key = Some public;
      signature = ""; encrypted_data = None; message = Some (C.Json_tree.write json)} key in
  let original x = x in
  let accepted = message Circle.Public (Some code) original in
  let denied = List.map (fun kind -> message kind (Some code) original) Circle.[Scoped; Sealed; Circle] in
  let mixed = message Circle.Public (Some code)
    (fun fields -> fields @ ["privacy_class", `String "sealed"]) in
  let twice = message Circle.Sealed None (fun fields -> fields @ ["code_b64", `String code]) in
  let reversed = message Circle.Public (Some code) (fun fields -> ("privacy_class", `String "sealed") :: fields) in
  let missing = message Circle.Public (Some code) (List.remove_assoc "privacy_class") in
  let invalid = List.map (fun raw -> C.Tx_signature.sign (Network chain_id)
    {accepted with message = raw; signature = ""} key) [None; Some "{"; Some "[]"] in
  let reason = "circle image is not explicitly public" in
  let check tx epoch = C.Tx_envelope.permits_tx ~rules ~chain_id ~epoch tx in
  List.iter (fun tx ->
    C.Tx_signature.check (Network chain_id) tx |> unwrap;
    need "historical Circle installation changed" (check tx 42L = T.bft_consensus_admits_op T.CircleDeploy);
    need "Circle installation selected" (not (check tx 43L || check tx 44L));
    let receipt = C.Tx_outcome.encode_rejection {position = 0; tx; charged = false;
      error_type = "unsupported_operation"; reason} in
    let archive rows receipts = C.Tx_envelope.check_outcome ~rules ~chain_id ~epoch:43L ~receipts rows in
    need "Circle installation archived" (archive [tx] [] = Error reason && archive [] [receipt] = Error reason)
  ) (denied @ [mixed; reversed; twice; missing] @ invalid);
  List.iter (fun tx -> need "Circle declaration refused" (check tx 43L))
    (accepted :: message Circle.Public (Some code) List.rev ::
      List.map (fun kind -> message kind None original) Circle.[Scoped; Sealed; Circle]);
  Test_workspace.with_dir "circle-image" (fun dir ->
    let store = run (S.open_store (Filename.concat dir "store")) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      let ledger = C.Ledger.create store in
      C.Ledger.add_account_with_pubkey ledger owner initial public |> unwrap;
      run (C.Ledger.flush_dirty_lwt ledger);
      let backend = E.make_live_backend ~rules ~fold:(Set_rule.resolve rules ~chain_id ~parent:None) store ledger in
      let before = run (S.state_hash store) in
      run (backend.begin_batch R.Prior);
      List.iter (fun tx ->
        C.Tx_staging.clear ();
        let staged = ingress ~rules ~at:43 ~now:(fun () -> env.epoch_ts) ledger tx in
        need "Circle image entered staging" ((match staged with
          | Error error -> error = C.Rpc.malformed_tx reason | Ok _ -> false)
          && C.Tx_staging.find_by_hash (T.hash tx) = None);
        need "Circle image entered bundle" (match bundle ~rules ledger env [tx] with
          | Error (Consensus_proposal.Invalid_tx_envelope why) -> why = reason
          | Error (Disabled_operation {op_type; _}) -> op_type = T.op_type_to_string tx.op_type
          | _ -> false);
        need "Circle image reached live check" (fst (sender ~rules dir backend env tx) = (false, reason));
        need "Circle image reached validator check" (fst (validator backend env tx) = (false, reason));
        need "Circle image reached install" (run (E.process_circle_operation_tx ~backend ~current_epoch:43 tx)
          = Error ("unsupported_operation", reason))
      ) denied;
      run (backend.flush_dirty ()); run (backend.commit_batch ());
      need "Circle image changed root" (run (S.state_hash store) = before);
      let empty = message Circle.Sealed None original in
      run (backend.begin_batch R.Prior);
      need "empty sealed Circle refused" (fst (sender ~rules dir backend env empty) = (true, "confirmed"));
      run (backend.flush_dirty ()); run (backend.commit_batch ());
      let info = Option.get (run (S.get_circle_info store empty.to_)) in
      let payer = Option.get (run (S.get_account store owner)) in
      need "empty sealed Circle state differs" (info.runtime = Circle.Octb && info.privacy_class = Circle.Sealed
        && info.code_hash = Circle.zero_hash_hex && run (S.get_circle_program_code_b64 store empty.to_) = None
        && payer.nonce = 1 && Z.equal payer.balance (Z.sub initial empty.ou))))

let replacement_class ~closed rules code revised =
  let module Circle = C.Circles in
  let chain_id = R.chain_id rules in
  let key, public, owner = identity 119 in
  let env = {(environment 1800000000. owner) with E.chain_id; epoch_id = 43} in
  let sign address nonce op message =
    let tx = T.{from = owner; to_ = address; nonce; op_type = op; amount = Z.zero;
      ou = Z.of_int 2000000; public_key = Some public; signature = ""; timestamp = env.epoch_ts;
      encrypted_data = None; message} in
    C.Tx_signature.sign (Network chain_id) tx key in
  let update address nonce image = sign address nonce T.CircleProgramUpdate
    (Some (C.Json_tree.write (`Assoc ["code_b64", `String image; "privacy_class", `String "public"]))) in
  List.iter (fun kind -> Test_workspace.with_dir "circle-replacement" (fun dir ->
    let path = Filename.concat dir "store" in
    let policy = Circle.{runtime = Wasm; privacy_class = kind; browser_mode = Native_sealed;
      resource_mode = Sealed_read; code_b64 = Some code; policy_hash = None; members_root = None;
      export_policy = None; limits = default_limits} in
    let address = Circle.circle_id_of_deploy ~deployer:owner ~nonce:1 policy in
    let deploy = sign address 1 T.CircleDeploy (Some (C.Json_tree.write (Circle.yojson_of_deploy_payload policy))) in
    let prior = update address 2 revised in
    let store = run (S.open_store path) in
    let root = Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      let ledger = C.Ledger.create store in
      C.Ledger.add_account_with_pubkey ledger owner initial public |> unwrap;
      run (C.Ledger.flush_dirty_lwt ledger);
      let backend = E.make_live_backend ~rules ~fold:(Set_rule.resolve rules ~chain_id ~parent:None) store ledger in
      run (backend.begin_batch R.Prior);
      List.iter (fun tx -> C.Tx_signature.check (Network chain_id) tx |> unwrap;
        need "historical Circle code refused" (run (E.process_circle_operation_tx ~backend ~current_epoch:42 tx) = Ok tx.T.ou)
      ) [deploy; prior];
      run (backend.flush_dirty ()); run (backend.commit_batch ());
      let root = run (S.state_hash store) in
      let inspect graph tx = run (Consensus_circle_code_check.admit ~at:(graph, 43) ~store
        ~program_trust:V.Program_trust.empty ~point_ops:true tx) in
      let replacement = update address 3 code in
      C.Tx_signature.check (Network chain_id) replacement |> unwrap;
      need "closed update reached address"
        (inspect closed replacement = Error ("unsupported_operation", "circle code changes not active"));
      need "existing Circle update refused"
        (inspect rules replacement = Ok ());
      let malformed = sign address 3 T.CircleProgramUpdate None in
      let missing = update owner 3 code in
      need "malformed Circle update accepted"
        (inspect rules malformed = Error ("malformed_transaction", "circle_program_update requires message payload"));
      need "missing Circle update target accepted"
        (inspect rules missing = Error ("circle_not_found", "circle does not exist"));
      run (backend.begin_batch R.Prior);
      need "Circle update failed in executor"
        (run (E.process_circle_operation_tx ~backend ~current_epoch:44 replacement) = Ok replacement.ou);
      run (backend.flush_dirty ()); run (backend.commit_batch ());
      let account = Option.get (run (S.get_account store owner)) in
      need "Circle replacement payer differs" (account.nonce = 3
        && account.balance = Z.sub initial (Z.add deploy.ou (Z.add prior.ou replacement.ou)));
      need "Circle replacement did not change root" (root <> run (S.state_hash store));
      let info = Option.get (run (S.get_circle_info store address)) in
      let marker = run (S.read store ["circles"; address; "call_code"]) in
      need "Circle replacement changed class or marker"
        (info.privacy_class = kind && marker =
          (if kind = Circle.Public then Some info.code_hash else None));
      root) in
    let store = run (S.open_store ~readonly:true path) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      let info = Option.get (run (S.get_circle_info store address)) in
      need "stored Circle code differs" (info.privacy_class = kind && info.version = 3L
        && run (S.get_circle_program_code_b64 store address) = Some code && run (S.state_hash store) <> root))
  )) Circle.[Sealed; Public; Scoped; Circle]

let check ~closed rules path =
  resource_right rules closed;
  let module Circle = C.Circles in
  let chain_id = R.chain_id rules and epoch = 43 in
  let key, public, owner = identity 123 in
  let env = {(environment 1800000000. owner) with E.chain_id; epoch_id = epoch} in
  let raw = In_channel.with_open_bin path In_channel.input_all in
  let code = Base64.encode_exn raw in
  install_class rules code;
  let revised = Base64.encode_exn (raw ^ "\000\002\001r") in
  replacement_class ~closed rules code revised;
  let price = 16 * String.length code in
  let renewal = 16 * String.length revised in
  let policy = Circle.{runtime = Wasm; code_b64 = Some code; privacy_class = Public;
    browser_mode = Native_sealed; resource_mode = Public_resources; policy_hash = None;
    members_root = None; export_policy = None; limits = default_limits} in
  Circle_children.check rules closed policy;
  let target = Circle.circle_id_of_deploy ~deployer:owner ~nonce:1 policy in
  let step deploy fee =
    let nonce, op_type, message = if deploy then 1, T.CircleDeploy, Circle.yojson_of_deploy_payload policy
      else 2, T.CircleProgramUpdate, Circle.yojson_of_program_update_payload {code_b64 = revised} in
    C.Tx_signature.sign (C.Tx_signature.Network chain_id) T.{
      from = owner; to_ = target; amount = Z.zero; nonce; ou = Z.of_int fee;
      timestamp = env.epoch_ts; signature = ""; public_key = Some public;
      encrypted_data = None; message = Some (C.Json_tree.write message); op_type} key in
  let measure live dir =
    let store = run (S.open_store (Filename.concat dir "store")) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      let ledger = C.Ledger.create store in
      C.Ledger.add_account_with_pubkey ledger owner initial public |> unwrap;
      run (C.Ledger.flush_dirty_lwt ledger);
      let fold at = Set_rule.resolve rules ~chain_id ~parent:None at in
      let backend = E.make_live_backend ~rules ~fold store ledger in
      let apply deploy fee =
        let tx = step deploy fee in
        let at = Int64.of_int epoch and prior = Int64.of_int (epoch - 1) in
        let permitted graph height = C.Tx_envelope.permits_tx ~rules:graph ~chain_id ~epoch:height tx in
        need "Circle right changed historical access" (permitted rules prior = T.bft_consensus_admits_op tx.op_type
          && permitted closed prior = permitted rules prior);
        let closed_call = C.Tx_envelope.permits ~rules:closed ~chain_id ~epoch:at T.CircleCall in
        need "Circle call and code rights coupled" (closed_call
          && not (C.Tx_envelope.permits ~rules ~chain_id ~epoch:at T.CircleCall));
        let required = Error "circle code changes not active" in
        let outcomes graph = C.Tx_envelope.check_outcome ~rules:graph ~chain_id ~epoch:at ~receipts:[] [tx] in
        need "Circle archived permission differs" (outcomes closed = required && outcomes rules = Ok ());
        let receipt = C.Tx_outcome.encode_rejection {position = 0; tx; charged = false;
          error_type = "circle_program_invalid"; reason = "circle creation work refused"} in
        need "Circle changed permission through receipt"
          (C.Tx_envelope.check_outcome ~rules:closed ~chain_id ~epoch:at ~receipts:[receipt] [] = required);
        need "Circle proposal selected closed operation"
          (Consensus_proposal.first_disabled_bft_tx ~rules:closed ~chain_id ~epoch:at [tx] = Some tx);
        need "Circle sender bypassed BFT" (Result.is_error (Tx_view.bft_op_check ~at:(rules, at) ~bft_mode:false tx));
        C.Tx_staging.clear ();
        let submitted = ingress ~rules:closed ~at:epoch ~now:(fun () -> env.epoch_ts) ledger tx in
        need "closed Circle operation entered staging" ((match submitted with
          | Error error -> error = C.Rpc.malformed_tx "circle code changes not active" | Ok _ -> false)
          && C.Tx_staging.find_by_hash (T.hash tx) = None);
        need "open Circle operation not selected"
          (select ~rules ~at:epoch ~now:(fun () -> env.epoch_ts) ledger tx = [tx]);
        C.Tx_staging.clear ();
        (match bundle ~rules ledger env [tx] with
        | Ok _ -> ()
        | Error (Consensus_proposal.Invalid_tx_envelope reason | Preverify_gate_failed reason) -> failwith reason
        | Error (Underpriced_transaction {required; _}) -> failwith ("Circle fee below " ^ Z.to_string required)
        | Error (Disabled_operation {op_type; _}) -> failwith ("operation disabled: " ^ op_type)
        | Error _ -> failwith "Circle bundle refused");
        run (backend.begin_batch R.Prior);
        let result, _ = if live then sender ~rules dir backend env tx else validator backend env tx in
        let enough = fee = (if deploy then price else renewal) in
        let expected = if enough then true, "confirmed" else false, "circle creation work refused" in
        need ((if deploy then "installation" else "replacement") ^ " work differs: " ^ snd result)
          (result = expected);
        run (backend.flush_dirty ()); run (backend.commit_batch ());
        let nonce = (if deploy then 0 else 1) + (if enough then 1 else 0) in
        let spent, image = match nonce with 0 -> 0, None | 1 -> price, Some code
          | 2 -> price + renewal, Some revised | _ -> failwith "unexpected Circle nonce" in
        let account = Option.get (run (S.get_account store owner)) in
        need "Circle refusal changed payer" (account.nonce = nonce
          && Z.equal account.balance (Z.sub initial (Z.of_int spent)));
        need "Circle version differs" (Option.map (fun c -> c.Circle.version)
          (run (S.get_circle_info store target)) = (if nonce = 0 then None else Some (Int64.of_int nonce)));
        need "Circle image differs" (run (S.get_circle_program_code_b64 store target) = image);
        run (S.state_hash store) in
      let before = run (S.state_hash store) in
      let declined = apply true (price - 1) in
      let installed = apply true price in
      let kept = apply false (renewal - 1) in
      let updated = apply false renewal in
      need "Circle refusal changed root" (before = declined && installed = kept);
      [before; installed; updated]) in
  let live = Test_workspace.with_dir "circle-price-live" (measure true) in
  let checked = Test_workspace.with_dir "circle-price-checked" (measure false) in
  need "Circle execution roots differ" (live = checked);
  Printf.printf "event = circle_price status = matched install_ou = %d update_ou = %d\n%!" price renewal