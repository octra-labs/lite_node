(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module B = Fee_store_case
module K = Octra_core
module X = K.Epoch_exec
module L = K.Ledger
module T = K.Transaction
module W = K.Fee_state

let ops = T.[Standard; EncryptOp; DecryptOp; PrivateOp; LegacyDeploy; ProgramDeploy; LegacyCall; ProgramExec;
  MultiExec; LegacyUpgrade; CircleDeploy; CircleProgramUpdate; CircleAssetPut; CircleAssetPutEncrypted;
  CircleSealedSlotPut; CircleSlotPolicyPut; CircleStateDescriptorPut; CircleBalanceCellPut; CircleRegisterCellPut;
  CircleTransportPolicyPut; CircleHfhePolicyPut; CircleKeyPolicyPut; CircleKeyGrant; CircleKeyExtend;
  CircleKeyRevoke; CircleKeyErase; CircleOutboxOpen; CircleRelayClaim; CircleRelayCancel; CircleIngressCommit;
  CircleCall; ValidatorSetUpdate; ValidatorReady; ValidatorBond; ValidatorExit; ValidatorWithdraw;
  ValidatorEvidence; StealthOp; ClaimOp; RecryptOp; KeySwitch; Op01Burn; ComputeFund; ComputeReturn; ComputeSettle]

let plain = T.[LegacyDeploy; ProgramDeploy; LegacyCall; ProgramExec; MultiExec; LegacyUpgrade; CircleCall;
  EncryptOp; DecryptOp; PrivateOp; StealthOp; ClaimOp; RecryptOp; KeySwitch]

let sample = Fee_input.offer T.Standard 1_000
let payer = sample.from
let other = K.Crypto.Address.address_from_pubkey (Base64.encode_exn (String.make 32 'R'))

let terms () =
  List.iter (fun op_type -> List.iter (fun ou ->
    let tx = {sample with T.op_type; ou = B.z ou} in
    B.need "charge without prices differs" (W.due None tx = Ok {K.Fee_policy.required = T.ou_cost tx; charge = B.z ou}))
    [0; 1; 2_999; 3_000; 1_000_000]) ops

let observed (backend : X.backend) =
  let seen = ref [] in
  let debit address amount nonce = seen := (address, amount, nonce) :: !seen; backend.ops.debit address amount nonce in
  {backend with ops = {backend.ops with debit}}, (fun () -> let rows = List.rev !seen in seen := []; rows)

let funds (backend : X.backend) address = match backend.ops.find_opt address with
  | Some (row : K.Ledger_types.account) -> row.balance, row.nonce
  | None -> Z.zero, 0

let executor label backend =
  let backend, taken = observed backend in
  let state () = funds backend payer in
  let next op_type ou = {sample with T.op_type; ou = B.z ou; nonce = snd (state ()) + 1} in
  let step (tx : T.t) amount paid =
    let balance, nonce = state () in
    B.need (label ^ " returned fee differs") (paid () = Ok tx.ou);
    B.need (label ^ " debit differs") (taken () = [payer, Z.add amount tx.ou, nonce + 1]
      && state () = (Z.sub balance (Z.add amount tx.ou), nonce + 1)) in
  let tx = next T.Standard 1_000 in
  step tx Z.zero (fun () -> X.pay ~backend tx);
  let tx = next T.Standard 7 in
  step tx (B.z 500) (fun () -> X.pay ~amount:(B.z 500) ~backend tx);
  let balance, nonce = state () in
  let refused amount tx =
    B.need (label ^ " refused payment changed account") (Result.is_error (X.pay ~amount ~backend tx)
      && state () = (balance, nonce)) in
  refused Z.zero {(next T.Standard 1_000) with nonce = nonce + 2};
  refused balance (next T.Standard 1);
  B.need (label ^ " refused payment asked another sum") (taken ()
    = [payer, B.z 1_000, nonce + 2; payer, Z.succ balance, nonce + 1]);
  let env = X.{chain_id = "fee-study"; epoch_id = 1; proposer_addr = payer; validator_addrs = [];
    validator_pubkeys = []; prev_state_root = ""; epoch_ts = 1.; ready_state_root_at = None; ready_max_lag = 0} in
  let handle tx = B.run (X.process_standard_tx ~backend ~env tx) in
  let paid tx () = Result.map_error snd (handle tx) in
  let send = {(next T.Standard 1_000) with to_ = other; amount = B.z 250} in
  let held = fst (funds backend other) in
  step send send.amount (paid send);
  B.need (label ^ " transfer credit differs") (fst (funds backend other) = Z.add held send.amount);
  List.iter (fun op_type -> let tx = next op_type 4_321 in step tx Z.zero (paid tx)) plain;
  let balance, nonce = state () in
  let over = {(next T.Standard 1_000) with to_ = other; amount = balance} in
  B.need (label ^ " overdraft accepted") (Result.map_error fst (handle over) = Error "insufficient_balance"
    && state () = (balance, nonce))

let quoted block ~metered (tx : T.t) =
  let least = T.ou_cost tx in
  let terms ou = W.due (Some block) {tx with ou} in
  B.need "priced charge differs" (List.for_all (fun ou -> terms ou = Ok {K.Fee_policy.required = least; charge = ou})
    [least; Z.succ least; Z.mul least (B.z 5)]);
  B.need "low offer priced" (terms (Z.pred least) = Error "verification fee is insufficient");
  B.need "order operation priced without limits"
    (W.due (Some block) {tx with op_type = metered} = Error "signed Program fee order required")

let revise block (live : X.backend) (env : X.env) (tx : T.t) =
  let module I = K.Circles in
  let data = I.{runtime = Octb; privacy_class = Public; browser_mode = Native_sealed; resource_mode = Public_resources;
    code_b64 = None; policy_hash = None; members_root = None; export_policy = None; limits = default_limits} in
  let circle = {tx with to_ = I.circle_id_of_deploy ~deployer:tx.from ~nonce:tx.nonce data; amount = Z.zero;
    encrypted_data = None} in
  let deploy = {circle with op_type = T.CircleDeploy;
    message = Some (K.Json_tree.write (I.yojson_of_deploy_payload data))} in
  let update = {circle with ou = Z.zero; nonce = tx.nonce + 1; op_type = T.CircleProgramUpdate;
    message = Some (K.Json_tree.write (I.yojson_of_program_update_payload {code_b64 = "AA=="}))} in
  K.Tx_savepoint.run ~ledger:live.ledger ~store:live.store (fun () ->
    let spare = X.make_overlay_backend live.store live.ledger (L.Overlay.create live.ledger) in
    let open Lwt.Syntax in
    let* placed = X.process_circle_operation_tx ~backend:spare ~current_epoch:env.epoch_id deploy in
    B.need "circle placement refused" (placed = Ok deploy.ou);
    X.process_circle_operation_tx ~backend:{spare with X.prices = Some block} ~current_epoch:env.epoch_id update)

let priced block (live : X.backend) (env : X.env) ~metered (tx : T.t) =
  quoted block ~metered tx;
  let least = T.ou_cost tx in
  let overlay = X.make_overlay_backend live.store live.ledger (L.Overlay.create live.ledger) in
  let backend, taken = observed {overlay with X.prices = Some block} in
  let balance, nonce = funds backend tx.from in
  let offer ou = {tx with ou; nonce = nonce + 1} in
  let low = offer (Z.pred least) and high = offer (Z.succ least) in
  let transition = K.Private_transition.create ~rules:None ~registered:false ~preverify:None
    ~legacy_replay:(fun ~epoch:_ ~address:_ ~cipher:_ -> failwith "unexpected cipher replay") ~ledger:live.ledger
    ~epoch_id:env.epoch_id ~owner_migration_mode:K.Rule_graph.Active ~cipher_mode:K.Rule_graph.Prior
    ~proof_mode:K.Rule_graph.Active ~keyed:false ~math:false ~field_policy:K.Private_ledger.Unique_fields
    ~result_policy:K.Private_result_policy.Recoverable ~limits:K.Private_transition.{max_fhe = 1; max_stealth = 1} in
  let stops why apply = match apply () with
    | exception Failure reason -> reason = why
    | () -> false in
  B.need "low offer reached the ledger" (List.for_all (stops "verification fee is insufficient")
    [(fun () -> ignore (X.pay ~amount:low.amount ~backend low));
     (fun () -> ignore (B.run (X.process_standard_tx ~backend ~env low)));
     (fun () -> ignore (B.run (revise block live env low)));
     (fun () -> ignore (B.run (K.Private_transition.process transition ~backend ~env
       {low with op_type = T.EncryptOp; ou = Z.zero})))]
    && stops "signed Program fee order required" (fun () -> ignore (X.pay ~backend {high with op_type = metered}))
    && taken () = [] && funds backend tx.from = (balance, nonce));
  let total = Z.add high.amount high.ou in
  B.need "priced payment differs" (X.pay ~amount:high.amount ~backend high = Ok high.ou
    && taken () = [high.from, total, high.nonce] && funds backend tx.from = (Z.sub balance total, high.nonce))

let check () =
  terms ();
  Test_workspace.with_dir "fee-pay" (fun dir -> B.open_store dir (fun store ->
    let ledger = L.create store in
    B.ok (L.add_account ledger payer (B.z 1_000_000));
    executor "ledger" (X.make_live_backend store ledger);
    executor "overlay" (X.make_overlay_backend store ledger (L.Overlay.create ledger))))