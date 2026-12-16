(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Core = Octra_core
module T = Core.Transaction
module Pool = Core.Tx_staging
module Fold = Core.Set_fold
module C = Octra_node_runtime.Consensus_proposal
module Wiring = Octra_node_runtime.Consensus_driver_wiring
module Sample = Circle_proposal

let require = function Ok value -> value | Error reason -> failwith reason

let run ~table ~head ~limits ~build =
  let chain_id = "octra-mainnet" in
  let off = table [] "364d968c9ced38b43ddc14ff9153b8490b8ec07f4dc677f44acd7424fcd48c32" in
  let pulse = table ["ready_exec"] "a01242c3f84afada6650ee24d61531995e682957a6192b0f694986a7b107fac7" in
  let marks = table ["ready_exec"; "duty_marks"] "e585072d3874fab520f8465e8e5ae35db0d9e5067a6ef80f94cd1a1ad7ec0a66" in
  let member = Sample.identity 34 in
  let signed who op_type message = Sample.signed ~signing:(Core.Tx_signature.Network chain_id) ~ou:3000 who ~op_type
    ~to_:who.Sample.address ~nonce:1 ~message ~method_:None in
  let pay = signed (Sample.identity 31) T.Standard "" in
  let call = signed (Sample.identity 32) T.CircleCall "[]" in
  let funds = Z.of_int 100_000_000 in
  let failures = ref [] in
  let check name ?rules ?(lag = 1) ?(wrong = false) ?(damaged = false)
      ?(known = true) ?(work = true) ?(ordered = false) ?(history = []) ?(root = 'a') at ~mark ~heavy =
    let epoch = Int64.of_int at in
    let cert height = Sample.make_parent ~chain_id ~state_root:(String.make 32 'a') height [member] in
    let parent = Sample.make_parent ~chain_id ~txs:history ~state_root:(String.make 32 'a')
      (Int64.pred epoch) [member] in
    let seen = if lag = 1 then parent else cert (Int64.sub epoch (Int64.of_int lag)) in
    let final, signers, active = require (Fold.read_parent ~chain_id seen) in
    let state = require (Fold.note_final Fold.participating ~at:(Int64.succ final.epoch)
      ~active ~final ~signers Fold.empty) in
    let id = if wrong then String.make 32 'z' else final.proposal_id in
    let height = `String (Int64.to_string final.epoch) in
    let fields = ["consensus_pubkey", `String (Base64.encode_exn member.public);
      "head_epoch", height; "head_proposal_id", `String (Octra_bootstrap.State_sync_checkpoint.raw_to_hex id);
      "state_root", `String (String.make 64 'a'); "chain_id", `String chain_id;
      "config_hash", `String Sample.config; "catchup_head_epoch", height] in
    let message = Yojson.Safe.to_string (`Assoc (if damaged then ("duty_marks", `Int 1) :: fields else fields)) in
    let ready = signed member T.ValidatorReady message in
    let cached = {head with Core.Head_manifest.epoch_id = at - 1; state_root = String.make 32 root} in
    let reader ~epoch_id = if epoch_id = epoch && known then Ok (Some parent) else Error "parent unavailable" in
    let node = Wiring.node_standard_adapters ?rules ~parent:reader Wiring.{chain_id;
      getenv = (fun _ -> None); get_meta = (fun _ -> None); wallet_addr = member.address;
      wallet_pub = Base64.encode_exn member.public; duty_state = (fun _ -> Ok state);
      read_prev_ledger_root = (fun () -> Lwt.return_none);
      find_account = (fun _ -> Some {Core.Ledger.empty_account with balance = funds});
      cached_head = (fun () -> Some cached); next_txid = (fun () -> 0L);
      proposal_state = Octra_node_runtime.Consensus_proposal_state.create (); catchup_active = ref false;
      staging_epoch_capacity = funds; save_drops = ignore; write_pending = ignore;
      validator_pubkeys_for_epoch = (fun ~wallet_addr:_ ~wallet_pub:_ ~epoch:_ -> [])} in
    Pool.clear ();
    let inputs = pay :: ready :: (if work then [call] else []) in
    List.iter (fun item -> require (Pool.add_smart ~lookup:(fun _ -> Some (funds, 0)) item)
      |> ignore) inputs;
    let deps = {(build at) with C.staging_txs = node.staging_epoch_txs;
      parent_commit = (fun ~epoch_id:_ -> Ok (Some parent)); staging_total = Pool.staging_size} in
    let prepare = if not ordered then None else Some (fun (request : C.build_preview_request) ->
      Lwt.map (Result.map (fun execution -> C.{execution; preverify = request.preverify})) (deps.preview request)) in
    let offered = Lwt_main.run (C.make_proposal ?rules ?prepare deps ~chain_id ~root_to_raw32:Fun.id
      ~limits ~epoch_id:epoch) in
    let expected = pay :: (if mark then [ready] else []) @ (if heavy then [call] else []) in
    let hashes = List.sort String.compare (List.map T.hash expected) in
    let matches (p : Octra_consensus.C_driver.proposal_plan) =
      p.header.tx_list_hash = C.tx_list_hash p.tx_hashes && List.sort String.compare p.tx_hashes = hashes in
    if not (Option.fold ~none:false ~some:matches offered)
    then failures := name :: !failures;
    if not (List.for_all (fun item -> Pool.find_by_hash (T.hash item) = Some item) inputs)
    then failwith "proposal removed staged input" in
  Fun.protect ~finally:Pool.clear (fun () ->
    check "unassigned" ~wrong:true ~work:false 43 ~mark:true ~heavy:false;
    check "before" ~rules:marks ~wrong:true 42 ~mark:true ~heavy:false;
    List.iter (fun at ->
      check "disabled" ~rules:off ~lag:3 at ~mark:true ~heavy:true;
      check "ordinary" ~rules:marks at ~mark:true ~heavy:true;
      check "urgent" ~rules:marks ~lag:3 at ~mark:true ~heavy:false;
      check "ordered urgent" ~rules:marks ~ordered:true ~lag:3 at ~mark:true ~heavy:false;
      check "parent contents missing" ~rules:marks ~history:[pay] at ~mark:true ~heavy:false;
      check "parent root differs" ~rules:marks ~root:'b' at ~mark:false ~heavy:true;
      check "wrong reference" ~rules:marks ~wrong:true at ~mark:false ~heavy:true;
      check "missing reference" ~rules:marks ~known:false at ~mark:false ~heavy:true;
      check "pulse" ~rules:pulse ~damaged:true at ~mark:true ~heavy:true;
      check "marks" ~rules:marks ~damaged:true at ~mark:false ~heavy:true) [43; 44]);
  if !failures <> [] then failwith (String.concat ", " (List.rev !failures))