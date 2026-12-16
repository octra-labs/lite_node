(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type parse_kind = Octra_net.P2p_tx_gossip.parse_kind = Direct | Encrypted | Program

let parse_kind op =
  match Octra_net.P2p_tx_gossip.parse_kind (Transaction.op_type_to_string op) with
  | Some kind -> kind
  | None -> invalid_arg "unsupported transaction parse kind"

type limits = {
  encrypted_data_len : int;
  message_len : int;
  message_zkp_len : int;
  message_validator_len : int;
  message_program_len : int;
}

let standard = {
  encrypted_data_len = 50_000_000;
  message_len = 256;
  message_zkp_len = 50_000;
  message_validator_len = 16_384;
  message_program_len = 10_000_000;
}

let message_limit limits tx =
  match tx.Transaction.op_type with
  | Transaction.ComputeFund -> 8192
  | Transaction.ComputeReturn -> 64
  | Transaction.ComputeSettle -> Compute_bill.max_wire
  | Transaction.RecryptOp
  | Transaction.ClaimOp -> limits.message_zkp_len
  | Transaction.CircleAssetPut
  | Transaction.CircleAssetPutEncrypted
  | Transaction.CircleSealedSlotPut -> Transaction.circle_asset_message_len
  | Transaction.LegacyCall
  | Transaction.ProgramExec
  | Transaction.MultiExec
  | Transaction.CircleCall
  | Transaction.CircleSlotPolicyPut
  | Transaction.CircleStateDescriptorPut
  | Transaction.CircleBalanceCellPut
  | Transaction.CircleRegisterCellPut
  | Transaction.CircleTransportPolicyPut
  | Transaction.CircleHfhePolicyPut
  | Transaction.CircleKeyPolicyPut
  | Transaction.CircleKeyGrant
  | Transaction.CircleKeyExtend
  | Transaction.CircleKeyRevoke
  | Transaction.CircleKeyErase
  | Transaction.CircleOutboxOpen
  | Transaction.CircleRelayClaim
  | Transaction.CircleRelayCancel
  | Transaction.CircleIngressCommit
  | Transaction.LegacyDeploy
  | Transaction.ProgramDeploy | Transaction.ProgramUpgrade
  | Transaction.CircleDeploy
  | Transaction.CircleProgramUpdate -> limits.message_program_len
  | Transaction.ValidatorSetUpdate
  | Transaction.ValidatorReady
  | Transaction.ValidatorBond
  | Transaction.ValidatorEvidence -> limits.message_validator_len
  | _ -> limits.message_len

let encrypted_data_limit limits tx =
  match tx.Transaction.op_type with
  | Transaction.CircleAssetPut
  | Transaction.CircleAssetPutEncrypted
  | Transaction.CircleSealedSlotPut
  | Transaction.CircleBalanceCellPut
  | Transaction.CircleRegisterCellPut ->
    Transaction.circle_asset_max_encrypted_data_len
  | _ -> limits.encrypted_data_len

let size_ok ~limits tx =
  let encrypted_limit = encrypted_data_limit limits tx in
  let message_limit = message_limit limits tx in
  Option.fold
    ~none:true
    ~some:(fun value -> String.length value <= encrypted_limit)
    tx.Transaction.encrypted_data
  && Option.fold
       ~none:true
       ~some:(fun value -> String.length value <= message_limit)
       tx.Transaction.message

let bonded_fields ?chain_id ?(cfg = Set_fold.participating) ~marks = function
  | Some raw when String.length raw <= standard.message_validator_len ->
    begin match Json_tree.read raw with
    | `Assoc fields ->
      let required = ["consensus_pubkey"; "head_epoch"; "state_root"; "chain_id"; "config_hash"; "catchup_head_epoch"] in
      let hex value = String.for_all (function '0' .. '9' | 'a' .. 'f' -> true | _ -> false) value in
      let valid name value = match name with
        | "consensus_pubkey" ->
          String.length value = 44 && (match Base64.decode value with
            | Ok key -> String.length key = 32 && Base64.encode_exn key = value
            | Error _ -> false)
        | "head_epoch" | "catchup_head_epoch" ->
          (match Int64.of_string_opt value with
           | Some epoch -> epoch >= 0L && Int64.to_string epoch = value
           | None -> false)
        | "state_root" -> (String.length value = 64 || String.length value = 128) && hex value
        | "head_proposal_id" | "config_hash" -> String.length value = 64 && hex value
        | "duty_marks" -> marks && List.mem_assoc "head_proposal_id" fields
          && Result.is_ok (Set_fold.decode_marks cfg value)
        | "chain_id" -> value <> "" && String.length value <= Octra_consensus.C_codec.max_chain_id_bytes
          && Option.fold ~none:true ~some:(String.equal value) chain_id
        | _ -> false in
      let rec check seen = function
        | [] -> List.for_all (fun name -> List.mem name seen) required
          && List.assoc_opt "head_epoch" fields = List.assoc_opt "catchup_head_epoch" fields
        | (name, `String value) :: rest when not (List.mem name seen) && valid name value ->
          check (name :: seen) rest
        | _ -> false in
      if check [] fields then Some (List.mem_assoc "duty_marks" fields) else None
    | _ -> None
    | exception Yojson.Json_error _ -> None
    end
  | _ -> None

let bonded_message ?chain_id ?cfg ?(marks = false) message = Option.is_some (bonded_fields ?chain_id ?cfg ~marks message)
let paid_claim ?cfg ~chain_id message = bonded_fields ~chain_id ?cfg ~marks:true message = Some true

let admit ?(limits = standard) ?(timed = false) ?cfg ?(marks = false) tx =
  if not (size_ok ~limits tx) then
    Error "encrypted_data or message exceeds size limit"
  else if timed && tx.Transaction.op_type = Transaction.ValidatorReady then
    if bonded_message ?cfg ~marks tx.message then Ok ()
    else if Reward_close.is_close tx.message then Reward_close.decode tx.message |> Result.map (fun _ -> ())
    else Reward_ready.decode tx.message |> Result.map (fun _ -> ())
  else
    Bft_control_check.validate_message
      tx.Transaction.op_type
      tx.Transaction.message

let decode_final json =
  Transaction.of_yojson json

let timed_message tx =
  tx.Transaction.op_type = Transaction.ValidatorReady
  && (Result.is_ok (Reward_ready.decode tx.message) || Result.is_ok (Reward_close.decode tx.message))

let decode_message ?(limits = standard) tx = admit ~limits ~timed:(timed_message tx) tx

let read_request ?(limits = standard) ~exact json =
  let ( let* ) = Result.bind in
  match json with
  | `Assoc fields when List.mem_assoc "max_fee" fields || List.mem_assoc "vm_budget" fields ->
    let* tx = Transaction.read_limits json in
    let* () = decode_message ~limits tx in
    Ok (Transaction.Budgeted tx)
  | _ ->
    let* tx = exact json in
    let* () = decode_message ~limits tx in
    Ok (Transaction.Exact tx)

let exact_request = function
  | Transaction.Exact tx -> Ok tx
  | Budgeted _ -> Error "fee order requires metered execution"

let decode_admit ?limits json =
  Result.bind (read_request ?limits ~exact:decode_final json) exact_request