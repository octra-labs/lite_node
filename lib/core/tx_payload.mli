(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type parse_kind = Octra_net.P2p_tx_gossip.parse_kind = Direct | Encrypted | Program

val parse_kind : Transaction.op_type -> parse_kind

type limits = {
  encrypted_data_len : int;
  message_len : int;
  message_zkp_len : int;
  message_validator_len : int;
  message_program_len : int;
}

val standard : limits
val message_limit : limits -> Transaction.t -> int
val encrypted_data_limit : limits -> Transaction.t -> int
val size_ok : limits:limits -> Transaction.t -> bool
val admit : ?limits:limits -> ?timed:bool -> ?cfg:Set_fold.cfg -> ?marks:bool -> Transaction.t -> (unit, string) result
val bonded_fields : ?chain_id:string -> ?cfg:Set_fold.cfg -> marks:bool -> string option -> bool option
val bonded_message : ?chain_id:string -> ?cfg:Set_fold.cfg -> ?marks:bool -> string option -> bool
val paid_claim : ?cfg:Set_fold.cfg -> chain_id:string -> string option -> bool
val timed_message : Transaction.t -> bool
val decode_message : ?limits:limits -> 'price Transaction.body -> (unit, string) result
val decode_final : Yojson.Safe.t -> (Transaction.t, string) result
val read_request : ?limits:limits -> exact:(Yojson.Safe.t -> (Transaction.t, string) result) ->
  Yojson.Safe.t -> (Transaction.request, string) result
val exact_request : Transaction.request -> (Transaction.t, string) result
val decode_admit :
  ?limits:limits ->
  Yojson.Safe.t ->
  (Transaction.t, string) result