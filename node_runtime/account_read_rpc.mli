(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type rpc_result = (Yojson.Safe.t, Octra_core.Rpc.rpc_error) result

type 'handler dispatch_adapters = {
  ledger_params_read :
    (Octra_core.Ledger.t -> params:Yojson.Safe.t -> rpc_result Lwt.t) ->
    'handler;
  ledger_params_no_ctx_read :
    (params:Yojson.Safe.t -> rpc_result Lwt.t) ->
    'handler;
  ledger_address_lwt_read :
    (Octra_core.Ledger.t -> addr:string -> rpc_result Lwt.t) ->
    'handler;
  store_address_lwt_read :
    (registered:bool -> Octra_core.Store_irmin.t -> addr:string -> rpc_result Lwt.t) ->
    'handler;
  store_params_lwt_read :
    (Octra_core.Store_irmin.t -> params:Yojson.Safe.t -> rpc_result Lwt.t) ->
    'handler;
  store_ledger_address_lwt_read :
    (registered:bool -> Octra_core.Store_irmin.t ->
     Octra_core.Ledger.t ->
     params:Yojson.Safe.t ->
     addr:string ->
     rpc_result Lwt.t) ->
    'handler;
  account_lwt_read :
    (addr:string -> account:Octra_core.Ledger.account -> rpc_result Lwt.t) ->
    'handler;
  pvac_migration_status : 'handler;
  archived_pvac_pubkey : 'handler;
  pvac_status : 'handler;
  account : 'handler;
  supply : 'handler;
  total_transactions : 'handler;
}

val balance :
  Octra_core.Ledger.t ->
  params:Yojson.Safe.t ->
  rpc_result Lwt.t

val nonce :
  Octra_core.Ledger.t ->
  params:Yojson.Safe.t ->
  rpc_result Lwt.t

val public_key :
  Octra_core.Ledger.t ->
  params:Yojson.Safe.t ->
  rpc_result Lwt.t

val validate_address :
  params:Yojson.Safe.t ->
  rpc_result Lwt.t

val supply : Supply_read.reader -> rpc_result Lwt.t

val total_transactions :
  confirmed:int ->
  rpc_result Lwt.t

val pvac_pubkey :
  registered:bool ->
  Octra_core.Store_irmin.t ->
  addr:string ->
  rpc_result Lwt.t

val pvac_status :
  rules:Octra_core.Rule_graph.t ->
  chain_id:string ->
  epoch:int ->
  Octra_core.Store_irmin.t ->
  params:Yojson.Safe.t ->
  rpc_result Lwt.t

val entry_offer :
  ?pin:(Octra_core.Store_irmin.t -> head:(unit -> Octra_core.Head_manifest.t option) -> epoch:int64 -> string ->
    (int64 -> bool, string) result Lwt.t) ->
  Octra_core.Rule_graph.t option ->
  Octra_core.Store_irmin.t ->
  epoch:int ->
  string ->
  ((string * string) option, Octra_core.Rpc.rpc_error) result Lwt.t

val pvac_migration_status :
  bft_rules:Octra_core.Rule_graph.t option ->
  registered:bool ->
  keyed:bool ->
  Pvac_status_actor.t ->
  Octra_core.Store_irmin.t ->
  Octra_core.Pvac_migration_check.t ->
  epoch:int ->
  math:bool ->
  owner_migration_mode:Octra_core.Rule_graph.mode ->
  cipher_mode:Octra_core.Rule_graph.mode ->
  proof_mode:Octra_core.Rule_graph.mode ->
  addr:string ->
  account:Octra_core.Ledger.account ->
  rpc_result Lwt.t

val encrypted_cipher :
  addr:string ->
  account:Octra_core.Ledger.account ->
  rpc_result Lwt.t

val encrypted_balance :
  registered:bool ->
  Octra_core.Store_irmin.t ->
  Octra_core.Ledger.t ->
  params:Yojson.Safe.t ->
  addr:string ->
  rpc_result Lwt.t

val view_pubkey :
  Octra_core.Ledger.t ->
  addr:string ->
  rpc_result Lwt.t

val stealth_outputs :
  Octra_core.Store_irmin.t ->
  params:Yojson.Safe.t ->
  rpc_result Lwt.t

val stealth_outputs_page :
  Octra_core.Store_irmin.t ->
  params:Yojson.Safe.t ->
  rpc_result Lwt.t

val stealth_outputs_by_id :
  Octra_core.Store_irmin.t ->
  params:Yojson.Safe.t ->
  rpc_result Lwt.t

val account :
  Octra_core.Store_chaindata.t ->
  params:Yojson.Safe.t ->
  profile_enabled:bool ->
  started_at:float ->
  addr:string ->
  account:Octra_core.Ledger.account ->
  rpc_result Lwt.t

val public_dispatch :
  'handler dispatch_adapters ->
  'handler Rpc_dispatch.route list

val pvac_dispatch :
  'handler dispatch_adapters ->
  'handler Rpc_dispatch.route list

val dispatch :
  'handler dispatch_adapters ->
  'handler Rpc_dispatch.route list