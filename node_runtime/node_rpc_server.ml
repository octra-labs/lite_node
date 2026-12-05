(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Wallet = Octra_core.Crypto.Wallet
module Ledger = Octra_core.Ledger
module Transaction = Octra_core.Transaction
module Tree = Octra_core.Tree
module Rpc = Octra_core.Rpc
module Store_irmin = Octra_core.Store_irmin
module Store_chaindata = Octra_core.Store_chaindata

type deps = {
  signing : unit -> Octra_core.Tx_signature.t;
  accept : Submit_rpc.accept;
  required : Octra_core.Transaction.t -> Tx_view.price Lwt.t;
  program : Submit_rpc.program option;
  notify_staging_update : unit -> unit;
  bft_mode : unit -> bool;
  account_path_profile_enabled : bool;
  swarm : unit -> Octra_net.P2p_swarm.t option;
  find_drop : string -> Octra_core.Tx_drop.row option;
  drops_by_addr :
    string ->
    limit:int ->
    offset:int ->
    Octra_core.Tx_drop.row list;
  wallet_duty : unit -> Ready_actor.activity option;
  validator_enrollment :
    unit ->
    (Status_read_rpc.enrollment_snapshot, string) result;
}

type config = {
  opening_fees : unit -> Octra_core.Fee_state.block option;
  snapshot : Snapshot_authority.t;
  port : int;
  grpc : Grpc_config.setting;
  data_dir : string;
  store : Store_irmin.t;
  ledger : Ledger.t;
  tree_ref : Tree.t ref;
  wallet : Wallet.t;
  chain_id : string;
  consensus_config_hash_ref : string ref;
  consensus_validator_set_ref : Octra_consensus.C_types.validator_set ref;
  scheduled_validator_set_ref : Octra_consensus.C_config.scheduled option ref;
  current_epoch : int ref;
  total_tx_count : int ref;
  validator_view_sk : string;
  validator_view_pub : string;
  program_trust : Octra_vm.Program_trust.t;
  migration_checks : Octra_core.Pvac_migration_check.t;
  rules : Octra_core.Rule_graph.t;
  chaindata : Store_chaindata.t;
  consensus_driver_ref : Octra_consensus.C_driver.t option ref;
  epoch_visibility : Epoch_visibility.t;
  resource_compute : Resource_compute_service.t;
  deps : deps;
}

type ctx = {
  data_dir : string;
  ledger : Ledger.t;
  store : Store_irmin.t;
  chaindata : Store_chaindata.t;
  tree_ref : Tree.t ref;
  wallet : Wallet.t;
  chain_id : string;
  consensus_config_hash_ref : string ref;
  consensus_validator_set_ref : Octra_consensus.C_types.validator_set ref;
  scheduled_validator_set_ref : Octra_consensus.C_config.scheduled option ref;
  current_epoch : int ref;
  total_tx_count : int ref;
  validator_view_sk : string;
  validator_view_pub : string;
  program_trust : Octra_vm.Program_trust.t;
  migration_checks : Octra_core.Pvac_migration_check.t;
  rules : Octra_core.Rule_graph.t;
  consensus_driver_ref : Octra_consensus.C_driver.t option ref;
  resource_compute : Resource_compute_service.t;
  profile : Consensus_profile.peer_profile option;
  supply : Supply_read.reader;
  fee : Yojson.Safe.t -> (Yojson.Safe.t, Rpc.rpc_error) result Lwt.t;
  opening_fees : unit -> Octra_core.Fee_state.block option;
  token_rpc : Octra_vm.Token_rpc_actor.t;
  pvac_status : Pvac_status_actor.t;
  deps : deps;
} [@@warning "-69"]

type rpc_result = (Yojson.Safe.t, Rpc.rpc_error) Stdlib.result

let run_s p = Octra_core.Exec_resource.await p

let with_address = Rpc_read_adapters.with_address

let with_account =
  Rpc_read_adapters.with_account
    ~find_account:(fun ctx addr -> Ledger.find_opt ctx.ledger addr)

let status_read_ctx (ctx : ctx) =
  let runtime_profile_hash = Consensus_profile.status_hash ctx.profile ~chain_id:ctx.chain_id
    ~epoch:!(ctx.current_epoch) ~config_hash:!(ctx.consensus_config_hash_ref) Sys.getenv_opt in
  Status_read_rpc.{
    signing = ctx.deps.signing;
    rules = ctx.rules;
    data_dir = ctx.data_dir;
    ledger = ctx.ledger;
    store = ctx.store;
    chaindata = ctx.chaindata;
    tree_ref = ctx.tree_ref;
    validator_address = ctx.wallet.Wallet.address;
    validator_pubkey = ctx.wallet.Wallet.pub;
    validator_priv_b64 = ctx.wallet.Wallet.priv;
    chain_id = ctx.chain_id;
    program_trust_hash = Octra_vm.Program_trust.config_hash ctx.program_trust;
    profile = ctx.profile;
    runtime_profile_hash;
    validator_view_pub = ctx.validator_view_pub;
    validator_set_ref = ctx.consensus_validator_set_ref;
    scheduled_validator_set_ref = ctx.scheduled_validator_set_ref;
    current_epoch = ctx.current_epoch;
    total_tx_count = ctx.total_tx_count;
    supply = ctx.supply;
    swarm = ctx.deps.swarm;
    driver_ref = ctx.consensus_driver_ref;
    validator_enrollment = ctx.deps.validator_enrollment;
  }

let status_read f params ctx =
  f params (status_read_ctx ctx)

let octra_account params ctx =
  let started_at = Unix.gettimeofday () in
  with_account params ctx (fun addr account ->
    Account_read_rpc.account
      ctx.chaindata
      ~params
      ~profile_enabled:ctx.deps.account_path_profile_enabled
      ~started_at
      ~addr
      ~account)

let octra_supply _params ctx = Account_read_rpc.supply ctx.supply

let octra_total_transactions _params ctx =
  Account_read_rpc.total_transactions ~confirmed:!(ctx.total_tx_count)

let octra_transactions_by_epoch params ctx =
  History_read_rpc.transactions_by_epoch
    ctx.chaindata
    ~params
    ~current_epoch_id:(!(ctx.tree_ref)).Tree.epoch_id

let octra_transaction params ctx =
  History_read_rpc.transaction
    ~find_drop:ctx.deps.find_drop
    ~account_nonce:(fun addr ->
      Ledger.find_opt ctx.ledger addr
      |> Option.map (fun account -> account.Ledger.nonce))
    ~fits:(fun tx -> match run_s (ctx.deps.required tx) with
      | Tx_view.Required {required; _} -> Z.geq tx.Octra_core.Transaction.ou required
      | Tx_view.Unpriced | Tx_view.Unread -> true)
    ctx.chaindata
    ~params

let octra_transactions_by_address params ctx =
  with_address params (fun addr ->
    History_read_rpc.transactions_by_address
      ~drops_by_addr:ctx.deps.drops_by_addr
      ctx.chaindata
      ~params
      ~addr)

let staging_remove params ctx =
  Submit_rpc.staging_remove
    ~notify:ctx.deps.notify_staging_update
    params

let ctx_store ctx = ctx.store

let ctx_ledger ctx = ctx.ledger

let ctx_chaindata ctx = ctx.chaindata

let ctx_current_epoch ctx = ctx.current_epoch

let store_read = Rpc_read_adapters.store_read ~store:ctx_store

let ledger_params_read =
  Rpc_read_adapters.ledger_params_read ~ledger:ctx_ledger

let ledger_address_lwt_read =
  Rpc_read_adapters.ledger_address_lwt_read ~ledger:ctx_ledger ~with_address

let ledger_params_no_ctx_read =
  Rpc_read_adapters.ledger_params_no_ctx_read

let store_address_lwt_read =
  Rpc_read_adapters.store_address_lwt_read ~store:ctx_store ~with_address

let store_params_lwt_read =
  Rpc_read_adapters.store_params_lwt_read ~store:ctx_store

let store_ledger_address_lwt_read =
  Rpc_read_adapters.store_ledger_address_lwt_read
    ~store:ctx_store
    ~ledger:ctx_ledger
    ~with_address

let chaindata_params_read =
  Rpc_read_adapters.chaindata_params_read ~chaindata:ctx_chaindata

let chaindata_address_read =
  Rpc_read_adapters.chaindata_address_read
    ~chaindata:ctx_chaindata
    ~with_address

let ledger_chaindata_params_read =
  Rpc_read_adapters.ledger_chaindata_params_read
    ~ledger:ctx_ledger
    ~chaindata:ctx_chaindata

let account_lwt_read =
  Rpc_read_adapters.account_lwt_read ~with_account

let store_label_read =
  Rpc_read_adapters.store_label_read ~store:ctx_store

let store_chaindata_read =
  Rpc_read_adapters.store_chaindata_read
    ~store:ctx_store
    ~chaindata:ctx_chaindata

let chaindata_read =
  Rpc_read_adapters.chaindata_read ~chaindata:ctx_chaindata

let epoch_read =
  Rpc_read_adapters.epoch_read ~store:ctx_store ~current_epoch:ctx_current_epoch

let no_ctx = Rpc_read_adapters.no_ctx

let no_params = Rpc_read_adapters.no_params

let json0_read = Rpc_read_adapters.json0_read ~param_json:Rpc.param_json

let validator ctx () =
  let member set = Octra_consensus.C_types.is_validator set ctx.wallet.Wallet.address in
  member !(ctx.consensus_validator_set_ref)
  || Option.fold ~none:false ~some:(fun (next : Octra_consensus.C_config.scheduled) -> member next.validator_set)
    !(ctx.scheduled_validator_set_ref)

let program_info_read params ctx =
  Fee_read_rpc.program_info
    ~opening_fees:ctx.opening_fees
    ~trust:ctx.program_trust
    ~validator:(validator ctx)
    ~head:Octra_core.Head_manifest.get_cached
    ~rules:ctx.rules
    ~store:ctx.store
    ~ledger:ctx.ledger
    params

let circle_info_read params ctx =
  Fee_read_rpc.circle_info ~opening_fees:ctx.opening_fees ~trust:ctx.program_trust ~validator:(validator ctx)
    ~head:Octra_core.Head_manifest.get_cached ~rules:ctx.rules ~store:ctx.store ~ledger:ctx.ledger
    ~prior:(Circle_read_rpc.info_public_params ctx.store) params

let program_list_read params ctx =
  Octra_vm.Program_rpc.list_programs_params
    ~store:ctx.store
    ~ledger:ctx.ledger
    params

let circle_asset_public_read f params ctx =
  f
    ctx.store
    params
    ~current_epoch:!(ctx.current_epoch)
    ~reveal_sensitive_fields:false

let program_save_abi _params _ctx =
  Lwt.return
    (Error
       (Rpc.err
          (-32601)
          "program ABI writes are disabled; use program verification"
          None))

let program_tokens_by_address params ctx =
  Octra_vm.Program_rpc.tokens_by_address_params
    ~actor:ctx.token_rpc
    params

let fhe_pubkey_loader store addr =
  match run_s (Store_irmin.get_pvac_pubkey ~registered:true store addr) with
  | None -> None
  | Some blob -> Some (Octra_vm.Program_vm.Key_bytes blob)

let profile_at ctx ~epoch =
  Octra_vm.Program_rpc.view_profile ctx.rules ~epoch
  |> Result.map_error (fun fault ->
    Rpc.err (-32005) (Octra_core.Rule_graph.fault_message fault) None)

let program_call params ctx =
  Octra_vm.Program_rpc.call_params
    ~trusted:(Octra_vm.Program_trust.keys ctx.program_trust)
    ~profile:(profile_at ctx)
    ~store:ctx.store
    ~ledger:ctx.ledger
    ~get_fhe_pubkey:(fhe_pubkey_loader ctx.store)
    ~storage_json:(Rpc_view.storage_assoc ~limit:4096)
    params

let circle_view params ctx =
  Circle_read_rpc.view_rpc ~authenticated:false
    ~trusted:(Octra_vm.Program_trust.keys ctx.program_trust)
    ~profile:(Circle_read_rpc.circle_profile ctx.rules) ~store:ctx.store ~ledger:ctx.ledger params

let circle_view_auth params ctx =
  Circle_read_rpc.view_rpc ~authenticated:true
    ~trusted:(Octra_vm.Program_trust.keys ctx.program_trust)
    ~profile:(Circle_read_rpc.circle_profile ctx.rules) ~store:ctx.store ~ledger:ctx.ledger params

let with_key_mode ctx action =
  match Octra_core.Rule_graph.program_inputs ctx.rules ~epoch:!(ctx.current_epoch) with
  | Ok mode -> action ~registered:(mode = Octra_core.Rule_graph.Active)
  | Error fault -> Lwt.return_error (Rpc.err (-32005) (Octra_core.Rule_graph.fault_message fault) None)

let octra_register_pvac_pubkey params ctx = with_key_mode ctx (fun ~registered ->
  Registration_rpc.pvac_pubkey
    ~existing:(Ledger.get_pvac_pubkey ~registered ctx.ledger)
    ~kat_mismatch:(fun ~addr ~got ~expected ->
      Octra_log.info "pvac"
        "aes_kat_mismatch addr = %s got = %s expected = %s"
        addr got expected)
    params)

let octra_private_transfer params ctx =
  Submit_rpc.private_transfer ~validate:(fun tx -> Lwt_result.map fst (ctx.deps.accept tx)) params

let octra_register_public_key params ctx =
  Registration_rpc.public_key
    ~bft_mode:(ctx.deps.bft_mode ())
    ~register:(Ledger.register_public_key ctx.ledger)
    params

let migration_policy rules ~epoch =
  match
    Octra_core.Rule_graph.owner_migration rules ~epoch,
    Octra_core.Rule_graph.cipher_migration rules ~epoch,
    Octra_core.Rule_graph.standard rules ~epoch,
    Octra_core.Rule_graph.math rules ~epoch,
    Octra_core.Rule_graph.proof_key rules ~epoch
  with
  | Error fault, _, _, _, _ | _, Error fault, _, _, _ | _, _, Error fault, _, _
  | _, _, _, Error fault, _ | _, _, _, _, Error fault -> Error fault
  | Ok owner, Ok cipher, Ok proof, Ok math, Ok key -> Ok (owner, cipher, proof, math, key)

let octra_pvac_migration_status params ctx = with_key_mode ctx (fun ~registered ->
  let epoch = !(ctx.current_epoch) in
  match migration_policy ctx.rules ~epoch with
  | Error fault ->
    Lwt.return_error
      (Rpc.err
         (-32005)
         (Octra_core.Rule_graph.fault_message fault)
         None)
  | Ok (owner_migration_mode, cipher_mode, proof_mode, math, proof_key) ->
    with_account params ctx (fun addr account ->
      Account_read_rpc.pvac_migration_status
        ~bft_rules:(if ctx.deps.bft_mode () then Some ctx.rules else None)
        ~registered
        ~keyed:(proof_key = Octra_core.Rule_graph.Active)
        ctx.pvac_status
        ctx.store
        ctx.migration_checks
        ~epoch
        ~math:(math = Octra_core.Rule_graph.Active)
        ~owner_migration_mode
        ~cipher_mode
        ~proof_mode
        ~addr
        ~account))

let status_dispatch_adapters =
  let node_read read _ (ctx : ctx) =
    read ~tree_ref:ctx.tree_ref ~validator:ctx.wallet.Wallet.address ~wallet_duty:(ctx.deps.wallet_duty ()) in
  Status_read_rpc.{status_read; node_read}

let account_dispatch_adapters =
  Account_read_rpc.{
    ledger_params_read;
    ledger_params_no_ctx_read;
    ledger_address_lwt_read;
    store_address_lwt_read = (fun f params ctx -> with_key_mode ctx (fun ~registered ->
      store_address_lwt_read (f ~registered) params ctx));
    store_params_lwt_read;
    store_ledger_address_lwt_read = (fun f params ctx -> with_key_mode ctx (fun ~registered ->
      store_ledger_address_lwt_read (f ~registered) params ctx));
    account_lwt_read;
    pvac_migration_status = octra_pvac_migration_status;
    archived_pvac_pubkey = (fun params ctx ->
      let stopped = Option.map (fun (s : Octra_core.Rule_graph.stopped) -> s.head)
        (Octra_core.Rule_graph.stopped_parent ctx.rules) in
      Archival_key.read ?stopped ctx.store ~params);
    pvac_status = (fun params ctx -> Account_read_rpc.pvac_status ~rules:ctx.rules
      ~chain_id:ctx.chain_id ~epoch:!(ctx.current_epoch) ctx.store ~params);
    account = octra_account;
    supply = octra_supply;
    total_transactions = octra_total_transactions;
  }

let history_dispatch =
  History_read_rpc.dispatch History_read_rpc.{
    transaction = octra_transaction;
    transactions_by_address = octra_transactions_by_address;
    chaindata_params_read;
    chaindata_address_read;
    transactions_by_epoch = octra_transactions_by_epoch;
  }

let rest_dispatch =
  let rest_epoch_current _params ctx =
    Rest_read_rpc.epoch_current ~tree_ref:ctx.tree_ref
  in
  let rest_epoch_list params ctx =
    Rest_read_rpc.epoch_list ~tree_ref:ctx.tree_ref ~params
  in
  Rest_read_rpc.dispatch Rest_read_rpc.{
    ledger_chaindata_params_read;
    chain_chaindata_params_read = (fun f params ctx ->
      chaindata_params_read (f ~chain_id:ctx.chain_id) params ctx);
    no_params;
    epoch_current = rest_epoch_current;
    epoch_list = rest_epoch_list;
    recommended_fee = (fun params ctx -> ctx.fee params);
  }

let circle_dispatch =
  Circle_read_rpc.dispatch ~info:circle_info_read Circle_read_rpc.{
    store_read;
    program_read = (fun f params ctx ->
      f ~profile:(Circle_read_rpc.circle_profile ctx.rules) ctx.store params);
    epoch_read;
    public_asset_read = circle_asset_public_read;
    circle_view;
    circle_view_auth;
  }

let program_dispatch =
  Program_read_rpc.dispatch Program_read_rpc.{
    store_label_read;
    store_chaindata_read;
    chaindata_read;
    no_ctx;
    json0_read;
    compile_read = (fun params ctx ->
      Program_read_rpc.compile_params_at ~rules:ctx.rules ~store:ctx.store ~chain_id:ctx.chain_id
        ~epoch:!(ctx.current_epoch) params);
    compile_files_read = (fun params ctx ->
      Program_read_rpc.compile_files_at ~rules:ctx.rules ~chain_id:ctx.chain_id
        ~epoch:!(ctx.current_epoch) params);
    program_info = program_info_read;
    program_call = program_call;
    program_verify = (fun params ctx ->
      store_chaindata_read
        (Octra_vm.Program_rpc.verify_params ~rules:ctx.rules) params ctx);
    program_abi = (fun params ctx ->
      store_chaindata_read
        (Octra_vm.Program_rpc.abi_params
          ~profile:(profile_at ctx)
          ~trusted:(Octra_vm.Program_trust.keys ctx.program_trust))
        params ctx);
    program_list = program_list_read;
    program_save_abi = program_save_abi;
    program_tokens_by_address;
  }

let effect_dispatch =
  Rpc_effect_dispatch.dispatch Rpc_effect_dispatch.{
    staging_remove;
    register_public_key = octra_register_public_key;
    register_pvac_pubkey = octra_register_pvac_pubkey;
    private_transfer = octra_private_transfer;
  }

let compute_dispatch = [
  "octra_circleComputeSubmit",
  (fun params ctx -> Resource_compute_rpc.submit ctx.resource_compute params);
  "octra_circleComputeStatus",
  (fun params ctx -> Resource_compute_rpc.status ctx.resource_compute params);
  "octra_circleComputeCancel",
  (fun params ctx -> Resource_compute_rpc.cancel ctx.resource_compute params);
]

let read_error =
  Rpc.err
    (-32012)
    "committed state changed during read; retry"
    None

let stable_read visibility handler params ctx =
  let open Lwt.Syntax in
  let* result =
    Epoch_visibility.read visibility (fun () -> handler params ctx)
  in
  match result with
  | Some value -> Lwt.return value
  | None -> Lwt.return (Error read_error)

let guard_reads visibility routes =
  List.map
    (fun (name, handler) ->
      name, stable_read visibility handler)
    routes

let read_dispatch ?(page_lock = Lwt_mutex.create ()) visibility :
    (string * (Yojson.Safe.t -> ctx -> rpc_result Lwt.t)) list =
  Status_read_rpc.core_dispatch status_dispatch_adapters
  @ Account_read_rpc.public_dispatch account_dispatch_adapters
  @ history_dispatch
  @ rest_dispatch
  @ circle_dispatch
  @ program_dispatch
  @ Account_read_rpc.pvac_dispatch account_dispatch_adapters
  @ Status_read_rpc.proof_dispatch status_dispatch_adapters
  |> guard_reads visibility
  |> List.map (fun (name, handler) ->
    if name = "octra_epochPage" then
      name, (fun params ctx -> Epoch_page.admit page_lock (fun () -> handler params ctx))
    else name, handler)

let dispatch ?page_lock ~submission visibility :
    (string * (Yojson.Safe.t -> ctx -> rpc_result Lwt.t)) list =
  read_dispatch ?page_lock visibility
  @ submission
  @ effect_dispatch.staging
  @ effect_dispatch.mutation
  @ compute_dispatch

let stable_http visibility handler req body =
  let open Lwt.Syntax in
  let* response =
    Epoch_visibility.read visibility (fun () -> handler req body)
  in
  match response with
  | Some value -> Lwt.return value
  | None ->
    Cohttp_lwt_unix.Server.respond_string
      ~status:`Service_unavailable
      ~body:"committed state changed during read; retry"
      ()

let state_sensitive_http req =
  match Cohttp.Request.meth req, Uri.path (Cohttp.Request.uri req) with
  | `GET, "/"
  | `GET, "/status"
  | `GET, "/state-sync/head" -> true
  | _ -> false

let start (cfg : config) =
  let { Wallet.address; _ } = cfg.wallet in
  let profile = match Consensus_profile.assigned_profile (Some cfg.rules) ~chain_id:cfg.chain_id
    ~height:(Int64.of_int !(cfg.current_epoch)) Sys.getenv_opt with
    | Ok value -> value
    | Error reason -> failwith reason in
  let head () = Option.map (fun h -> h.Octra_core.Head_manifest.epoch_id) (Octra_core.Head_manifest.get_cached ()) in
  let supply = Supply_read.create ~rules:cfg.rules ~chain_id:cfg.chain_id ~head ~read:(Store_irmin.get_meta cfg.store)
    ~public:(fun () -> Ledger.get_total_supply cfg.ledger) Sys.getenv_opt in
  let fee = match Fee_read_rpc.create ~opening_fees:cfg.opening_fees ~rules:cfg.rules ~chain_id:cfg.chain_id cfg.store
    ~head:Octra_core.Head_manifest.get_cached ~prior:(fun params -> Rest_read_rpc.recommended_fee_from_env ~params) with
    | Ok read -> read | Error reason -> failwith reason in
  let token_rpc = Octra_vm.Token_rpc_actor.create ~store:cfg.store () in
  let ranges = Sync_range_read.create ~rules:cfg.rules ~data_dir:cfg.data_dir ~chain_id:cfg.chain_id cfg.chaindata in
  let pvac_status =
    Pvac_status_actor.create {
      load_pubkey = (fun ~registered ~addr ->
        Octra_core.Store_irmin.get_pvac_pubkey ~registered cfg.store addr);
      hash_pubkey = Octra_core.Store_irmin.pvac_hash;
      inspect_key = Octra_core.Pvac_migration.inspect_key;
    }
  in
  let rpc_ctx = {
    data_dir = cfg.data_dir;
    ledger = cfg.ledger;
    store = cfg.store;
    chaindata = cfg.chaindata;
    tree_ref = cfg.tree_ref;
    wallet = cfg.wallet;
    chain_id = cfg.chain_id;
    consensus_config_hash_ref = cfg.consensus_config_hash_ref;
    consensus_validator_set_ref = cfg.consensus_validator_set_ref;
    scheduled_validator_set_ref = cfg.scheduled_validator_set_ref;
    current_epoch = cfg.current_epoch;
    total_tx_count = cfg.total_tx_count;
    validator_view_sk = cfg.validator_view_sk;
    validator_view_pub = cfg.validator_view_pub;
    program_trust = cfg.program_trust;
    migration_checks = cfg.migration_checks;
    rules = cfg.rules;
    consensus_driver_ref = cfg.consensus_driver_ref;
    resource_compute = cfg.resource_compute;
    profile;
    supply;
    fee;
    opening_fees = cfg.opening_fees;
    token_rpc;
    pvac_status;
    deps = cfg.deps;
  } in
  let page_lock = Lwt_mutex.create () in
  let sync_target = Status_read_rpc.create_sync_target ~chain_id:cfg.chain_id
    ~data_dir:cfg.data_dir ~chaindata:cfg.chaindata ~driver_ref:cfg.consensus_driver_ref in
  let submission = Rpc_effect_dispatch.priced_submission ~required:cfg.deps.required ~accept:cfg.deps.accept ~program:cfg.deps.program
    |> List.map (fun (name, handle) -> name, (fun params _ -> handle params)) in
  let routes = dispatch ~page_lock ~submission cfg.epoch_visibility in
  let read_routes = read_dispatch ~page_lock cfg.epoch_visibility in
  let rpc_handler =
    Rpc_http.handle_rpc_post
      ~process:(fun meta body_str ->
        Rpc_dispatch.process_body meta body_str rpc_ctx routes)
  in
  let state_http req body =
    State_sync_http.handle ~rules:cfg.rules ~authority:(Snapshot_authority.certificate cfg.snapshot)
      ~data_dir:cfg.data_dir
      ~ledger:cfg.ledger
      ~tree_ref:cfg.tree_ref
      ~validator:address
      ~chain_id:cfg.chain_id
      ~validator_set:!(cfg.consensus_validator_set_ref)
      ~current_epoch:cfg.current_epoch
      ~ranges
      ~supply
      req
      body
  in
  let state_http_handler req body =
    if Cohttp.Request.meth req = `GET
        && Uri.path (Cohttp.Request.uri req) = "/state-sync/range" then
      let open Lwt.Syntax in
      let* stable = Epoch_visibility.read cfg.epoch_visibility (fun () -> Lwt.return_unit) in
      match stable with
      | Some () -> state_http req body
      | None -> Cohttp_lwt_unix.Server.respond_string
        ~status:`Service_unavailable ~body:"committed state changed during read; retry" ()
    else if state_sensitive_http req then
      stable_http cfg.epoch_visibility state_http req body
    else
      state_http req body
  in
  let callback =
    Rpc_http.route_rpc_or_default
      ~rpc_handler
      ~default_handler:state_http_handler
  in
  let serve () =
    let http = Rpc_http.create_server ~port:cfg.port ~callback in
    match cfg.grpc with
    | Grpc_config.Disabled -> http
    | Grpc_config.Enabled config ->
      let call meta request =
        Rpc_dispatch.handle_request meta request rpc_ctx read_routes
      in
      let submit meta request =
        Rpc_dispatch.handle_request meta request rpc_ctx (List.filter (fun (name, _) -> name = "octra_submit") submission)
      in
      Grpc_http2.serve config ~call ~submit ~http
  in
  Lwt.finalize
    (fun () ->
      Status_read_rpc.start_sync_target sync_target;
      Rpc_http.with_sync_control ~data_dir:cfg.data_dir
        ~query:(fun () -> Status_read_rpc.sync_snapshot sync_target) serve)
    (fun () ->
      let open Lwt.Syntax in
      let* stopped = Status_read_rpc.close_sync_target sync_target in
      if not stopped then Log.warn "rpc" "event = sync_control status = draining";
      let* () = Sync_range.shutdown ranges in
      let* () = Pvac_status_actor.shutdown pvac_status in
      Octra_vm.Token_rpc_actor.shutdown token_rpc)