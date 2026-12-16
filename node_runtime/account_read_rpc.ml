(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Ledger = Octra_core.Ledger
module Rpc = Octra_core.Rpc
module Staging = Octra_core.Tx_staging

type rpc_result = (Yojson.Safe.t, Rpc.rpc_error) result

type 'handler dispatch_adapters = {
  ledger_params_read :
    (Ledger.t -> params:Yojson.Safe.t -> rpc_result Lwt.t) ->
    'handler;
  ledger_params_no_ctx_read :
    (params:Yojson.Safe.t -> rpc_result Lwt.t) ->
    'handler;
  ledger_address_lwt_read :
    (Ledger.t -> addr:string -> rpc_result Lwt.t) ->
    'handler;
  store_address_lwt_read :
    (registered:bool -> Octra_core.Store_irmin.t -> addr:string -> rpc_result Lwt.t) ->
    'handler;
  store_params_lwt_read :
    (Octra_core.Store_irmin.t -> params:Yojson.Safe.t -> rpc_result Lwt.t) ->
    'handler;
  store_ledger_address_lwt_read :
    (registered:bool -> Octra_core.Store_irmin.t ->
     Ledger.t ->
     params:Yojson.Safe.t ->
     addr:string ->
     rpc_result Lwt.t) ->
    'handler;
  account_lwt_read :
    (addr:string -> account:Ledger.account -> rpc_result Lwt.t) ->
    'handler;
  pvac_migration_status : 'handler;
  archived_pvac_pubkey : 'handler;
  pvac_status : 'handler;
  account : 'handler;
  supply : 'handler;
  total_transactions : 'handler;
}

let ok value =
  Lwt.return (Ok value)

let account_cipher account =
  Option.value ~default:"0" account.Ledger.encrypted_balance

let public_cipher cipher =
  Octra_core.Crypto.FheBalance.public_cipher cipher
  |> Result.map_error (fun _ ->
    Rpc.err (-32005) "encrypted ciphertext unavailable" None)

let public_stealth_record output =
  Result.map (fun cipher -> `Assoc [
    "id", `Int output.Octra_core.Ledger_types.id;
    "stealth_tag", `String output.stealth_tag;
    "eph_pub", `String output.eph_pub;
    "enc_amount", `String output.enc_amount;
    "epoch_id", `Int output.epoch_id;
    "tx_hash", `String output.tx_hash;
    "claimed", `Int output.claimed;
    "claim_pub", `String output.claim_pub;
    "delta_cipher_stored", `String cipher;
    "amount_hash", `String output.amount_hash;
    "amount_commitment", `String output.amount_commitment;
  ]) (public_cipher output.Octra_core.Ledger_types.delta_cipher_stored)

let public_outputs outputs =
  List.map (fun output ->
    match public_stealth_record output with
    | Ok value -> value
    | Error error ->
      Octra_log.warn "rpc"
        "event = stealth_cipher_unreadable id = %d epoch = %d"
        output.Octra_core.Ledger_types.id output.epoch_id;
      `Assoc [
        "id", `Int output.id;
        "epoch_id", `Int output.epoch_id;
        "tx_hash", `String output.tx_hash;
        "error", `Assoc [
          "code", `Int error.Rpc.code;
          "message", `String error.message;
        ];
      ]) outputs

let balance ledger ~params =
  Lwt.return
    (Account_rpc.balance
       params
       ~find_account:(Ledger.find_opt ledger)
       ~pending_nonce:Staging.pending_nonce)

let nonce ledger ~params =
  Lwt.return (Account_rpc.nonce params ~find_account:(Ledger.find_opt ledger))

let public_key ledger ~params =
  Lwt.return
    (Account_rpc.public_key params ~find_account:(Ledger.find_opt ledger))

let validate_address ~params =
  Lwt.return (Account_rpc.validate_address params)

let supply read = Supply_read.rpc read (function
  | Supply_read.{public; hidden; funds = Ok (emission_remaining, retired_supply)} ->
    ok (Account_rpc.supply ~true_total:public ~encrypted:hidden ~max_supply:(Ledger.get_max_supply ())
      ~emission_remaining ~retired_supply)
  | _ -> Lwt.return_error Rpc.supply_violation)

let total_transactions ~confirmed =
  ok
    (Account_rpc.total_transactions
       ~confirmed
       ~staging:(Staging.staging_size ()))

let pvac_pubkey ~registered store ~addr =
  let open Lwt.Syntax in
  let* pk_opt = Octra_core.Store_irmin.get_pvac_pubkey ~registered store addr in
  ok (Rpc_view.pvac_pubkey ~addr pk_opt)

let payment_rules rules ~chain_id ~epoch =
  let module G = Octra_core.Rule_graph in
  let ( let* ) = Result.bind in
  let* table = G.table_at ~rules ~chain_id (Int64.of_int epoch) in
  match table with
  | None -> Ok `Null
  | Some graph ->
    let* timed = Octra_core.Reward_profile.active table ~chain_id ~epoch in
    let* debit = G.public_debit graph ~epoch |> Result.map_error G.fault_message in
    let* entry = G.wallet_entry graph ~epoch |> Result.map_error G.fault_message in
    let outputs = if timed then G.wallet_outputs graph ~epoch else None in
    Ok (`Assoc [
      "chain_id", `String chain_id;
      "epoch", `Int epoch;
      "public_debit", `Bool (timed && debit = G.Active);
      "wallet_entry", `Bool (timed && entry = G.Active);
      "wallet_outputs", `Bool (Option.is_some outputs);
      "first_output", (match outputs with None -> `Null | Some origin -> `String (Int64.to_string origin.first));
    ])

let pvac_status ~rules ~chain_id ~epoch store ~params =
  let module G = Octra_core.Rule_graph in
  let open Lwt.Syntax in
  Rpc_read_adapters.with_address params (fun addr ->
    match payment_rules rules ~chain_id ~epoch, G.program_inputs rules ~epoch with
    | Error reason, _ -> Lwt.return_error (Rpc.err (-32005) reason None)
    | _, Error fault -> Lwt.return_error (Rpc.err (-32005) (G.fault_message fault) None)
    | Ok payments, Ok mode ->
      let* key = Octra_core.Store_irmin.get_pvac_pubkey ~registered:(mode = G.Active) store addr in
      let* linked = Octra_core.Store_irmin.pvac_is_linked store addr in
      let status = Octra_core.Pvac_registry.status_of_blob ~key_linked:linked key in
      ok (Rpc_view.pvac_status ~payments ~addr status))

module Addresses = Map.Make (String)

type entries = {
  store : Octra_core.Store_irmin.t;
  head : Octra_core.Head_manifest.t;
  epoch : int64;
  count : int;
  open_to : bool Addresses.t;
}

let entry_limit = 4096

let entry_reads = Circle_view_capacity.create ~limit:4

let entry_memo : entries option ref = ref None

let status_busy = Rpc.err (-32005) "pvac migration status busy" None

let same_entries memo store head epoch = memo.store == store && memo.head = head && memo.epoch = epoch

let recall memo store head epoch addr = match memo with
  | Some memo when same_entries memo store head epoch -> Addresses.find_opt addr memo.open_to
  | _ -> None

let remember memo store head epoch addr fresh = match memo with
  | Some memo when same_entries memo store head epoch && memo.count < entry_limit ->
    {memo with count = memo.count + 1; open_to = Addresses.add addr fresh memo.open_to}
  | _ -> {store; head; epoch; count = 1; open_to = Addresses.singleton addr fresh}

let entry_read epoch = function
  | Ok current -> Some (current epoch)
  | Error "wallet entry already occupied" -> Some false
  | Error _ -> None

let entry_open ~pin store ~epoch addr =
  let module H = Octra_core.Head_manifest in
  let read () = Lwt.map (entry_read epoch) (pin store ~head:H.get_cached ~epoch addr) in
  let keep head found =
    let current = H.get_cached () = Some head in
    Option.iter (fun fresh -> if current then entry_memo := Some (remember !entry_memo store head epoch addr fresh)) found;
    Ok (Option.value found ~default:false) in
  match H.get_cached () with
  | None -> Lwt.return_ok false
  | Some head ->
    match recall !entry_memo store head epoch addr with
    | Some fresh -> Lwt.return_ok fresh
    | None ->
      Circle_view_capacity.with_slot entry_reads ~busy:(fun () -> Lwt.return_error status_busy)
        (fun () -> Lwt.map (keep head) (read ()))

let entry_offer ?(pin = Octra_core.Wallet_entry.pin) graph store ~epoch addr =
  let module C = Octra_core in
  let module G = C.Rule_graph in
  match graph with
  | Some rules when G.chain_id rules = "octra-mainnet" && G.wallet_entry rules ~epoch = Ok G.Active ->
    let chain_id = G.chain_id rules and height = Int64.of_int epoch in
    (match C.Reward_profile.active graph ~chain_id ~epoch, C.Tx_signature.assigned graph ~chain_id ~epoch:height with
    | Ok true, Ok signing ->
      let offer = (chain_id, snd (C.Tx_signature.report signing)) in
      Lwt_result.map (fun fresh -> if fresh then Some offer else None) (entry_open ~pin store ~epoch:height addr)
    | _ -> Lwt.return_ok None)
  | _ -> Lwt.return_ok None

let pvac_migration_status
    ~bft_rules
    ~registered
    ~keyed
    status_actor
    store
    checks
    ~epoch
    ~math
    ~owner_migration_mode
    ~cipher_mode
    ~proof_mode
    ~addr
    ~account =
  let open Lwt.Syntax in
  let cipher = account_cipher account in
  let* key_hash = Octra_core.Store_irmin.get_pvac_hash store addr in
  let* status =
    Pvac_status_actor.query
      status_actor
      ~registered
      ~addr
      ~key_hash
      ~cipher
  in
  match status with
  | Error Pvac_status_actor.Busy
  | Error Pvac_status_actor.Stopped ->
    Lwt.return_error status_busy
  | Error Pvac_status_actor.Read_failed ->
    Lwt.return_error
      (Rpc.err (-32005) "pvac migration status unavailable" None)
  | Ok status ->
    let+ entry = if keyed && math && key_hash = None && account.Ledger.encrypted_balance = None
      then entry_offer bft_rules store ~epoch addr else Lwt.return_ok None in
    Result.map (fun entry ->
      Rpc_view.pvac_migration_status ?entry ~bft_rules ~keyed ~addr ~cipher ~epoch ~math ~owner_migration_mode
        ~cipher_mode ~proof_mode status checks) entry

let encrypted_cipher ~addr ~account =
  Lwt.return (Result.map (fun cipher -> Rpc_view.encrypted_cipher ~addr ~cipher)
    (public_cipher (account_cipher account)))

let encrypted_balance ~registered store ledger ~params ~addr =
  match Tx_view.encrypted_balance_auth params ~addr with
  | Error (Tx_view.Rpc_malformed e) ->
    Lwt.return (Error (Rpc.malformed_tx e))
  | Error (Tx_view.Rpc_auth_error e) ->
    Lwt.return (Error (Rpc.err (-32000) e None))
  | Ok () ->
    let open Lwt.Syntax in
    let* pk_opt = Octra_core.Store_irmin.get_pvac_pubkey ~registered store addr in
    ok
      (Rpc_view.encrypted_balance
         ~addr
         ~cipher:(Rpc_view.account_encrypted_balance_or_zero (Ledger.find_opt ledger addr))
         ~has_pvac_pubkey:(pk_opt <> None))

let view_pubkey ledger ~addr =
  match Ledger.get_public_key ledger addr with
  | None ->
    ok
      (Rpc_view.account_view_pubkey
         ~addr
         ~view_pubkey:None
         ~reason:(Some "no public key registered"))
  | Some ed25519_pub_b64 ->
    match Octra_core.Crypto.StealthAddress.ed25519_pub_to_view_pubkey ed25519_pub_b64 with
    | None ->
      ok
        (Rpc_view.account_view_pubkey
           ~addr
           ~view_pubkey:None
           ~reason:(Some "conversion failed"))
    | Some view_pub_b64 ->
      ok
        (Rpc_view.account_view_pubkey
           ~addr
           ~view_pubkey:(Some view_pub_b64)
           ~reason:None)

let epoch_string raw =
  match int_of_string_opt raw with
  | Some epoch when epoch >= 0 ->
    let sign = if raw.[0] = '+' || raw.[0] = '-' then 1 else 0 in
    let exact =
      if String.length raw > sign + 2
         && raw.[sign] = '0'
         && (raw.[sign + 1] = 'u' || raw.[sign + 1] = 'U') then
        String.sub raw 0 sign
        ^ String.sub raw (sign + 2) (String.length raw - sign - 2)
      else raw in
    begin
      match Z.of_string exact with
      | value when Z.equal value (Z.of_int epoch) -> Some epoch
      | _ -> None
      | exception (Invalid_argument _ | Failure _) -> None
    end
  | _ -> None

let stealth_from_epoch params =
  let parsed = match params with
    | `List [] -> Some 0
    | `List (`Int epoch :: _) when epoch >= 0 -> Some epoch
    | `List (`String raw :: _) -> epoch_string raw
    | _ -> None in
  match parsed with
  | Some epoch -> Ok epoch
  | None -> Error "from_epoch must be a nonnegative integer"

let stealth_outputs store ~params =
  match stealth_from_epoch params with
  | Error reason -> Lwt.return (Error (Rpc.invalid_params reason))
  | Ok from_epoch ->
    let open Lwt.Syntax in
    let* page =
      Octra_core.Store_irmin.get_stealth_outputs_page
        store
        ~from_epoch
        ~before_id:None
        ~limit:256
    in
    let outputs = public_outputs page.outputs in
    ok
      (Rpc_view.stealth_outputs_page
         ~from_epoch
         ~before_id:None
         ~outputs
         ~next_before_id:page.next_before_id
         ~has_more:page.has_more
         ~scanned:page.scanned)

let int64_value = function
  | `Int value -> Some (Int64.of_int value)
  | `Intlit value | `String value ->
    begin
      try Some (Int64.of_string value) with _ -> None
    end
  | _ -> None

let stealth_page_params params =
  let from_epoch = stealth_from_epoch params in
  let before_id =
    match Rpc.param_json params 1 with
    | None | Some `Null -> Ok None
    | Some value ->
      begin
        match int64_value value with
        | Some id when Int64.compare id 0L >= 0 -> Ok (Some id)
        | _ -> Error "before_id must be a nonnegative integer or null"
      end
  in
  let limit =
    match Rpc.param_json params 2 with
    | None -> Ok 256
    | Some (`Int value) when value >= 1 && value <= 256 -> Ok value
    | _ -> Error "limit must be between 1 and 256"
  in
  match from_epoch, before_id, limit with
  | Ok from_epoch, Ok before_id, Ok limit -> Ok (from_epoch, before_id, limit)
  | Error reason, _, _ | _, Error reason, _ | _, _, Error reason -> Error reason

let stealth_outputs_page store ~params =
  match stealth_page_params params with
  | Error reason ->
    Lwt.return (Error (Rpc.invalid_params reason))
  | Ok (from_epoch, before_id, limit) ->
    let open Lwt.Syntax in
    let* page =
      Octra_core.Store_irmin.get_stealth_outputs_page
        store
        ~from_epoch
        ~before_id
        ~limit
    in
    let outputs = public_outputs page.outputs in
    ok
      (Rpc_view.stealth_outputs_page
         ~from_epoch
         ~before_id
         ~outputs
         ~next_before_id:page.next_before_id
         ~has_more:page.has_more
         ~scanned:page.scanned)

let stealth_ids params =
  let parse_id = function
    | `Int id when id >= 0 -> Some id
    | `Intlit value | `String value ->
      begin
        try
          let id = int_of_string value in
          if id >= 0 then Some id else None
        with _ ->
          None
      end
    | _ -> None
  in
  match Rpc.param_json params 0 with
  | Some (`List values) when values <> [] && List.length values <= 64 ->
    let ids = List.filter_map parse_id values in
    if List.length ids = List.length values then Ok ids
    else Error "ids must contain only nonnegative integers"
  | Some (`List []) -> Error "ids must not be empty"
  | Some (`List _) -> Error "ids exceeds limit 64"
  | _ -> Error "ids must be an array"

let stealth_outputs_by_id store ~params =
  match stealth_ids params with
  | Error reason ->
    Lwt.return (Error (Rpc.invalid_params reason))
  | Ok ids ->
    let open Lwt.Syntax in
    let* outputs = Octra_core.Store_irmin.get_stealth_outputs_by_ids store ids in
    let outputs = public_outputs outputs in
    ok
      (Rpc_view.stealth_outputs_by_id
         ~requested:(List.length ids)
         ~outputs)

let account chaindata ~params ~profile_enabled ~started_at ~addr ~account =
  let t0 = started_at in
  let t1 = Unix.gettimeofday () in
  let limit =
    match Rpc.param_int params 1 with
    | Some l -> max 0 (min l 50)
    | None -> 10
  in
  let open Lwt.Syntax in
  let* recent_status =
    Octra_core.Store_chaindata.public_addr_rows
         chaindata
         addr
         ~limit
         ~offset:0
  in
  let t2 = Unix.gettimeofday () in
  let recent_status, rejected_txs = match recent_status with
    | Error _ -> recent_status, []
    | Ok _ ->
      begin match Octra_core.Store_chaindata.get_rejected_txs_by_addr chaindata addr ~limit with
      | rows -> recent_status, rows
      | exception _ -> Error "address history unavailable", []
      end in
  let tx_count, recent_rows = match recent_status with
    | Ok status -> status.total, status.rows
    | Error _ -> 0, [] in
  let t3 = Unix.gettimeofday () in
  let account_view =
    History.account_view
      ~addr
      ~balance:account.Ledger.balance
      ~nonce:account.Ledger.nonce
      ~has_public_key:(Option.is_some account.Ledger.public_key)
      ~encrypted_balance:account.Ledger.encrypted_balance
      ~tx_count
      ~recent_rows
      ~rejected_txs
  in
  let t4 = Unix.gettimeofday () in
  begin
  if profile_enabled then
    let profile =
      History.account_profile_from_view
        ~tag:"octra_account"
        ~addr
        ~view:account_view
        ~t0
        ~t1
        ~t2
        ~t3
        ~t4
    in
    Log.info "rpc" "%s" (History.account_profile_log_message profile)
  end;
  let json = match recent_status, account_view.History.account_json with
    | Error reason, `Assoc fields ->
      `Assoc (("history_status", `String "unavailable")
        :: ("history_error", `String reason)
        :: List.map (function "tx_count", _ -> "tx_count", `Null | field -> field) fields)
    | _, json -> json in
  ok json

let public_dispatch adapters =
  [
    "octra_balance", adapters.ledger_params_read balance;
    "octra_account", adapters.account;
    "octra_nonce", adapters.ledger_params_read nonce;
    "octra_publicKey", adapters.ledger_params_read public_key;
    "octra_validateAddress", adapters.ledger_params_no_ctx_read validate_address;
    "octra_supply", adapters.supply;
    "octra_totalTransactions", adapters.total_transactions;
  ]

let pvac_dispatch adapters =
  [
    "octra_pvacPubkey", adapters.store_address_lwt_read pvac_pubkey;
    "octra_archivedPvacPubkey", adapters.archived_pvac_pubkey;
    "octra_pvacStatus", adapters.pvac_status;
    "octra_pvacMigrationStatus", adapters.pvac_migration_status;
    "octra_encryptedCipher", adapters.account_lwt_read encrypted_cipher;
    "octra_encryptedBalance", adapters.store_ledger_address_lwt_read encrypted_balance;
    "octra_viewPubkey", adapters.ledger_address_lwt_read view_pubkey;
    "octra_stealthOutputs", adapters.store_params_lwt_read stealth_outputs;
    "octra_stealthOutputsPage", adapters.store_params_lwt_read stealth_outputs_page;
    "octra_stealthOutputsById", adapters.store_params_lwt_read stealth_outputs_by_id;
  ]

let dispatch adapters =
  public_dispatch adapters @ pvac_dispatch adapters