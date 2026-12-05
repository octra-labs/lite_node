(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module S = Octra_core.Store_irmin
module Tx = Octra_core.Transaction
module H = Octra_core.Head_manifest
module Marker = Octra_core.Epoch_commit_marker
module W = Octra_core.Reward_ready
module T = Octra_core.Reward_time
module Close = Octra_core.Reward_close

let draft_with rules ~(pool : Reward_pool.t) ~committed ~confirmed ~closing ~address ~key ~at =
  let ( let* ) = Result.bind in
  let state = pool.time in
  let* votes = Close.load ?authority:pool.authority state closing in
  let* work = match T.current_window state ~now_ms:at with
    | None -> Ok None
    | Some window ->
      match pool.work window with
      | Ok validators when Octra_consensus.C_types.is_validator validators address ->
        W.prepare_with ~validators ~state ~key ~address ~now_ms:at
          ~head:{height = Int64.of_int committed.H.epoch_id;
            root = Octra_core.Epoch_exec.normalize_ready_state_root committed.state_root}
      | Ok _ | Error _ -> Ok None in
  let* message = match work with
    | Some _ -> Ok work
    | None when Octra_consensus.C_types.is_validator (T.clock_set state pool.authority) address ->
      Close.prepare_with pool.authority ~state ~votes ~key ~address ~now_ms:at
    | None -> Ok None in
  match message with
  | None -> Ok None
  | Some message ->
    match confirmed with
    | None -> Error "reward sender account is missing"
    | Some nonce when nonce = max_int -> Error "reward sender nonce exhausted"
    | Some nonce ->
      let* signing = Octra_core.Tx_signature.assigned rules
        ~chain_id:(T.chain_id pool.context.clock) ~epoch:pool.epoch in
      let tx = Tx.{from = address; to_ = address; amount = Z.zero; nonce = nonce + 1;
        ou = Z.zero; timestamp = Z.to_float at /. 1000.; signature = "";
        public_key = Some (Mirage_crypto_ec.Ed25519.pub_of_priv key
          |> Mirage_crypto_ec.Ed25519.pub_to_octets |> Base64.encode_exn);
        message = Some message; op_type = ValidatorReady; encrypted_data = None} in
      Set_delivery.sign ~timed:true ~at:(Option.map (fun graph -> graph, pool.epoch) rules) ~signing
        ~key:(Mirage_crypto_ec.Ed25519.priv_to_octets key |> Base64.encode_exn) tx
      |> Result.map Option.some

let draft = draft_with None

let with_wallet_view store manifest read =
  let open Lwt.Syntax in
  let* commit = S.Store.Head.find store.S.store in
  match commit with
  | None -> Lwt.return_error "preview_head_missing"
  | Some commit ->
    let hex = Irmin.Type.to_string S.Store.Hash.t in
    let hash = hex (S.Store.Commit.hash commit) in
    let root = hex (S.Store.Tree.hash (S.Store.Commit.tree commit)) in
    if root <> H.ledger_state_root manifest || Option.fold ~none:false ~some:((<>) hash) manifest.irmin_commit then
      Lwt.return_error "preview_state_changed"
    else
      let* detached = S.Store.of_commit commit in
      let* result = read (Octra_core.State_preview.view store detached) in
      let+ live = S.get_commit_hash store in
      if live = Some hash then result else Error "preview_state_changed"

let with_pool ?rules ?(parent = Reward_pool.missing_parent) ~profile ~store ~head ~address ~inactive f =
  let open Lwt.Syntax in
  match head () with
  | None -> Lwt.return_error "reward sender head is missing"
  | Some committed when committed.H.epoch_id < 0 || committed.epoch_id = max_int ->
    Lwt.return_error "reward sender epoch is invalid"
  | Some committed ->
    match profile ~epoch:(committed.epoch_id + 1) with
    | None -> Lwt.return_ok inactive
    | Some read ->
      let* result = with_wallet_view store committed (fun view ->
        let open Lwt_result.Syntax in
        let* context = read view in
        let* raw = Lwt_result.ok (S.get_meta view W.meta_key) in
        let* pool = Reward_pool.load_parent ?rules ~parent:(parent committed) ~read:(S.get_meta view)
          ~balance:(S.get_balance view)
          ~finalized:(Octra_core.Reward_assignment.finalized view)
          ~epoch:committed.epoch_id context raw in
        let* account = Lwt_result.ok (S.get_account view address) in
        match account with
        | Some row when not (Octra_core.Ledger.can_load_cipher row.encrypted_balance) ->
          Lwt.return_error "reward sender account format differs"
        | _ ->
          let confirmed = Option.map (fun (row : Octra_core.Ledger_types.account) -> row.nonce) account in
          f ~pool ~committed view ~confirmed) in
      if head () <> Some committed then Lwt.return_error "reward sender head changed"
      else Lwt.return result

let read_duty ?rules ?parent ?(waiting = fun _ _ _ _ -> Ok None) ~profile ~store ~head ~address ~now_ms run =
  let open Lwt.Syntax in
  let+ read = with_pool ?rules ?parent ~profile ~store ~head ~address ~inactive:None
    (fun ~pool ~committed view ~confirmed ->
      match pool with
      | Reward_pool.Unopened (context, epoch, bond) ->
        Lwt.return_ok (Some (fun () -> waiting context epoch bond confirmed))
      | Open pool ->
        let+ closing = S.get_meta view Close.meta_key in
        let at = now_ms () in
        Ok (Some (fun () -> run ~pool ~committed ~confirmed ~closing ~at))) in
  Result.bind read (function
    | None -> Ok None
    | Some checked -> checked ())

let prepare_using ~profile ~store ~head ~address ~key ~now_ms =
  read_duty ~profile ~store ~head ~address ~now_ms (draft ~address ~key)

let fixed context ~epoch:_ = Some (fun _ -> Lwt.return_ok context)

let prepare ~context = prepare_using ~profile:(fixed context)

type item = Reward of Tx.t | Enrollment of int64 * Tx.t

let journal_using rules ~directory ~chain_id ~address =
  let path = Filename.concat directory "reward_outbox.json" in
  let save tx =
    let body = match tx with
      | None -> `Null
      | Some (Reward tx) -> Tx.to_yojson tx
      | Some (Enrollment (bond, tx)) -> `List [`String (Int64.to_string bond); Tx.to_yojson tx] in
    let raw = Yojson.Safe.to_string (`List [`String chain_id; `String address; body]) in
    Marker.write_file directory path raw;
    Lwt.return_unit in
  let restore () =
    let result = try
      if not (Marker.file_exists path) then
        if (Unix.stat directory).st_kind = Unix.S_DIR then Ok None else Error "invalid reward outbox directory"
      else if (Unix.stat path).Unix.st_size > 65536 then Error "reward outbox exceeds limit" else
      match Yojson.Safe.from_file path with
      | `List [`String chain; `String owner; body] when chain = chain_id && owner = address ->
        begin match body with
        | `Null -> Ok None
        | body ->
          let ( let* ) = Result.bind in
          let* bond, body = match body with
            | `List [`String raw; body] ->
              begin match Int64.of_string_opt raw with
              | Some bond when bond >= 0L && Int64.to_string bond = raw -> Ok (Some bond, body)
              | _ -> Error "invalid enrollment outbox generation"
              end
            | body -> Ok (None, body) in
          Result.bind (Tx.of_yojson body) (fun tx ->
            let* () = if tx.from <> address || tx.to_ <> address || tx.op_type <> Tx.ValidatorReady
              || tx.nonce < 1 || not (Z.equal tx.amount Z.zero) || tx.encrypted_data <> None then
              Error "invalid reward outbox operation" else Ok () in
            let module Sig = Octra_core.Tx_signature in
            let* () = match Sig.check Historical tx, Option.bind rules Octra_core.Rule_graph.signing_plan with
              | Ok (), _ -> Ok ()
              | Error _, Some (_, domain) when Sig.check (Sig.for_domain ~chain_id ~domain) tx = Ok () -> Ok ()
              | Error _, _ -> Sig.check (Network chain_id) tx in
            match bond with
            | None -> Ok (Some (Reward tx))
            | Some bond ->
              let* ready = Octra_core.Validator_registry.ready_payload_of_message tx.message in
              let marks = Octra_core.Rule_graph.paid_marks (Option.map (fun graph -> graph, Int64.succ ready.head_epoch) rules) in
              let cfg = Octra_core.Set_terms.duty rules ~epoch:(Int64.to_int (Int64.succ ready.head_epoch)) in
              if Octra_core.Tx_payload.bonded_message ~chain_id ~cfg ~marks tx.message then Ok (Some (Enrollment (bond, tx)))
              else Error "invalid enrollment outbox message")
        end
      | _ -> Error "reward outbox identity differs"
    with Failure reason | Yojson.Json_error reason -> Error reason in
    Lwt.return result in
  save, restore

let journal = journal_using None

let outbox ~directory ~chain_id ~address =
  let save, restore = journal ~directory ~chain_id ~address in
  (fun tx -> save (Option.map (fun tx -> Reward tx) tx)),
  (fun () -> Lwt.map (function
    | Ok None -> Ok None | Ok (Some (Reward tx)) -> Ok (Some tx)
    | Ok (Some (Enrollment _)) -> Error "enrollment outbox requires wallet owner"
    | Error _ as error -> error) (restore ()))

type request = {height : int64; bond : int64; root : string; proposal : string option; message : string}
type inbox = {mutable open_ : bool; mutable next : request option}
type control = {
  rewards : bool;
  available : nonce:int -> hash:string option -> bool;
  sign : request -> nonce:int -> (Tx.t option, string) result;
  check : int64 -> Tx.t -> Set_post.eligibility;
  post : current:(unit -> bool) -> int64 -> Tx.t -> (unit, string) result Lwt.t;
}
type t = {actor : Ready_actor.t; owner : Octra_core.Store_lock.t; inbox : inbox; mutable stopping : unit Lwt.t option}

let select inbox control ~height ~nonce reward =
  if not inbox.open_ || not (control.available ~nonce ~hash:None) then Ok None else
  match inbox.next with
  | Some request when request.height > height -> Ok None
  | Some request when request.height = height ->
    inbox.next <- None;
    Result.bind (control.sign request ~nonce) (function
      | Some tx when tx.Tx.nonce <> nonce || tx.message <> Some request.message -> Error "signed enrollment differs"
      | None when inbox.open_ && inbox.next = None && not (control.available ~nonce ~hash:None) ->
        inbox.next <- Some request; Ok None
      | tx -> Ok (Option.map (fun tx -> Enrollment (request.bond, tx)) tx))
  | _ ->
    inbox.next <- None;
    if control.rewards then Result.map (Option.map (fun tx -> Reward tx)) (reward ()) else Ok None

let available control tx = control.available ~nonce:tx.Tx.nonce ~hash:(Some (Tx.hash tx))

let reward_scope (pool : Reward_pool.t) tx =
  let ( let* ) = Result.bind in
  let state = pool.time and size = T.windows pool.context.clock in
  let calendar period last check =
    let slot = Z.add (Z.mul (Z.of_int64 period) (Z.of_int size)) (Z.of_int last) in
    if period < T.period_id state || Z.lt slot (T.first_open state) then Ok Ready_actor.Expired
    else if period > T.period_id state then Ok Ready_actor.Occupied
    else check () in
  if Close.is_close tx.Tx.message then
    let* resume, vote, term = Close.scoped tx.message in
    if resume <> T.resumes state ~through:vote.through then
      Error "invalid saved reward close scope"
    else calendar vote.period (vote.through - 1) (fun () ->
      match term, pool.authority with
      | Some term, Some active when fst term < fst (T.closing_term active) ->
        let* pub = Option.to_result ~none:"saved closing key is missing" tx.public_key in
        let* pub = Base64.decode pub |> Result.map_error (fun _ -> "saved closing key differs") in
        let* () = T.retired_clock active state ~through:vote.through ~term ~pub ~signature:vote.signature in
        Ok Ready_actor.Expired
      | _ ->
        let* _ = Close.pending ?authority:pool.authority ~state ~votes:[] tx in
        Ok Ready_actor.Current)
  else
    let* mark = W.decode tx.message in
    if mark.window >= size || String.length mark.head.root <> 64
      || not (String.for_all (function '0' .. '9' | 'a' .. 'f' -> true | _ -> false) mark.head.root)
    then Error "invalid saved reward work scope"
    else calendar mark.period mark.window (fun () ->
      if mark.head.height >= pool.epoch then Ok Ready_actor.Occupied else
      match pool.work mark.window with
      | Error "reward opening is not sealed" -> Ok Ready_actor.Occupied
      | Error _ as error -> error
      | Ok validators ->
        match T.note ~validators state ~window:mark.window ~head:mark.head
          {signer = tx.from; bytes = mark.signature} with
        | Ok _ -> Ok Ready_actor.Current
        | Error "reward pending marks full" -> Ok Ready_actor.Occupied
        | Error _ as error -> error)

let classify ?rules ?signing control parent confirmed item =
  let ( let* ) = Result.bind in
  let tx = match item with Reward tx | Enrollment (_, tx) -> tx in
  let context, epoch = match parent with Reward_pool.Open pool -> pool.context, pool.epoch
    | Unopened (context, epoch, _) -> context, epoch in
  let chain_id = T.chain_id context.clock in
  let* active = match signing with
    | Some select -> Ok (select ~chain_id ~epoch)
    | None -> Octra_core.Tx_signature.assigned rules ~chain_id ~epoch in
  let* least = Octra_core.Fee_opening.least_at (Option.map (fun graph -> graph, epoch) rules) tx in
  let* full = Option.fold ~none:(Ok false) ~some:(fun graph -> Octra_core.Fee_opening.full_at graph (Some (Int64.to_int epoch))) rules in
  let short = full && Z.lt tx.ou least in
  let check signing = W.check_envelope ~context ~chain_id ~signing ~least:(if short then tx.ou else least) tx in
  let* signed = match check active with
    | Ok () -> Ok active
    | Error reason ->
      let other = match active with Historical -> Octra_core.Tx_signature.Network chain_id | Network _ | Scoped _ -> Historical in
      match check other with Ok () -> Ok other | Error _ -> Error reason in
  if tx.nonce <= 0 then Error "invalid saved duty nonce" else
  let scope () = match item with
    | Reward tx -> (match parent with Open pool -> reward_scope pool tx
      | Unopened _ when Octra_core.Tx_payload.timed_message tx -> Ok Ready_actor.Occupied
      | Unopened _ -> Error "invalid saved reward work scope")
    | Enrollment (bond, tx) ->
      let marks = Octra_core.Rule_graph.paid_marks (Option.map (fun graph -> graph, epoch) rules) in
      let cfg = Octra_core.Set_terms.duty rules ~epoch:(Int64.to_int epoch) in
      let* claim = Option.to_result ~none:"invalid saved enrollment"
        (Octra_core.Tx_payload.bonded_fields ~cfg ~marks ~chain_id tx.message) in
      let* ready = Octra_core.Validator_registry.ready_payload_of_message tx.message in
      let head = Int64.pred epoch in
      if bond < 0L || bond > ready.head_epoch || Some ready.consensus_pubkey_b64 <> tx.public_key then
        Error "invalid saved enrollment identity"
      else if ready.head_epoch > head then Ok Ready_actor.Occupied
      else if Octra_core.Validator_ready_policy.expired ~head ~reference:ready.head_epoch then Ok Ready_actor.Expired
      else (match parent with Open _ -> Ok Ready_actor.Current
        | Unopened (_, _, lookup) ->
          let* actual = lookup ~automatic:(not claim) ~address:tx.from ~pubkey:ready.consensus_pubkey_b64 in
          Ok (if actual = Some bond then Ready_actor.Current else Ready_actor.Occupied)) in
  match confirmed with
  | Some n when n >= tx.nonce -> Ok Ready_actor.Consumed
  | _ when short -> Ok Ready_actor.Expired
  | _ when signed <> active ->
    Ok (match active with Historical -> Ready_actor.Occupied | Network _ | Scoped _ -> Expired)
  | Some n when n = tx.nonce - 1 ->
    let* scope = scope () in
    if scope <> Ready_actor.Current then Ok scope else
    let delivery = match item with
      | Reward _ -> if control.rewards then Set_post.Eligible else Set_post.Paused
      | Enrollment (bond, tx) -> control.check bond tx in
    Ok (match delivery with
      | Replaced -> Ready_actor.Expired
      | Eligible when available control tx -> Ready_actor.Current
      | Eligible | Expired | Paused -> Ready_actor.Occupied)
  | _ -> Ok Ready_actor.Occupied

let deliver ~signing inbox control send item =
  let tx = match item with Reward tx | Enrollment (_, tx) -> tx in
  let current () = inbox.open_ && available control tx in
  if not (current ()) then Lwt.return_ok () else match signing () with
  | None -> Lwt.return_ok ()
  | Some mode ->
    match Octra_core.Tx_signature.check mode tx with
    | Error reason -> Lwt.return_error reason
    | Ok () ->
      match item with
      | Reward tx -> if control.rewards then send tx else Lwt.return_ok ()
      | Enrollment (bond, tx) -> control.post ~current bond tx

let status_item ?rules ?parent ~profile ~store ~head control item =
  let tx = match item with Reward tx | Enrollment (_, tx) -> tx in
  let open Lwt.Syntax in
  let* result = with_pool ?rules ?parent ~profile ~store ~head ~address:tx.Tx.from ~inactive:None
    (fun ~pool ~committed:_ _ ~confirmed -> Lwt.return_ok (Some (pool, confirmed))) in
  match result with
  | Ok None | Error ("reward sender head is missing" | "reward sender head changed"
      | "preview_head_missing" | "preview_state_changed") ->
    Lwt.return Ready_actor.Occupied
  | Error reason -> Lwt.fail_with reason
  | Ok (Some (pool, confirmed)) ->
    match classify ?rules control pool confirmed item with Ok status -> Lwt.return status | Error reason -> Lwt.fail_with reason

let reward_only = {rewards = true; available = (fun ~nonce:_ ~hash:_ -> true);
  sign = (fun _ ~nonce:_ -> Error "reward sender cannot sign enrollment");
  check = (fun _ _ -> Set_post.Paused);
  post = (fun ~current:_ _ _ -> Lwt.return_error "reward sender cannot post enrollment")}

let status_using ~profile ~store ~head tx = status_item ~profile ~store ~head reward_only (Reward tx)
let status ~context = status_using ~profile:(fixed context)

let launch_with ?rules ?(wait = Lwt_unix.sleep) parent ~control ~profile ~chain_id ~store ~head ~address ~key ~now_ms ~directory ~send ~warn =
  let directory = Filename.concat directory "reward_sender" in
  (try Unix.mkdir directory 0o700 with Unix.Unix_error (Unix.EEXIST, _, _) -> ());
  let info = Unix.lstat directory in
  if info.Unix.st_kind <> Unix.S_DIR || info.st_perm land 0o022 <> 0 then
    invalid_arg "reward sender directory is not private";
  let owner = Octra_core.Store_lock.acquire directory in
  try
  let save, restore = journal_using rules ~directory ~chain_id ~address in
  let inbox = {open_ = true; next = None} in
  let signing () = match head () with
    | Some h when h.H.epoch_id >= 0 && h.epoch_id < max_int ->
      Octra_core.Tx_signature.assigned rules ~chain_id ~epoch:(Int64.succ (Int64.of_int h.epoch_id)) |> Result.to_option
    | _ -> None in
  let waiting context height bond confirmed =
    let marks = Octra_core.Rule_graph.paid_marks (Option.map (fun graph -> graph, height) rules) in
    match inbox.next, confirmed with
    | Some request, Some nonce when nonce < max_int && request.height = height ->
      let cfg = Octra_core.Set_terms.duty rules ~epoch:(Int64.to_int height) in
      begin match Octra_core.Tx_payload.bonded_fields ~cfg ~marks ~chain_id:(T.chain_id context.W.clock) (Some request.message) with
      | None -> Ok None
      | Some claim ->
        let pubkey = Mirage_crypto_ec.Ed25519.pub_of_priv key |> Mirage_crypto_ec.Ed25519.pub_to_octets |> Base64.encode_exn in
        let ( let* ) = Result.bind in
        let* ready = Octra_core.Validator_registry.ready_payload_of_message (Some request.message) in
        if ready.consensus_pubkey_b64 <> pubkey || ready.head_epoch <> Int64.pred height
          || ready.state_root <> request.root || ready.head_proposal_id <> request.proposal then Error "enrollment request differs" else
        let* generation = bond ~automatic:(not claim) ~address ~pubkey in
        if generation = Some request.bond then select inbox control ~height ~nonce:(nonce + 1) (fun () -> Ok None)
        else Ok None
      end
    | _ -> Ok None in
  let actor = Ready_actor.create {
    load = (fun () -> if not control.rewards && inbox.next = None then Lwt.return_ok None else match head () with
      | None -> Lwt.return_ok None
      | Some _ -> read_duty ?rules ~parent ~waiting ~profile ~store ~head ~address ~now_ms
        (fun ~pool ~committed ~confirmed ~closing ~at ->
          match confirmed with
          | Some nonce when nonce < max_int ->
            select inbox control ~height:pool.epoch ~nonce:(nonce + 1)
              (fun () -> draft_with rules ~pool ~committed ~confirmed ~closing ~address ~key ~at)
          | _ -> Ok None));
    save; restore;
    status = status_item ?rules ~parent ~profile ~store ~head control;
    send = deliver ~signing inbox control send; wait; warn;
  } in
  {actor; owner; inbox; stopping = None}
  with error -> Octra_core.Store_lock.release owner; raise error

let launch = launch_with Reward_pool.missing_parent

let start_wallet_with ?rules parent ~control ~chain_id =
  let profile ~epoch =
    match Octra_core.Reward_profile.active rules ~chain_id ~epoch with
    | Ok false -> None
    | Ok true -> Some (Reward_pool.view_profile ?rules ~chain_id ~epoch:(epoch - 1))
    | Error reason -> Some (fun _ -> Lwt.return_error reason) in
  launch_with ?rules parent ~control ~profile ~chain_id

let start_wallet = start_wallet_with Reward_pool.missing_parent
let start ~chain_id = start_wallet ~control:reward_only ~chain_id
let create ~context = launch ~control:reward_only ~profile:(fixed context) ~chain_id:(T.chain_id context.W.clock)

let activity sender () = Option.map (fun owner -> Ready_actor.activity owner.actor) sender
let wake sender = sender.inbox.open_ && Ready_actor.wake sender.actor

let offer sender request =
  if not sender.inbox.open_ || not (Ready_actor.running sender.actor) then false else begin
    begin match sender.inbox.next with
    | Some prior when prior.height > request.height -> ()
    | _ -> sender.inbox.next <- Some request
    end;
    ignore (wake sender);
    true
  end

let shutdown sender =
  match sender.stopping with Some done_ -> Lwt.protected done_ | None ->
  sender.inbox.open_ <- false;
  sender.inbox.next <- None;
  let done_ = Lwt.finalize (fun () -> Ready_actor.shutdown sender.actor)
    (fun () -> Octra_core.Store_lock.release sender.owner; Lwt.return_unit) in
  sender.stopping <- Some done_; Lwt.protected done_