(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Lwt.Syntax

module Conf = struct
  let entries = 32
  let stable_hash = 256
  let contents_length_header = Some `Varint
  let inode_child_order = `Hash_bits
  let forbid_empty_dir_persistence = false
end

module KV = Irmin_pack_unix.KV(Conf)
module Store = KV.Make(Irmin.Contents.String)
module Int_set = Set.Make(Int)
module Files = Map.Make(String)

type tag_index = {
  ids : Int_set.t;
  count : int;
  min_epoch : int;
  max_epoch : int;
}

let empty_tags = {
  ids = Int_set.empty;
  count = 0;
  min_epoch = 0;
  max_epoch = 0;
}

let tag_id branch =
  if String.length branch > 6 && String.sub branch 0 6 = "epoch_" then
    try Some (int_of_string (String.sub branch 6 (String.length branch - 6)))
    with _ -> None
  else None

let split_id branch =
  if String.length branch > 11 && String.sub branch 0 11 = "pack_split_" then
    try Some (int_of_string (String.sub branch 11 (String.length branch - 11)))
    with _ -> None
  else None

let add_tag epoch tags =
  if Int_set.mem epoch tags.ids then tags
  else {
    ids = Int_set.add epoch tags.ids;
    count = tags.count + 1;
    min_epoch = if tags.count = 0 then epoch else min epoch tags.min_epoch;
    max_epoch = if tags.count = 0 then epoch else max epoch tags.max_epoch;
  }

let drop_tag epoch tags =
  if not (Int_set.mem epoch tags.ids) then tags
  else
    let ids = Int_set.remove epoch tags.ids in
    let count = tags.count - 1 in
    if count = 0 then empty_tags
    else {
      ids;
      count;
      min_epoch = Int_set.min_elt ids;
      max_epoch = Int_set.max_elt ids;
    }

let load_tags repo =
  let* branches = Store.Branch.list repo in
  let rec loop scanned tags split = function
    | [] -> Lwt.return (tags, split)
    | branch :: rest ->
      let tags =
        match tag_id branch with
        | Some epoch -> add_tag epoch tags
        | None -> tags
      in
      let split =
        match split_id branch, split with
        | Some epoch, Some prior -> Some (max epoch prior)
        | Some epoch, None -> Some epoch
        | None, prior -> prior
      in
      let scanned = scanned + 1 in
      let* () =
        if scanned mod 256 = 0 then Lwt.pause () else Lwt.return_unit
      in
      loop scanned tags split rest
  in
  loop 0 empty_tags None branches

type gc_size = {
  floor : int;
  hash : string;
  generation : int;
  need : int64;
  walked : bool;
}

type gc_job = {
  task : unit Lwt.t;
  finished : unit Lwt.t;
  stop : unit -> unit;
}

type t = {
  repo : Store.repo;
  mutable store : Store.t;
  mutable batch_tree : Store.tree option;
  mutable account_mode : Rule_graph.mode;
  stealth_counter : int64 ref;
  mutable tags : tag_index;
  mutable split_epoch : int option;
  mutable gc_planning : bool;
  mutable gc_need : gc_size option;
  mutable gc_job : gc_job option;
  mutable gc_closed : bool;
  tag_lock : Lwt_mutex.t;
  store_path : string;
  pvac_dir : string;
  view_files : string option Files.t ref option;
  state_root_file : string;
}

type batch_savepoint = {
  tree : Store.tree;
  stealth_counter : int64;
}

type read_snapshot = {
  read_repo : Store.repo;
  tree : Store.tree;
  state_root : string;
  commit_hash : string;
  epoch_id : int64;
}

type circle_public_asset = {
  asset_path : string;
  path_key : string;
  browser_mode : string;
  resource_mode : string;
  meta : Circles.asset_meta;
  body_b64 : string;
}

let rec strip_trailing_slash path =
  let n = String.length path in
  if n > 1 && path.[n - 1] = Filename.dir_sep.[0] then
    strip_trailing_slash (String.sub path 0 (n - 1))
  else
    path

let absolute_path path =
  if Filename.is_relative path then Filename.concat (Sys.getcwd ()) path
  else path

let pvac_dir_of_store_path path =
  let path = strip_trailing_slash path in
  if String.equal (Filename.basename path) "irmin_store" then
    Filename.concat (Filename.dirname path) "pvac"
  else
    path ^ "_pvac"

let state_root_file_of_store_path path =
  path
  |> strip_trailing_slash
  |> Filename.dirname
  |> fun base -> Filename.concat base "state_root"

let make_info msg =
  let date = Int64.of_float (Unix.gettimeofday ()) in
  fun () -> Store.Info.v ~author:"octra" ~message:msg date

let sync_branches path =
  List.iter (fun file ->
    let fd = Unix.openfile file [Unix.O_RDONLY] 0 in
    Fun.protect ~finally:(fun () -> Unix.close fd)
      (fun () -> Unix.fsync fd)
  ) [Filename.concat path "store.branches"; path]

let clear_splits repo path =
  let* branches = Store.Branch.list repo in
  let* () = Lwt_list.iter_s (fun branch ->
    match split_id branch with
    | Some _ -> Store.Branch.remove repo branch
    | None -> Lwt.return_unit
  ) branches in
  sync_branches path;
  Lwt.return_unit

let check_split repo store split =
  match split with
  | None -> Lwt.return_none
  | Some epoch ->
    let* commit = Store.Branch.find repo (Printf.sprintf "pack_split_%d" epoch) in
    match commit with
    | None -> Lwt.return_none
    | Some commit ->
      Lwt.catch
        (fun () ->
          let* roots = Store.lcas_with_commit store ~max_depth:65_536 ~n:1 commit in
          match roots with
          | Ok [root] when Store.Commit.hash root = Store.Commit.hash commit ->
            Lwt.return_some epoch
          | Ok _ | Error _ -> Lwt.return_none)
        (function
          | Lwt.Canceled as error -> Lwt.fail error
          | error ->
            Octra_log.warn "gc" "event = split_check error = %s"
              (Printexc.to_string error);
            Lwt.return_none)

let log_gc_debt phase repo =
  let debt = Store.Gc.cleanup_debt repo in
  if debt <> [] then
    Octra_log.warn "gc" "event = cleanup_debt phase = %s entries = %d action = inspect"
      phase (List.length debt)

let open_store ?(fresh = false) ?(readonly = false) ?(sync = true) ?(gc_wait_seconds = 5.) path =
  if not (Float.is_finite gc_wait_seconds) || gc_wait_seconds < 0. then
    invalid_arg "GC lease wait is invalid";
  let path = absolute_path path in
  let config = Irmin_pack.Conf.init
    ~fresh
    ~readonly
    ~lru_max_memory:(Some 67_108_864)
    ~index_log_size:2_500_000
    ~indexing_strategy:Irmin_pack.Indexing_strategy.minimal
    ~use_fsync:sync
    path
  in
  let clock = Mtime_clock.counter () in
  let rec open_repo waiting =
    Lwt.catch (fun () -> Store.Repo.v config)
      (function
        | Unix.Unix_error ((Unix.EAGAIN | Unix.EWOULDBLOCK), "flock GC", _) as error
          when not readonly ->
          let left = gc_wait_seconds -. Mtime.Span.to_float_ns (Mtime_clock.count clock) /. 1e9 in
          if not waiting || left <= 0. then
            Octra_log.warn "gc" "event = gc_lease status = held path = %s wait_seconds = %.3f"
              path (max 0. left);
          if left <= 0. then Lwt.fail error
          else let* () = Lwt_unix.sleep (min 0.1 left) in open_repo true
        | error -> Lwt.fail error) in
  let* repo = open_repo false in
  Lwt.catch (fun () ->
  log_gc_debt "open" repo;
  let* store = Store.main repo in
  let* tags, split_epoch = load_tags repo in
  let* checked_split = check_split repo store split_epoch in
  if checked_split <> split_epoch then
    Octra_log.warn "gc" "event = split_unverified action = retained";
  let counter = ref 0L in
  let* v = Store.find store ["index"; "stealth_counter"] in
  (match v with
   | Some s ->
     (try counter := Int64.of_string s
      with e ->

        let msg = Printf.sprintf "stealth_counter corrupt value = %S: %s"
          s (Printexc.to_string e) in
        Octra_log.fatal "irmin"
          "event = stealth_counter_corrupt value = %S error = %s"
          s (Printexc.to_string e);
        failwith msg)
   | None -> ());
  Lwt.return {
    repo;
    store;
    batch_tree = None;
    account_mode = Rule_graph.Prior;
    stealth_counter = counter;
    tags;
    split_epoch = checked_split;
    gc_planning = false;
    gc_need = None;
    gc_job = None;
    gc_closed = false;
    tag_lock = Lwt_mutex.create ();
    store_path = path;
    pvac_dir = pvac_dir_of_store_path path;
    view_files = None;
    state_root_file = state_root_file_of_store_path path;
  }) (fun error ->
    let* () = Store.Repo.close repo in
    Lwt.fail error)

let close t =
  t.gc_closed <- true;
  Lwt.no_cancel (
    let* () = match t.gc_job with
      | None -> Lwt.return_unit
      | Some job -> Lwt.cancel job.task; job.finished in
    Lwt_mutex.with_lock t.tag_lock (fun () ->
      t.gc_planning <- false;
      Store.Repo.close t.repo))

let stop_for_exit t =
  let module Owner = Irmin_pack_unix.Async.Unix in
  Owner.mask_for_exit ();
  t.gc_closed <- true;
  let actions = [
    (fun () -> Option.iter (fun job -> job.stop ()) t.gc_job);
    Owner.stop_for_exit;
  ] in
  let error = List.fold_left (fun first action ->
    let next = try action (); None with error -> Some error in
    match first with None -> next | Some _ -> first) None actions in
  match error with None -> Ok () | Some error -> Error error

external retain_for_exit : unit -> 'a = "irmin_exit_retain"

exception Irmin_write_failed of string

let write t path value =
  match t.batch_tree with
  | Some tree ->
    let* tree' = Store.Tree.add tree path value in
    t.batch_tree <- Some tree';
    Lwt.return_unit
  | None ->
    let info = make_info "w" in
    let* result = Store.set t.store ~info path value in
    (match result with
     | Ok () -> Lwt.return_unit
     | Error e ->
       let msg = Printf.sprintf "Irmin write failed path = %s: %s"
         (String.concat "/" path)
         (Fmt.to_to_string (Irmin.Type.pp_json Store.write_error_t) e) in
       Octra_log.fatal "irmin" "event = write_failed path = %s error = %s"
         (String.concat "/" path)
         (Fmt.to_to_string (Irmin.Type.pp_json Store.write_error_t) e);
       Lwt.fail (Irmin_write_failed msg))

let read_value tree path =
  let* leaf = Store.Tree.find_tree tree path in
  match leaf with
  | None -> Lwt.return_none
  | Some leaf ->
    match Store.Tree.destruct leaf with
    | `Node _ -> Lwt.return_none
    | `Contents (contents, _) ->
      let* value = Store.Tree.find leaf [] in
      Store.Tree.Contents.clear contents;
      Lwt.return value

let read ?snapshot t path =
  match snapshot with
  | Some (snapshot : read_snapshot) -> read_value snapshot.tree path
  | None ->
    match t.batch_tree with
    | Some tree -> read_value tree path
    | None ->
      let* tree = Store.tree t.store in
      read_value tree path

let read_tree ?snapshot t path =
  match snapshot with
  | Some (snapshot : read_snapshot) -> Store.Tree.find_tree snapshot.tree path
  | None ->
    match t.batch_tree with
    | Some tree -> Store.Tree.find_tree tree path
    | None -> Store.find_tree t.store path

exception Irmin_remove_failed of string

let remove_path t path =
  match t.batch_tree with
  | Some tree ->
    let* tree' = Store.Tree.remove tree path in
    t.batch_tree <- Some tree';
    Lwt.return_unit
  | None ->
    let info = make_info "rm" in
    let* result = Store.remove t.store ~info path in
    (match result with
     | Ok () -> Lwt.return_unit
     | Error e ->
       let errmsg = Printf.sprintf "Irmin remove failed path = %s: %s"
         (String.concat "/" path)
         (Fmt.to_to_string (Irmin.Type.pp_json Store.write_error_t) e) in
       Octra_log.fatal "irmin" "event = remove_failed path = %s error = %s"
         (String.concat "/" path)
         (Fmt.to_to_string (Irmin.Type.pp_json Store.write_error_t) e);
       Lwt.fail (Irmin_remove_failed errmsg))

let begin_epoch_batch ?(mode=Rule_graph.Prior) t =
  match t.batch_tree with
  | Some _ -> Lwt.fail_with "store epoch batch is already active"
  | None ->
    let* tree = Store.get_tree t.store [] in
    t.batch_tree <- Some tree;
    t.account_mode <- mode;
    Lwt.return_unit

let commit_epoch_batch t msg =
  match t.batch_tree with
  | None -> Lwt.return_unit
  | Some tree ->
    let info = make_info msg in
    let* result = Store.set_tree t.store ~info [] tree in
    (match result with
     | Ok () ->
       t.batch_tree <- None;
       t.account_mode <- Rule_graph.Prior;
       Lwt.return_unit
     | Error e ->
       let errmsg = Printf.sprintf "Irmin commit_epoch_batch failed msg = %s: %s" msg
         (Fmt.to_to_string (Irmin.Type.pp_json Store.write_error_t) e) in
       Octra_log.fatal "irmin"
         "event = epoch_commit_failed message = %s error = %s"
         msg
         (Fmt.to_to_string (Irmin.Type.pp_json Store.write_error_t) e);

       Lwt.fail (Irmin_write_failed errmsg))

let abort_epoch_batch t =
  t.batch_tree <- None;
  t.account_mode <- Rule_graph.Prior

let batch_open t =
  Option.is_some t.batch_tree

let save_batch t =
  match t.batch_tree with
  | Some tree ->
    Ok {
      tree;
      stealth_counter = !(t.stealth_counter);
    }
  | None -> Error "store batch is not active"

let restore_batch t (savepoint : batch_savepoint) =
  match t.batch_tree with
  | Some _ ->
    t.batch_tree <- Some savepoint.tree;
    t.stealth_counter := savepoint.stealth_counter;
    Ok ()
  | None -> Error "store batch is not active"

let json_of_account (a : Ledger_types.account) =
  Yojson.Safe.to_string (Ledger_types.account_to_yojson a)

let account_data_path addr =
  ["accounts"; addr; "data"]

let account_cipher_path addr =
  ["accounts"; addr; "cipher"]

let account_meta_path addr =
  ["accounts"; addr; "cipher"; "meta"]

let account_part_path addr id =
  ["accounts"; addr; "cipher"; "parts"; id]

let account_from find find_tree addr data =
  let open Lwt.Syntax in
  match data with
  | Account_pack.Old account -> Lwt.return_ok account
  | Account_pack.Parts _ ->
    let* cipher_tree = find_tree (account_cipher_path addr) in
    let* meta = find (account_meta_path addr) in
    let ids =
      match cipher_tree, meta with
      | None, _ -> Error "account cipher storage is missing"
      | Some _, None -> Error "account cipher metadata is missing"
      | Some _, Some raw ->
        Result.map Account_pack.ids (Account_pack.meta raw)
    in
    begin
      match ids with
      | Error _ as error -> Lwt.return error
      | Ok ids ->
        let rec load acc = function
          | [] -> Lwt.return_ok (List.rev acc)
          | id :: rest ->
            let* raw = find (account_part_path addr id) in
            begin
              match raw with
              | None -> Lwt.return_error "account cipher part is missing"
              | Some raw -> load ((id, raw) :: acc) rest
            end
        in
        let* parts = load [] ids in
        begin
          match parts with
          | Error _ as error -> Lwt.return error
          | Ok parts ->
            Lwt.return
              (Account_pack.read
                 data
                 ~meta
                 ~get:(fun id -> List.assoc_opt id parts))
        end
    end

let balance_from find addr =
  let* raw = find (account_data_path addr) in
  match raw with
  | None -> Lwt.return Z.zero
  | Some raw ->
    match Account_pack.balance raw with
    | Ok balance -> Lwt.return balance
    | Error _ -> Lwt.fail (Exec_resource.Unavailable Host)

let get_balance ?snapshot t addr = balance_from (read ?snapshot t) addr

let get_account t addr =
  let* v = read t (account_data_path addr) in
  match v with
  | Some raw ->
    begin
      match Account_pack.data raw with
      | Error error ->
        Lwt.fail_with ("account data rejected: " ^ error)
      | Ok (Account_pack.Old account) -> Lwt.return_some account
      | Ok data ->
        let* account = account_from (read t) (read_tree t) addr data in
        begin
          match account with
          | Ok account -> Lwt.return_some account
          | Error error ->
            Lwt.fail_with ("account storage rejected: " ^ error)
        end
    end
  | None -> Lwt.return_none

type merkle_proof = {
  ledger_state_root : string;
  proof : string;
  value : string option;
}

type account_merkle_proof = {
  ledger_state_root : string;
  proof : string;
  value : string option;
  proof_kind : string;
  path : string list;
}

let proof_path addr =
  account_data_path addr

let proof_bin proof =
  let enc = Irmin.Type.unstage (Irmin.Type.to_bin_string Store.Tree.Proof.t) in
  enc proof

let proof_of_bin raw =
  let dec = Irmin.Type.unstage (Irmin.Type.of_bin_string Store.Tree.Proof.t) in
  dec raw

let proof_root = function
  | `Node h -> Some (Irmin.Type.to_string Store.Hash.t h)
  | `Contents _ -> None

let tree_key t tree =
  match Store.Tree.key tree with
  | Some key -> Lwt.return_some key
  | None -> Store.Tree.find_key t.repo tree

let head_tree_key t =
  let* head = Store.Head.find t.store in
  match head with
  | None -> Lwt.return_none
  | Some commit ->
    let tree = Store.Commit.tree commit in
    let* key = tree_key t tree in
    Lwt.return (Option.map (fun key -> tree, key) key)

let capture_read_snapshot t =
  let* head = Store.Head.find t.store in
  match head with
  | None -> Lwt.return (Error "store head missing")
  | Some commit ->
    let tree = Store.Commit.tree commit in
    let* epoch_raw = Store.Tree.find tree ["meta"; "last_epoch"] in
    begin
      match Option.bind epoch_raw Int64.of_string_opt with
      | Some epoch_id when epoch_id >= 0L ->
        Lwt.return
          (Ok {
             read_repo = t.repo;
             tree;
             state_root =
               Irmin.Type.to_string Store.Hash.t (Store.Tree.hash tree);
             commit_hash =
               Irmin.Type.to_string Store.Hash.t (Store.Commit.hash commit);
             epoch_id;
           })
      | _ -> Lwt.return (Error "store epoch missing")
    end

let snapshot_matches ?index_root ~state_root actual_root =
  match index_root with
  | None ->
    if actual_root = state_root then Ok ()
    else Error "store snapshot root differs"
  | Some index_root ->
    let is_hash value =
      String.length value = 64 && String.for_all (function
        | '0' .. '9' | 'a' .. 'f' | 'A' .. 'F' -> true
        | _ -> false) value in
    if not (is_hash index_root && is_hash state_root) then
      Error "store snapshot commitment refused"
    else
      let root = Epoch_index_commitment.folded_state_root
        ~ledger_state_root:actual_root ~epoch_index_root:index_root in
      if root = String.lowercase_ascii state_root then Ok ()
      else Error "store snapshot root differs"

let capture_read_snapshot_at ?index_root ?unbranched_commit t ~epoch_id ~state_root =
  if epoch_id < 0L || epoch_id > Int64.of_int max_int then
    Lwt.return (Error "store snapshot epoch refused")
  else
    let branch = Printf.sprintf "epoch_%Ld" epoch_id in
    let* commit_opt = Store.Branch.find t.repo branch in
    let* commit_opt = match commit_opt, unbranched_commit with
      | None, Some expected ->
        let+ current = Store.Head.find t.store in
        (match current with
         | Some commit when Irmin.Type.to_string Store.Hash.t (Store.Commit.hash commit) = expected -> current
         | _ -> None)
      | _ -> Lwt.return commit_opt in
    match commit_opt with
    | None -> Lwt.return (Error "store snapshot branch missing")
    | Some commit ->
      let tree = Store.Commit.tree commit in
      let actual_root =
        Irmin.Type.to_string Store.Hash.t (Store.Tree.hash tree) in
      let* stored_epoch = Store.Tree.find tree ["meta"; "last_epoch"] in
      if stored_epoch <> Some (Int64.to_string epoch_id) then
        Lwt.return (Error "store snapshot epoch differs")
      else
        match snapshot_matches ?index_root ~state_root actual_root with
        | Error _ as error -> Lwt.return error
        | Ok () ->
          Lwt.return
            (Ok {
               read_repo = t.repo;
               tree;
               state_root = actual_root;
               commit_hash =
                 Irmin.Type.to_string Store.Hash.t (Store.Commit.hash commit);
               epoch_id;
             })

let capture_read_snapshot_epoch t ~epoch_id =
  if epoch_id < 0L || epoch_id > Int64.of_int max_int then
    Lwt.return (Error "store snapshot epoch refused")
  else
    let branch = Printf.sprintf "epoch_%Ld" epoch_id in
    let* commit_opt = Store.Branch.find t.repo branch in
    match commit_opt with
    | None -> Lwt.return (Error "store snapshot branch missing")
    | Some commit ->
      let tree = Store.Commit.tree commit in
      let* stored_epoch = Store.Tree.find tree ["meta"; "last_epoch"] in
      if stored_epoch <> Some (Int64.to_string epoch_id) then
        Lwt.return (Error "store snapshot epoch differs")
      else
        Lwt.return
          (Ok {
             read_repo = t.repo;
             tree;
             state_root =
               Irmin.Type.to_string Store.Hash.t (Store.Tree.hash tree);
             commit_hash =
               Irmin.Type.to_string Store.Hash.t (Store.Commit.hash commit);
             epoch_id;
           })

let read_snapshot (snapshot : read_snapshot) path =
  read_value snapshot.tree path

let prove_tree t tree path =
  let* key = tree_key t tree in
  match key with
  | None -> Lwt.return_error "missing store tree key"
  | Some key ->
    let ledger_state_root =
      Irmin.Type.to_string Store.Hash.t (Store.Tree.hash tree)
    in
    let* proof, value =
      Store.Tree.produce_proof t.repo key (fun view ->
        let* value = Store.Tree.find view path in
        Lwt.return (view, value))
    in
    Lwt.return_ok {
      ledger_state_root;
      proof = Base64.encode_exn (proof_bin proof);
      value;
    }

let merkle_proof t path =
  let* key = head_tree_key t in
  match key with
  | None -> Lwt.return_error "missing store head"
  | Some (tree, _) -> prove_tree t tree path

let merkle_proof_at_epoch t epoch_id path =
  let branch = Printf.sprintf "epoch_%d" epoch_id in
  let* commit = Store.Branch.find t.repo branch in
  match commit with
  | None -> Lwt.return_error "epoch tag is missing"
  | Some commit -> prove_tree t (Store.Commit.tree commit) path

let account_value find find_tree addr =
  let* raw = find (account_data_path addr) in
  match raw with
  | None -> Lwt.return_ok None
  | Some raw ->
    begin
      match Account_pack.data raw with
      | Error error -> Lwt.return_error error
      | Ok data ->
        let* account = account_from find find_tree addr data in
        Lwt.return (Result.map (fun account -> Some (json_of_account account)) account)
    end

let prove_account_tree t tree addr =
  let* key = tree_key t tree in
  match key with
  | None -> Lwt.return_error "missing store tree key"
  | Some key ->
    let ledger_state_root =
      Irmin.Type.to_string Store.Hash.t (Store.Tree.hash tree)
    in
    let* raw = Store.Tree.find tree (account_data_path addr) in
    let proof_kind, path =
      match Option.bind raw (fun raw -> Result.to_option (Account_pack.data raw)) with
      | Some (Account_pack.Parts _) -> "irmin_account_tree", ["accounts"; addr]
      | Some (Account_pack.Old _)
      | None -> "irmin_account_path", proof_path addr
    in
    let* proof, value =
      Store.Tree.produce_proof t.repo key (fun view ->
        let* value =
          account_value
            (Store.Tree.find view)
            (Store.Tree.find_tree view)
            addr
        in
        Lwt.return (view, value))
    in
    begin
      match value with
      | Error error -> Lwt.return_error error
      | Ok value ->
        Lwt.return_ok {
          ledger_state_root;
          proof = Base64.encode_exn (proof_bin proof);
          value;
          proof_kind;
          path;
        }
    end

let account_merkle_proof t addr =
  let* key = head_tree_key t in
  match key with
  | None -> Lwt.return_error "missing store head"
  | Some (tree, _) -> prove_account_tree t tree addr

let verify_merkle_proof_lwt ~ledger_state_root ~path ~proof =
  match Base64.decode proof with
  | Error (`Msg e) -> Lwt.return_error ("invalid proof base64: " ^ e)
  | Ok raw ->
    match proof_of_bin raw with
    | Error (`Msg e) -> Lwt.return_error ("invalid proof encoding: " ^ e)
    | Ok proof ->
      match proof_root (Store.Tree.Proof.before proof), proof_root (Store.Tree.Proof.after proof) with
      | Some before_root, Some after_root
        when before_root = ledger_state_root && after_root = ledger_state_root ->
        let* result =
          Store.Tree.verify_proof proof (fun tree ->
            let* value = Store.Tree.find tree path in
            Lwt.return (tree, value)) in
        begin match result with
        | Error (`Proof_mismatch e) -> Lwt.return_error ("proof mismatch: " ^ e)
        | Ok (_, value) -> Lwt.return_ok value
        end
      | Some before_root, _ -> Lwt.return_error ("proof root mismatch: " ^ before_root)
      | None, _ -> Lwt.return_error "proof root is not a node"

let verify_merkle_proof ~ledger_state_root ~path ~proof =
  Lwt_main.run (verify_merkle_proof_lwt ~ledger_state_root ~path ~proof)

let verify_merkle_proof_det ~ledger_state_root ~path ~proof =
  match Lwt.state (verify_merkle_proof_lwt ~ledger_state_root ~path ~proof) with
  | Lwt.Return result -> result
  | Lwt.Fail exn -> Error (Printexc.to_string exn)
  | Lwt.Sleep -> Error "proof verification did not settle"

let verify_account_merkle_proof_lwt ~ledger_state_root ~addr ~proof =
  match Base64.decode proof with
  | Error (`Msg error) ->
    Lwt.return_error ("invalid proof base64: " ^ error)
  | Ok raw ->
    begin
      match proof_of_bin raw with
      | Error (`Msg error) ->
        Lwt.return_error ("invalid proof encoding: " ^ error)
      | Ok proof ->
        begin
          match
            proof_root (Store.Tree.Proof.before proof),
            proof_root (Store.Tree.Proof.after proof)
          with
          | Some before_root, Some after_root
            when before_root = ledger_state_root
                 && after_root = ledger_state_root ->
            let* result =
              Store.Tree.verify_proof proof (fun tree ->
                let* value =
                  account_value
                    (Store.Tree.find tree)
                    (Store.Tree.find_tree tree)
                    addr
                in
                Lwt.return (tree, value))
            in
            begin
              match result with
              | Error (`Proof_mismatch error) ->
                Lwt.return_error ("proof mismatch: " ^ error)
              | Ok (_, Error error) -> Lwt.return_error error
              | Ok (_, Ok value) -> Lwt.return_ok value
            end
          | Some before_root, _ ->
            Lwt.return_error ("proof root mismatch: " ^ before_root)
          | None, _ -> Lwt.return_error "proof root is not a node"
        end
    end

let verify_account_merkle_proof ~ledger_state_root ~addr ~proof =
  Lwt_main.run (verify_account_merkle_proof_lwt ~ledger_state_root ~addr ~proof)

let load_all_accounts t =
  let rows = ref [] in
  let* tree_opt = read_tree t ["accounts"] in
  let* () = match tree_opt with
   | None -> Lwt.return ()
   | Some tree ->
     Store.Tree.fold
       ~depth:(`Eq 2)
       ~contents:(fun path value () ->
         let leaf = List.nth_opt path (List.length path - 1) in
         if leaf = Some "data" then begin
           let addr = (match path with a :: _ -> a | _ -> "") in
           if addr <> "" then rows := (addr, value) :: !rows
         end;
         Lwt.return_unit)
       tree () in
  let rec load result = function
    | [] -> Lwt.return result
    | (addr, raw) :: rest ->
      begin
        match Account_pack.data raw with
        | Error error ->
          Lwt.fail_with ("account data rejected: " ^ error)
        | Ok (Account_pack.Old account) ->
          load ((addr, account) :: result) rest
        | Ok data ->
          let* account = account_from (read t) (read_tree t) addr data in
          begin
            match account with
            | Ok account -> load ((addr, account) :: result) rest
            | Error error ->
              Lwt.fail_with ("account storage rejected: " ^ error)
          end
      end
  in
  load [] !rows

let set_old t addr account =
  let* cipher_tree = read_tree t (account_cipher_path addr) in
  let* () =
    match cipher_tree with
    | None -> Lwt.return_unit
    | Some _ -> remove_path t (account_cipher_path addr)
  in
  write t (account_data_path addr) (Account_pack.old account)

let set_parts t addr a data next_id =
    let* prior_raw = read t (account_data_path addr) in
    let prior =
      match prior_raw with
      | None -> None
      | Some raw ->
        begin
          match Account_pack.data raw with
          | Ok data -> Some data
          | Error error -> failwith ("account data rejected: " ^ error)
        end
    in
    let same =
      match prior with
      | Some (Account_pack.Parts (_, prior_id)) ->
        String.equal prior_id next_id
      | Some (Account_pack.Old _)
      | None -> false
    in
    if same then
      let* meta = read t (account_meta_path addr) in
      let* cipher_tree = read_tree t (account_cipher_path addr) in
      let valid =
        match cipher_tree, meta with
        | Some _, Some raw ->
          begin
            match Account_pack.meta raw with
            | Ok meta -> String.equal (Account_pack.key meta) next_id
            | Error _ -> false
          end
        | None, _
        | Some _, None -> false
      in
      if valid then write t (account_data_path addr) data
      else Lwt.fail_with "account cipher reference is invalid"
    else
      let image = Account_pack.image a in
      let* () = remove_path t (account_cipher_path addr) in
      let seen = Hashtbl.create (List.length image.parts) in
      let* () =
        Lwt_list.iter_s
          (fun (part : Blob_chunk.part) ->
            match Hashtbl.find_opt seen part.id with
            | Some raw when String.equal raw part.raw -> Lwt.return_unit
            | Some _ -> Lwt.fail_with "account cipher part collision"
            | None ->
              Hashtbl.add seen part.id part.raw;
              write t (account_part_path addr part.id) part.raw)
          image.parts
      in
      let* () =
        match image.meta with
        | None -> Lwt.return_unit
        | Some meta -> write t (account_meta_path addr) meta
      in
      write t (account_data_path addr) image.data

let set_account t addr (a : Ledger_types.account) =
  match t.account_mode with
  | Rule_graph.Prior -> set_old t addr a
  | Rule_graph.Active ->
    begin
      match Account_pack.head a with
      | None -> set_old t addr a
      | Some (data, id) -> set_parts t addr a data id
    end

let sum_balances t =
  let sum = ref Z.zero in
  let* tree_opt = read_tree t ["accounts"] in
  match tree_opt with
  | None -> Lwt.return Z.zero
  | Some tree ->
    let* () = Store.Tree.fold
      ~depth:(`Eq 2)
      ~contents:(fun path value () ->
        let leaf = List.nth_opt path (List.length path - 1) in
        if leaf = Some "data" then begin
          match Account_pack.balance value with
          | Ok balance -> sum := Z.add !sum balance
          | Error error -> failwith ("account data rejected: " ^ error)
        end;
        Lwt.return_unit)
      tree () in
    Lwt.return !sum

let get_encrypted_balance t addr =
  let* account = get_account t addr in
  match account with
  | Some account ->
    Lwt.return
      (Option.value
         ~default:"0"
         account.Ledger_types.encrypted_balance)
  | None -> Lwt.return "0"

let set_encrypted_balance t addr cipher =
  let* acc = get_account t addr in
  let a = match acc with Some x -> x | None -> Ledger_types.empty_account in
  set_account t addr { a with encrypted_balance = Some cipher }

let get_decrypt_allowance t addr =
  let* acc = get_account t addr in
  match acc with
  | Some a -> Lwt.return a.Ledger_types.decrypt_allowance
  | None -> Lwt.return Z.zero

let set_decrypt_allowance t addr v =
  let* acc = get_account t addr in
  let a = match acc with Some x -> x | None -> Ledger_types.empty_account in
  set_account t addr { a with decrypt_allowance = v }

let ensure_pvac_dir t =
  try Unix.mkdir t.pvac_dir 0o755 with Unix.Unix_error (Unix.EEXIST, _, _) -> ()

let ensure_dir path =
  try Unix.mkdir path 0o755 with Unix.Unix_error (Unix.EEXIST, _, _) -> ()

let pvac_hash blob =
  Digestif.SHA256.digest_string blob
  |> Digestif.SHA256.to_hex

let pvac_hash_path addr =
  ["pvac_hashes"; addr]

let opening_key_path addr = ["pvac_hashes"; "opening"; addr]

let key_digest s =
  String.length s = 64 && String.for_all (function '0'..'9' | 'a'..'f' -> true | _ -> false) s

let key_leaf ?snapshot t path =
  let* sub = read_tree ?snapshot t path in
  match sub with
  | None -> Lwt.return_none
  | Some tree ->
    let+ value = Store.Tree.find tree [] in
    match value with Some _ -> value | None -> raise (Exec_resource.Unavailable Host)

let pvac_legacy_path t addr =
  Filename.concat t.pvac_dir (addr ^ ".pk")

let pvac_blob_dir t =
  Filename.concat t.pvac_dir "blobs"

let pvac_blob_path t hash =
  Filename.concat (pvac_blob_dir t) (hash ^ ".pk")

let read_file path =
  if Sys.file_exists path then
    try
      let ic = open_in_bin path in
      let n = in_channel_length ic in
      let raw = Bytes.create n in
      really_input ic raw 0 n;
      close_in ic;
      Some (Bytes.to_string raw)
    with _ -> None
  else
    None

let pvac_write_id = ref 0

let file_source t path =
  match Option.bind t.view_files (fun files -> Files.find_opt path !files) with
  | Some stored -> `View stored
  | None -> `Disk path

let key_file t path read =
  match file_source t path with `View stored -> stored | `Disk file -> read file

let fsync_dir path =
  let fd = Unix.openfile path [Unix.O_RDONLY] 0 in
  Fun.protect
    ~finally:(fun () -> Unix.close fd)
    (fun () -> Unix.fsync fd)

let write_blob_file t hash blob =
  ensure_pvac_dir t;
  let dir = pvac_blob_dir t in
  ensure_dir dir;
  let path = pvac_blob_path t hash in
  match read_file path with
  | Some current when String.equal (pvac_hash current) hash -> ()
  | Some _ -> failwith "pvac blob hash collision"
  | None ->
    incr pvac_write_id;
    let staged =
      Printf.sprintf "%s.%d.%d.staged" path (Unix.getpid ()) !pvac_write_id
    in
    let cleanup () =
      try Unix.unlink staged with Unix.Unix_error _ -> ()
    in
    try
      let oc = open_out_bin staged in
      Fun.protect
        ~finally:(fun () -> close_out_noerr oc)
        (fun () ->
          output_string oc blob;
          flush oc;
          Unix.fsync (Unix.descr_of_out_channel oc));
      Unix.rename staged path;
      fsync_dir dir;
      fsync_dir t.pvac_dir;
      fsync_dir (Filename.dirname t.pvac_dir)
    with e ->
      cleanup ();
      raise e

let write_blob t hash blob =
  match t.view_files with
  | None -> write_blob_file t hash blob
  | Some files ->
    let path = pvac_blob_path t hash in
    match key_file t path read_file with
    | None -> files := Files.add path (Some blob) !files
    | Some current when String.equal blob current -> ()
    | Some _ -> failwith "pvac blob hash collision"

let get_pvac_hash ?tree t addr =
  let path = pvac_hash_path addr in
  let* value = match tree with None -> read t path | Some root -> read_value root path in
  match value with
  | Some "none"
  | None -> Lwt.return_none
  | Some hash -> Lwt.return_some hash

let pvac_is_linked t addr =
  let* value = read t (pvac_hash_path addr) in
  match value with
  | Some hash when hash <> "none" -> Lwt.return true
  | Some _
  | None -> Lwt.return false

let read_pvac_key ?snapshot ?(registered = false) ?opening ~stored ~local t addr =
  let published = Option.is_some opening in
  let registered = registered || published in
  let unavailable reason =
    match snapshot, registered with
    | None, false -> Lwt.fail_with reason
    | Some _, _ | None, true -> Lwt.fail (Exec_resource.Unavailable Host)
  in
  let* hash = if published then key_leaf ?snapshot t (pvac_hash_path addr)
    else read ?snapshot t (pvac_hash_path addr) in
  let* hash, decode = match hash, opening with
    | None, Some reader ->
      let+ value = key_leaf ?snapshot t (opening_key_path addr) in
      if Option.fold ~none:false ~some:(fun s -> not (key_digest s)) value then
        raise (Exec_resource.Unavailable Host);
      value, reader
    | _ -> Lwt.return (hash, stored) in
  match hash with
  | Some "none" -> Lwt.return_none
  | Some hash when published && not (key_digest hash) -> unavailable "invalid public key reference"
  | Some hash ->
    begin
      match key_file t (pvac_blob_path t hash) read_file with
      | Some blob when String.equal (pvac_hash blob) hash ->
        Lwt.return_some (decode hash blob)
      | Some _ ->
        unavailable "pvac blob hash mismatch"
      | None ->
        unavailable "pvac blob unavailable"
    end
  | None when registered -> Lwt.return_none
  | None ->
    match read_file (pvac_legacy_path t addr), snapshot with
    | Some _, Some _ -> Lwt.fail (Exec_resource.Unavailable Host)
    | value, _ -> Lwt.return (Option.map local value)

let get_pvac_pubkey ?snapshot ?registered t addr =
  read_pvac_key ?snapshot ?registered ~stored:(fun _ blob -> blob) ~local:Fun.id t addr

let read_program_key ?snapshot ~wallet ~opening t addr =
  read_pvac_key ?snapshot ~opening:(fun _ -> opening) ~stored:(fun _ -> wallet) ~local:wallet t addr

let program_pubkey ?snapshot t addr =
  read_program_key ?snapshot ~wallet:Fun.id ~opening:Fun.id t addr

let store_opening_key t ~address ~digest blob =
  if not (Crypto.Address.is_valid_address address && pvac_hash blob = digest) then
    invalid_arg "opening public key address or digest differs";
  let path = opening_key_path address in
  let* keys = read_tree t ["pvac_hashes"] in
  let* () = match keys with
    | None -> Lwt.return_unit
    | Some tree ->
      let* root = Store.Tree.kind tree [] in
      let+ dir = Store.Tree.kind tree ["opening"] in
      if root <> Some `Node || dir = Some `Contents then invalid_arg "public key directory expected" in
  let* wallet = key_leaf t (pvac_hash_path address) in
  let* prior = key_leaf t path in
  match wallet, prior with
  | Some key, None when key = digest -> write_blob t digest blob; Lwt.return_unit
  | None, Some key when key = digest -> write_blob t digest blob; Lwt.return_unit
  | None, None -> write_blob t digest blob; write t path digest
  | _ -> Lwt.fail_with "opening public key conflicts with state"

let set_pvac_pubkey t addr pk_blob =
  let hash = pvac_hash pk_blob in
  write_blob t hash pk_blob;
  write t (pvac_hash_path addr) hash

let kat_path t addr = Filename.concat t.pvac_dir (addr ^ ".kat")

let write_kat t addr kat_hex =
  ensure_pvac_dir t;
  let path = kat_path t addr in
  incr pvac_write_id;
  let staged = Printf.sprintf "%s.%d.%d.staged" path (Unix.getpid ()) !pvac_write_id in
  Fun.protect
    ~finally:(fun () ->
      try Unix.unlink staged with Unix.Unix_error (Unix.ENOENT, _, _) -> ())
    (fun () ->
      let oc = open_out staged in
      Fun.protect ~finally:(fun () -> close_out_noerr oc) (fun () ->
        output_string oc kat_hex;
        flush oc;
        Unix.fsync (Unix.descr_of_out_channel oc));
      Unix.rename staged path;
      fsync_dir t.pvac_dir)

let set_pvac_kat t addr kat_hex =
  match t.view_files with
  | Some files -> files := Files.add (kat_path t addr) (Some kat_hex) !files
  | None -> write_kat t addr kat_hex

let remove_pvac_kat t addr =
  match t.view_files with
  | Some files -> files := Files.add (kat_path t addr) None !files
  | None ->
    try
      Unix.unlink (kat_path t addr);
      fsync_dir t.pvac_dir
    with Unix.Unix_error (Unix.ENOENT, _, _) -> ()

let read_kat p =
  if Sys.file_exists p then
    try
      let ic = open_in p in
      let s = input_line ic in
      close_in ic;
      Some s
    with _ -> None
  else
    None

let get_pvac_kat t addr = key_file t (kat_path t addr) read_kat

let delete_pvac_pubkey t addr =
  write t (pvac_hash_path addr) "none"

let get_circle_balance t addr =
  let* v = read t ["accounts"; addr; "circle_balance"] in
  Lwt.return (Option.value ~default:"0" v)

let set_circle_balance t addr cipher =
  write t ["accounts"; addr; "circle_balance"] cipher

let list_epoch_ids t =
  let* tree_opt = read_tree t ["epochs"] in
  match tree_opt with
  | None -> Lwt.return []
  | Some tree ->
    let ids = ref [] in
    let* () = Store.Tree.fold
      ~depth:(`Eq 1)
      ~contents:(fun path _value () ->
        (match path with
         | [id_str] -> (try ids := int_of_string id_str :: !ids with _ -> ())
         | _ -> ());
        Lwt.return_unit)
      tree () in
    Lwt.return (List.sort (fun a b -> compare b a) !ids)

let next_stealth_id t =
  let* stored = read t ["index"; "stealth_counter"] in
  let id =
    match stored with
    | Some value -> Int64.of_string value
    | None -> 0L
  in
  let next = Int64.succ id in
  t.stealth_counter := next;
  let* () = write t ["index"; "stealth_counter"] (Int64.to_string next) in
  Lwt.return id

let check_output_slot t ~first =
  let* counter = read_tree t ["index"; "stealth_counter"] in
  let* value = match counter with
    | None -> Lwt.return_some "0"
    | Some tree -> Store.Tree.find tree [] in
  match Option.bind value Int64.of_string_opt with
  | Some id when value = Some (Int64.to_string id) && id >= first && Rule_graph.valid_output id ->
    let* occupied = read_tree t ["stealth"; Int64.to_string id] in
    Lwt.return (if Option.is_none occupied then Ok () else Error "new output number is occupied")
  | _ -> Lwt.return_error "new output number differs from opening"

let insert_stealth_output t ~stealth_tag ~eph_pub ~enc_amount ~amount
    ~epoch_id ~tx_hash ~sender_addr ~claim_pub ~delta_cipher_stored
    ~amount_hash ~amount_commitment =
  let* id = next_stealth_id t in
  let so_json = Yojson.Safe.to_string (`Assoc [
    "id", `Intlit (Int64.to_string id);
    "stealth_tag", `String stealth_tag;
    "eph_pub", `String eph_pub;
    "enc_amount", `String enc_amount;
    "amount", `String amount;
    "epoch_id", `Int epoch_id;
    "tx_hash", `String tx_hash;
    "sender_addr", `String sender_addr;
    "claimed", `Int 0;
    "claim_pub", `String claim_pub;
    "delta_cipher_stored", `String delta_cipher_stored;
    "amount_hash", `String amount_hash;
    "amount_commitment", `String amount_commitment;
  ]) in
  let* () = write t ["stealth"; Int64.to_string id] so_json in
  Lwt.return (Ok id)

let stealth_output_of_string ~default_id s =
  try
    let j = Yojson.Safe.from_string s in
    let open Yojson.Safe.Util in
    Some Ledger_types.{
      id = (try j |> member "id" |> to_int with _ -> default_id);
      stealth_tag = j |> member "stealth_tag" |> to_string;
      eph_pub = j |> member "eph_pub" |> to_string;
      enc_amount = j |> member "enc_amount" |> to_string;
      amount = j |> member "amount" |> to_string;
      epoch_id = j |> member "epoch_id" |> to_int;
      tx_hash = j |> member "tx_hash" |> to_string;
      sender_addr = j |> member "sender_addr" |> to_string;
      claimed = j |> member "claimed" |> to_int;
      claim_pub = (try j |> member "claim_pub" |> to_string with _ -> "");
      delta_cipher_stored = (try j |> member "delta_cipher_stored" |> to_string with _ -> "");
      amount_hash = (try j |> member "amount_hash" |> to_string with _ -> "");
      amount_commitment = (try j |> member "amount_commitment" |> to_string with _ -> "");
    }
  with _ ->
    None

let get_stealth_output_by_id t output_id =
  let* v = read t ["stealth"; string_of_int output_id] in
  match v with
  | None -> Lwt.return_none
  | Some s -> Lwt.return (stealth_output_of_string ~default_id:output_id s)

type stealth_page = {
  outputs : Ledger_types.stealth_output list;
  next_before_id : int64 option;
  has_more : bool;
  scanned : int;
}

let get_stealth_outputs_page t ~from_epoch ~before_id ~limit =
  let limit = max 1 (min limit 256) in
  let scan_limit = max 256 (min 2048 (limit * 8)) in
  let* tree = Store.get_tree t.store [] in
  let* counter = Store.Tree.find tree ["index"; "stealth_counter"] in
  let latest =
    match counter with
    | Some value -> Int64.of_string value
    | None -> 0L
  in
  let start =
    Option.value ~default:latest before_id
    |> Int64.max 0L
    |> Int64.min latest
  in
  let page cursor outputs scanned has_more =
    let next_before_id = if has_more then Some cursor else None in
    Lwt.return {outputs; next_before_id; has_more; scanned}
  in
  let rec scan cursor outputs found scanned =
    if Int64.compare cursor 0L <= 0 then
      page cursor outputs scanned false
    else if found >= limit || scanned >= scan_limit then
      page cursor outputs scanned true
    else
      let id = Int64.pred cursor in
      let* raw = Store.Tree.find tree ["stealth"; Int64.to_string id] in
      let scanned = scanned + 1 in
      let* () =
        if scanned mod 32 = 0 then Lwt.pause () else Lwt.return_unit
      in
      match raw with
      | None ->
        scan id outputs found scanned
      | Some raw ->
        match stealth_output_of_string ~default_id:(Int64.to_int id) raw with
        | None ->
          scan id outputs found scanned
        | Some output when output.Ledger_types.epoch_id < from_epoch ->
          page id outputs scanned false
        | Some output ->
          scan id (output :: outputs) (found + 1) scanned
  in
  scan start [] 0 0

let get_stealth_outputs_by_ids t ids =
  let* tree = Store.get_tree t.store [] in
  let rec read_ids outputs = function
    | [] -> Lwt.return (List.rev outputs)
    | id :: rest ->
      let* raw = Store.Tree.find tree ["stealth"; string_of_int id] in
      let outputs =
        match raw with
        | Some value ->
          begin
            match stealth_output_of_string ~default_id:id value with
            | Some output -> output :: outputs
            | None -> outputs
          end
        | None ->
          outputs
      in
      read_ids outputs rest
  in
  read_ids [] ids

let get_stealth_outputs_since t from_epoch =
  let results = ref [] in
  let* tree_opt = read_tree t ["stealth"] in
  let* () = match tree_opt with
   | None -> Lwt.return ()
   | Some tree ->
     Store.Tree.fold
       ~depth:(`Eq 1)
       ~contents:(fun _path value () ->
         (try
            let j = Yojson.Safe.from_string value in
            let eid = Yojson.Safe.Util.(j |> member "epoch_id" |> to_int) in
            if eid >= from_epoch then begin
              let claim_pub_val = try Yojson.Safe.Util.(`String (j |> member "claim_pub" |> to_string))
                with _ -> `Null in
              let m s = Yojson.Safe.Util.(j |> member s |> to_string) in
              let row = `Assoc [
                "id", (try Yojson.Safe.Util.(j |> member "id") with _ -> `Int 0);
                "stealth_tag", `String (m "stealth_tag");
                "eph_pub", `String (m "eph_pub");
                "enc_amount", `String (m "enc_amount");
                "epoch_id", `Int eid;
                "tx_hash", `String (m "tx_hash");
                "sender_addr", `String (m "sender_addr");
                "claimed", (try Yojson.Safe.Util.(j |> member "claimed") with _ -> `Int 0);
                "claim_pub", claim_pub_val;
                "delta_cipher_stored", `String (try m "delta_cipher_stored" with _ -> "");
                "amount_hash", `String (try m "amount_hash" with _ -> "");
                "amount_commitment", `String (try m "amount_commitment" with _ -> "");
              ] in
              results := row :: !results
            end
          with _ -> ());
         Lwt.return_unit)
       tree () in
  Lwt.return (List.rev !results)

let get_claimed_stealth_claim_tx_hashes t =
  let results = ref [] in
  let* tree_opt = read_tree t ["stealth"] in
  let* () = match tree_opt with
   | None -> Lwt.return ()
   | Some tree ->
     Store.Tree.fold
       ~depth:(`Eq 1)
       ~contents:(fun _path value () ->
         (try
            let j = Yojson.Safe.from_string value in
            let open Yojson.Safe.Util in
            let claimed = try j |> member "claimed" |> to_int with _ -> 0 in
            let claim_tx_hash = try j |> member "claim_tx_hash" |> to_string with _ -> "" in
            if claimed <> 0 && String.length claim_tx_hash = 64 then
              results := claim_tx_hash :: !results
          with _ -> ());
         Lwt.return_unit)
       tree () in
  Lwt.return (List.rev !results)

let mark_stealth_claimed t output_id claim_tx_hash =
  let key = ["stealth"; string_of_int output_id] in
  let* v = read t key in
  match v with
  | None -> Lwt.return (Error "output not found")
  | Some s ->
    (try
       let j = Yojson.Safe.from_string s in
       let open Yojson.Safe.Util in
       let claimed = j |> member "claimed" |> to_int in
       if claimed <> 0 then
         Lwt.return (Error "output already claimed or not found")
       else begin
         let j' = match j with
           | `Assoc fields ->
             `Assoc (List.map (fun (k, v) ->
               if k = "claimed" then (k, `Int 1)
               else if k = "claim_tx_hash" then (k, `String claim_tx_hash)
               else (k, v)) fields
             |> (fun fs ->
               if List.exists (fun (k, _) -> k = "claim_tx_hash") fs then fs
               else fs @ ["claim_tx_hash", `String claim_tx_hash]))
           | _ -> j in
         let* () = write t key (Yojson.Safe.to_string j') in
         Lwt.return (Ok ())
       end
     with _ -> Lwt.return (Error "parse error"))

let get_unclaimed_stealth_amount t =
  let sum = ref Z.zero in
  let* tree_opt = read_tree t ["stealth"] in
  let* () = match tree_opt with
   | None -> Lwt.return ()
   | Some tree ->
     Store.Tree.fold
       ~depth:(`Eq 1)
       ~contents:(fun _path value () ->
         (try
            let j = Yojson.Safe.from_string value in
            let claimed = Yojson.Safe.Util.(j |> member "claimed" |> to_int) in
            if claimed = 0 then begin
              let amt = Yojson.Safe.Util.(j |> member "amount" |> to_string) |> Z.of_string in
              sum := Z.add !sum amt
            end
          with _ -> ());
         Lwt.return_unit)
       tree () in
  Lwt.return !sum

let load_bytecode ?snapshot t addr =
  read ?snapshot t ["contracts"; addr; "bytecode"]

let load_program_storage ?snapshot t addr =
  let tbl = Hashtbl.create 100 in
  let* tree_opt = read_tree ?snapshot t ["contracts"; addr; "storage"] in
  let* () = match tree_opt with
   | None -> Lwt.return ()
   | Some tree ->
     Store.Tree.fold
       ~depth:(`Eq 1)
       ~contents:(fun kpath value () ->
         (match kpath with
          | [k] -> Hashtbl.add tbl k value
          | _ -> ());
         Lwt.return_unit)
       tree () in
  Lwt.return tbl

let sorted_storage_pairs storage_tbl =
  Hashtbl.fold (fun k v acc -> (k, v) :: acc) storage_tbl []
  |> List.sort (fun (left, _) (right, _) -> String.compare left right)

let save_program_storage t addr storage_tbl =
  let* current_tbl = load_program_storage t addr in
  let removals =
    Hashtbl.fold
      (fun key _ acc ->
        if Hashtbl.mem storage_tbl key then acc else key :: acc)
      current_tbl
      []
    |> List.sort String.compare
  in
  let writes =
    sorted_storage_pairs storage_tbl
    |> List.filter (fun (key, value) ->
      match Hashtbl.find_opt current_tbl key with
      | Some current -> not (String.equal current value)
      | None -> true)
  in
  let* () =
    Lwt_list.iter_s
      (fun key -> remove_path t ["contracts"; addr; "storage"; key])
      removals
  in
  Lwt_list.iter_s
    (fun (key, value) -> write t ["contracts"; addr; "storage"; key] value)
    writes

type program_meta = {
  address : string;
  code_hash : string;
  version : string;
  owner : string;
  ctype : string;
  check : string;
}

let program_meta_json meta =
  Yojson.Safe.to_string (`Assoc [
    "address", `String meta.address;
    "code_hash", `String meta.code_hash;
    "version", `String meta.version;
    "owner", `String meta.owner;
    "ctype", `String meta.ctype;
    "check", `String meta.check;
  ])

let deploy_program t ~address ~code_hash ~version ~owner ~ctype ~check
    ~bytecode_b64 =
  let meta =
    program_meta_json { address; code_hash; version; owner; ctype; check } in
  let* () = write t ["contracts"; address; "meta"] meta in
  write t ["contracts"; address; "bytecode"] bytecode_b64

let program_exists t addr =
  let* v = read t ["contracts"; addr; "meta"] in
  Lwt.return (v <> None)

let save_program_abi t addr abi_json =
  write t ["contracts"; addr; "abi"] abi_json

let get_program_abi t addr =
  read t ["contracts"; addr; "abi"]

let save_program_source t addr source =
  write t ["contracts"; addr; "source"] source

let get_program_source t addr =
  read t ["contracts"; addr; "source"]

let save_program_verification t addr verification_json =
  write t ["contracts"; addr; "verification"] verification_json

let get_program_verification t addr =
  read t ["contracts"; addr; "verification"]

let save_program_certificate t addr certificate_json =
  write t ["contracts"; addr; "certificate"] certificate_json

let get_program_certificate t addr =
  read t ["contracts"; addr; "certificate"]

let get_program_meta ?snapshot t addr =
  let* v = read ?snapshot t ["contracts"; addr; "meta"] in
  match v with
  | None -> Lwt.return_none
  | Some s ->
    (try
       let j = Yojson.Safe.from_string s in
       let open Yojson.Safe.Util in
       Lwt.return_some {
         address = j |> member "address" |> to_string;
         code_hash = j |> member "code_hash" |> to_string;
         version = j |> member "version" |> to_string;
         owner = j |> member "owner" |> to_string;
         ctype =
           (match j |> member "ctype" with
            | `String value -> value
            | _ -> "CUSTOM");
         check =
           (match j |> member "check" with
            | `String value -> value
            | _ -> "binary");
       }
     with _ -> Lwt.return_none)

let get_program_info t addr =
  let* meta = get_program_meta t addr in
  Lwt.return
    (Option.map
       (fun meta ->
         meta.address,
         meta.code_hash,
         meta.version,
         meta.owner)
       meta)

let upgrade_program t ~address ~expected_code_hash ~code_hash ~version
    ~owner ~ctype ~check ~bytecode_b64 =
  let* current = get_program_meta t address in
  match current with
  | None ->
    Lwt.return_error "program not found"
  | Some current when not (String.equal current.owner owner) ->
    Lwt.return_error "program owner changed"
  | Some current when not (String.equal current.code_hash expected_code_hash) ->
    Lwt.return_error "program code hash changed"
  | Some _ ->
    let meta =
      program_meta_json
        { address; code_hash; version; owner; ctype; check }
    in
    let* () = write t ["contracts"; address; "meta"] meta in
    let* () = write t ["contracts"; address; "bytecode"] bytecode_b64 in
    Lwt.return_ok ()

let list_programs t =
  let* tree_opt = read_tree t ["contracts"] in
  match tree_opt with
  | None -> Lwt.return []
  | Some tree ->
    let* entries = Store.Tree.list tree [] in
    let addrs = List.filter_map (fun (name, _) ->
      if Crypto.is_octra_address name then Some name
      else None
    ) entries in
    Lwt.return addrs

type program_page = {
  addresses : string list;
  more : bool;
}

let list_programs_page t ~offset ~limit =
  let* tree_opt = read_tree t ["contracts"] in
  match tree_opt with
  | None -> Lwt.return { addresses = []; more = false }
  | Some tree ->
    let offset = max 0 offset in
    let limit = max 0 limit in
    let read_limit = if limit = max_int then max_int else limit + 1 in
    let* rows = Store.Tree.list tree ~offset ~length:read_limit [] in
    let addresses = List.filter_map (fun (name, _) ->
      if Crypto.is_octra_address name then Some name
      else None
    ) rows in
    let more = List.length addresses > limit in
    let rec first count acc = function
      | _ when count = 0 -> List.rev acc
      | [] -> List.rev acc
      | address :: rest -> first (count - 1) (address :: acc) rest
    in
    Lwt.return { addresses = first limit [] addresses; more }

let read_program_storage_key t addr key =
  read t ["contracts"; addr; "storage"; key]

type program_storage_page = {
  entries : (string * string) list;
  more : bool;
}

let list_program_storage_page ?snapshot t addr ~limit ~value_limit =
  let* tree_opt = read_tree ?snapshot t ["contracts"; addr; "storage"] in
  match tree_opt with
  | None -> Lwt.return { entries = []; more = false }
  | Some tree ->
    let limit = max 0 limit in
    let value_limit = max 0 value_limit in
    let read_limit = if limit = max_int then max_int else limit + 1 in
    let* rows = Store.Tree.list tree ~length:read_limit [] in
    let more = List.length rows > limit in
    let rec first count acc = function
      | _ when count = 0 -> List.rev acc
      | [] -> List.rev acc
      | row :: rest -> first (count - 1) (row :: acc) rest
    in
    let* entries = Lwt_list.filter_map_s (fun (key, _) ->
      let* v = Store.Tree.find tree [key] in
      match v with
      | Some value ->
        let value =
          if String.length value > value_limit then
            String.sub value 0 value_limit
          else
            value
        in
        Lwt.return (Some (key, value))
      | None -> Lwt.return_none
    ) (first limit [] rows) in
    Lwt.return { entries; more }

let set_optional_string t path value_opt =
  match value_opt with
  | Some value -> write t path value
  | None -> remove_path t path

let deploy_circle t (info : Circles.circle_info) =
  let root = ["circles"; info.circle_id] in
  let* () = write t (root @ ["runtime"]) (Circles.string_of_runtime info.runtime) in
  let* () = write t (root @ ["version"]) (Int64.to_string info.version) in
  let* () = write t (root @ ["owner"]) info.owner in
  let* () = write t (root @ ["code_hash"]) info.code_hash in
  let* () = write t (root @ ["stable_root"]) info.stable_root in
  let* () = write t (root @ ["assets_root"]) info.assets_root in
  let* () = write t (root @ ["privacy"; "class"]) (Circles.string_of_privacy_class info.privacy_class) in
  let* () = write t (root @ ["browser"; "mode"]) (Circles.string_of_browser_mode info.browser_mode) in
  let* () = write t (root @ ["resources"; "mode"]) (Circles.string_of_resource_mode info.resource_mode) in
  let* () = set_optional_string t (root @ ["privacy"; "policy_hash"]) info.policy_hash in
  let* () = set_optional_string t (root @ ["privacy"; "members_root"]) info.members_root in
  let* () = set_optional_string t (root @ ["privacy"; "export_policy"]) info.export_policy in
  let* () = write t (root @ ["limits"; "max_stable_bytes"]) (Int64.to_string info.limits.max_stable_bytes) in
  let* () = write t (root @ ["limits"; "max_assets_bytes"]) (Int64.to_string info.limits.max_assets_bytes) in
  let* () = write t (root @ ["limits"; "max_inline_value"]) (Int64.to_string info.limits.max_inline_value) in
  write t (root @ ["limits"; "max_wasm_bytes"]) (Int64.to_string info.limits.max_wasm_bytes)

let circle_exists t circle_id =
  let* v = read t ["circles"; circle_id; "runtime"] in
  Lwt.return (v <> None)

let get_circle_info ?snapshot t circle_id =
  let read = read ?snapshot in
  let root = ["circles"; circle_id] in
  let* runtime_opt = read t (root @ ["runtime"]) in
  let* version_opt = read t (root @ ["version"]) in
  let* owner_opt = read t (root @ ["owner"]) in
  let* code_hash_opt = read t (root @ ["code_hash"]) in
  let* stable_root_opt = read t (root @ ["stable_root"]) in
  let* assets_root_opt = read t (root @ ["assets_root"]) in
  let* privacy_class_opt = read t (root @ ["privacy"; "class"]) in
  let* browser_mode_opt = read t (root @ ["browser"; "mode"]) in
  let* resource_mode_opt = read t (root @ ["resources"; "mode"]) in
  let* policy_hash = read t (root @ ["privacy"; "policy_hash"]) in
  let* members_root = read t (root @ ["privacy"; "members_root"]) in
  let* export_policy = read t (root @ ["privacy"; "export_policy"]) in
  let* max_stable_bytes_opt = read t (root @ ["limits"; "max_stable_bytes"]) in
  let* max_assets_bytes_opt = read t (root @ ["limits"; "max_assets_bytes"]) in
  let* max_inline_value_opt = read t (root @ ["limits"; "max_inline_value"]) in
  let* max_wasm_bytes_opt = read t (root @ ["limits"; "max_wasm_bytes"]) in
  match runtime_opt, version_opt, owner_opt, code_hash_opt, stable_root_opt, assets_root_opt,
    privacy_class_opt, browser_mode_opt, resource_mode_opt,
    max_stable_bytes_opt, max_assets_bytes_opt, max_inline_value_opt, max_wasm_bytes_opt with
  | Some runtime_s, Some version_s, Some owner, Some code_hash, Some stable_root, Some assets_root,
    Some privacy_class_s, Some browser_mode_s, Some resource_mode_s, Some max_stable_bytes_s, Some max_assets_bytes_s,
    Some max_inline_value_s, Some max_wasm_bytes_s ->
    begin
      match Circles.runtime_of_string runtime_s, Circles.privacy_class_of_string privacy_class_s,
        Circles.browser_mode_of_string browser_mode_s, Circles.resource_mode_of_string resource_mode_s with
      | Ok runtime, Ok privacy_class, Ok browser_mode, Ok resource_mode ->
        Lwt.return (Some {
          Circles.circle_id;
          runtime;
          version = Int64.of_string version_s;
          owner;
          code_hash;
          stable_root;
          assets_root;
          privacy_class;
          browser_mode;
          resource_mode;
          policy_hash;
          members_root;
          export_policy;
          limits = {
            Circles.max_stable_bytes = Int64.of_string max_stable_bytes_s;
            max_assets_bytes = Int64.of_string max_assets_bytes_s;
            max_inline_value = Int64.of_string max_inline_value_s;
            max_wasm_bytes = Int64.of_string max_wasm_bytes_s;
          };
        })
      | Error _, _, _, _ | _, Error _, _, _ | _, _, Error _, _ | _, _, _, Error _ ->
        Lwt.return_none
    end
  | _ -> Lwt.return_none

let save_circle_stable_entry t circle_id (entry : Circles.stable_entry) =
  let json = Yojson.Safe.to_string (Circles.yojson_of_stable_entry entry) in
  write t ["circles"; circle_id; "stable"; "by_hash"; entry.key_hash] json

let get_circle_stable_entry ?snapshot t circle_id key_hash =
  let* v = read ?snapshot t ["circles"; circle_id; "stable"; "by_hash"; key_hash] in
  match v with
  | None -> Lwt.return_none
  | Some s ->
    begin
      match Circles.stable_entry_of_yojson (Yojson.Safe.from_string s) with
      | Ok entry -> Lwt.return (Some entry)
      | Error _ -> Lwt.return_none
    end

let list_circle_stable_entries ?snapshot t circle_id =
  let* tree_opt = read_tree ?snapshot t ["circles"; circle_id; "stable"; "by_hash"] in
  match tree_opt with
  | None -> Lwt.return []
  | Some tree ->
    let* entries = Store.Tree.list tree [] in
    let* pairs = Lwt_list.filter_map_s (fun (key_hash, _) ->
      let* v = read ?snapshot t ["circles"; circle_id; "stable"; "by_hash"; key_hash] in
      match v with
      | None -> Lwt.return_none
      | Some value ->
        begin
          match Circles.stable_entry_of_yojson (Yojson.Safe.from_string value) with
          | Ok entry -> Lwt.return (Some entry)
          | Error _ -> Lwt.return_none
        end
    ) entries in
    Lwt.return pairs

let list_circle_stable_entries_at snapshot circle_id =
  let path = ["circles"; circle_id; "stable"; "by_hash"] in
  let* tree_opt = Store.Tree.find_tree snapshot.tree path in
  match tree_opt with
  | None -> Lwt.return []
  | Some tree ->
    let* entries = Store.Tree.list tree [] in
    let entries = List.sort (fun (a, _) (b, _) -> String.compare a b) entries in
    Lwt_list.filter_map_s
      (fun (key_hash, _) ->
        let* value_opt = Store.Tree.find tree [key_hash] in
        match value_opt with
        | None -> Lwt.return_none
        | Some value ->
          begin
            match Circles.stable_entry_of_yojson (Yojson.Safe.from_string value) with
            | Ok entry -> Lwt.return_some entry
            | Error _ -> Lwt.return_none
            | exception _ -> Lwt.return_none
          end)
      entries

let read_stable_raw snapshot row ~raw_limit ~pack_limit =
  match Store.Tree.destruct row with
  | `Node _ -> Lwt.return (Error "circle stable entry missing")
  | `Contents (contents, _) ->
    begin
      match Store.Tree.Contents.key contents with
      | None -> Lwt.return (Error "circle stable entry size missing")
      | Some key ->
        let* present = match Irmin_pack_unix.Pack_key.to_length key with
          | Some _ -> Lwt.return_true
          | None -> Store.Backend.Contents.mem
              (Store.Backend.Repo.contents_t snapshot.read_repo) key in
        if not present then
          Lwt.return (Error "circle stable entry missing")
        else
          match Irmin_pack_unix.Pack_key.to_length key with
          | None -> Lwt.return (Error "circle stable entry size missing")
          | Some bytes when bytes < 0 ->
            Lwt.return (Error "circle stable entry size refused")
          | Some bytes when Z.gt (Z.of_int bytes) pack_limit ->
            Lwt.return (Error "circle storage bytes exceed limit")
          | Some bytes ->
            let* value = Store.Tree.Contents.force contents in
            Lwt.return (match value with
              | Error _ -> Error "circle stable entry missing"
              | Ok raw when Z.gt (Z.of_int (String.length raw)) raw_limit ->
                Error "circle storage bytes exceed limit"
              | Ok raw -> Ok (raw, bytes))
    end

let load_circle_stable_storage_at ?limits snapshot circle_id =
  match limits with
  | Some (max_entries, max_bytes) ->
    if max_entries < 0 || max_bytes < 0 then
      Lwt.return (Error "circle storage read limits refused")
    else
      let* tree_opt = Store.Tree.find_tree snapshot.tree
        ["circles"; circle_id; "stable"; "by_hash"] in
      begin
        match tree_opt with
        | None -> Lwt.return (Ok [])
        | Some tree ->
          let* count = Store.Tree.length tree [] in
          if count > max_entries then
            Lwt.return (Error "circle storage entries exceed limit")
          else
            let* rows = Store.Tree.list tree ~length:max_entries [] in
            let rows = List.sort (fun (a, _) (b, _) -> String.compare a b) rows in
            let envelope = Circles.make_stable_entry "" (Circles.Inline "")
              |> Circles.yojson_of_stable_entry |> Yojson.Safe.to_string |> String.length in
            let prefix = Irmin.Type.unstage (Irmin.Type.to_bin_string Irmin.Type.int)
              max_int |> String.length in
            let pack_extra = Store.Hash.hash_size + 1 + 2 * prefix in
            let rec read_pairs room pairs = function
              | [] -> Lwt.return (Ok (List.rev pairs))
              | (_, row) :: rest ->
                let raw_limit = Z.add (Z.mul (Z.of_int 6) (Z.of_int room))
                  (Z.of_int envelope) in
                let pack_limit = Z.add raw_limit (Z.of_int pack_extra) in
                let* raw = read_stable_raw snapshot row ~raw_limit ~pack_limit in
                let entry = match raw with
                  | Error _ as error -> error
                  | Ok (raw, packed) ->
                    begin
                      match Circles.stable_entry_of_yojson (Yojson.Safe.from_string raw) with
                      | Ok entry -> Ok (entry, String.length raw, packed)
                      | Error _ -> Error "circle stable entry refused"
                      | exception (Yojson.Json_error _ | Failure _ | Invalid_argument _) ->
                        Error "circle stable entry refused"
                    end in
                begin
                  match entry with
                  | Error _ as error -> Lwt.return error
                  | Ok (entry, encoded, packed) ->
                    match entry.Circles.value with
                    | Circles.Blob_ref _ ->
                      Lwt.return (Error "circle stable storage contains non-inline values")
                    | Circles.Inline value ->
                      let key_bytes = String.length entry.raw_key in
                      if key_bytes > room || String.length value > room - key_bytes then
                        Lwt.return (Error "circle storage bytes exceed limit")
                      else
                        let used = key_bytes + String.length value in
                        let raw_max = Z.add (Z.mul (Z.of_int 6) (Z.of_int used))
                          (Z.of_int envelope) in
                        let pack_max = Z.add raw_max (Z.of_int pack_extra) in
                        if Z.gt (Z.of_int encoded) raw_max || Z.gt (Z.of_int packed) pack_max then
                          Lwt.return (Error "circle stable entry size refused")
                        else
                          read_pairs (room - used) ((entry.raw_key, value) :: pairs) rest
                end in
            read_pairs max_bytes [] rows
      end
  | None ->
  let* entries = list_circle_stable_entries_at snapshot circle_id in
  let rec inline_pairs values = function
    | [] -> Ok (List.rev values)
    | entry :: rest ->
      begin
        match entry.Circles.value with
        | Circles.Inline value ->
          inline_pairs ((entry.raw_key, value) :: values) rest
        | Circles.Blob_ref _ ->
          Error "circle stable storage contains non-inline values"
      end in
  Lwt.return (inline_pairs [] entries)

type circle_stable_page = {
  entries : Circles.stable_entry list;
  total : int;
}

let list_circle_stable_entries_page ?snapshot t circle_id ~limit =
  let* tree_opt = read_tree ?snapshot t ["circles"; circle_id; "stable"; "by_hash"] in
  match tree_opt with
  | None -> Lwt.return { entries = []; total = 0 }
  | Some tree ->
    let* total = Store.Tree.length tree [] in
    let* rows = Store.Tree.list tree ~length:(max 0 limit) [] in
    let* entries =
      Lwt_list.filter_map_s
        (fun (key_hash, _) ->
          let* value_opt =
            read ?snapshot t ["circles"; circle_id; "stable"; "by_hash"; key_hash] in
          match value_opt with
          | None -> Lwt.return_none
          | Some value ->
            begin
              match Circles.stable_entry_of_yojson (Yojson.Safe.from_string value) with
              | Ok entry -> Lwt.return (Some entry)
              | Error _ -> Lwt.return_none
            end)
        rows in
    Lwt.return { entries; total }

let read_circle_stable_key ?snapshot t circle_id raw_key =
  let* entry_opt = get_circle_stable_entry ?snapshot t circle_id (Circles.stable_key_hash raw_key) in
  match entry_opt with
  | Some entry when entry.raw_key = raw_key -> Lwt.return (Some entry)
  | _ -> Lwt.return_none

let read_circle_stable_inline_value ?snapshot t circle_id raw_key =
  let* entry_opt = read_circle_stable_key ?snapshot t circle_id raw_key in
  match entry_opt with
  | Some { Circles.value = Circles.Inline value; _ } -> Lwt.return (Some value)
  | _ -> Lwt.return_none

let load_circle_stable_storage ?snapshot ?charge ?(enhanced_update = false)
    ?(precharge_table_entries = false) t circle_id =
  match charge with
  | Some charge ->
    let exception Read_refused of string in
    let fail reason = Lwt.fail (Read_refused reason) in
    let values = Hashtbl.create 0 in
    Lwt.catch (fun () ->
      let* tree = read_tree ?snapshot t ["circles"; circle_id; "stable"; "by_hash"] in
      let* () = match tree with
        | None -> Lwt.return_unit
        | Some tree ->
          let* count = Store.Tree.length tree [] in
          let entry_work = if enhanced_update then Circle_storage_work.entry_work else 16 in
          let entry_cost = Z.mul (Z.of_int entry_work) (Z.of_int count) in
          let entry_cost = if enhanced_update && precharge_table_entries then
            Z.mul (Z.of_int 3) entry_cost else entry_cost in
          if not (charge entry_cost) then
            fail "circle storage read effort exceeds limit"
          else
            let loaded_bytes = ref Z.zero in
            Store.Tree.fold ~order:`Sorted ~depth:(`Eq 1)
            ~contents:(fun _ raw () ->
              let byte_chunk = if enhanced_update then Circle_storage_work.byte_chunk else 16 in
              let next_bytes = Z.add !loaded_bytes (Z.of_int (String.length raw)) in
              let byte_work = if enhanced_update then
                Z.sub (Circle_storage_work.bytes_work next_bytes)
                  (Circle_storage_work.bytes_work !loaded_bytes)
              else Z.cdiv (Z.of_int (String.length raw)) (Z.of_int byte_chunk) in
              if not (charge byte_work) then
                fail "circle storage read effort exceeds limit"
              else (loaded_bytes := next_bytes;
                match Circles.stable_entry_of_yojson (Yojson.Safe.from_string raw) with
                | Error error -> fail error
                | Ok entry -> match entry.Circles.value with
                  | Circles.Blob_ref _ -> fail "circle stable storage contains non-inline values"
                  | Circles.Inline value ->
                    Hashtbl.replace values entry.raw_key value;
                    Lwt.return_unit))
            tree () in
      Lwt.return (Ok values))
      (function Read_refused error -> Lwt.return (Error error) | error -> Lwt.fail error)
  | None ->
  let tbl = Hashtbl.create 100 in
  let* entries = list_circle_stable_entries ?snapshot t circle_id in
  let inline_only = ref true in
  List.iter (fun entry ->
    match entry.Circles.value with
    | Circles.Inline value -> Hashtbl.replace tbl entry.raw_key value
    | Circles.Blob_ref _ -> inline_only := false
  ) entries;
  if !inline_only then Lwt.return (Ok tbl)
  else Lwt.return (Error "circle stable storage contains non-inline values")

let load_circle_stable_storage_page ?snapshot t circle_id ~limit =
  let* page = list_circle_stable_entries_page ?snapshot t circle_id ~limit in
  let rec inline_pairs acc = function
    | [] -> Ok (List.rev acc)
    | entry :: rest ->
      begin
        match entry.Circles.value with
        | Circles.Inline value ->
          inline_pairs ((entry.raw_key, value) :: acc) rest
        | Circles.Blob_ref _ ->
          Error "circle stable storage contains non-inline values"
      end
  in
  match inline_pairs [] page.entries with
  | Error e -> Lwt.return (Error e)
  | Ok pairs ->
    Lwt.return (Ok (pairs, page.total))

let save_circle_stable_storage t circle_id storage_tbl =
  let* () = remove_path t ["circles"; circle_id; "stable"; "by_hash"] in
  let pairs =
    Hashtbl.fold (fun raw_key value acc -> (raw_key, value) :: acc) storage_tbl []
    |> List.sort (fun (left, _) (right, _) -> String.compare left right)
  in
  let* () = Lwt_list.iter_s (fun (raw_key, value) ->
    save_circle_stable_entry t circle_id (Circles.make_stable_entry raw_key (Circles.Inline value))
  ) pairs in
  let* tree_opt = read_tree t ["circles"; circle_id; "stable"] in
  let stable_root =
    match tree_opt with
    | Some tree -> Irmin.Type.to_string Store.Hash.t (Store.Tree.hash tree)
    | None -> Circles.zero_hash_hex
  in
  let* () = write t ["circles"; circle_id; "stable_root"] stable_root in
  Lwt.return stable_root

let save_circle_stable_storage_checked t circle_id limits storage_tbl =
  match Circles.validate_stable_storage limits storage_tbl with
  | Error e -> Lwt.return (Error e)
  | Ok _ ->
    let* stable_root = save_circle_stable_storage t circle_id storage_tbl in
    Lwt.return (Ok stable_root)

let save_circle_asset_meta t circle_id (meta : Circles.asset_meta) =
  let json = Yojson.Safe.to_string (Circles.yojson_of_asset_meta meta) in
  write t ["circles"; circle_id; "assets"; "by_hash"; meta.path_key; "meta"] json

let get_circle_asset_meta ?snapshot t circle_id path_key =
  let* v = read ?snapshot t ["circles"; circle_id; "assets"; "by_hash"; path_key; "meta"] in
  match v with
  | None -> Lwt.return_none
  | Some s ->
    begin
      match Circles.asset_meta_of_yojson (Yojson.Safe.from_string s) with
      | Ok meta -> Lwt.return (Some meta)
      | Error _ -> Lwt.return_none
    end

let save_circle_asset_body_b64 t circle_id path_key body_b64 =
  write t ["circles"; circle_id; "assets"; "by_hash"; path_key; "body_b64"] body_b64

let get_circle_asset_body_b64 ?snapshot t circle_id path_key =
  read ?snapshot t ["circles"; circle_id; "assets"; "by_hash"; path_key; "body_b64"]

let get_circle_public_asset_at ~max_bytes snapshot circle_id raw_path =
  if max_bytes < 0 then Lwt.return (Error "circle asset size exceeds limit") else
  match Circles.path_key_of_raw_path raw_path with
  | Error message -> Lwt.return (Error message)
  | Ok (asset_path, path_key) ->
    let root = ["circles"; circle_id] in
    let asset_root = root @ ["assets"; "by_hash"; path_key] in
    let* browser_mode = read_snapshot snapshot (root @ ["browser"; "mode"]) in
    let* resource_mode = read_snapshot snapshot (root @ ["resources"; "mode"]) in
    let* meta_raw = read_snapshot snapshot (asset_root @ ["meta"]) in
    begin
      match browser_mode, resource_mode, meta_raw with
      | Some browser_mode, Some resource_mode, Some meta_raw ->
        let parsed =
          try Circles.asset_meta_of_yojson (Yojson.Safe.from_string meta_raw)
          with
          | Yojson.Json_error _ -> Error "circle asset metadata JSON refused"
          | Failure _ -> Error "circle asset metadata integer refused" in
        begin
          match parsed with
          | Ok meta when meta.Circles.size_bytes < 0L
              || meta.size_bytes > Int64.of_int max_bytes ->
            Lwt.return (Error "circle asset size exceeds limit")
          | Ok meta
            when meta.Circles.path_key = path_key
                 && meta.asset_path = asset_path ->
            let* body_b64 = read_snapshot snapshot (asset_root @ ["body_b64"]) in
            begin match body_b64 with
            | None -> Lwt.return (Error "circle asset missing")
            | Some body_b64 ->
              Lwt.return
                (Ok {
                   asset_path;
                   path_key;
                   browser_mode;
                   resource_mode;
                   meta;
                   body_b64;
                 })
            end
          | Ok _ -> Lwt.return (Error "circle asset metadata differs")
          | Error message -> Lwt.return (Error message)
        end
      | _ -> Lwt.return (Error "circle asset missing")
    end

type circle_program_snapshot = {
  runtime : string;
  code_hash : string;
  privacy_class : string;
  resource_mode : string;
  code_b64 : string;
}

let get_circle_program_at snapshot circle_id =
  let root = ["circles"; circle_id] in
  let* runtime = read_snapshot snapshot (root @ ["runtime"]) in
  let* code_hash = read_snapshot snapshot (root @ ["code_hash"]) in
  let* privacy_class = read_snapshot snapshot (root @ ["privacy"; "class"]) in
  let* resource_mode = read_snapshot snapshot (root @ ["resources"; "mode"]) in
  let* code_b64 = read_snapshot snapshot (root @ ["program"; "code_b64"]) in
  match runtime, code_hash, privacy_class, resource_mode, code_b64 with
  | Some runtime, Some code_hash, Some privacy_class, Some resource_mode,
    Some code_b64 ->
    Lwt.return
      (Ok { runtime; code_hash; privacy_class; resource_mode; code_b64 })
  | _ -> Lwt.return (Error "circle program snapshot missing")

let save_circle_asset_ciphertext_b64 t circle_id path_key ciphertext_b64 =
  write t ["circles"; circle_id; "assets"; "by_hash"; path_key; "ciphertext_b64"] ciphertext_b64

let get_circle_asset_ciphertext_b64 ?snapshot t circle_id path_key =
  read ?snapshot t ["circles"; circle_id; "assets"; "by_hash"; path_key; "ciphertext_b64"]

let save_circle_asset_resource_index t circle_id resource_key path_key =
  write t ["circles"; circle_id; "assets"; "resource_keys"; resource_key] path_key

let get_circle_asset_path_key_by_resource_key ?snapshot t circle_id resource_key =
  read ?snapshot t ["circles"; circle_id; "assets"; "resource_keys"; resource_key]

let set_circle_assets_root t circle_id assets_root =
  write t ["circles"; circle_id; "assets_root"] assets_root

let set_circle_stable_root t circle_id stable_root =
  write t ["circles"; circle_id; "stable_root"] stable_root

let set_circle_asset_usage_bytes t circle_id usage_bytes =
  write t ["circles"; circle_id; "assets"; "usage_bytes"] (Int64.to_string usage_bytes)

let get_circle_asset_usage_bytes t circle_id =
  let* v = read t ["circles"; circle_id; "assets"; "usage_bytes"] in
  match v with
  | Some s ->
    (try Lwt.return (Int64.of_string s) with _ -> Lwt.return 0L)
  | None -> Lwt.return 0L

let save_circle_program_code_b64 t circle_id code_b64 =
  write t ["circles"; circle_id; "program"; "code_b64"] code_b64

let get_circle_program_code_b64 ?snapshot t circle_id =
  read ?snapshot t ["circles"; circle_id; "program"; "code_b64"]

let update_circle_program t circle_id ~version ~code_hash ~code_b64 =
  let* () = write t ["circles"; circle_id; "version"] (Int64.to_string version) in
  let* () = write t ["circles"; circle_id; "code_hash"] code_hash in
  save_circle_program_code_b64 t circle_id code_b64

let save_circle_outbox_intent t circle_id (intent : Circles.outbox_intent) =
  let root = ["circles"; circle_id; "outbound"; "outbox"; intent.intent_id] in
  let json = Yojson.Safe.to_string (Circles.yojson_of_outbox_intent intent) in
  let* () = write t (root @ ["meta"]) json in
  let* () = write t (root @ ["status"]) (Circles.string_of_outbox_status Circles.Open) in
  match intent.delivery_key_id with
  | Some key_id ->
    write t ["circles"; circle_id; "outbound"; "by_delivery_key"; key_id; "intents"; intent.intent_id] "1"
  | None ->
    Lwt.return_unit

let circle_outbox_claim_root circle_id intent_id relay_id =
  ["circles"; circle_id; "outbound"; "outbox"; intent_id; "claims"; relay_id]

let circle_outbox_claim_resolution_root circle_id intent_id relay_id =
  circle_outbox_claim_root circle_id intent_id relay_id @ ["resolution"]

let save_circle_outbox_claim_for_relay t circle_id (claim : Circles.relay_claim) =
  let root = circle_outbox_claim_root circle_id claim.intent_id claim.relay_id in
  let json = Yojson.Safe.to_string (Circles.yojson_of_relay_claim claim) in
  write t (root @ ["meta"]) json

let clear_circle_outbox_claim_resolution t circle_id intent_id relay_id =
  remove_path t (circle_outbox_claim_resolution_root circle_id intent_id relay_id)

let save_circle_outbox_claim t circle_id (claim : Circles.relay_claim) =
  let root = ["circles"; circle_id; "outbound"; "outbox"; claim.intent_id; "claim"] in
  let json = Yojson.Safe.to_string (Circles.yojson_of_relay_claim claim) in
  let* () = save_circle_outbox_claim_for_relay t circle_id claim in
  let* () = clear_circle_outbox_claim_resolution t circle_id claim.intent_id claim.relay_id in
  write t (root @ ["meta"]) json

let save_circle_outbox_claim_resolution t circle_id relay_id (resolution : Circles.outbox_resolution) =
  let root = circle_outbox_claim_resolution_root circle_id resolution.intent_id relay_id in
  let json = Yojson.Safe.to_string (Circles.yojson_of_outbox_resolution resolution) in
  write t (root @ ["meta"]) json

let save_circle_outbox_resolution t circle_id (resolution : Circles.outbox_resolution) =
  let root = ["circles"; circle_id; "outbound"; "outbox"; resolution.intent_id; "resolution"] in
  let json = Yojson.Safe.to_string (Circles.yojson_of_outbox_resolution resolution) in
  write t (root @ ["meta"]) json

let get_circle_outbox_intent ?snapshot t circle_id intent_id =
  let* v = read ?snapshot t ["circles"; circle_id; "outbound"; "outbox"; intent_id; "meta"] in
  match v with
  | None -> Lwt.return_none
  | Some s ->
    begin
      match Circles.outbox_intent_of_yojson (Yojson.Safe.from_string s) with
      | Ok intent -> Lwt.return (Some intent)
      | Error _ -> Lwt.return_none
    end

let get_circle_outbox_claim t circle_id intent_id =
  let* v = read t ["circles"; circle_id; "outbound"; "outbox"; intent_id; "claim"; "meta"] in
  match v with
  | None -> Lwt.return_none
  | Some s ->
    begin
      match Circles.relay_claim_of_yojson (Yojson.Safe.from_string s) with
      | Ok claim -> Lwt.return (Some claim)
      | Error _ -> Lwt.return_none
    end

let get_circle_outbox_claim_for_relay ?snapshot t circle_id intent_id relay_id =
  let* v = read ?snapshot t (circle_outbox_claim_root circle_id intent_id relay_id @ ["meta"]) in
  match v with
  | None -> Lwt.return_none
  | Some s ->
    begin
      match Circles.relay_claim_of_yojson (Yojson.Safe.from_string s) with
      | Ok claim -> Lwt.return (Some claim)
      | Error _ -> Lwt.return_none
    end

let list_circle_outbox_claims ?snapshot t circle_id intent_id =
  let* tree_opt = read_tree ?snapshot t ["circles"; circle_id; "outbound"; "outbox"; intent_id; "claims"] in
  match tree_opt with
  | None -> Lwt.return []
  | Some tree ->
    let* entries = Store.Tree.list tree [] in
    let* claims =
      Lwt_list.filter_map_s
        (fun (relay_id, _) -> get_circle_outbox_claim_for_relay ?snapshot t circle_id intent_id relay_id)
        entries in
    Lwt.return claims

let get_circle_outbox_claim_resolution ?snapshot t circle_id intent_id relay_id =
  let* v = read ?snapshot t (circle_outbox_claim_resolution_root circle_id intent_id relay_id @ ["meta"]) in
  match v with
  | None -> Lwt.return_none
  | Some s ->
    begin
      match Circles.outbox_resolution_of_yojson (Yojson.Safe.from_string s) with
      | Ok resolution -> Lwt.return (Some resolution)
      | Error _ -> Lwt.return_none
    end

let list_circle_outbox_claim_resolutions ?snapshot t circle_id intent_id =
  let* tree_opt = read_tree ?snapshot t ["circles"; circle_id; "outbound"; "outbox"; intent_id; "claims"] in
  match tree_opt with
  | None -> Lwt.return []
  | Some tree ->
    let* entries = Store.Tree.list tree [] in
    let* resolutions =
      Lwt_list.filter_map_s
        (fun (relay_id, _) -> get_circle_outbox_claim_resolution ?snapshot t circle_id intent_id relay_id)
        entries in
    Lwt.return resolutions

let get_circle_outbox_resolution ?snapshot t circle_id intent_id =
  let* v = read ?snapshot t ["circles"; circle_id; "outbound"; "outbox"; intent_id; "resolution"; "meta"] in
  match v with
  | None -> Lwt.return_none
  | Some s ->
    begin
      match Circles.outbox_resolution_of_yojson (Yojson.Safe.from_string s) with
      | Ok resolution -> Lwt.return (Some resolution)
      | Error _ -> Lwt.return_none
    end

let get_circle_outbox_status ?snapshot t circle_id intent_id =
  let* v = read ?snapshot t ["circles"; circle_id; "outbound"; "outbox"; intent_id; "status"] in
  match v with
  | None -> Lwt.return_none
  | Some s ->
    begin
      match Circles.outbox_status_of_string s with
      | Ok status -> Lwt.return (Some status)
      | Error _ -> Lwt.return_none
    end

let set_circle_outbox_status t circle_id intent_id status =
  write t ["circles"; circle_id; "outbound"; "outbox"; intent_id; "status"]
    (Circles.string_of_outbox_status status)

let list_circle_outbox_intents_by_delivery_key t circle_id key_id =
  let* tree_opt = read_tree t ["circles"; circle_id; "outbound"; "by_delivery_key"; key_id; "intents"] in
  match tree_opt with
  | None -> Lwt.return []
  | Some tree ->
    let* entries = Store.Tree.list tree [] in
    Lwt.return (entries |> List.map fst |> List.sort_uniq String.compare)

let save_circle_ingress_policy_hash t circle_id policy_hash =
  write t ["circles"; circle_id; "ingress"; "policy_hash"] policy_hash

let get_circle_ingress_policy_hash t circle_id =
  read t ["circles"; circle_id; "ingress"; "policy_hash"]

let save_circle_ingress_packet t circle_id (packet : Circles.ingress_packet) =
  let root = ["circles"; circle_id; "ingress"; "packets"; packet.intent_id] in
  let json = Yojson.Safe.to_string (Circles.yojson_of_ingress_packet packet) in
  write t (root @ ["meta"]) json

let get_circle_ingress_packet ?snapshot t circle_id intent_id =
  let* v = read ?snapshot t ["circles"; circle_id; "ingress"; "packets"; intent_id; "meta"] in
  match v with
  | None -> Lwt.return_none
  | Some s ->
    begin
      match Circles.ingress_packet_of_yojson (Yojson.Safe.from_string s) with
      | Ok (packet : Circles.ingress_packet) -> Lwt.return (Some packet)
      | Error _ -> Lwt.return_none
    end

let get_meta t key =
  read t ["meta"; key]

let set_meta t key value =
  write t ["meta"; key] value

let state_hash t =
  let* head = Store.Head.find t.store in
  match head with
  | Some commit ->
    let tree = Store.Commit.tree commit in
    let hash = Store.Tree.hash tree in
    Lwt.return (Irmin.Type.to_string Store.Hash.t hash)
  | None -> Lwt.return "empty"

let get_head_hash t =
  let* head = Store.Head.find t.store in
  match head with
  | Some commit ->
    let tree = Store.Commit.tree commit in
    Lwt.return (Some (Irmin.Type.to_string Store.Hash.t (Store.Tree.hash tree)))
  | None -> Lwt.return_none

let get_batch_tree_hash t =
  match t.batch_tree with
  | Some tree ->
    Lwt.return (Some (Irmin.Type.to_string Store.Hash.t (Store.Tree.hash tree)))
  | None -> Lwt.return_none

let get_tree_hash_at_path t path =
  let* tree_opt = read_tree t path in
  match tree_opt with
  | Some tree ->
    Lwt.return (Some (Irmin.Type.to_string Store.Hash.t (Store.Tree.hash tree)))
  | None -> Lwt.return_none

let dump_batch_subtree_hashes t =
  match t.batch_tree with
  | None -> Lwt.return []
  | Some tree ->
    let* entries = Store.Tree.list tree [] in
    Lwt_list.map_s (fun (name, _) ->
      let* sub_opt = Store.Tree.find_tree tree [name] in
      match sub_opt with
      | Some sub ->
        let h = Irmin.Type.to_string Store.Hash.t (Store.Tree.hash sub) in
        Lwt.return (name, h)
      | None -> Lwt.return (name, "<none>")
    ) entries

let dump_batch_meta_pairs t =
  match t.batch_tree with
  | None -> Lwt.return []
  | Some tree ->
    let* meta_opt = Store.Tree.find_tree tree ["meta"] in
    match meta_opt with
    | None -> Lwt.return []
    | Some meta_tree ->
      let* entries = Store.Tree.list meta_tree [] in
      Lwt_list.map_s (fun (name, _) ->
        let* v = Store.Tree.find meta_tree [name] in
        Lwt.return (name, Option.value ~default:"<none>" v)
      ) entries

let get_commit_hash t =
  let* head = Store.Head.find t.store in
  match head with
  | Some commit ->
    Lwt.return (Some (Irmin.Type.to_string Store.Hash.t (Store.Commit.hash commit)))
  | None -> Lwt.return_none

type integrity_result = {
  ok : bool;
  head_hash : string;
  accounts_sampled : int;
  accounts_ok : int;
  errors : string list;
}

let root_fault_prefix = "event = saved_root_mismatch "

let inspect_accounts head_tree account_read =
  let find = Store.Tree.find head_tree in
  let find_tree = Store.Tree.find_tree head_tree in
  let* accounts = find_tree ["accounts"] in
  match accounts with
  | None -> Lwt.return (0, 0, ["accounts subtree missing"])
  | Some tree ->
    Store.Tree.fold ~depth:(`Eq 2) ~contents:(fun path raw (sampled, count, errors as totals) ->
      match path with
      | [addr; "data"] ->
        let error kind reason =
          let fault = Printf.sprintf "account %s: %s decode failed: %s" addr kind reason in
          Lwt.return (sampled + 1, count, fault :: errors) in
        (match Account_pack.data raw with
         | Error reason -> error "json" reason
         | Ok data ->
           let* account = account_from find find_tree addr data in
           match account with
           | Error reason -> error "storage" reason
           | Ok account ->
             if addr <> "" then account_read addr account;
             Lwt.return (sampled + 1, count + 1, errors))
      | _ -> Lwt.return totals) tree (0, 0, [])

let inspect_head t commit (sampled, count, faults) =
  let tree = Store.Commit.tree commit in
  let head_hash = Irmin.Type.to_string Store.Hash.t (Store.Tree.hash tree) in
  let* epoch = Store.Tree.find tree ["meta"; "last_epoch"] in
  let faults = match epoch with
    | None -> "meta/last_epoch missing" :: faults
    | Some value when Option.is_none (int_of_string_opt value) ->
      ("meta/last_epoch corrupt: " ^ value) :: faults
    | Some _ -> faults in
  let saved_root =
    if Sys.file_exists t.state_root_file then begin
      let input = open_in_bin t.state_root_file in
      Some (Fun.protect ~finally:(fun () -> close_in input) (fun () -> input_line input))
    end else None in
  let faults = match saved_root with
    | Some expected when expected <> head_hash ->
      Printf.sprintf "%ssaved = %s actual = %s" root_fault_prefix expected head_hash :: faults
    | _ -> faults in
  Lwt.return {ok = faults = []; head_hash; accounts_sampled = sampled; accounts_ok = count;
    errors = List.rev faults}

let missing_head = {ok = false; head_hash = ""; accounts_sampled = 0; accounts_ok = 0;
  errors = ["event = store_integrity reason = head_missing"]}

let verify_integrity t =
  let* head = Store.Head.find t.store in
  match head with
  | None -> Lwt.return missing_head
  | Some commit ->
    let* result = inspect_accounts (Store.Commit.tree commit) (fun _ _ -> ()) in
    inspect_head t commit result

let startup_accounts t build =
  let load = function
    | None -> Lwt.return ((0, 0, []), build [])
    | Some commit ->
      let rows = ref [] in
      let* (sampled, count, faults as result) = inspect_accounts (Store.Commit.tree commit)
        (fun addr account -> rows := (addr, account) :: !rows) in
      if sampled <> count then failwith (List.hd faults);
      Lwt.return (result, build (List.rev !rows)) in
  let key = Option.map (fun commit -> Irmin.Type.to_string Store.Hash.t (Store.Commit.hash commit)) in
  let* before = Store.Head.find t.store in
  let identity = key before in
  let* (checked, first) = load before in
  let verify () =
    let* head = Store.Head.find t.store in
    match head with
    | None -> Lwt.return (missing_head, first)
    | Some commit ->
      let* result, ledger = if key head = identity then Lwt.return (checked, first) else load head in
      let* report = inspect_head t commit result in
      Lwt.return (report, ledger) in
  Lwt.return (first, verify)

let save_state_root t =
  let* h = state_hash t in
  if h <> "empty" then begin
    let staged = t.state_root_file ^ ".staged" in
    let channel = open_out_bin staged in
    Fun.protect ~finally:(fun () -> close_out_noerr channel) (fun () ->
      output_string channel h;
      flush channel;
      Unix.fsync (Unix.descr_of_out_channel channel);
      close_out channel);
    Unix.rename staged t.state_root_file;
    let fd = Unix.openfile (Filename.dirname t.state_root_file)
      [Unix.O_RDONLY; Unix.O_CLOEXEC] 0 in
    Fun.protect ~finally:(fun () -> Unix.close fd) (fun () -> Unix.fsync fd);
    Lwt.return_unit
  end else Lwt.return_unit

let account_count t =
  let count = ref 0 in
  let* tree_opt = read_tree t ["accounts"] in
  let* () = match tree_opt with
   | None -> Lwt.return ()
   | Some tree ->
     Store.Tree.fold
       ~depth:(`Eq 1)
       ~tree:(fun _path _subtree () ->
         incr count; Lwt.return_unit)
       tree () in
  Lwt.return !count

let txs_by_epoch t epoch_id =
  let hashes = ref [] in
  let* tree_opt = read_tree t ["index"; "by_epoch"; string_of_int epoch_id] in
  let* () = match tree_opt with
   | None -> Lwt.return ()
   | Some tree ->
     Store.Tree.fold
       ~depth:(`Eq 1)
       ~contents:(fun kpath _value () ->
         (match kpath with
          | [h] -> hashes := h :: !hashes
          | _ -> ());
         Lwt.return_unit)
       tree () in
  Lwt.return !hashes

let txs_by_epoch_full t epoch_id =
  let* hashes = txs_by_epoch t epoch_id in
  Lwt_list.filter_map_s (fun hash ->
    let* v = read t ["txs"; hash] in
    match v with
    | Some tj -> Lwt.return (Some (hash, tj))
    | None -> Lwt.return_none
  ) hashes

let iter_subtree t path f =
  let* tree_opt = read_tree t path in
  match tree_opt with
  | None -> Lwt.return_unit
  | Some tree ->
    Store.Tree.fold
      ~depth:(`Eq 1)
      ~contents:(fun kpath value () ->
        (match kpath with
         | [key] -> f key value
         | _ -> ());
        Lwt.return_unit)
      tree ()

let public_refs dir each = match dir with
  | None -> Lwt.return_unit
  | Some tree ->
    let* kind = Store.Tree.kind tree [] in
    if kind <> Some `Node then invalid_arg "public key directory expected";
    let* rows = Store.Tree.seq tree [] in
    let rec next rows = match rows () with
      | Seq.Nil -> Lwt.return_unit
      | Seq.Cons ((address, entry), rest) ->
        let* value = Store.Tree.find entry [] in
        (match value with
         | Some hash when Crypto.Address.is_valid_address address && key_digest hash -> each address hash
         | _ -> invalid_arg "invalid opening key reference");
        next rest in
    next rows

type pvac_blob_check = {
  keyed : int;
  missing : string list;
  corrupt : string list;
}

let blob_stream_hash path =
  let buffer = Bytes.create 65536 in
  let rec feed channel state =
    match In_channel.input channel buffer 0 (Bytes.length buffer) with
    | 0 -> Digestif.SHA256.to_hex (Digestif.SHA256.get state)
    | count -> feed channel (Digestif.SHA256.feed_bytes state ~len:count buffer) in
  try Some (In_channel.with_open_bin path (fun channel -> feed channel Digestif.SHA256.empty))
  with Sys_error _ -> None

let digest_fault hash = function
  | None -> Some `Missing
  | Some digest when String.equal digest hash -> None
  | Some _ -> Some `Corrupt

let blob_digest_fault t hash =
  match file_source t (pvac_blob_path t hash) with
  | `View stored -> digest_fault hash (Option.map pvac_hash stored)
  | `Disk path ->
    match Unix.stat path with
    | { Unix.st_kind = Unix.S_REG; _ } -> digest_fault hash (blob_stream_hash path)
    | _ -> Some `Corrupt
    | exception Unix.Unix_error _ -> Some `Missing

let blob_size_fault ~sized t hash =
  match file_source t (pvac_blob_path t hash) with
  | `View None -> Some `Missing
  | `View (Some blob) -> if sized (String.length blob) then None else Some `Corrupt
  | `Disk path ->
    match Unix.stat path with
    | { Unix.st_kind = Unix.S_REG; st_size; _ } when sized st_size -> None
    | _ -> Some `Corrupt
    | exception Unix.Unix_error _ -> Some `Missing

let pvac_key_refs t =
  let wallet = ref [] in
  let opening = ref [] in
  let keep refs addr hash = refs := (addr, hash) :: !refs in
  let* () = iter_subtree t ["pvac_hashes"] (fun addr hash -> if hash <> "none" then keep wallet addr hash) in
  let* dir = read_tree t ["pvac_hashes"; "opening"] in
  let+ () = public_refs dir (keep opening) in
  !wallet, !opening

let blob_report wallet faults =
  let pick wanted =
    List.filter_map (fun (addr, fault) -> if fault = wanted then Some addr else None) faults
    |> List.sort String.compare in
  {keyed = List.length wallet; missing = pick `Missing; corrupt = pick `Corrupt}

let inspect_pvac_refs ~opening t =
  let+ wallet, refs = pvac_key_refs t in
  let fault check (addr, hash) =
    Option.map (fun found -> addr, found) (if key_digest hash then check t hash else Some `Corrupt) in
  blob_report wallet (List.filter_map (fault blob_digest_fault) wallet @ List.filter_map (fault opening) refs)

let inspect_pvac_blobs t = inspect_pvac_refs ~opening:blob_digest_fault t

let inspect_pvac_start ~sized t = inspect_pvac_refs ~opening:(blob_size_fault ~sized) t

let registered_pvac_hashes t =
  let hashes = ref [] in
  let add _ hash = if hash <> "none" then hashes := hash :: !hashes in
  let* () = iter_subtree t ["pvac_hashes"] add in
  let* dir = read_tree t ["pvac_hashes"; "opening"] in
  let* () = public_refs dir add in
  Lwt.return (List.sort_uniq String.compare !hashes)

type bulk_tree = Store.tree

let begin_bulk t =
  Store.get_tree t.store []

let bulk_add tree path value =
  Store.Tree.add tree path value

let commit_bulk t tree msg =
  let info = make_info msg in
  let* result = Store.set_tree t.store ~info [] tree in
  (match result with
   | Ok () -> Lwt.return_unit
   | Error e ->
     let errmsg = Printf.sprintf "Irmin commit_bulk failed msg = %s: %s" msg
       (Fmt.to_to_string (Irmin.Type.pp_json Store.write_error_t) e) in
     Octra_log.fatal "irmin"
       "event = bulk_commit_failed message = %s error = %s"
       msg
       (Fmt.to_to_string (Irmin.Type.pp_json Store.write_error_t) e);
     Lwt.fail (Irmin_write_failed errmsg))

type compact_store_result = {
  commit_hash : string;
  tree_hash : string;
}

let create_compact_store t ~expected_commit ~target =
  let exists path =
    try ignore (Unix.lstat path); true with
    | Unix.Unix_error (Unix.ENOENT, _, _) -> false
  in
  match Irmin.Type.of_string Store.Hash.t expected_commit with
  | Error _ -> Lwt.return (Error "source Irmin commit hash is invalid")
  | Ok hash when Irmin.Type.to_string Store.Hash.t hash <> expected_commit ->
      Lwt.return (Error "source Irmin commit hash is not exact")
  | Ok hash ->
      let* commit = Store.Commit.of_hash t.repo hash in
      match commit with
      | None -> Lwt.return (Error "source Irmin commit is unavailable")
      | Some commit ->
        if exists target then
          Lwt.return (Error "compact Irmin target already exists")
        else
          let commit_hash =
            Irmin.Type.to_string Store.Hash.t (Store.Commit.hash commit)
          in
          let tree_hash =
            Irmin.Type.to_string Store.Hash.t
              (Store.Tree.hash (Store.Commit.tree commit))
          in
          Lwt.catch
            (fun () ->
              let source = Unix.realpath t.store_path in
              let target = Filename.concat (Unix.realpath (Filename.dirname target))
                (Filename.basename target) in
              if source = target || String.starts_with ~prefix:(source ^ "/") target then
                invalid_arg "copy target is inside source";
              let rec reserve attempt =
                if attempt > 32 then failwith "copy work paths occupied";
                let path = target ^ ".next" ^
                  (if attempt = 0 then "" else "." ^ string_of_int attempt) in
                try Unix.mkdir path 0o700; path with
                | Unix.Unix_error (Unix.EEXIST, _, _) -> reserve (attempt + 1) in
              let staged = reserve 0 in
              let path = Filename.concat staged "store" in
              let* compact = open_store ~sync:false path in
              let* result = Lwt.finalize
                (fun () ->
                  let root_key = match Store.Tree.key (Store.Commit.tree commit) with
                    | Some (`Node _ as key) -> key
                    | _ -> failwith "copy root key is unavailable"
                  in
                  let imported = Store.Snapshot.Import.v
                    ~on_disk:(`Path (Filename.concat staged "import")) compact.repo in
                  let root = ref None in
                  let* () = Lwt.finalize (fun () ->
                    let* _ = Store.Snapshot.export
                      ~on_disk:(`Path (Filename.concat staged "export")) t.repo
                      (fun item ->
                        let* key = Store.Snapshot.Import.save_elt imported item in
                        root := Some key;
                        Lwt.return_unit)
                      ~root_key in
                    Lwt.return_unit)
                    (fun () ->
                      Store.Snapshot.Import.close imported compact.repo;
                      Lwt.return_unit)
                  in
                  let key = match !root with
                    | Some key -> key
                    | None -> failwith "copy root is absent"
                  in
                  let* tree = Store.Tree.of_key compact.repo (`Node key) in
                  let tree = match tree with
                    | Some tree -> tree
                    | None -> failwith "copy tree is absent"
                  in
                  let parents = Store.Commit.parents commit
                    |> List.map (fun key -> Irmin_pack_unix.Pack_key.(v_indexed (to_hash key))) in
                  let* restored = Store.Commit.v compact.repo
                    ~info:(Store.Commit.info commit) ~parents tree in
                  if Store.Commit.hash restored <> Store.Commit.hash commit then
                    Lwt.fail_with "copy commit differs"
                  else if Store.Tree.hash tree <> Store.Tree.hash (Store.Commit.tree commit) then
                    Lwt.fail_with "copy root differs"
                  else
                    let* () = Store.Head.set compact.store restored in
                    Store.flush compact.repo;
                    Lwt.return (Ok { commit_hash; tree_hash }))
                (fun () -> close compact) in
              let* verified = open_store ~readonly:true path in
              let* () = Lwt.finalize (fun () ->
                let* copied_commit = get_commit_hash verified in
                let* copied_root = get_head_hash verified in
                if copied_commit <> Some commit_hash then Lwt.fail_with "copy commit differs"
                else if copied_root <> Some tree_hash then Lwt.fail_with "copy root differs"
                else Lwt.return_unit)
                (fun () -> close verified) in
              let rec sync_path path =
                (match (Unix.lstat path).Unix.st_kind with
                 | Unix.S_DIR ->
                   Sys.readdir path |> Array.iter (fun name -> sync_path (Filename.concat path name))
                 | Unix.S_REG -> ()
                 | _ -> failwith "copy file kind is invalid");
                let fd = Unix.openfile path [Unix.O_RDONLY] 0 in
                Fun.protect ~finally:(fun () -> Unix.close fd) (fun () -> Unix.fsync fd) in
              sync_path path;
              fsync_dir staged;
              if exists target then Lwt.fail_with "copy target already exists"
              else begin
                Unix.rename path target;
                fsync_dir (Filename.dirname target);
                Unix.rmdir staged;
                Lwt.return result
              end)
            (fun exn ->
              Lwt.return
                (Error ("compact Irmin export failed: " ^ Printexc.to_string exn)))

type epoch_binding = {
  commit : string;
  root : string;
}

let epoch_binding t epoch_id =
  let branch = Printf.sprintf "epoch_%d" epoch_id in
  let* commit = Store.Branch.find t.repo branch in
  match commit with
  | None -> Lwt.return_error "epoch Irmin binding is unavailable"
  | Some commit ->
      Lwt.return_ok {
        commit = Irmin.Type.to_string Store.Hash.t (Store.Commit.hash commit);
        root =
          Irmin.Type.to_string Store.Hash.t
            (Store.Tree.hash (Store.Commit.tree commit));
      }

let tag_epoch t epoch_id =
  Lwt_mutex.with_lock t.tag_lock (fun () ->
    let* head = Store.Head.find t.store in
    match head with
    | Some commit ->
      let branch = Printf.sprintf "epoch_%d" epoch_id in
      let* () = Store.Branch.set t.repo branch commit in
      t.tags <- add_tag epoch_id t.tags;
      Lwt.return_unit
    | None -> Lwt.return_unit)

let rollback_to_epoch t epoch_id =
  Lwt_mutex.with_lock t.tag_lock (fun () ->
    if t.gc_planning || not (Store.Gc.is_finished t.repo) then
      Lwt.return_error "epoch rollback blocked by pack collection"
    else if Option.is_some t.batch_tree then
      Lwt.return_error "epoch rollback blocked by active batch"
    else
      let branch = Printf.sprintf "epoch_%d" epoch_id in
      let* commit_opt = Store.Branch.find t.repo branch in
      match commit_opt with
      | None -> Lwt.return_error (Printf.sprintf "epoch %d tag not found" epoch_id)
      | Some commit ->
        t.split_epoch <- None;
        t.gc_need <- None;
        let* () = clear_splits t.repo t.store_path in
        let* () = Store.Head.set t.store commit in
        Store.flush t.repo;
        sync_branches t.store_path;
        Lwt.return_ok ())

let drop_epoch_tags_after t epoch_id =
  Lwt_mutex.with_lock t.tag_lock (fun () ->
    let rec loop removed seq =
      match seq () with
      | Seq.Nil ->
        Store.flush t.repo;
        Lwt.return removed
      | Seq.Cons (epoch, rest) when epoch <= epoch_id ->
        loop removed rest
      | Seq.Cons (epoch, rest) ->
        let* () =
          Store.Branch.remove t.repo (Printf.sprintf "epoch_%d" epoch)
        in
        t.tags <- drop_tag epoch t.tags;
        let removed = removed + 1 in
        let* () =
          if removed mod 256 = 0 then Lwt.pause () else Lwt.return_unit
        in
        loop removed rest
    in
    loop 0 (Int_set.to_seq t.tags.ids))

let read_at_epoch t epoch_id path =
  let branch = Printf.sprintf "epoch_%d" epoch_id in
  let* commit_opt = Store.Branch.find t.repo branch in
  match commit_opt with
  | None -> Lwt.return_none
  | Some commit ->
    let tree = Store.Commit.tree commit in
    Store.Tree.find tree path

let list_epoch_tags t =
  Lwt_mutex.with_lock t.tag_lock (fun () ->
    let rec loop read acc seq =
      match seq () with
      | Seq.Nil -> Lwt.return (List.rev acc)
      | Seq.Cons (epoch, rest) ->
        let read = read + 1 in
        let* () =
          if read mod 256 = 0 then Lwt.pause () else Lwt.return_unit
        in
        loop read (epoch :: acc) rest
    in
    loop 0 [] (Int_set.to_seq t.tags.ids))

let epoch_tag_stats t =
  Lwt_mutex.with_lock t.tag_lock (fun () ->
    Lwt.return (t.tags.count, t.tags.min_epoch, t.tags.max_epoch))

type gc_start =
  | Gc_started of { floor : int; removed : int }
  | Gc_split of int
  | Gc_wait of int
  | Gc_space of { free : int64; need : int64 }
  | Gc_busy
  | Gc_off
  | Gc_missing of int
  | Gc_error of string

let gc_keep_default = 8192
let gc_keep_min = 4096
let gc_keep_max = 65_536

let gc_keep_epochs_of env =
  match env "OCTRA_GC_KEEP_EPOCHS" with
  | None -> Ok (Some gc_keep_default)
  | Some "all" -> Ok None
  | Some raw ->
    begin
      match int_of_string_opt (String.trim raw) with
      | Some value when value >= gc_keep_min && value <= gc_keep_max ->
        Ok (Some value)
      | _ ->
        Error
          (Printf.sprintf
             "OCTRA_GC_KEEP_EPOCHS must be all or in %d..%d"
             gc_keep_min
             gc_keep_max)
    end

let gc_keep_epochs =
  match gc_keep_epochs_of Sys.getenv_opt with
  | Ok value -> value
  | Error reason -> invalid_arg reason

let gc_reserve = Int64.shift_left 1L 33

let pack_gc_status t =
  Lwt_mutex.with_lock t.tag_lock (fun () ->
    Lwt.return
      (t.split_epoch, Option.is_some gc_keep_epochs && Store.Gc.is_allowed t.repo,
       t.gc_planning || not (Store.Gc.is_finished t.repo),
       Option.map (fun size -> size.need) t.gc_need))

external disk_free : string -> int64 = "octra_disk_free"

let sat_add left right =
  if Int64.compare left (Int64.sub Int64.max_int right) > 0 then Int64.max_int
  else Int64.add left right

let sat_mul left right =
  if left = 0L || right = 0L then 0L
  else if Int64.compare left (Int64.div Int64.max_int right) > 0 then
    Int64.max_int
  else
    Int64.mul left right

type gc_measure = {
  records : int64;
  bytes : int64;
}

let path_measure path =
  List.fold_left (fun total part ->
    sat_add total (Int64.of_int (String.length part + 4))
  ) 5L path

let measure_tree tree =
  let records = ref 1L in
  let bytes = ref 512L in
  let add path value_bytes =
    records := sat_add !records 1L;
    bytes := sat_add !bytes (sat_add (path_measure path) value_bytes);
    if Int64.rem !records 4096L = 0L then Lwt.pause ()
    else Lwt.return_unit
  in
  let* () =
    Store.Tree.fold
      ~uniq:`True
      ~pre:(fun path steps () ->
        Lwt_list.iter_s (fun step -> add (path @ [step]) 64L) steps)
      ~tree:(fun path _ () -> add path 0L)
      ~contents:(fun path value () ->
        add path (Int64.of_int (String.length value + 4)))
      tree
      ()
  in
  Lwt.return { records = !records; bytes = !bytes }

let gc_space_need measure =
  if measure.bytes < 0L || measure.records < 0L then
    invalid_arg "GC measure is negative";
  sat_add
    gc_reserve
    (sat_add measure.bytes (sat_mul measure.records 24L))

type gc_pack_stamp = {
  generation : int;
  suffix_start : int64;
  end_offset : int64;
}

let get_pack_stamp t =
  let fm = Store.Internal.file_manager t.repo in
  let dispatcher = Store.Internal.dispatcher t.repo in
  if Option.is_some (Store.Internal.File_manager.lower fm) then
    failwith "GC measure requires upper storage";
  {
    generation = Store.Internal.File_manager.generation fm;
    suffix_start = Optint.Int63.to_int64
      (Store.Internal.Dispatcher.suffix_start_offset dispatcher);
    end_offset = Optint.Int63.to_int64
      (Store.Internal.Dispatcher.end_offset dispatcher);
  }

let gc_file_measure ~prefix_bytes stamp =
  if prefix_bytes < 0L || stamp.suffix_start < 0L
     || stamp.end_offset < stamp.suffix_start then None
  else
    let bytes = sat_add prefix_bytes (Int64.sub stamp.end_offset stamp.suffix_start) in
    let records = Int64.div bytes (Int64.of_int (Store.Hash.hash_size + 1)) in
    Some { records; bytes }

let gc_pack_files t stamp =
  let fm = Store.Internal.file_manager t.repo in
  let prefix = match Store.Internal.File_manager.prefix fm, stamp.generation with
    | None, 0 -> Some 0L
    | None, _ -> None
    | Some _, generation ->
      let path = Irmin_pack.Layout.V4.prefix ~root:t.store_path ~generation in
      begin match Unix.LargeFile.stat path with
      | stat when stat.Unix.LargeFile.st_kind = Unix.S_REG ->
        Some stat.Unix.LargeFile.st_size
      | _ -> None
      | exception Unix.Unix_error _ -> None
      end in
  Option.bind prefix (fun prefix_bytes -> gc_file_measure ~prefix_bytes stamp)

let gc_pack_walk ~path ~stamp ~hash ~offset ~length =
  let module P = Irmin_pack_unix in
  let module Fm = Store.Internal.File_manager in
  let module D = P.Dispatcher.Make (Fm) in
  let module H = Store.Hash in
  let module K = P.Pack_key.Make (H) in
  let module Schema = Irmin.Schema.KV (Irmin.Contents.String) in
  let module N = Schema.Node (K) (K) in
  let module I = Irmin_pack.Inode.Make_internal (Conf) (H) (K) (N) in
  let module Raw = P.Pack_store.Make (Fm) (D) (H) (I.Raw) (Fm.Errs) in
  let module Nodes = P.Inode.Make_persistent (H) (N) (I) (Raw) in
  let module C = struct
    include Schema.Commit (K) (K)
    module Info = Schema.Info
  end in
  let module Value = P.Pack_value.Of_commit (H) (K) (C) in
  let module Commits = P.Pack_store.Make (Fm) (D) (H) (Value) (Fm.Errs) in
  let module Offsets = Map.Make (Int64) in
  let module Late = Set.Make (Int64) in
  let config = Irmin_pack.Conf.init ~readonly:true ~lru_max_memory:(Some 0)
    ~indexing_strategy:Irmin_pack.Indexing_strategy.minimal path in
  let fm = Fm.open_ro config |> Fm.Errs.raise_if_error in
  Fun.protect
    ~finally:(fun () -> Fm.close fm |> Fm.Errs.raise_if_error)
    (fun () ->
      if Option.is_some (Fm.lower fm) then
        failwith "GC measure requires upper storage";
      let dispatcher = D.v fm |> Fm.Errs.raise_if_error in
      if Fm.generation fm <> stamp.generation
         || Optint.Int63.to_int64 (D.suffix_start_offset dispatcher) <> stamp.suffix_start
         || Optint.Int63.to_int64 (D.end_offset dispatcher) < stamp.end_offset then
        failwith "GC read view changed";
      let dict = Fm.dict fm in
      let lru = P.Lru.create config in
      let nodes = Nodes.v ~config ~fm ~dict ~dispatcher ~lru in
      let commits = Commits.v ~config ~fm ~dict ~dispatcher ~lru in
      let check_entry off len =
        if off < 0L || len < H.hash_size + 1
           || Int64.of_int len > stamp.end_offset
           || off > Int64.sub stamp.end_offset (Int64.of_int len) then
          failwith "GC entry outside captured range" in
      check_entry offset length;
      let target = Commits.key_of_offset commits (Optint.Int63.of_int64 offset) in
      let target_length = Commits.get_length commits target in
      let target_offset = Optint.Int63.to_int64 (Commits.get_offset commits target) in
      if target_length <> length || target_offset <> offset
         || not (Irmin.Type.(unstage (equal H.t)) (P.Pack_key.to_hash target) hash) then
        failwith "GC target location changed";
      let pending = ref (Offsets.singleton offset `Commit) in
      let late = ref Late.empty in
      let lowest = ref Int64.max_int in
      let ranges = P.Ranges.make () in
      let schedule kind key get_offset =
        let off = Optint.Int63.to_int64 (get_offset key) in
        if off < 0L || off >= stamp.end_offset then
          failwith "GC reference outside captured range";
        let add () =
          match Offsets.find_opt off !pending with
          | None -> pending := Offsets.add off kind !pending
          | Some previous when previous = kind -> ()
          | Some _ -> failwith "GC reference kind differs" in
        if off < !lowest then add ()
        else if not (Late.mem off !late) then begin
          late := Late.add off !late;
          add ()
        end in
      let child = function
        | `Contents key -> schedule `Contents key (Nodes.get_offset nodes)
        | `Node key | `Inode key -> schedule `Node key (Nodes.get_offset nodes) in
      let rec walk records =
        if Offsets.is_empty !pending then begin
          let bytes = ref 0L in
          P.Ranges.iter (fun ~off:_ ~len ->
            bytes := sat_add !bytes (Optint.Int63.to_int64 len)) ranges;
          { records; bytes = !bytes }
        end
        else
          let off, kind = Offsets.max_binding !pending in
          pending := Offsets.remove off !pending;
          lowest := min !lowest off;
          let position = Optint.Int63.of_int64 off in
          let len = match kind with
            | `Commit ->
              let key = Commits.key_of_offset commits position in
              if Optint.Int63.to_int64 (Commits.get_offset commits key) <> off then
                failwith "GC commit index location changed";
              let len = Commits.get_length commits key in
              check_entry off len;
              let value = match Commits.unsafe_find ~check_integrity:false commits key with
                | Some value -> value
                | None -> failwith "GC commit missing" in
              List.iter (fun key ->
                match Commits.get_offset commits key with
                | _ -> schedule `Contents key (Commits.get_offset commits)
                | exception P.Pack_store.Dangling_hash -> ()) (C.parents value);
              child (`Node (C.node value));
              len
            | `Node | `Contents ->
              let key = Nodes.key_of_offset nodes position in
              if Optint.Int63.to_int64 (Nodes.get_offset nodes key) <> off then
                failwith "GC node index location changed";
              let len = Nodes.get_length nodes key in
              check_entry off len;
              if kind = `Node then begin
                let value = match Nodes.unsafe_find_no_prefetch nodes key with
                  | Some value -> value
                  | None -> failwith "GC node missing" in
                List.iter (fun (_, key) -> child key) (Nodes.Val.pred value)
              end;
              len in
          P.Ranges.add ~off:position ~len ranges;
          walk (sat_add records 1L) in
      walk 0L)

external pack_child_fd :
  Unix.file_descr -> int -> int -> Unix.file_descr = "octra_pack_child_fd"

let gc_pack_process ?(timeout = 600.) run =
  if not (Float.is_finite timeout) || timeout <= 0. then
    invalid_arg "GC measure timeout is invalid";
  let seconds = ceil timeout +. 1. in
  if seconds > min (float_of_int max_int) 2147483647. then
    invalid_arg "GC measure timeout exceeds child timer";
  let seconds = int_of_float seconds in
  let parent = Unix.getpid () in
  let input, output = Unix.pipe ~cloexec:true () in
  let close fd = try Unix.close fd with Unix.Unix_error _ -> () in
  let reader =
    try Lwt_unix.of_unix_file_descr ~blocking:false input
    with error -> close input; close output; raise error in
  let child () =
    try
      Irmin_pack_unix.Async.Unix.mask_for_exit ();
      Sys.set_signal Sys.sigchld Sys.Signal_default;
      let output = pack_child_fd output parent seconds in
      Logs.set_reporter_mutex ~lock:(fun () -> ()) ~unlock:(fun () -> ());
      Logs.set_reporter Logs.nop_reporter;
      Logs.set_level None;
      let packet = Bytes.make 256 '\000' in
      let code =
        try
          let size = run () in
          Bytes.set packet 0 '\001';
          Bytes.set_int64_be packet 8 size.records;
          Bytes.set_int64_be packet 16 size.bytes;
          0
        with error ->
          let reason = Printexc.to_string error in
          let length = min 232 (String.length reason) in
          Bytes.set packet 0 '\002';
          Bytes.set packet 1 (Char.chr length);
          Bytes.blit_string reason 0 packet 24 length;
          1 in
      let rec write offset =
        if offset < Bytes.length packet then
          match Unix.write output packet offset (Bytes.length packet - offset) with
          | 0 -> Unix._exit 2
          | count -> write (offset + count)
          | exception Unix.Unix_error (Unix.EINTR, _, _) -> write offset in
      write 0;
      close output;
      Unix._exit code
    with _ -> Unix._exit 2 in
  let pid =
    try Lwt_unix.fork ()
    with error -> close input; close output; raise error in
  if pid = 0 then child ();
  close output;
  let status = ref None in
  let reaped = ref false in
  let poll () =
    match !status with
    | Some value -> Some value
    | None when !reaped -> failwith "GC measure child is unavailable"
    | None ->
      begin match Unix.waitpid [Unix.WNOHANG] pid with
      | 0, _ -> None
      | _, value -> reaped := true; status := Some value; Some value
      | exception Unix.Unix_error (Unix.EINTR, _, _) -> None
      | exception Unix.Unix_error (Unix.ECHILD, _, _) ->
        reaped := true;
        failwith "GC measure child was reaped elsewhere"
      end in
  let rec wait () =
    match poll () with
    | Some value -> Lwt.return value
    | None -> let* () = Lwt_unix.sleep 0.01 in wait () in
  let receive () =
    let packet = Bytes.create 256 in
    let rec read offset =
      if offset = Bytes.length packet then Lwt.return_unit
      else
        let* count = Lwt_unix.read reader packet offset (Bytes.length packet - offset) in
        if count = 0 then Lwt.fail_with "GC measure packet is incomplete"
        else read (offset + count) in
    let* () = read 0 in
    let* result = wait () in
    match result, Bytes.get packet 0 with
    | Unix.WEXITED 0, '\001' ->
      let size = {
        records = Bytes.get_int64_be packet 8;
        bytes = Bytes.get_int64_be packet 16;
      } in
      if size.records <= 0L || size.bytes <= 0L then
        Lwt.fail_with "GC measure packet is invalid"
      else Lwt.return size
    | Unix.WEXITED 1, '\002' ->
      let length = Char.code (Bytes.get packet 1) in
      if length > 232 then Lwt.fail_with "GC measure error packet is invalid"
      else Lwt.fail_with (Bytes.sub_string packet 24 length)
    | _ -> Lwt.fail_with "GC measure child failed" in
  let stop () =
    if not !reaped then (
      let error = Irmin_pack_unix.Async.Unix.reap_for_exit parent pid in
      if error <> 0 then failwith (Printf.sprintf "GC measure reap errno = %d" error);
      reaped := true) in
  let work = Lwt.finalize
    (fun () ->
      Lwt.pick [receive (); (let* () = Lwt_unix.sleep timeout in
        Lwt.fail_with "GC measure timed out")])
    (fun () -> Lwt.no_cancel (Lwt.finalize
      (fun () ->
        if !reaped then Lwt.return_unit
        else begin
          begin match poll () with
          | Some _ -> ()
          | None ->
            begin try Unix.kill pid Sys.sigkill with
            | Unix.Unix_error (Unix.ESRCH, _, _) -> ()
            end
          end;
          let* _ = wait () in
          Lwt.return_unit
        end)
      (fun () -> Lwt_unix.close reader))) in
  (work, stop)

let gc_pack_child ?timeout run = fst (gc_pack_process ?timeout run)

let run_gc_measure t run = Irmin_pack_unix.Async.Unix.with_spawn (fun () ->
  if t.gc_closed then Lwt.fail_with "GC store is closed"
  else if Option.is_some t.gc_job then Lwt.fail_with "GC measure is running"
  else
    let finished, complete = Lwt.wait () in
    let work, stop = gc_pack_process run in
    let measured = Lwt.finalize (fun () -> work) (fun () ->
      t.gc_job <- None;
      Lwt.wakeup_later complete ();
      Lwt.return_unit) in
    if Lwt.is_sleeping measured then
      t.gc_job <- Some { task = Lwt.map ignore measured; finished; stop };
    measured)

let measure_pack ~free t commit =
  if t.gc_closed then Lwt.fail_with "GC store is closed"
  else if Option.is_some t.gc_job then Lwt.fail_with "GC measure is running"
  else if free < gc_reserve then Lwt.fail_with "GC free space is below reserve"
  else if not (Store.Gc.is_finished t.repo) then
    Lwt.fail_with "GC measure blocked by pack collection"
  else begin
    Store.flush t.repo;
    let stamp = get_pack_stamp t in
    let floor = t.split_epoch in
    let hash = Store.Commit.hash commit in
    let offset, length =
      match Irmin_pack_unix.Pack_key.inspect (Store.Commit.key commit) with
      | Direct { offset; length; volume_identifier = None; _ } -> offset, length
      | Direct _ -> failwith "GC target requires upper storage"
      | Indexed hash ->
        let fm = Store.Internal.file_manager t.repo in
        begin match Store.Internal.Index.find (Store.Internal.File_manager.index fm) hash with
        | Some (offset, length, _) -> offset, length
        | None -> failwith "GC target missing from index"
        end in
    let offset = Optint.Int63.to_int64 offset in
    if offset < 0L || length < Store.Hash.hash_size + 1
       || Int64.of_int length > stamp.end_offset
       || offset > Int64.sub stamp.end_offset (Int64.of_int length) then
      failwith "GC target outside captured range";
    let path = t.store_path in
    let* size, walked = match gc_pack_files t stamp with
      | Some size when gc_space_need size < Int64.max_int
          && gc_space_need size <= free -> Lwt.return (size, false)
      | _ ->
        let* size = run_gc_measure t (fun () ->
          gc_pack_walk ~path ~stamp ~hash ~offset ~length) in
        Lwt.return (size, true) in
    if t.gc_closed then Lwt.fail_with "GC store closed during measure" else
    let current = get_pack_stamp t in
    if current.generation <> stamp.generation
       || current.suffix_start <> stamp.suffix_start
       || current.end_offset < stamp.end_offset
       || t.split_epoch <> floor
       || not (Store.Gc.is_finished t.repo) then
      Lwt.fail_with "GC pack changed during measure"
    else Lwt.return (size, walked)
  end

let remove_tags_before t floor =
  let rec loop removed seq =
    match seq () with
    | Seq.Nil -> Lwt.return removed
    | Seq.Cons (epoch, _) when epoch >= floor -> Lwt.return removed
    | Seq.Cons (epoch, rest) ->
      let* () =
        Store.Branch.remove t.repo (Printf.sprintf "epoch_%d" epoch)
      in
      t.tags <- drop_tag epoch t.tags;
      let removed = removed + 1 in
      let* () =
        if removed mod 256 = 0 then Lwt.pause () else Lwt.return_unit
      in
      loop removed rest
  in
  loop 0 (Int_set.to_seq t.tags.ids)

let cleanup_old_tags t current_epoch =
  match gc_keep_epochs with
  | Some keep when current_epoch > keep ->
    Lwt_mutex.with_lock t.tag_lock (fun () ->
      let* _ = remove_tags_before t (current_epoch - keep) in
      Lwt.return_unit)
  | _ -> Lwt.return_unit

let gc_done repo epoch result =
  log_gc_debt "settled" repo;
  match result with
  | Ok stats ->
    let seconds = Irmin_pack_unix.Stats.Latest_gc.total_duration stats in
    Octra_log.info "gc"
      "event = pack_gc status = complete epoch = %d seconds = %.3f"
      epoch seconds;
    Lwt.return_unit
  | Error (`Msg reason) ->
    Octra_log.error "gc"
      "event = pack_gc status = failed epoch = %d reason = %s"
      epoch reason;
    Lwt.return_unit

let remove_old_splits t epoch =
  let* branches = Store.Branch.list t.repo in
  Lwt_list.iter_s (fun branch ->
    match split_id branch with
    | Some value when value <> epoch -> Store.Branch.remove t.repo branch
    | _ -> Lwt.return_unit
  ) branches

let set_split t epoch commit =
  Store.split t.repo;
  let branch = Printf.sprintf "pack_split_%d" epoch in
  let* () = Store.Branch.set t.repo branch commit in
  let* () = remove_old_splits t epoch in
  t.split_epoch <- Some epoch;
  t.gc_need <- None;
  Store.flush t.repo;
  sync_branches t.store_path;
  Lwt.return_unit

let collect_plan t ~keep current_epoch =
  Lwt_mutex.with_lock t.tag_lock (fun () ->
    if t.gc_closed then Lwt.return (`Done (Gc_error "GC store is closed"))
    else if t.gc_planning || not (Store.Gc.is_finished t.repo) then
      Lwt.return (`Done Gc_busy)
    else
      let* head = Store.Head.find t.store in
      match head, t.split_epoch with
      | None, _ -> Lwt.return (`Done (Gc_missing current_epoch))
      | Some head, None ->
        let* () = set_split t current_epoch head in
        Lwt.return (`Done (Gc_split current_epoch))
      | Some _, Some floor when current_epoch - floor < keep ->
        Lwt.return (`Done (Gc_wait (floor + keep)))
      | Some _, Some floor ->
        let branch = Printf.sprintf "pack_split_%d" floor in
        let* commit = Store.Branch.find t.repo branch in
        match commit with
        | None -> Lwt.return (`Done (Gc_missing floor))
        | Some commit ->
          t.gc_planning <- true;
          Lwt.return (`Measure (floor, commit)))

let clear_gc_plan t =
  Lwt.no_cancel (Lwt_mutex.with_lock t.tag_lock (fun () ->
    t.gc_planning <- false;
    Lwt.return_unit))

let gc_measure_key t floor commit =
  floor, Irmin.Type.to_string Store.Hash.t (Store.Commit.hash commit),
  Store.Internal.File_manager.generation (Store.Internal.file_manager t.repo)

let save_gc_need t ~floor ~commit ~generation ~walked need =
  Lwt_mutex.with_lock t.tag_lock (fun () ->
    if t.gc_closed then failwith "GC store closed before saving measure";
    let floor, hash, current = gc_measure_key t floor commit in
    if current <> generation then failwith "GC generation changed during measure";
    t.gc_need <- Some { floor; hash; generation; need; walked };
    Lwt.return_unit)

let start_pack_gc t ~keep ~floor ~commit ~generation current_epoch =
  Lwt_mutex.with_lock t.tag_lock (fun () ->
    if t.gc_closed then Lwt.return (Gc_error "GC store closed before start")
    else if not t.gc_planning || not (Store.Gc.is_finished t.repo) then
      Lwt.return Gc_busy
    else if Store.Internal.File_manager.generation (Store.Internal.file_manager t.repo)
      <> generation then Lwt.return (Gc_error "GC generation changed before start")
    else match t.split_epoch with
    | Some selected when selected = floor ->
      let* selected_commit =
        Store.Branch.find t.repo (Printf.sprintf "pack_split_%d" floor)
      in
      if not (Option.fold ~none:false ~some:(fun selected ->
        Store.Commit.hash selected = Store.Commit.hash commit) selected_commit)
      then Lwt.return (Gc_missing floor)
      else
      let* head = Store.Head.find t.store in
      begin
        match head with
        | None -> Lwt.return (Gc_missing current_epoch)
        | Some head ->
          let* removed = remove_tags_before t floor in
          if t.gc_closed then Lwt.return (Gc_error "GC store closed before worker start") else
          let () = Store.flush t.repo in
          let* started =
            Store.Gc.run
              ~finished:(gc_done t.repo current_epoch)
              t.repo
              (Store.Commit.key commit)
          in
          begin
            match started with
            | Ok true ->
              let split_epoch = max current_epoch t.tags.max_epoch in
              let* () = set_split t split_epoch head in
              Lwt.return (Gc_started { floor; removed })
            | Ok false -> Lwt.return Gc_busy
            | Error (`Msg reason) -> Lwt.return (Gc_error reason)
          end
      end
    | Some selected -> Lwt.return (Gc_wait (selected + keep))
    | None -> Lwt.return (Gc_missing floor))

let collect_pack_at ?free ?(measure = measure_pack) t ~keep current_epoch =
  Lwt.catch
    (fun () ->
      if t.gc_closed then Lwt.return (Gc_error "GC store is closed")
      else if current_epoch <= 0 then Lwt.return (Gc_missing current_epoch)
      else if Option.is_none gc_keep_epochs || not (Store.Gc.is_allowed t.repo) then Lwt.return Gc_off
      else if not (Store.Gc.is_finished t.repo) then Lwt.return Gc_busy
      else
        let* plan = collect_plan t ~keep current_epoch in
        match plan with
        | `Done result -> Lwt.return result
        | `Measure (floor, commit) ->
          Lwt.finalize
            (fun () ->
              let free_now () = match free with
                | Some free -> free
                | None -> disk_free t.store_path in
              let free = free_now () in
              if Int64.compare free gc_reserve < 0 then
                Lwt.return (Gc_space { free; need = gc_reserve })
              else
              let key = gc_measure_key t floor commit in
              let _, _, generation = key in
              let* need = match t.gc_need with
                | Some size when (size.floor, size.hash, size.generation) = key
                    && (size.walked || size.need <= free) -> Lwt.return size.need
                | _ ->
                  let* size, walked = measure ~free t commit in
                  let need = gc_space_need size in
                  let* () = save_gc_need t ~floor ~commit ~generation ~walked need in
                  Lwt.return need in
              let free = free_now () in
              if need = Int64.max_int || Int64.compare free need < 0 then
                Lwt.return (Gc_space { free; need })
              else
                start_pack_gc t ~keep ~floor ~commit ~generation current_epoch)
            (fun () -> clear_gc_plan t))
    (fun exn ->
      Lwt.return (Gc_error (Printexc.to_string exn)))

let collect_pack t current_epoch =
  match gc_keep_epochs with
  | None -> Lwt.return Gc_off
  | Some keep -> collect_pack_at t ~keep current_epoch

let wait_pack_gc t =
  let rec planned () =
    if t.gc_closed then Lwt.return_unit
    else if t.gc_planning then let* () = Lwt_unix.sleep 0.01 in planned ()
    else match t.gc_job with
      | None -> Lwt.return_unit
      | Some job -> job.finished in
  let* () = planned () in
  if t.gc_closed then Lwt.return_error "GC store is closed" else
  let* result = Store.Gc.wait t.repo in
  match result with
  | Ok _ -> Lwt.return_ok ()
  | Error (`Msg reason) -> Lwt.return_error reason

let get_contract_meta = get_program_meta
let load_contract_storage = load_program_storage
let save_contract_storage = save_program_storage
let contract_exists = program_exists
let save_contract_abi = save_program_abi
let deploy_contract = deploy_program
let upgrade_contract = upgrade_program