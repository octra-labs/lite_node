(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Parent = Octra_consensus.C_parent_commit

let access = Mutex.create ()

let exclusive f =
  Mutex.lock access;
  Fun.protect ~finally:(fun () -> Mutex.unlock access) f

let kind path =
  match Unix.lstat path with
  | stat -> Some stat.Unix.st_kind
  | exception Unix.Unix_error (Unix.ENOENT, _, _) -> None

let directory finality_dir = Filename.concat finality_dir "signed_parents"

let with_rows perm dir action =
  List.iter (fun name ->
    match kind (Filename.concat dir name) with
    | None | Some Unix.S_REG -> ()
    | _ -> failwith "signed parent store is not a regular file") ["data.mdb"; "lock.mdb"];
  let env = Lmdb.Env.create perm ~mode:0o600 ~flags:Lmdb.Env.Flags.no_tls dir in
  Fun.protect ~finally:(fun () -> Lmdb.Env.close env) (fun () ->
    let rows = Lmdb.Map.open_existing Lmdb.Map.Nodup ~key:Lmdb.Conv.string ~value:Lmdb.Conv.string env in
    action env rows)

let key child =
  let bytes = Bytes.create 8 in
  Bytes.set_int64_be bytes 0 child;
  Bytes.to_string bytes

let keep ~finality_dir ~sync_dir ~child parent =
  if parent.Octra_consensus.C_types.certificate.epoch_id <> Int64.pred child then
    invalid_arg "signed parent height differs";
  let value = Parent.encode parent and id = key child in
  exclusive (fun () ->
    let dir = directory finality_dir in
    (match kind dir with
     | None -> Unix.mkdir dir 0o700
     | Some Unix.S_DIR -> ()
     | _ -> failwith "signed parent store is not a directory");
    with_rows Lmdb.Rw dir (fun env rows ->
      let rec write () =
        match Lmdb.Txn.go Lmdb.Rw env (fun txn ->
          match Lmdb.Map.get ~txn rows id with
          | saved when String.equal saved value -> ()
          | _ -> failwith "signed parent bytes differ"
          | exception Not_found -> Lmdb.Map.add ~txn rows id value) with
        | Some () -> ()
        | None -> failwith "signed parent write stopped"
        | exception Lmdb.Map_full ->
          let size = (Lmdb.Env.info env).map_size in
          if size <= 0 || size > max_int / 2 then failwith "signed parent store cannot grow";
          Lmdb.Env.set_map_size env (size * 2);
          write () in
      write ());
    sync_dir dir;
    sync_dir finality_dir)

let find ~finality_dir ~child =
  try exclusive (fun () ->
    let dir = directory finality_dir in
    match kind dir with
    | None -> Error "snapshot opening record missing"
    | Some Unix.S_DIR ->
      with_rows Lmdb.Ro dir (fun _ rows ->
        match Lmdb.Map.get rows (key child) with
        | bytes ->
          let parent = Parent.decode bytes in
          if parent.certificate.epoch_id = Int64.pred child then Ok parent
          else Error "signed parent height differs"
        | exception Not_found -> Error "snapshot opening record missing")
    | _ -> Error "signed parent store is not a directory")
  with exn -> Error (Printexc.to_string exn)