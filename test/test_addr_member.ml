(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module I = Octra_core.Chaindata_index
module C = Lmdb.Cursor

let last = 200_000

let reference index address =
  let found = Array.make (last + 1) false in
  (try C.go Lmdb.Ro index.I.addr_tx (fun cursor ->
    ignore (C.seek cursor address);
    let key, first = C.current cursor in
    if key = address then begin
      found.(Int64.to_int first) <- true;
      while true do
        let id = C.next_dup cursor in
        found.(Int64.to_int id) <- true
      done
    end)
  with Not_found -> ());
  found

let check index =
  let hot = "activity" and single = "activity-long" in
  ignore (Lmdb.Txn.go Lmdb.Rw index.I.env (fun txn ->
    for i = 1 to last / 2 do
      Lmdb.Map.add index.addr_tx ~txn hot (Int64.of_int (2 * i))
    done;
    Lmdb.Map.add index.addr_tx ~txn single 3L));
  let steps = ref 0 and plain = Lmdb.Conv.int64_be in
  let value = Lmdb.Conv.make ~flags:(Lmdb.Conv.flags plain)
    ~serialise:(fun alloc id ->
      incr steps;
      Lmdb.Conv.serialise plain alloc id)
    ~deserialise:(fun raw ->
      incr steps;
      if !steps > 4 then failwith "address membership exceeded four value steps";
      Lmdb.Conv.deserialise plain raw) () in
  let addr_tx = Lmdb.Map.open_existing Lmdb.Map.Dup ~key:Lmdb.Conv.string ~value
    ~name:"addr_tx" index.env in
  let measured = {index with I.addr_tx} in
  let lookup address id =
    steps := 0;
    let found = I.addr_has_txid_raw measured address id in
    if !steps > 4 then failwith "address membership exceeded four value steps";
    found in
  if not (lookup hot (Int64.of_int last)) then failwith "last address entry missing";
  List.iter (fun address ->
    let found = reference index address in
    Array.iteri (fun id present ->
      if lookup address (Int64.of_int id) <> present then
        failwith (Printf.sprintf "address membership differs at %s %d" address id)) found;
    List.iter (fun id ->
      if lookup address id then failwith "unexpected address entry") [-1L; Int64.max_int])
    [hot; single; "act"; "missing"]

let () =
  let _, major, minor, patch = Lmdb.version in
  if (major, minor, patch) < (0, 9, 19) then failwith "LMDB lacks exact singleton lookup";
  Test_workspace.with_dir "addr_member" (fun dir ->
    let index = I.open_index dir in
    Fun.protect ~finally:(fun () -> I.close index) (fun () -> check index));
  Printf.printf "status = pass test = addr_member lmdb_major = %d lmdb_minor = %d lmdb_patch = %d\n%!" major minor patch