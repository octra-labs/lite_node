(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

let key = Opening_successor.received_key

let entries digest next = [key, digest; "next_txid", Int64.to_string next]

let empty chain expected =
  let txlog = chain.Store_chaindata.txlog and epochs = chain.epochlog and index = chain.index in
  if Sys.readdir txlog.dir <> [|"seg000000.dat"|] || Sys.readdir epochs.dir <> [|"epochs.dat"|]
    || Txlog.current_position txlog <> (0, Txlog.header_size)
    || Epochlog.current_offset epochs <> Epochlog.header_size
    || Txlog.fold_strict txlog ~init:() ~f:(fun () _ -> Error "unexpected transaction") <> Ok ()
    || Epochlog.read_all_strict epochs <> Ok []
  then Error "stopped suffix is not empty" else
  let verified = Lmdb.Txn.go Lmdb.Ro index.env (fun txn ->
    let count map = (Lmdb.Map.stat map ~txn).entries in
    List.for_all ((=) 0) [count index.tx_loc; count index.txid_loc; count index.epoch_meta;
      count index.addr_tx; count index.addr_recent; count index.rejected; count index.receipts;
      count index.rej_epoch; count index.rej_addr] && count index.meta = List.length expected
    && List.for_all (fun (key, value) ->
      try Lmdb.Map.get index.meta ~txn key = value with Not_found -> false) expected) in
  if verified = Some true then Ok () else Error "stopped suffix index differs"

let received chain (stop : Rule_graph.stopped) digest =
  let head = stop.head in
  if String.length digest <> 64 || Octra_net.Hash_domain.hash "octra:stopped_ledger" digest <> stop.previous
  then Error "stopped packet binding differs"
  else if head.txid_hi < -1L || head.txid_hi = Int64.max_int || head.epoch_id = max_int
    || head.epoch_index_hash <> None || head.epoch_index_root <> None
    || Head_manifest.ledger_state_root head <> head.state_root
  then Error "stopped journal requires a legacy index cursor"
  else
    let next = Int64.succ head.txid_hi in
    let ( let* ) = Result.bind in
    let* () = empty chain (entries digest next) in
    if Store_chaindata.next_txid chain = next then Ok ()
    else Error "stopped suffix transaction cursor differs"