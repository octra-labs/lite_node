(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module S = Octra_core.Store_irmin
module Tree = S.Store.Tree
open Lwt.Syntax

let hash tree = Irmin.Type.to_string S.Store.Hash.t (Tree.hash tree)

let directory tree =
  match Tree.destruct tree with
  | `Node _ -> tree
  | `Contents _ -> failwith "program directory expected"

let row store snapshot (address, tree) =
  if not (Octra_core.Crypto.is_octra_address address) then failwith "invalid program directory name";
  let tree = directory tree in
  let* meta = S.get_program_meta ~snapshot store address in
  let meta = match meta with Some value -> value | None -> failwith "program metadata missing or unreadable" in
  if meta.address <> address then failwith "program metadata address differs";
  let* encoded = S.load_bytecode ~snapshot store address in
  let raw = match Option.bind encoded (fun bytes -> Result.to_option (Base64.decode bytes)) with
    | Some raw when Some (Base64.encode_exn raw) = encoded -> raw
    | _ -> failwith "program bytecode missing or unreadable" in
  let digest = Digestif.SHA256.(to_hex (digest_string raw)) in
  if digest <> meta.code_hash then failwith "program bytecode digest differs";
  let format = if String.starts_with ~prefix:"OCTB" raw then "OCTB"
    else if String.starts_with ~prefix:"OCPG" raw then "OCPG" else "unknown" in
  let* storage = Tree.find_tree tree ["storage"] in
  let* account = Tree.kind snapshot.S.tree (S.account_data_path address) in
  if account = Some `Node then failwith "invalid program account data";
  let+ balance = S.get_balance ~snapshot store address in
  `Assoc ["address", `String address; "code_sha256", `String digest; "format", `String format;
    "code_check", `String meta.check; "owner", `String meta.owner; "balance_raw", `String (Z.to_string balance);
    "storage_root", Option.fold ~none:`Null ~some:(fun t -> `String (hash (directory t))) storage;
    "record_root", `String (hash tree)]

let storage_record store snapshot address pin =
  if not (Octra_core.Crypto.is_octra_address address) then failwith "invalid program address";
  let* entry = Tree.find_tree snapshot.S.tree ["contracts"; address] in
  let tree = match entry with Some tree when hash tree = pin -> directory tree
    | _ -> failwith "program record pin differs" in
  let* record = row store snapshot (address, tree) in
  let* stored = Tree.find_tree tree ["storage"] in
  let* fields = S.load_program_storage ~snapshot store address in
  let pairs = S.sorted_storage_pairs fields in
  let* rebuilt = Lwt_list.fold_left_s (fun acc (key, value) -> Tree.add acc [key] value)
    (Tree.empty ()) pairs in
  (match stored with
   | None when pairs = [] -> ()
   | Some original when hash (directory original) = hash rebuilt -> ()
   | _ -> failwith "program storage reconstruction differs");
  let encoded raw = `String (Base64.encode_exn raw) in
  Lwt.return ["record", record; "storage_b64", `List (List.map (fun (k, v) ->
    `List [encoded k; encoded v]) pairs)]

let read ?record store ~epoch ~commit ~ledger ~head =
  let* captured = S.capture_read_snapshot store in
  let snapshot = match captured with Ok point -> point | Error why -> failwith why in
  if snapshot.commit_hash <> commit || snapshot.state_root <> ledger || snapshot.epoch_id <> Int64.of_int epoch
  then failwith "program inventory snapshot differs";
  let* payload = match record with
    | Some (address, pin) -> storage_record store snapshot address pin
    | None ->
      let* root = Tree.find_tree snapshot.tree ["contracts"] in
      let* entries = match root with None -> Lwt.return [] | Some tree -> Tree.list (directory tree) [] in
      let* programs = Lwt_list.filter_s Octra_core.Program_origin.requires_record entries in
      let ordered = List.sort (fun (a, _) (b, _) -> String.compare a b) programs in
      let+ rows = Lwt_list.map_s (row store snapshot) ordered in
      ["programs", `List rows] in
  let+ tip = S.get_commit_hash store in
  if tip <> Some commit then failwith "source commit differs";
  `Assoc (["head_sha256", `String head; "epoch", `Int epoch; "irmin_commit", `String commit;
    "ledger_root", `String ledger] @ payload)