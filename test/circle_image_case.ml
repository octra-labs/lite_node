(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_core
module V = Octra_vm
module O = C.Circle_origin
module S = C.Store_irmin
module P = Octra_circle_runtime.Circle_program

let run = Lwt_main.run
let need ok why = if not ok then failwith why
let get = function Ok value -> value | Error why -> failwith why

let image n = V.Bytecode.encode V.Contract_vm.[|JDEST n; STOP; JDEST n; STOP|] |> Base64.encode_exn

let check store save =
  let owner = "oct" ^ String.make 44 '1' and code = image 100 in
  let payload = C.Circles.{runtime = Octb; privacy_class = Public; browser_mode = Native_sealed;
    resource_mode = Public_resources; code_b64 = Some code; policy_hash = None;
    members_root = None; export_policy = None; limits = default_limits} in
  let address nonce = C.Circles.circle_id_of_deploy ~deployer:owner ~nonce payload in
  let present = address 1 and later = address 2 and wasm = address 3 in
  run (S.begin_epoch_batch store);
  save C.Circles.Octb present owner code;
  save C.Circles.Wasm wasm owner code;
  run (S.write store ["meta"; "last_epoch"] "7");
  run (S.commit_epoch_batch store "circle images");
  let view = get (run (S.capture_read_snapshot store)) in
  let limit = 1_000_000 and root = view.state_root and commit = view.commit_hash in
  let make commit = run (O.produce store ~limit ~epoch:7 ~root ~commit) in
  let bytes, names = get (make commit) in
  let read = O.images ~limit ~root ~epoch:7 in
  let origins = get (read bytes) in
  need (names = [present] && O.addresses origins = names) "unexpected opening images";
  let origins = O.reader origins in
  need (Result.is_error (make (String.make (String.length commit) '0'))) "wrong commit accepted";
  need (Result.is_error (O.images ~limit ~root ~epoch:8 bytes)) "wrong epoch accepted";
  need (Result.is_error (O.images ~limit ~root:(String.make (String.length root) '0') ~epoch:7 bytes))
    "wrong root accepted";
  need (Result.is_error (O.images ~limit:(String.length bytes - 1) ~root ~epoch:7 bytes) &&
    Result.is_error (read "") && Result.is_error (read (bytes ^ "!"))) "invalid proof accepted";
  let describe ?origin id = run (P.describe ?origin ~table_mode:C.Rule_graph.Prior store id)
    |> Result.map (fun _ -> ()) in
  let refusal n = Error ("invalid circle bytecode: duplicate JDEST " ^ string_of_int n) in
  need (describe present = refusal 100 && describe ~origin:origins present = Ok ())
    "stored image read differs";
  let module RPC = Octra_node_runtime.Circle_read_rpc in
  let rules = C.Rule_graph.create ~chain_id:"circle-images" ~root_at:(fun _ -> C.Rule_graph.Missing) in
  let rpc origin =
    let profile ~epoch =
      need (epoch = 8) "wrong Circle snapshot epoch";
      Result.map (fun (profile, _) -> profile, origin) (RPC.circle_profile rules ~epoch) in
    run (RPC.program_rpc ~authenticated:false ~describe:true ~profile store (`List [`String present]))
    |> Result.map (fun _ -> ()) |> Result.map_error (fun err -> err.C.Rpc.message) in
  need (rpc None = refusal 100 && rpc (Some origins) = Ok ()) "RPC ignored the snapshot Circle catalog";
  let tx to_ op_type message = C.Transaction.{from = owner; to_; amount = Z.zero; nonce = 2;
    ou = Z.of_int 1_000_000; timestamp = 0.; signature = ""; public_key = None;
    message = Some (Yojson.Safe.to_string message); op_type; encrypted_data = None} in
  let admit tx = run (Octra_node_runtime.Consensus_circle_code_check.admit ~point_ops:true
    ~store ~program_trust:V.Program_trust.empty tx) in
  let fresh = tx later CircleDeploy (C.Circles.yojson_of_deploy_payload payload) in
  let update = tx present CircleProgramUpdate (C.Circles.yojson_of_program_update_payload {code_b64 = code}) in
  let denied = Error ("circle_program_invalid", "duplicate JDEST 100") in
  need (admit fresh = denied && admit update = denied) "stored labels permitted on a write";
  run (S.begin_epoch_batch store);
  save C.Circles.Octb later owner code;
  save C.Circles.Octb present owner (image 101);
  run (S.commit_epoch_batch store "changed circle images");
  need (describe ~origin:origins later = refusal 100) "origin followed image to a different address";
  need (describe ~origin:origins present = refusal 101) "origin followed address to a different image"