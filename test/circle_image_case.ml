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
  let wasm_code = Base64.encode_exn "\000asm\001\000\000\000" in
  save C.Circles.Wasm wasm owner wasm_code;
  run (S.write store ["meta"; "last_epoch"] "7");
  run (S.commit_epoch_batch store "circle images");
  let view = get (run (S.capture_read_snapshot store)) in
  let limit = 1_000_000 and root = view.state_root and commit = view.commit_hash in
  let make commit = run (O.produce store ~limit ~epoch:7 ~root ~commit) in
  let bytes, names = get (make commit) in
  let read = O.images ~limit ~root ~epoch:7 in
  let origins = get (read bytes) in
  need (names = [present] && O.addresses origins = names) "unexpected opening images";
  let module Host = C.Circle_host_names in
  let module W = Octra_net.Oce1 in
  let wire = "fhe_verify_prior" and host = "fhe_verify_keyed" in
  let image_hash = Digestif.SHA256.(to_hex (digest_string (Base64.decode_exn wasm_code))) in
  let host_packet rows = W.encode (fun buf -> W.put_list (fun out (addr, hash) ->
    List.iter (W.put_string out) [addr; hash; wire; host]) buf rows) in
  let host_bytes = host_packet [wasm, image_hash] in
  let hosts = get (Host.read host_bytes) in
  need (Host.encode hosts = host_bytes && Host.at hosts ~address:wasm ~code:wasm_code = Some (wire, host))
    "opening host method missing";
  need (Host.at hosts ~address:later ~code:wasm_code = None && Host.at hosts ~address:wasm ~code = None)
    "host method followed a new Circle image";
  need (Result.is_error (Host.read (host_packet [wasm, image_hash; wasm, image_hash])) &&
    Result.is_error (Host.read (host_bytes ^ "!"))) "invalid host rows accepted";
  let named_proof, others = get (run (O.produce ~hosts store ~limit ~epoch:7 ~root ~commit)) in
  need (others = names && O.addresses (get (O.images ~hosts ~limit ~root ~epoch:7 named_proof)) = names)
    "WASM host proof changed bytecode eligibility";
  let rejects addr hash =
    let hosts = get (Host.read (host_packet [addr, hash])) in
    Result.is_error (O.images ~hosts ~limit ~root ~epoch:7 named_proof) in
  need (rejects wasm (String.make 64 '0') && rejects present image_hash && rejects later image_hash)
    "opening host method without matching archive input";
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
  let denied name order = match admit order with
    | Error ("circle_program_invalid", "Circle source package required") -> ()
    | Error (kind, reason) -> failwith (name ^ ": " ^ kind ^ ": " ^ reason)
    | Ok () -> failwith (name ^ ": raw image admitted") in
  denied "archive image deploy" fresh;
  denied "archive image update" update;
  let load ?origin id = run (P.load ?origin ~table_mode:C.Rule_graph.Prior store id) in
  need (Result.is_error (load present) && Result.is_ok (load ~origin:origins present))
    "raw Circle execution did not require the opening image";
  run (S.begin_epoch_batch store);
  save C.Circles.Octb later owner code;
  save C.Circles.Octb present owner (image 101);
  run (S.commit_epoch_batch store "changed circle images");
  need (Result.is_error (load ~origin:origins later) && Result.is_error (load ~origin:origins present))
    "opening execution followed a different address or image";
  need (describe ~origin:origins later = refusal 100) "origin followed image to a different address";
  need (describe ~origin:origins present = refusal 101) "origin followed address to a different image";
  let clean = V.Bytecode.encode V.Contract_vm.[|STOP|] |> Base64.encode_exn in
  save C.Circles.Octb later owner clean;
  need (Result.is_ok (load later) && Result.is_ok (load ~origin:origins later))
    "ordinary stored raw Circle now requires opening provenance";
  denied "ordinary raw image update" (tx later CircleProgramUpdate
    (C.Circles.yojson_of_program_update_payload {code_b64 = clean}))