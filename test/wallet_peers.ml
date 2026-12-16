(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_core
module N = Octra_node_runtime
module P = N.Consensus_profile
module Wire = Octra_net.P2p_handshake
module Key = Mirage_crypto_ec.Ed25519

let chain = "octra-mainnet"
let env _ = None
let ok = function Ok value -> value | Error why -> failwith why
let require why value = if not value then failwith why

let graphs file =
  let json = Yojson.Safe.from_file file in
  let field name = Yojson.Safe.Util.(member name json |> to_string) in
  let head = C.Head_manifest.of_json (field "head") in
  let wire _ = Base64.decode_exn (field "table") in
  let record = Opening_pair.payment_record head ~wire ~ready:(field "ready") ~profile:(field "profile") ~payments:false in
  let fields = Yojson.Safe.Util.to_assoc json in
  let closed = `Assoc (List.map (function
    | (("encrypt" | "decrypt") as name), _ -> name, `Bool false
    | "record", _ -> "record", `String record | item -> item) fields) in
  let graph row = Option.get (ok (N.Opening_release.read (Yojson.Safe.to_string row))).rules in
  head, graph json, graph closed

let assignment graph = ok (P.assigned_profile (Some graph) ~chain_id:chain ~height:10L env)
let runtime graph epoch = P.peer_hash ?profile:(assignment graph) ~chain_id:chain ~epoch env
let bytes value = Digestif.SHA256.(to_raw_string (of_hex value))
let old_before = bytes "4cdd751ed8ed2684c52f001c6a4c4c9cacc3306850f7f60a6ee69ff2f8871ed9"
let old_open = bytes "692b51c4c0178d8dd323e0a45f20bf35e5a42abbd583500942e4a41cc7aa1c53"
let label_only = bytes "32e9b5b9594a1f286ab1fe1143f86861983356e73f3a6fdbe693f53b350c934a"
let old_closed = bytes "463e62445c78f72c471eadf344487b903c15a6c47ad28a7fc0c713c82b1138d2"
let archive = bytes "f19de247d5bd8c1c64fe301b8161bc035f610ad10961bbcde3b12fd828e3f3de"
let trust = Octra_vm.Program_trust.(config_hash (Result.get_ok (of_env env)))
let network profile = Octra_consensus.C_config.network_hash ~chain_id:chain ?program_trust_hash:trust ~runtime_profile_hash:profile ()

let hello epoch config seed =
  let key = Key.priv_of_octets (String.make 32 seed) |> Result.get_ok in
  let pubkey_raw = Key.pub_to_octets (Key.pub_of_priv key) in
  let node_addr = C.Crypto.Address.address_from_pubkey (Base64.encode_exn pubkey_raw) in
  let sign_fn = Key.sign ~key in
  Wire.make_hello ~chain_id:chain ~node_addr ~pubkey_raw ~consensus_config_hash:config
    ~listen_port:1 ~best_epoch:(Int64.of_int epoch) ~best_root:(String.make 32 'r') ~sign_fn, sign_fn

let connects epoch left right =
  let a, b = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let x, sign = hello epoch left 'a' and y, reply = hello epoch right 'b' in
  let allowed_pubkeys = [x.pubkey; y.pubkey] in
  let use fd f = Lwt.finalize f (fun () -> Lwt_unix.close fd) in
  match Lwt_main.run (Lwt_unix.with_timeout 5. (fun () -> Lwt.both
    (use a (fun () -> Wire.dial_handshake a ~my_hello:x ~allowed_pubkeys ~sign_fn:sign))
    (use b (fun () -> Wire.accept_handshake b ~my_hello:y ~allowed_pubkeys ~sign_fn:reply)))) with
  | Ok peer, Ok caller when peer = y && caller = x -> true
  | Error _, Error why when String.starts_with ~prefix:"consensus_config_hash mismatch:" why -> false
  | _ -> failwith "unexpected handshake result"

let with_store ~readonly path f =
  let store = Lwt_main.run (C.Store_irmin.open_store ~readonly path) in
  Fun.protect ~finally:(fun () -> Lwt_main.run (C.Store_irmin.close store)) (fun () -> f store)

let save path epoch profile =
  let module S = C.Store_irmin in
  with_store ~readonly:false path (fun store ->
    let write name value = Lwt_main.run (S.set_meta store name value) in
    write "last_epoch" (string_of_int epoch);
    write "current_epoch" (string_of_int (epoch + 1));
    write C.Epoch_exec.execution_meta_key (ok (C.Epoch_exec.execution_marker_to_string {epoch; profile})))

let cold file dir =
  let head, graph, _ = graphs file in
  let epoch = head.epoch_id + 1 in
  let check path = with_store ~readonly:true (Filename.concat dir path) (fun store ->
    let head = Some {head with epoch_id = epoch} in
    Lwt_main.run (P.check_execution_parent ~rules:graph ~chain_id:chain env ~epoch:(epoch + 1) ~store ~head)) in
  require "current payment marker refused" (check "current" = Ok ());
  require "prior payment marker accepted" (check "previous" = Error "execution profile hash differs")

let check file =
  let head, graph, closed = graphs file in
  require "expected laboratory parent" (head.epoch_id = 10);
  let at = head.epoch_id + 1 in
  let active = runtime graph at in
  require "wallet opening profile differs" (active = bytes "b26e99fcd102e44d93594468067876684e28f0d4feabd48d07ccb50466491381");
  let read epoch graph = Octra_vm.Program_rpc.view_profile graph ~epoch |> Result.get_ok in
  require "view wallet rule differs before opening" (not (read (at - 1) graph).wallet_keys);
  require "assigned view lacks wallet rule" (read at graph).wallet_keys;
  require "closed view reads monetary keys" (not (read at closed).wallet_keys);
  let offers = N.P2p_config.standard_profiles ?profile:(assignment graph) ~chain_id:chain ?program_trust_hash:trust env in
  let row = List.find (fun (r : Octra_net.P2p_swarm.profile) -> r.epoch = Int64.of_int at) offers in
  require "assigned offer differs" (row.config_hash = network active && row.profile_hash = active);
  require "peers differ before the opening" (connects (at - 1) (network old_before) (network (runtime graph (at - 1))));
  require "payment peers disagree" (connects at row.config_hash row.config_hash);
  require "previous payment peer accepted" (not (connects at (network old_open) row.config_hash));
  require "previous payment peer accepted a new peer" (not (connects at row.config_hash (network old_open)));
  require "wallet terms missing from peer offer" (not (connects at (network label_only) row.config_hash));
  let payment_only = bytes "9d52deca3a804aa4ab525c5de10206b787b6c2b202908b434e401ab15d7e8545" in
  require "peer without VM key rule accepted" (not (connects at (network payment_only) row.config_hash));
  let terms = Pvac_ffi.wallet_key_terms () in
  require "native monetary terms differ" (Bytes.length terms = 93 && Digestif.SHA256.(to_hex (digest_bytes terms))
    = "45a85166a618ef89ca15828160f85173e0a2322b346146fa2b0c4fd68e8b5d6f");
  require "active profile changed after opening" (runtime graph (at + 1) = active);
  require "closed payment profile changed" (runtime closed at = old_closed);
  require "archived payment profile changed" (ok (P.payment_archive_hash graph) = (at, archive));
  let execute = ok (P.execution_reader (Some graph) env) in
  require "execution and peer profile differ" (execute ~chain_id:chain ~epoch:(at - 1) = None
    && execute ~chain_id:chain ~epoch:at = Some active && execute ~chain_id:chain ~epoch:(at + 1) = Some active);
  Test_workspace.with_dir "wallet-peers" (fun dir ->
    save (Filename.concat dir "previous") at old_open;
    save (Filename.concat dir "current") at active;
    let image = Unix.realpath Sys.executable_name in
    require "cold payment profile check failed" (Lwt_main.run (Lwt_process.exec ~timeout:30.
      (image, [|image; "--read"; Unix.realpath file; Unix.realpath dir|])) = Unix.WEXITED 0));
  Printf.printf "event = wallet_peers epoch = %d profile = %s status = pass\n%!" at (N.Text.raw_to_hex active)

let local_peer port epoch profile address =
  let open Lwt.Syntax in
  let fd = Lwt_unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  let x, sign_fn = hello epoch (network (bytes profile)) 'a' in
  let exchange () =
    let* () = Lwt_unix.connect fd (Unix.ADDR_INET (Unix.inet_addr_loopback, port)) in
    Wire.dial_handshake fd ~my_hello:x ~allowed_pubkeys:[] ~sign_fn in
  match Lwt_main.run (Lwt.finalize (fun () -> Lwt_unix.with_timeout 5. exchange) (fun () -> Lwt_unix.close fd)) with
  | Wire.Ok remote ->
    require "another peer answered" (C.Crypto.Address.address_from_pubkey (Base64.encode_exn remote.pubkey) = address);
    print_endline "accepted"
  | Wire.Error "handshake failed: Failure(\"connection_closed\")" -> print_endline "closed"
  | Wire.Error why -> failwith why

let () = match Array.to_list Sys.argv with
  | [_; "--loopback"; port; epoch; config; address] -> local_peer (int_of_string port) (int_of_string epoch) config address
  | [_; file] -> check file
  | [_; "--read"; file; dir] -> cold file dir
  | _ -> invalid_arg "expected wallet opening"