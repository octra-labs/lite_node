(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Source_case

module Circle = C.Circles
module Exec = Octra_circle_runtime.Circle_exec
module Vm = V.Program_vm
module Gcm = Mirage_crypto.AES.GCM

let bytes path = In_channel.with_open_bin path In_channel.input_all
let seal key nonce text = Gcm.authenticate_encrypt ~key ~nonce text |> Base64.encode_exn

let () =
  let original = bytes Sys.argv.(1) and revised = bytes Sys.argv.(2) in
  need "replacement image unchanged" (original <> revised);
  let owner_key, owner_pub, owner = identity 162 and peer_key, peer_pub, peer = identity 163 in
  let _, leader_pub, leader = identity 164 in
  let key = Gcm.of_secret (String.make 32 'k') in
  let first = "first\000packet" and second = "second\255packet" and reply = "peer packet" in
  let iv n = String.make 11 '\000' ^ String.make 1 (Char.chr n) in
  let policy = Circle.{runtime = Wasm; code_b64 = Some (Base64.encode_exn original);
    privacy_class = Public; browser_mode = Native_sealed; resource_mode = Public_resources;
    policy_hash = None; members_root = None; export_policy = None; limits = default_limits} in
  let addr = Circle.circle_id_of_deploy ~deployer:owner ~nonce:1 policy in
  let now = Unix.gettimeofday () in
  let env = environment now leader in
  let tx sender public key nonce op message data =
    sign key T.{from = sender; to_ = addr; amount = Z.zero; nonce; ou = Z.of_int 400_000;
      timestamp = now; signature = ""; public_key = Some public; op_type = op;
      message = Some (C.Json_tree.write message); encrypted_data = data} in
  let deploy = tx owner owner_pub owner_key 1 T.CircleDeploy (Circle.yojson_of_deploy_payload policy) None in
  let update sender public key nonce = tx sender public key nonce T.CircleProgramUpdate
    (Circle.yojson_of_program_update_payload {code_b64 = Base64.encode_exn revised}) None in
  let put sender public key nonce index body = tx sender public key nonce T.CircleCall
    (`List [`Int index; `String body]) (Some "put") in
  let read store name args =
    let ctx = Vm.{default_ctx with scalar_work = true; proof_exec = R.Active} in
    let r = run (Exec.execute_view_call ~ctx ~inspect_mode:R.Active store addr name args peer) in
    if not r.success then failwith ("circle view refused: " ^ Option.value ~default:name r.error);
    r.return_value in
  let version store n = need "wrong module executed" (read store "revision" [] = Some (Vm.VInt (Z.of_int n))) in
  let message store sender index n wanted = match read store "get" [`String sender; `Int index] with
    | Some (Vm.VString cipher) -> need "sender slot or decrypted message differs"
      (Gcm.authenticate_decrypt ~key ~nonce:(iv n) (Base64.decode_exn cipher) = Some wanted)
    | _ -> failwith "stored message absent" in
  Test_workspace.with_dir "mail-circle" (fun dir ->
    let path = Filename.concat dir "store" in
    let opened action = let store = run (S.open_store path) in
      Fun.protect ~finally:(fun () -> C.Tx_staging.clear (); run (S.close store))
        (fun () -> action store (C.Ledger.create store)) in
    let root = opened (fun store ledger ->
      List.iter (fun (addr, public) -> C.Ledger.add_account_with_pubkey ledger addr initial public |> unwrap)
        [owner, owner_pub; peer, peer_pub; leader, leader_pub];
      run (C.Ledger.flush_dirty_lwt ledger);
      run (S.set_meta store "total_supply" (Z.to_string (C.Ledger.get_total_supply ledger)));
      run (S.set_meta store "emission_remaining" "0");
      Source_proposal.initialize ~store ~ledger ~env;
      let block offset ?(refused = []) expected =
        let env = {env with E.epoch_id = epoch + offset; epoch_ts = now +. float_of_int (offset * 10)} in
        C.Tx_staging.clear ();
        let txs = expected @ List.map fst refused in
        let preverify_admit = preverify_lane () in
        List.iter (fun tx -> match ingress ~at:env.epoch_id ~preverify_admit ledger tx with
          | Ok _ -> () | Error e -> failwith e.C.Rpc.message) txs;
        let request, replay, _ = Source_proposal.check_many ~progress:false ~store ~ledger ~env ~refused ~expected txs in
        let applied = Source_proposal.apply ~store ~ledger request in
        need "circle apply differs from replay" (applied = replay);
        applied.post_state_root in
      let info () = run (S.get_circle_info store addr) |> Option.get in
      ignore (block 0 [deploy]); version store 1;
      ignore (block 1 [put owner owner_pub owner_key 2 0 (seal key (iv 0) first)]);
      message store owner 0 0 first;
      let before = info () and wallet = C.Ledger.find ledger peer in
      ignore (block 2 ~refused:[update peer peer_pub peer_key 1, "only the owner can update circle code"] []);
      need "foreign replacement changed circle or payer" (info () = before && C.Ledger.find ledger peer = wallet);
      version store 1; message store owner 0 0 first;
      ignore (block 3 [update owner owner_pub owner_key 3]);
      let after = info () in
      need "replacement changed circle identity or storage" (after.owner = owner && after.circle_id = addr
        && before.code_hash = sha original && after.code_hash = sha revised
        && after.version = Int64.succ before.version && after.stable_root = before.stable_root);
      version store 2; message store owner 0 0 first;
      let no_write offset call reason =
        let root = (info ()).stable_root and before = C.Ledger.find ledger owner in
        ignore (block offset [call]);
        let after = C.Ledger.find ledger owner in
        need reason ((info ()).stable_root = root);
        need "confirmed no-write fee differs"
          (after.balance = Z.sub before.balance call.T.ou && after.nonce = before.nonce + 1) in
      no_write 4 (put owner owner_pub owner_key 4 2 (seal key (iv 3) "gap")) "gap changed message storage";
      no_write 5 (put owner owner_pub owner_key 5 0 (seal key (iv 4) "duplicate")) "duplicate replaced a message";
      message store owner 0 0 first;
      ignore (block 6 [put owner owner_pub owner_key 6 1 (seal key (iv 1) second)]);
      block 7 [put peer peer_pub peer_key 1 0 (seal key (iv 2) reply)]) in
    opened (fun store ledger ->
      need "reopened circle root differs" (run (C.Ledger.hash ledger) = root);
      version store 2; message store owner 0 0 first; message store owner 1 1 second;
      message store peer 0 2 reply));
  print_endline "event = mail_circle status = passed"