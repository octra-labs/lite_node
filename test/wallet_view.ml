(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_core
module S = C.Store_irmin
module V = Octra_vm
module R = V.Program_rpc

let run = Lwt_main.run
let need why value = if not value then failwith why
let read path = In_channel.with_open_bin path In_channel.input_all
let owner = "oct" ^ String.make 44 '1'
let program = "oct" ^ String.make 44 '2'
let absent = "oct" ^ String.make 44 '3'

let check graph store packed other =
  let result = V.Oct_compile.compile
    "program Keys { public view fn read(target: address): int { let pk = fhe_load_pk(target) return 7 } }" in
  Option.iter failwith result.error;
  let code = result.bytecode in
  let hash = Digestif.SHA256.(digest_string code |> to_hex) in
  let save epoch key =
    let open Lwt.Syntax in
    let* () = S.begin_epoch_batch ~mode:C.Rule_graph.Active store in
    let* () = S.set_meta store "last_epoch" (string_of_int epoch) in
    let* () = S.set_pvac_pubkey store owner key in
    let* () = S.deploy_program store ~address:program ~owner ~ctype:"CUSTOM" ~version:"1"
      ~check:"binary" ~code_hash:hash ~bytecode_b64:(Base64.encode_exn code) in
    S.commit_epoch_batch store "wallet key view" in
  let ledger = C.Ledger.create store in
  let query parent wallet =
    let before = run (S.get_commit_hash store) in
    let profile ~epoch =
      need "view selected another epoch" (epoch = parent + 1);
      let value = Result.get_ok (R.view_profile graph ~epoch) in
      need "view selected another wallet policy" (value.wallet_keys = wallet);
      Ok value in
    let answer = run (R.call ~trusted:[] ~profile ~store ~ledger
      ~get_fhe_pubkey:(fun _ -> failwith "view read outside snapshot")
      ~storage_json:(fun _ -> `Null) ~addr:program ~method_name:"read"
      ~call_params:[`String owner] ~caller_addr:owner ~include_storage:false) in
    need "key view changed state" (run (S.get_commit_hash store) = before);
    answer in
  let seven stage = function Ok json -> Yojson.Safe.Util.member "result" json = `String "7"
    | Error error -> failwith (stage ^ ": " ^ error.C.Rpc.message) in
  run (save 9 other);
  need "prior view refused ordinary key" (seven "prior" (query 9 false));
  run (save 10 other);
  begin match query 10 true with
  | Error error when error.C.Rpc.code = -32000 && error.message = "execution reverted" -> ()
  | Error error -> failwith ("active key refusal: " ^ error.message)
  | Ok _ -> failwith "active view returned result with other key"
  end;
  let value = Result.get_ok (R.view_profile graph ~epoch:11) in
  let ctx = R.make_view_ctx ~trusted:[] ~profile:value ~store ~ledger
    ~get_fhe_pubkey:(fun _ -> Some (V.Program_vm.Key_bytes other)) () in
  need "view used unregistered local key" (ctx.get_fhe_pubkey absent = None);
  run (save 11 packed);
  need "active view refused monetary key" (seven "active" (query 11 true));
  Printf.printf "event = wallet_view status = pass\n%!"

let () = match Array.to_list Sys.argv with
  | [_; file; packed; other] ->
    let release = Octra_node_runtime.Opening_release.read (read file) |> Result.get_ok in
    Test_workspace.with_dir "wallet-view" (fun dir ->
      let store = run (S.open_store ~fresh:true dir) in
      Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
        check (Option.get release.rules) store (read packed) (read other)))
  | _ -> invalid_arg "expected a rule table and two public keys"