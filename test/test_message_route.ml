(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Source_case

module Gcm = Mirage_crypto.AES.GCM

let source = {|
program Inbox {
  state { writer: address count: int first: string second: string }
  constructor(writer: address) { self.writer = writer self.count = 0 }
  public fn put(packet: string): bool {
    require(caller == self.writer, "writer required")
    require(self.count < 2, "inbox full")
    if self.count == 0 { self.first = packet } else { self.second = packet }
    self.count += 1
    return true
  }
  view fn get(index: int): string {
    require(index >= 0 && index < self.count, "no entry")
    if index == 0 { return self.first }
    return self.second
  }
}
|}

let key = Gcm.of_secret (String.make 32 'a')
let nonce n = String.make 11 '\000' ^ String.make 1 (Char.chr n)

let packet n msg =
  Gcm.authenticate_encrypt ~key ~nonce:(nonce n) msg |> Base64.encode_exn

let () =
  let field = match run (V.Program_rpc.compile_aml_with ~compiler:V.Program_package.Preview
    ~point_ops:true ~loops:true ~program:true ~source) with
    | Ok reply -> (fun name -> Yojson.Safe.Util.(reply |> member name |> to_string))
    | Error fault -> failwith fault.C.Rpc.message in
  let owner_key, owner_pub, owner = identity 170 in
  let writer_key, writer_pub, writer = identity 171 in
  let _, leader_pub, leader = identity 172 in
  let address = V.Program.addr_from_code (Base64.decode_exn (field "program_envelope")) owner 1 in
  let now = Unix.gettimeofday () in
  let env = environment now leader in
  let first = "first\000message" and second = "second\255message" in
  Test_workspace.with_dir "message-route" (fun dir ->
    let path = Filename.concat dir "store" in
    let opened action =
      let store = run (S.open_store path) in
      Fun.protect ~finally:(fun () -> C.Tx_staging.clear (); run (S.close store))
        (fun () -> action store (C.Ledger.create store)) in
    let get store index =
      let ctx = V.Program_vm.{default_ctx with point_ops = true; scalar_work = true} in
      let read = V.Program.execute_view_call ~ctx store address "get" [`Int index] owner in
      match read.success, read.return_value with
      | true, Some (V.Program_vm.VString text) -> Some text
      | false, _ when V.Receipt_view.revert_reason read.events = Some "no entry" -> None
      | _ -> failwith "message view type differs" in
    let root = opened (fun store ledger ->
      List.iter (fun (addr, public) -> C.Ledger.add_account_with_pubkey ledger addr initial public |> unwrap)
        [owner, owner_pub; writer, writer_pub; leader, leader_pub];
      run (C.Ledger.flush_dirty_lwt ledger);
      run (S.set_meta store "total_supply" (Z.to_string (C.Ledger.get_total_supply ledger)));
      run (S.set_meta store "emission_remaining" "0");
      Source_proposal.initialize ~store ~ledger ~env;
      let block offset ?(paid = []) expected =
        let env = {env with E.epoch_id = epoch + offset; epoch_ts = now +. float_of_int (offset * 10)} in
        let txs = expected @ List.map fst paid in
        C.Tx_staging.clear ();
        List.iter (fun tx -> match ingress ~at:env.epoch_id ledger tx with
          | Ok _ -> () | Error fault -> failwith fault.C.Rpc.message) txs;
        let request, replay, _ = Source_proposal.check_many ~progress:false ~store ~ledger ~env ~paid ~expected txs in
        let applied = Source_proposal.apply ~store ~ledger request in
        need "message epoch differs from replay" (applied = replay);
        C.Tx_staging.clear ();
        applied.post_state_root in
      let deploy = transaction ~timestamp:now ~public:owner_pub ~sender:owner ~target:address ~nonce:1
        ~fee:400_000 ~operation:T.ProgramDeploy ~payload:(field "deploy_payload")
        ~params:(`List [`String writer]) |> sign owner_key in
      ignore (block 0 [deploy]);
      let put public sender nonce packet =
        transaction ~timestamp:now ~public ~sender ~target:address ~nonce ~fee:1000
          ~operation:T.ProgramExec ~payload:"put" ~params:(`List [`String packet]) in
      let tx = put writer_pub writer 1 (packet 0 first) in
      need "wrong transaction signature refusal differs"
        (ingress ~at:(epoch + 1) ledger (sign owner_key tx) = Error C.Rpc.invalid_signature
          && C.Tx_staging.staging_size () = 0);
      ignore (block 1 [sign writer_key tx]);
      let before = fields store address and funds = C.Ledger.find ledger owner in
      let wrong = put owner_pub owner 2 (packet 2 "not allowed") |> sign owner_key in
      ignore (block 2 ~paid:[wrong, "execution reverted [writer required]"] []);
      let after = C.Ledger.find ledger owner in
      need "refused sender changed inbox" (before = fields store address && get store 1 = None);
      need "refused sender fee differs" (after.balance = Z.sub funds.balance wrong.ou && after.nonce = funds.nonce + 1);
      block 3 [put writer_pub writer 2 (packet 1 second) |> sign writer_key]) in
    opened (fun store ledger ->
      need "reopened message root differs" (run (C.Ledger.hash ledger) = root);
      List.iteri (fun index expected ->
        let cipher = Option.get (get store index) |> Base64.decode_exn in
        need "message order or contents differ"
          (Gcm.authenticate_decrypt ~key ~nonce:(nonce index) cipher = Some expected))
        [first; second];
      need "missing message returned" (get store 2 = None)));
  print_endline "event = message_route status = passed"