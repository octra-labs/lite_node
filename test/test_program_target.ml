(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Source_case

let source name = "program " ^ name ^ {|
{
  state { holder: address }
  constructor() { self.holder = caller }
  private fn move(to: address): bool { self.holder = to return true }
  public fn transfer_from(from: address, to: address, id: u64): bool {
    require(id == 1 && caller == from && self.holder == from, "not owner")
    return move(to)
  }
  view fn owner_of(id: u64): address { return self.holder }
}
|}

let escrow = {|
program Escrow {
  state { held: bool }
  public fn take(collection: address, id: u64): bool {
    require(!self.held, "already held")
    let moved = call(collection, "transfer_from", caller, self_addr, id)
    require(to_string(moved) == "true", "transfer refused")
    self.held = true
    return true
  }
}
|}

let () =
  let binary = Unix.realpath Sys.argv.(1) in
  let key, public, owner = identity 180 in
  let _, leader_pub, leader = identity 181 in
  let compiled = compile (source "Collection") in
  let addr = V.Program.addr_from_code compiled.envelope owner 1 in
  let time = Unix.gettimeofday () in
  let env = environment time leader in
  Test_workspace.with_dir "program-target" (fun dir ->
    let db = Filename.concat dir "store" in
    let file name (pkg : V.Program_package.compiled) =
      let path = Filename.concat dir name in
      Out_channel.with_open_bin path (fun ch -> output_string ch (Base64.encode_exn pkg.package));
      path in
    let good = file "collection" compiled and other = file "other" (compile (source "Other")) in
    let store = run (S.open_store db) in
    let root = Fun.protect ~finally:(fun () -> C.Tx_staging.clear (); run (S.close store)) (fun () ->
      let ledger = C.Ledger.create store in
      List.iter (fun (addr, pk) -> C.Ledger.add_account_with_pubkey ledger addr initial pk |> unwrap)
        [owner, public; leader, leader_pub];
      run (C.Ledger.flush_dirty_lwt ledger);
      run (S.set_meta store "total_supply" (Z.to_string (C.Ledger.get_total_supply ledger)));
      run (S.set_meta store "emission_remaining" "0");
      Source_proposal.initialize ~store ~ledger ~env;
      let tx = transaction ~timestamp:time ~public ~sender:owner ~target:addr ~nonce:1 ~fee:400_000
        ~operation:T.ProgramDeploy ~payload:(Base64.encode_exn compiled.package) ~params:(`List []) |> sign key in
      (match ingress ledger tx with Ok _ -> () | Error e -> failwith e.C.Rpc.message);
      let request, replay, _ = Source_proposal.check_many ~progress:false ~store ~ledger ~env ~expected:[tx] [tx] in
      let applied = Source_proposal.apply ~store ~ledger request in
      need "target deploy replay differs" (applied = replay);
      applied.post_state_root) in
    let command args =
      let cmd = binary, Array.of_list (binary :: args) in
      run (Lwt_process.with_process_full cmd (fun process ->
        let open Lwt.Syntax in
        let* out, err = Lwt.both (Lwt_io.read process#stdout) (Lwt_io.read process#stderr) in
        let* status = process#status in
        Lwt.return (status, String.trim out, String.trim err))) in
    let call ?(state = root) ?(address = addr) ?(method_name = "transfer_from") ?(args = "address,address,u64")
        ?(output = "bool") ?(effects = "call,emit,storage_read,storage_write") ?(package = good) ?(work = "1000000") () =
      command [db; state; address; method_name; args; output; effects; package; work] in
    let yes result = match result with
      | Unix.WEXITED 0, out, _ -> Yojson.Safe.from_string out
      | _, _, err -> failwith ("target check refused: " ^ err) in
    let no reason (status, _, err) =
      need ("target refusal differs: " ^ reason ^ ": " ^ err)
        (status = Unix.WEXITED 1 && String.ends_with ~suffix:reason err) in
    let report = yes (call ()) in
    let field name = Yojson.Safe.Util.member name report in
    need "target identity differs" (field "address" = `String addr && field "ledger_root" = `String root
      && field "image_sha256" = `String (sha compiled.envelope));
    need "target signature differs" (field "method" = `String "transfer_from"
      && field "inputs" = `List [`String "address"; `String "address"; `String "u64"]
      && field "declared_output" = `String "bool");
    need "target effect summary differs" (field "effects" = `List
      [`String "call"; `String "emit"; `String "storage_read"; `String "storage_write"]);
    ignore (yes (call ~method_name:"owner_of" ~args:"u64" ~output:"address" ~effects:"storage_read" ()));
    no "method effects exceed permission: storage_write" (call ~effects:"storage_read,call,emit" ());
    no "method effects exceed permission: emit" (call ~effects:"storage_read,storage_write,call" ());
    no "method signature differs or is unsupported" (call ~args:"address,address,u128" ());
    no "method signature differs or is unsupported" (call ~output:"int" ());
    no "public method absent or ambiguous" (call ~method_name:"move" ());
    no "installed image differs from source package" (call ~package:other ());
    no "source Program missing at target" (call ~address:owner ());
    no "ledger root differs" (call ~state:(sha "another root") ());
    no "unknown effect permission" (call ~effects:"*" ());
    no "source package exceeds requested work" (call ~work:"1" ());
    let base = ["address", `String addr; "method", `String "transfer_from";
      "target_package", `String (Base64.encode_exn compiled.package); "source", `String escrow] in
    let linked ?(state = root) ?(work = "1000000") mode label rows =
      let path = Filename.concat dir label in
      save path (`Assoc rows);
      command [mode; db; state; path; work] in
    let build = linked "--build-link" "request" base |> yes in
    let image = Yojson.Safe.Util.(member "caller_image" build |> to_string) in
    let complete = ("caller_image", `String image) :: base in
    let work rows caller =
      let parse text = let cells = (String.length text + 31) / 32 in cells * (cells + 1) in
      let bytes = String.length (Yojson.Safe.pretty_to_string (`Assoc rows)) + 1 in
      16 * (bytes + String.length compiled.envelope + String.length compiled.package + caller)
      + 4 * parse (source "Collection") + parse escrow in
    let verify label rows = linked "--check-link" label rows in
    let checked = verify "complete" complete |> yes in
    let digest = sha (Base64.decode_exn image) in
    need "independent caller check differs"
      (checked = `Assoc ["target", report; "caller_sha256", `String digest]);
    no "linked input fields differ" (verify "missing" base);
    no "linked input fields differ" (verify "manual" (("inputs", `List []) :: complete));
    no "linked input fields differ" (verify "repeated" (("method", `String "owner_of") :: complete));
    let replace key value rows = (key, `String value) :: List.remove_assoc key rows in
    no "caller differs from linked sources" (verify "other_source" (replace "source" (escrow ^ "\n") complete));
    no "caller differs from linked sources" (verify "other_image"
      (replace "caller_image" (Base64.encode_exn compiled.envelope) complete));
    no "installed image differs from source package" (linked "--build-link" "other_build"
      (replace "target_package" (In_channel.with_open_bin other In_channel.input_all) base));
    no "installed image differs from source package" (verify "other_package"
      (replace "target_package" (In_channel.with_open_bin other In_channel.input_all) complete));
    no "source Program missing at target" (verify "absent" (replace "address" owner complete));
    no "ledger root differs" (linked ~state:(sha "other head") "--check-link" "other_head" complete);
    no "source package exceeds requested work" (linked ~work:"1" "--check-link" "small" complete);
    List.iter (fun (mode, label, rows, extra, expected) ->
      let exact = work rows extra in
      need "exact package work refused" (yes (linked ~work:(string_of_int exact) mode label rows) = expected);
      no "linked sources exceed requested work"
        (linked ~work:(string_of_int (exact - 1)) mode (label ^ "_less") rows))
      ["--build-link", "build_cost", base, 0, build;
       "--check-link", "check_cost", complete, String.length (Base64.decode_exn image), checked];
    need "repeat changed target" (yes (call ()) = report && yes (verify "again" complete) = checked));
  print_endline "event = program_target status = passed"