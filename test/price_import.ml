(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module S = Octra_core.Store_irmin
module H = Octra_core.Head_record
module P = Opening_pair
module A = Opening_chain

let run = Lwt_main.run

let funding packet money amounts registry =
  let fields = Yojson.Safe.Util.to_assoc (Yojson.Safe.from_string packet) in
  let rows = ["money", `String money; "amounts", `String amounts; "registry", registry] in
  Yojson.Safe.to_string (`Assoc (("funding", `Assoc rows) :: fields))

let check_frame tool ~dir ~root raw pin reason =
  let old = Filename.concat dir "old" and package = Filename.concat dir "frame-inputs" in
  Out_channel.with_open_bin package (fun out -> output_string out raw);
  let cmd = tool, [|tool; "--check-frame"; old; package; pin|] in
  let before = P.files old in
  let out, status = run (Lwt_process.with_process_full ~timeout:30. cmd (fun child ->
    let open Lwt.Syntax in
    let* a, b = Lwt.both (Lwt_io.read child#stdout) (Lwt_io.read child#stderr) in
    let+ status = child#status in a ^ b, status)) in
  let code, expected = match reason with
    | None -> 0, "event = opening_frame status = checked root = " ^ root ^ " sha256 = " ^ pin ^ " readonly = true"
    | Some why -> 2, Printf.sprintf "event = store_copy status = refused reason = %S" (Printexc.to_string (Failure why)) in
  A.require ("single store opening differs: " ^ expected ^ " received " ^ out)
    (status = Unix.WEXITED code && List.mem expected (String.split_on_char '\n' out));
  A.require "frame inspection changed its inputs" (before = P.files old && In_channel.with_open_bin package In_channel.input_all = raw)

let cases =
  [[], None; ["work_price:circle_compute"], Some "fee window already open";
    ["work_price:pvac"], Some "fee window already open"; ["work_price:fhe"], Some "fee window already open";
    ["work_price:fhe"; "child"], Some "work price path is not a value";
    ["execution_profile"], Some "execution profile marker is unexpected";
    ["execution_profile"; "row"], Some "expected metadata value: execution_profile"]

let linked wire ledger money amounts head =
  wire head ^ Octra_net.Oce1.encode (fun b ->
    List.iter (Octra_net.Oce1.put_string b) ["opening_ledger"; ledger; money; amounts])

let retained tool supply =
  let key = Octra_core.Validator_registry.meta_key in
  let seed registry store =
    run (S.set_meta store key registry);
    run (S.set_meta store "total_supply" supply) in
  let check dir old _funded opened profile money =
    let head = H.to_json old in
    let amounts = A.amounts P.chain head in
    let members = (Octra_core.Reward_profile.decode ~chain_id:P.chain profile |> A.get).context.validators in
    let wire = linked (fun head -> P.table head) opened (A.digest money) (A.digest amounts) in
    let raw = P.snapshot ~wire old ~ready:P.ready ~profile ~config:P.ready ~validators:members ~exporters:members in
    let test registry why =
      let packet = funding raw money amounts registry in
      check_frame tool ~dir ~root:opened packet (A.digest packet) why in
    test `Null (if supply = "9000000" then None else Some "opening metadata differs: total_supply");
    let stored = run (S.open_store ~readonly:true (Filename.concat dir "copy")) in
    let value = Fun.protect ~finally:(fun () -> run (S.close stored)) (fun () -> Option.get (run (S.get_meta stored key))) in
    test (`String value) (Some ("opening metadata differs: " ^ key)) in
  seed, check

let inspection tool (row, why) =
  let historical = ["execution_profile"] in
  let seed _registry store = if row <> [] then
    let value = if row = historical then Printf.sprintf "{\"epoch\":10,\"profile\":\"%s\"}" (A.digest "historical execution")
      else "occupied" in
    run (S.write store ("meta" :: row) value) in
  let check dir head funded opened profile record =
    let old = Filename.concat dir "old" and copy = Filename.concat dir "copy" in
    let input () = P.files old @ P.files copy in
    let write name raw =
      let path = Filename.concat dir name in
      Out_channel.with_open_bin path (fun out -> output_string out raw);
      path in
    let head_bytes = In_channel.with_open_bin (Octra_core.Head_manifest.path old) In_channel.input_all in
    A.require "import does not start at distinct roots" (H.ledger_state_root head <> funded && funded <> opened
      && H.ledger_state_root head <> opened && head_bytes = H.to_json head);
    let amounts = A.amounts P.chain head_bytes in
    let args = [old; copy; write "price-origin" record; A.digest record; write "price-profile" profile; P.chain;
      write "price-amounts" amounts; A.digest amounts] in
    let invoke ?(money_only = false) ?(writer = false) wire reason =
      let pin = P.payment_record head ~wire ~ready:P.ready ~profile ~payments:false in
      let table = write "price-table" (wire head) in
      let params = if money_only then "--check-opening" :: args
        else (if writer then "--check-continuation" else "--check-preparation") :: args @ [table; P.ready; "closed"; pin] in
      let cmd = tool, Array.of_list (tool :: params) in
      let before = input () in
      if row = historical && not money_only then begin
        let graph = Octra_core.Opening_rules.read ~chain_id:P.chain ~head:head_bytes ~profile ~table:(wire head)
          ~ready_config_hash:P.ready ~encrypt:false ~decrypt:false ~renew:false ~continuation_hash:pin |> A.get in
        let store = run (S.open_store ~readonly:true copy) in
        let parent = Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
          run (Octra_node_runtime.Consensus_profile.check_execution_parent ~rules:graph ~chain_id:P.chain
            (fun _ -> None) ~epoch:(head.epoch_id + 1) ~store ~head:(Some head))) in
        A.require "funded parent differs from node check" (parent = Error "execution profile marker is unexpected")
      end;
      let status, output = run (Lwt_process.with_process_full ~timeout:30. cmd (fun child ->
        let open Lwt.Syntax in
        let* out, err = Lwt.both (Lwt_io.read child#stdout) (Lwt_io.read child#stderr) in
        let+ status = child#status in status, out ^ err)) in
      A.require "fee preflight wrote to its inputs" (input () = before);
      let code, expected = match reason with
        | None when money_only -> 0, "event = reward_opening status = checked root = " ^ opened
        | None -> 0, "event = opening_preparation status = checked root = " ^ opened ^ " record = " ^ pin
        | Some text -> 2, Printf.sprintf "event = store_copy status = refused reason = %S" (Printexc.to_string (Failure text)) in
      A.require ("fee import differs: " ^ String.concat "/" row ^ " expected " ^ expected ^ " received " ^ output)
        (status = Unix.WEXITED code && List.mem expected (String.split_on_char '\n' output)) in
    let prior h = P.table h in
    let parent = match row with "execution_profile" :: _ -> why | _ -> None in
    if Option.is_some parent then invoke ~money_only:true prior None;
    invoke prior parent;
    let mismatch = Some "first block write parent differs" in
    invoke ~writer:true prior (if Option.is_some parent then parent else mismatch);
    let circle, pvac, fhe, raw = Price_opening.terms "2" in
    let priced = Price_opening.wire (raw [circle; pvac "17"; fhe]) in
    invoke priced why;
    invoke ~writer:true priced (if Option.is_some why then why else mismatch);
    let members = (Octra_core.Reward_profile.decode ~chain_id:P.chain profile |> A.get).context.validators in
    let wire = linked priced opened (A.digest record) (A.digest amounts) in
    let package = P.snapshot ~wire head ~ready:P.ready ~profile ~config:P.ready ~validators:members ~exporters:members in
    let db = run (S.open_store ~readonly:true copy) in
    let registry = Fun.protect ~finally:(fun () -> run (S.close db))
      (fun () -> run (S.get_meta db Octra_core.Validator_registry.meta_key) |> Option.get) in
    let packet = funding package record amounts (`String registry) in
    let frame = check_frame tool ~dir ~root:opened in
    frame packet (A.digest packet) why;
    if Option.is_some parent then invoke wire why;
    if row = [] then begin
      frame packet (A.digest package) (Some "opening file digest differs");
      let refused raw why = frame raw (A.digest raw) (Some why) in
      let fields = Yojson.Safe.Util.to_assoc (Yojson.Safe.from_string packet) in
      let rows = Yojson.Safe.Util.to_assoc (List.assoc "funding" fields) in
      let changed name v = Yojson.Safe.to_string (`Assoc (("funding", `Assoc ((name, v) :: rows)) :: List.remove_assoc "funding" fields)) in
      refused (changed "total_supply" (`String "1")) "opening funding fields differ";
      refused (changed "registry" `Null) "opening funding fields differ";
      refused (funding package record amounts (`Int 1)) "invalid opening registry";
      refused (funding package record amounts `Null) ("opening metadata missing: " ^ Octra_core.Validator_registry.meta_key);
      refused (funding package record amounts (`String (registry ^ " "))) "reward origin source differs";
      refused (funding package (record ^ " ") amounts (`String registry)) "reward opening record differs";
      refused (funding package record (amounts ^ " ") (`String registry)) "opening amounts digest differs";
      let money = A.digest record and inventory = A.digest amounts in
      invoke (linked priced opened money inventory) None;
      invoke ~writer:true (linked priced opened money inventory) mismatch;
      invoke (linked priced "ab" money inventory) (Some "opening ledger assignment differs");
      let members = (Octra_core.Reward_profile.decode ~chain_id:P.chain profile |> Result.get_ok).context.validators in
      let package = P.snapshot ~wire:(linked (fun h -> P.table h) opened money inventory) head
        ~ready:P.ready ~profile ~config:P.ready ~validators:members ~exporters:members in
      A.require "unreleased ledger was installed" (Octra_node_runtime.Opening_release.read package = Error "opening ledger is not released");
      let wrong = Some "prepared opening differs from assignment" in
      invoke (linked priced (String.sub opened 0 127 ^ (if opened.[127] = '0' then "1" else "0")) money inventory) wrong;
      invoke (linked priced opened inventory inventory) wrong;
      invoke (linked priced opened money money) wrong
    end;
    Printf.printf "event = price_import prior = %s path = %s priced = %s unchanged = true\n%!"
      (Option.value parent ~default:"accepted") (if row = [] then "empty" else String.concat "/" row)
      (Option.value why ~default:"accepted") in
  seed, check