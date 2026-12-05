(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module S = Octra_core.Store_irmin
module O = Octra_core.Reward_origin
module N = Octra_core.Crypto.StealthAddress
let run = Lwt_main.run
let get = Opening_chain.get
let require = Opening_chain.require
let digest = Opening_chain.digest

let insert ?(keyed = false) store ~epoch name =
  let owner = Cipher_payment.wallet 'B' 'k' in
  let secret, _ = N.derive_view_keypair owner.signing in
  let shared = get (N.ecdh_shared_secret secret (Base64.decode_exn Wallet_opening.ephemeral)) in
  run (S.insert_stealth_output store ~stealth_tag:(N.stealth_tag_to_hex (N.compute_stealth_tag shared))
    ~eph_pub:Wallet_opening.ephemeral ~enc_amount:Wallet_opening.packet ~amount:"0" ~epoch_id:epoch
    ~tx_hash:(digest name) ~sender_addr:owner.address
    ~claim_pub:(N.stealth_tag_to_hex (N.compute_claim_pub (N.compute_claim_secret shared) owner.address))
    ~delta_cipher_stored:"" ~amount_hash:(if keyed then Octra_core.Private_ledger.keyed_stealth_output_marker else "")
    ~amount_commitment:(Wallet_opening.point 7L (Cipher_payment.seed 'c')))

let history ?(keyed = false) store ~pending =
  run (S.write store ["index"; "stealth_counter"] "2");
  require "first prior output differs" (get (insert ~keyed store ~epoch:6 "first prior output") = 2L);
  run (S.write store ["index"; "stealth_counter"] "7");
  require "last prior output differs" (get (insert ~keyed store ~epoch:10 "last prior output") = 7L);
  let spent = match pending with 2 -> 7 | 7 -> 2 | _ -> invalid_arg "unknown output" in
  run (S.mark_stealth_claimed store spent (digest "spent receipt")) |> get

let record raw suffix = match Yojson.Safe.from_string raw with
  | `List rows -> Yojson.Safe.to_string (`List (rows @ suffix))
  | _ -> failwith "expected opening record"

let scope value = [`List [`String "first_output"; `String value]]

let expected head = Yojson.Safe.to_string (`List [`String "octra:output_origin";
  `String (digest head); `Int 10; `String "8"])

let reopen dir root head ~pending =
  let store = run (S.open_store ~readonly:true (Filename.concat dir "copy")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    require "cold output root differs" (run (S.state_hash store) = root);
    require "cold output anchor differs" (run (S.get_meta store O.output_key) = Some (expected head));
    require "current output counter replaced origin" (run (S.read store ["index"; "stealth_counter"]) = Some "9");
    List.iter (fun (id, epoch) ->
      let row = Option.get (run (S.get_stealth_output_by_id store id)) in
      let claimed = if id = pending || id = 8 then 0 else 1 in
      require "stored output moved" (row.id = id && row.epoch_id = epoch && row.claimed = claimed))
      [2,6; 7,10; 8,11])

let check tool dir store source ~head ~raw ~profile ~unopened ~pending ~block =
  let chain_id = "octra-mainnet" in
  let amounts = Opening_chain.amounts ~encrypted:"599993" ~notes:"7" chain_id head in
  let path = Filename.concat dir in
  let write name data = Out_channel.with_open_bin (path name) (fun out -> output_string out data) in
  write "output-amounts" amounts;
  let old_root = run (S.state_hash source) and funded = run (S.state_hash store) in
  let call ?(root = unopened) ?assignment body pin status reason =
    write "output-opening" body;
    let mode, extra, line = match assignment with
      | None -> "--check-opening", [], "event = reward_opening status = checked root = " ^ root
      | Some (wire, scope, pin) ->
        write "output-rules" wire;
        "--check-preparation", [path "output-rules"; Opening_pair.ready; scope; pin],
          "event = opening_preparation status = checked root = " ^ root ^ " record = " ^ pin in
    let args = Array.of_list ([tool; mode; path "old"; path "copy"; path "output-opening"; pin;
      path "terms"; chain_id; path "output-amounts"; digest amounts] @ extra) in
    let code, text = run (Lwt_process.with_process_full ~timeout:60. (tool, args) (fun child ->
      let open Lwt.Syntax in
      let* out, err = Lwt.both (Lwt_io.read child#stdout) (Lwt_io.read child#stderr) in
      let+ code = child#status in code, out ^ err)) in
    let line = if status = 0 then line
      else Printf.sprintf "event = store_copy status = refused reason = %S" (Printexc.to_string (Failure reason)) in
    require ("opening verdict differs: " ^ text) (code = Unix.WEXITED status && List.mem line (String.split_on_char '\n' text));
    require "offline route changed source" (run (S.state_hash source) = old_root && run (S.state_hash store) = funded) in
  let accepted = record raw (scope "8") in
  call accepted (digest accepted) 0 "";
  let prior = run (S.open_store ~readonly:true (path "approved")) in
  let unmarked, wrong_root = Fun.protect ~finally:(fun () -> run (S.close prior)) (fun () ->
    run (S.begin_epoch_batch prior);
    Fun.protect ~finally:(fun () -> S.abort_epoch_batch prior) (fun () ->
      run (S.remove_path prior ["meta"; O.output_key]);
      let unmarked = Option.get (run (S.get_batch_tree_hash prior)) in
      let value = Yojson.Safe.to_string (`List [`String "octra:output_origin"; `String (digest head);
        `Int 10; `String "1"]) in
      run (S.set_meta prior O.output_key value);
      unmarked, Option.get (run (S.get_batch_tree_hash prior)))) in
  let with_root root fields = match Yojson.Safe.from_string raw with
    | `List [tag; network; old; funded; _; terms] ->
      Yojson.Safe.to_string (`List ([tag; network; old; funded; `String root; terms] @ fields))
    | _ -> failwith "expected funding roots" in
  let legacy = with_root unmarked [] and wrong = with_root wrong_root (scope "1") in
  call ~root:unmarked legacy (digest legacy) 0 "";
  call wrong (digest wrong) 2 "opening output number differs";
  let old = Octra_core.Head_manifest.of_json head in
  let table ?(timed = true) ?(checked = true) first =
    Opening_pair.table ~timed ~extra:(if checked then ["private_payload"] else []) ?first_output:first old in
  let seal payments bytes = Opening_pair.payment_record old ~wire:(fun _ -> bytes)
    ~ready:Opening_pair.ready ~profile ~payments in
  let assigned ?root ?pin ?(payments = true) wire body status reason =
    let pin = Option.value pin ~default:(seal payments wire) in
    call ?root ~assignment:(wire, (if payments then "both" else "closed"), pin) body (digest body) status reason in
  let full = table (Some 8L) and empty = table None and earlier = table (Some 7L) in
  let differs = "output origin differs from rule assignment" in
  let set = (Octra_core.Reward_profile.decode ~chain_id profile |> get).context.validators in
  let registry = Option.get (run (S.get_meta store Octra_core.Validator_registry.meta_key)) in
  let frame first reason =
    let wire = Price_import.linked (fun _ -> table first) unopened (digest accepted) (digest amounts) in
    let package = Opening_pair.snapshot ~payments:true ~wire old ~ready:Opening_pair.ready ~profile
      ~config:Opening_pair.ready ~validators:set ~exporters:set in
    let packet = Price_import.funding package accepted amounts (`String registry) in
    Price_import.check_frame tool ~dir ~root:unopened packet (digest packet) reason in
  frame (Some 8L) None;
  frame (Some 7L) (Some differs);
  assigned full accepted 0 "";
  assigned ~payments:false full accepted 0 "";
  assigned ~root:unmarked empty legacy 0 "";
  assigned empty accepted 2 differs;
  assigned ~root:unmarked full legacy 2 differs;
  assigned earlier accepted 2 differs;
  assigned ~pin:(seal true full) earlier accepted 2 "balance continuation hash differs";
  List.iter (fun wire -> assigned ~payments:false wire accepted 2 "opening outputs require checked fields and timed rewards")
    [table ~checked:false (Some 8L); table ~timed:false (Some 8L)];
  List.iter (fun n -> assigned (table (Some n)) accepted 2 "opening output number is invalid")
    [-1L; 0x4000000000000000L];
  let graph = Octra_core.Opening_rules.read ~chain_id ~head ~profile ~table:full
    ~ready_config_hash:Opening_pair.ready ~encrypt:true ~decrypt:true ~renew:false ~continuation_hash:(seal true full) |> get in
  List.iter (fun op -> require "output number granted spending"
    (not (Octra_core.Tx_envelope.permits ~rules:graph ~chain_id ~epoch:11L op)))
    Octra_core.Transaction.[StealthOp; ClaimOp];
  let refuse fields reason =
    let body = record raw fields in call body (digest body) 2 reason in
  List.iter (fun value -> refuse (scope value) "opening output number differs") ["0"; "1"; "2"; "7"; "9"];
  List.iter (fun value -> refuse (scope value) "opening output number is invalid") ["-1"; "08"; "9223372036854775807"];
  refuse (scope "8" @ scope "8") "reward opening fields differ";
  call raw (digest raw) 2 "reward origin output differs";
  call (record raw (scope "7")) (digest accepted) 2 "reward opening record differs";
  run (S.begin_epoch_batch store);
  run (O.install store ~source ~chain_id ~head ~record:accepted ~expected:(digest accepted)
    ~profile ~amounts ~amounts_hash:(digest amounts)) |> get;
  run (S.commit_epoch_batch store "opening output origin");
  require "opened result differs" (run (S.state_hash store) = unopened
    && run (S.get_meta store O.output_key) = Some (expected head));
  block store;
  let owner = Cipher_payment.wallet 'B' 'k' in
  let old = Option.get (run (S.get_stealth_output_by_id store pending)) in
  let amount, _, _ = Option.get (Wallet_opening.open_note owner old) in
  require "old output amount changed at opening" (amount = 7L && old.claimed = 0);
  require "first new output differs" (get (insert store ~epoch:11 "after opening") = 8L);
  let root = run (S.state_hash store) in
  let image = Unix.realpath Sys.executable_name in
  let status = run (Lwt_process.exec (image, [|image; "--read-output-origin"; dir; root; string_of_int pending|])) in
  require "cold output origin failed" (status = Unix.WEXITED 0);
  Printf.printf "event = output_origin first = 8 open_id = %d pending = 1 status = passed\n%!" pending