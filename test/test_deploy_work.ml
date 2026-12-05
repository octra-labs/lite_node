(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Source_case
module J = Yojson.Safe.Util
module P = V.Program_package

let base = "import Value from \"value.aml\"\nprogram Budget implements Value { state { n: int } "
  ^ "constructor(s: string) { self.n = 17 } public pure fn read(): int { return 7 } }"
let api = "interface Value { fn read(): int }"
let limit = 1_000_000

let compile ?(other = 0) padding =
  let body = base ^ String.make padding ' ' in
  let file path data = `Assoc ["path", `String path; "source", `String data] in
  let json = Some (`Assoc ["main", `String "main.aml"; "program", `Bool true;
    "files", `List [file "main.aml" body; file "value.aml" (api ^ String.make other ' ')]]) in
  match run (V.Program_rpc.compile_aml_multi_with ~compiler:P.Preview ~point_ops:true ~loops:true ~json) with
  | Error error -> failwith error.C.Rpc.message
  | Ok value -> J.(member "deploy_payload" value |> to_string),
    Base64.decode_exn J.(member "program_envelope" value |> to_string)

let report dir tool encoded args =
  let path name = Filename.concat dir name in
  Out_channel.with_open_bin (path "body") (fun out -> output_string out encoded);
  Out_channel.with_open_bin (path "inputs") (fun out -> output_string out args);
  let command = "python3", [|"python3"; "-B"; tool; path "body"; path "inputs"|] in
  run (Lwt_process.with_process_full command (fun child ->
    let open Lwt.Syntax in
    let* out, err = Lwt.both (Lwt_io.read child#stdout) (Lwt_io.read child#stderr) in
    let+ status = child#status in status, out, String.trim err))

let check dir tool encoded envelope args =
  let status, output, error = report dir tool encoded args in
  need ("work report failed: " ^ error) (status = Unix.WEXITED 0);
  let json = Yojson.Safe.from_string output in
  let n field = J.(member field json |> to_int) in
  let prep = P.scalar_cost encoded |> Option.get |> Z.to_int in
  let params = V.Call_plan.parse_deploy_params (Some args) in
  let inputs = V.Scalar_work.json_cost params |> Option.get |> Z.to_int in
  let creation = V.Program.creation_work true max_int envelope params |> Option.get in
  let total = prep + creation in
  let constants = V.Code_check.scalar_cost envelope |> Option.get |> Z.to_int in
  need "work packet sizes differ" (n "encoded_bytes" = String.length encoded
    && n "envelope_bytes" = String.length envelope);
  need "work package load differs" (n "package_load" = 16 * String.length encoded);
  need "work source parsing differs" (n "package_load" + n "source_parse" = prep);
  need "work input parsing differs" (n "constructor_inputs" = inputs);
  need "work image charge differs" (n "envelope_load" = 16 * String.length envelope);
  need "work integer constants differ" (constants > 0 && n "integer_constants" = constants);
  need "work budget differs" (n "before_constructor" = total && n "remaining" = max 0 (limit - total)
    && n "limit" = V.Scalar_work.allowance true (Z.of_int 2_000_000) limit);
  need "work compilation edge differs" (P.scalar_check ~limit:(Z.of_int prep) encoded
    && not (P.scalar_check ~limit:(Z.of_int (prep - 1)) encoded));
  let fits cap = Option.bind (V.Program.creation_work true cap envelope params)
    (fun cost -> V.Cost.charge ~used:prep ~cost ~limit:cap) in
  need "work creation edge differs" (fits total = Some total && fits (total - 1) = None);
  let stage = J.(member "stage" json |> to_string) in
  need "work stage differs" (stage = if not (P.scalar_check ~limit:(Z.of_int limit) encoded) then "compile"
    else if fits limit = None then "create" else "constructor");
  stage, total

let reopen path envelope tx root success =
  let store = run (S.open_store path) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let payer = Option.get (run (S.get_account store tx.T.from)) in
    need "cold deployment changed payer" (payer.nonce = tx.nonce && Z.equal payer.balance (Z.sub initial tx.ou));
    need "cold deployment changed root" (run (S.state_hash store) = root);
    let code = run (S.load_bytecode store tx.to_) and meta = run (S.get_program_meta store tx.to_) in
    let storage = run (S.load_program_storage store tx.to_) |> S.sorted_storage_pairs in
    let record = run (S.read store (V.Program_record.key tx.to_)) in
    match code, meta with
    | Some bytes, Some info when success ->
      need "cold constructor code differs" (bytes = Base64.encode_exn envelope && info.owner = tx.from
        && info.address = tx.to_ && info.code_hash = sha envelope);
      need "cold constructor write differs" (List.assoc_opt "n" storage = Some "17");
      need "cold constructor source differs" (match record with
        | Some raw -> (match C.Store_chaindata.matching_program_record (sha envelope) raw with Ok (Some _) -> true | _ -> false)
        | None -> false)
    | None, None when not success ->
      need "refused constructor left state" (storage = [] && record = None && run (S.get_account store tx.to_) = None)
    | _ -> failwith "cold deployment result differs")

let submit dir name live encoded envelope arg expected =
  let path = Filename.concat dir (name ^ if live then "-sender" else "-validator") in
  Unix.mkdir path 0o700;
  let database = Filename.concat path "store" in
  let store = run (S.open_store database) in
  let root, tx, success = Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let ledger = C.Ledger.create store in
    let key, public, owner = identity 182 in
    C.Ledger.add_account_with_pubkey ledger owner initial public |> unwrap;
    run (C.Ledger.flush_dirty_lwt ledger);
    let time = 1800000000. in
    let env = environment time owner in
    let address = V.Program.addr_from_code envelope owner 1 in
    let tx = transaction ~timestamp:time ~public ~sender:owner ~target:address ~nonce:1 ~fee:2_000_000
      ~operation:T.ProgramDeploy ~payload:encoded ~params:(`List [`String arg]) |> sign key in
    need "work signature differs" (Result.is_ok (bundle ledger env [tx]));
    let backend = E.make_live_backend ~fold ~math:true store ledger in
    run (backend.begin_batch R.Prior);
    let (success, reason), _ = if live then sender path backend env tx else validator backend env tx in
    need ("work deploy verdict differs: " ^ reason) (success = (expected = "confirmed")
      && String.ends_with ~suffix:expected reason);
    let account = C.Ledger.find ledger owner in
    need "included work fee differs" (account.nonce = 1 && Z.equal account.balance (Z.sub initial tx.ou));
    need "work deploy state differs" (run (S.program_exists store address) = success);
    run (backend.flush_dirty ()); run (backend.commit_batch ());
    run (S.state_hash store), tx, success) in
  reopen database envelope tx root success;
  root

let () =
  let tool = Unix.realpath Sys.argv.(1) in
  Test_workspace.with_dir "deploy-work" (fun dir ->
    let encoded, envelope = compile 0 in
    let initial_code = (V.Program_envelope.decode envelope |> unwrap).code in
    let args = "[\"ok\"]" in
    let _, minimum = check dir tool encoded envelope args in
    let pack = String.length (Base64.decode_exn encoded) in
    let original = (P.scalar_cost encoded |> Option.get |> Z.to_int) in
    let extra = minimum - original in
    let cost other pad =
      let parse n = let k = (n + 31) / 32 in k * (k + 1) in
      16 * (4 * ((pack + pad + other + 2) / 3))
      + 4 * (parse (String.length base + pad) + parse (String.length api + other)) in
    let first other threshold =
      let rec search low high = if low = high then low else
        let mid = low + (high - low) / 2 in
        if cost other mid > threshold then search low mid else search (mid + 1) high in
      search 0 20_000 in
    let edges label wire image arg reason =
      let leader = submit dir label true wire image arg reason in
      let checked = submit dir label false wire image arg reason in
      need "work roots differ" (leader = checked);
      Printf.printf "event = deploy_reopen case = %s sender_root = %s validator_root = %s\n%!" label leader checked in
    List.iter (fun (label, pad, reason) ->
      let wire, image = compile pad in
      need "work sample changed executable code" ((V.Program_envelope.decode image |> unwrap).code = initial_code);
      let stage, total = check dir tool wire image args in
      need ("work stage not covered: " ^ stage) (stage = label);
      edges label wire image "ok" reason;
      Printf.printf "event = deploy_work stage = %s total = %d\n%!" stage total)
      ["constructor", 0, "confirmed"; "create", first 0 (limit - extra), "program creation work refused";
       "compile", first 0 limit, "Program compilation work exceeds limit"];
    let rec exact other =
      need "missing exact creation sample" (other <= 1024);
      let pad = first other (limit - extra) - 1 in
      let slots = 1 + limit - extra - cost other pad in
      if slots <= 64 then other, pad, slots else exact (other + 1) in
    let other, pad, slots = exact 0 in
    let wire, image = compile ~other pad in
    List.iter (fun (delta, stage, name, reason) ->
      let arg = String.make (32 * (slots + delta)) 'x' in
      let found, total = check dir tool wire image (Yojson.Safe.to_string (`List [`String arg])) in
      need "one unit at the constructor edge differs" (found = stage && total = limit + delta);
      edges name wire image arg reason;
      Printf.printf "event = deploy_work boundary = %d reason = %s\n%!" total reason)
      [0, "constructor", "exact", "constructor failed"; 1, "create", "above", "program creation work refused"];
    let text = String.concat "" (List.init 17 (fun _ -> "\195\169")) in
    ignore (check dir tool encoded envelope ("[true,null,\"" ^ text ^ "\",0,4611686018427387904,1.5]"));
    List.iter (fun (body, args, reason) ->
      let status, _, error = report dir tool body args in
      need ("work input unexpectedly accepted: " ^ error) (status = Unix.WEXITED 1 && error = reason))
      [encoded, "[[]]", "constructor argument is not scalar"; "T0NQUw==", "[]", "short Program packet"])