(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_core
module S = C.Store_irmin
module A = Opening_payment
module Set = Octra_consensus.C_types

let run = Lwt_main.run
let require = Opening_chain.require
let get = Opening_chain.get
let stamp = 0.001
let differs = "output origin differs from rule assignment"

let rules dir =
  let bytes name = In_channel.with_open_bin (Filename.concat dir name) In_channel.input_all in
  let head = bytes "old/HEAD.json" and profile = bytes "terms" in
  let members = (get (C.Reward_profile.decode ~chain_id:A.chain profile)).context.validators in
  let old = C.Head_manifest.of_json head in
  let graph first =
    let wire = Opening_pair.table ~extra:["private_payload"] ~first_output:first in
    let pin = Opening_pair.payment_record old ~wire ~ready:Opening_pair.ready ~profile ~payments:true in
    get (C.Opening_rules.read ~chain_id:A.chain ~head ~profile ~table:(wire old) ~ready_config_hash:Opening_pair.ready
      ~encrypt:true ~decrypt:true ~renew:false ~continuation_hash:pin) in
  graph 8L, graph 7L, members

let with_store path f =
  let store = run (S.open_store path) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () -> f store)

let apply graph other members store before cert txs =
  let ledger = C.Ledger.create store in
  A.verify graph members None 11 before cert txs;
  let state () = run (S.state_hash store) in
  require "payment parent differs" (state () = before);
  let execute rule = run (A.execute rule store members None 11 stamp before store ledger txs) in
  require "different output origin executed" (execute other = Error differs && state () = before);
  let after = A.applied txs (execute graph) in
  require "signed payment root differs" (state () = after && A.raw after = cert.certificate.header.proposed_state_root);
  let read = S.get_meta store in
  let check graph read = run (C.Reward_restart.check graph ~read ~balance:(S.get_balance store) ~epoch:11 ~stamp) in
  get (check graph read);
  require "restart accepted different outputs" (check other read = Error differs);
  let altered change =
    let raw = Option.get (run (read C.Reward_origin.output_key)) in
    let value = match Yojson.Safe.from_string raw with
      | `List [tag; head; height; first] -> let head, height = change head height in `List [tag; head; height; first]
      | _ -> failwith "stored output origin shape differs" in
    run (S.begin_epoch_batch store);
    Fun.protect ~finally:(fun () -> S.abort_epoch_batch store) (fun () ->
      run (S.set_meta store C.Reward_origin.output_key (Yojson.Safe.to_string value));
      require "restart lost output provenance" (check graph read = Error differs)) in
  altered (fun _ height -> `String (String.make 64 'd'), height);
  altered (fun head _ -> head, `Int 9);
  let money key value = run (read key) = Some (Z.to_string value) in
  let supply = Z.of_int 8999800 in
  require "signed payment supply differs" (money "total_supply" supply
    && money "emission_remaining" (Z.sub C.Denomination.max_supply supply));
  require "restart changed payment root" (state () = after);
  after

let replay dir =
  let graph, other, members = rules dir in
  let cert, txs = Opening_chain.read (Filename.concat dir "output-block") in
  require "cold payment differs" (match txs with
    | [tx] -> tx.C.Transaction.op_type = Standard && tx.nonce = 1 && tx.amount = Z.of_int 13 && tx.ou = Z.of_int 1000
    | _ -> false);
  with_store (Filename.concat dir "output-replay") (fun store ->
    let root = run (S.state_hash store) in
    ignore (apply graph other members store root cert txs))

let check dir store tx certify =
  let graph, other, members = rules dir in
  let before = run (S.state_hash store) in
  let unused _ = Lwt.fail_with "output origin read before opening" in
  get (run (C.Reward_restart.check other ~read:unused ~balance:unused ~epoch:10 ~stamp:0.));
  let ledger = C.Ledger.create store in
  let path = Filename.concat dir in
  let expected_commit = Option.get (run (S.get_commit_hash store)) in
  List.iter (fun name -> ignore (get (run (S.create_compact_store store ~expected_commit ~target:(path name)))))
    ["output-live"; "output-replay"];
  let preview rule = run (C.State_preview.with_state ~base_store:store ~base_ledger:ledger ~expected_prev_root:before
    ~epoch_id:11 ~proposal_id:"output-payment" (fun view book -> A.execute rule store members None 11 stamp before view book [tx])) in
  require "preview accepted different outputs" (preview other = Error differs && run (S.state_hash store) = before);
  let after = A.applied [tx] (preview graph) in
  let votes = ref 0 in
  let confirm (p : Set.propose) =
    incr votes;
    A.raw (A.applied [tx] (preview graph)) = p.header.proposed_state_root in
  let cert = certify confirm members before after [tx] in
  require "output voters skipped execution" (!votes = members.n - 1);
  with_store (path "output-live") (fun live ->
    require "output live payment differs" (apply graph other members live before cert [tx] = after));
  Opening_chain.save (path "output-block") cert [tx];
  let exe = Unix.realpath Sys.executable_name in
  let status = run (Lwt_process.exec (exe, [|exe; "--read-output-block"; dir|])) in
  require "output payment replay failed" (status = Unix.WEXITED 0 && run (S.state_hash store) = before);
  Printf.printf "event = output_payment height = 11 voter_checks = %d supply = 8999800 root = %s\n%!" !votes after