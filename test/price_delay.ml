(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module C = Octra_consensus.C_types
module E = Octra_consensus.Epoch_time
module S = K.Store_irmin
module A = Opening_payment
module P = Price_payment
module H = K.Head_record

let run = Lwt_main.run
let ok = A.ok
let need = A.require
let stamp = 86400.

let balances store =
  let amount key = run (S.get_meta store key) |> Option.get |> Z.of_string in
  amount "total_supply", amount "emission_remaining", run (S.get_balance store K.Reward_payout.escrow)

let check_time rules height ~previous ~entry =
  let clock = K.Rule_graph.proposal_clock (Some rules) ~chain_id:A.chain |> ok in
  let rule = clock ~epoch_id:(Int64.of_int height) in
  let earlier = previous -. 1. in
  let previous = Some (E.of_seconds previous |> ok) in
  need "opening clock differs" (rule = E.Ready);
  ignore (E.check_proposal ~rule ~kind:E.Fresh ~now:entry ~previous ~entry |> ok);
  need "future opening time passed" (E.check_proposal ~rule ~kind:E.Fresh ~now:entry ~previous ~entry:(entry +. 6.)
    = Error "epoch time is too far in the future");
  if earlier >= 0. then need "earlier opening time passed" (E.check_proposal ~rule ~kind:E.Reproposal ~now:entry ~previous ~entry:earlier
    = Error "epoch time is not monotonic")

let inspect rules store head base =
  need "idle time changed supply or escrow" (balances store = base);
  let book = K.Fee_opening.read rules |> ok |> Option.get in
  List.iter (fun (tariff : K.Fee_policy.tariff) ->
    let state = run (K.Fee_state.read store tariff.priced head) |> ok in
    need "empty opening charged for idle time" (state.at.index = Z.of_int 1440 && state.work = Z.zero && state.next_price = Z.of_int 7);
    if head.H.epoch_id = 11 then
      let changed = String.concat " " [tariff.priced.id; "11"; "1440"; "8"; "0"] in
      need "surcharge restored at opening" (K.Fee_policy.restore tariff.priced ~height:11L ~at:state.at changed
        = Error "stored fee window differs")) book.tariffs

let replay dir head root next =
  let path = Filename.concat dir in
  let store = run (S.open_store (path "delay-copy")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let first = H.of_json head in
    let opened = P.anchor store in
    need "replay started from another ledger" (opened.state_root = first.state_root && opened.ledger_state_root = first.ledger_state_root);
    let profile = run (S.get_meta store K.Reward_profile.key) |> Option.get in
    let members = (K.Reward_profile.decode ~chain_id:A.chain profile |> ok).context.validators and rules = P.graph first profile in
    let parent, txs = Opening_chain.read (path "delay-first") and cert, later = Opening_chain.read (path "delay-next") in
    need "idle certificates contain payments" (txs = [] && later = []);
    let base = balances store in
    First_wallet.with_head first (fun () -> P.apply_first store rules members first parent);
    let current = P.point store 11 parent.certificate.header.ts in
    need "reopened first ledger differs" (current.state_root = root);
    inspect rules store current base;
    let journal = path "delay-reader" in
    Unix.mkdir journal 0o700;
    First_wallet.with_head current (fun () -> P.apply journal ~commit:true rules store members parent cert [] [] (fun _ -> ()));
    let last = P.point store 12 cert.certificate.header.ts in
    need "reopened second ledger differs" (last.state_root = next);
    inspect rules store last base)

let check dir profile store members certify =
  let first = P.anchor store in
  let rules = P.graph first profile and base = balances store in
  let path = Filename.concat dir in
  let target = path "delay-copy" in
  let expected_commit = run (S.get_commit_hash store) |> Option.get in
  ignore (run (S.create_compact_store store ~expected_commit ~target) |> ok);
  check_time rules 11 ~previous:first.ts ~entry:stamp;
  let parent = P.first_block store rules members first stamp certify in
  let current = P.point store 11 parent.certificate.header.ts in
  inspect rules store current base;
  check_time rules 12 ~previous:current.ts ~entry:stamp;
  let cert = First_wallet.with_head current (fun () ->
    let preview = run (A.proposed rules store (K.Ledger.create store) members (Some parent) 12 stamp current.state_root []) |> A.applied [] in
    let cert = certify [] (fun (p : C.propose) -> p.header.proposed_state_root = A.raw preview)
      stamp (Some parent) 12 current.state_root preview [] in
    P.apply dir ~commit:true rules store members parent cert [] [] (fun _ -> ());
    need "second ledger differs from preview" (run (S.state_hash store) = preview);
    cert) in
  let last = P.point store 12 cert.certificate.header.ts in
  inspect rules store last base;
  Opening_chain.save (path "delay-first") parent [];
  Opening_chain.save (path "delay-next") cert [];
  let exe = Unix.realpath Sys.executable_name in
  let args = [|exe; "--read-price-delay"; dir; H.to_json first; current.state_root; last.state_root|] in
  need "delayed price replay failed" (run (Lwt_process.exec (exe, args)) = Unix.WEXITED 0);
  print_endline "event = opening_delay slot = 1440 empty_blocks = 2 proof_units = 0 cold = passed"