(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module S = K.Store_irmin
module H = K.Head_record
module P = Price_payment
module A = Opening_payment

let run = Lwt_main.run
let ok = A.ok
let need = A.require
let z = Z.of_int

let amount store key = run (S.get_meta store key) |> Option.get |> Z.of_string

let money store expected =
  need "work schedule changed issuance" (amount store "total_supply" = expected
    && amount store "emission_remaining" = Z.sub K.Denomination.max_supply expected)

let funds store supply =
  let a, b = Opening_cipher.owners () in
  let hidden (w : Cipher_payment.wallet) =
    let raw = run (S.get_encrypted_balance store w.address) in
    let cipher = K.Crypto.FheBalance.decode_cipher ~strict:true raw |> ok in
    Z.of_int64 (Pvac_ffi.dec_value w.pk w.sk cipher) in
  let x = hidden a and y = hidden b in
  need "deposits changed hidden principal" (x = z 10 && y = z 600010);
  need "priced supply excludes balances" (Z.add (run (S.sum_balances store)) (Z.add x y) = supply)

let prices graph store heads =
  let book = K.Fee_opening.read graph |> ok |> Option.get in
  List.iter2 (fun (head : H.t) (window, work, premium) ->
    List.iter (fun (tariff : K.Fee_policy.tariff) ->
      let row = run (K.Fee_state.read store tariff.priced head) |> ok in
      let busy = tariff.priced.lane = K.Resource_lanes.Pvac in
      need "work window differs across blocks" (row.at.index = z window
        && row.work = z (if busy then work else 0) && row.next_price = z (7 + if busy then premium else 0))) book.tariffs;
    let read = Price_parent.reader graph store (fun () -> Some head) in
    ignore (Price_parent.quoted read head (`List [`String "encrypt"]) 1300 premium))
    heads [0, 2, 0; 1, 0, 1; 2, 0, 0]

let cold dir raw heads =
  let first = H.of_json raw in
  let heads = Yojson.Safe.from_string heads |> Yojson.Safe.Util.to_list
    |> List.map (fun row -> H.of_json (Yojson.Safe.Util.to_string row)) in
  Fee_store_case.open_store ~readonly:true dir (fun store ->
    let profile = run (S.get_meta store K.Reward_profile.key) |> Option.get in
    prices (P.graph first profile) store heads);
  let path height = Filename.concat dir (string_of_int height) in
  let copy = Filename.concat dir "replay" in
  Fee_store_case.open_store copy (fun store ->
    let profile = run (S.get_meta store K.Reward_profile.key) |> Option.get in
    let members = (K.Reward_profile.decode ~chain_id:A.chain profile |> ok).context.validators in
    let graph = P.graph first profile and parent, txs = Opening_chain.read (path 11) in
    A.verify graph members None 11 first.state_root parent txs;
    need "replay needs the opening ledger" (txs = [] && parent.certificate.header.proposed_state_root = A.raw (run (S.state_hash store)));
    let start = amount store "total_supply" in
    let last = match heads with [_; _; head] -> head | _ -> failwith "price checkpoints missing" in
    let rec repeat prior height supply =
      if height > last.epoch_id then () else
      let cert, txs = Opening_chain.read (path height) in
      let head = P.point store (height - 1) prior.Octra_consensus.C_types.certificate.header.ts in
      let wire = P.prepare graph store height txs in
      First_wallet.with_head head (fun () -> P.apply copy ~commit:true graph store members prior cert txs wire (fun _ -> ()));
      let next = Z.sub supply (z (261 * List.length txs)) in
      money store next;
      repeat cert (height + 1) next in
    repeat parent 12 start;
    let final = P.point store last.epoch_id last.ts in
    need "replayed final price root differs" (final.state_root = last.state_root);
    prices graph store heads;
    funds store (Z.sub start (z 522)))

let check dir profile original members certify =
  let first = P.anchor original in
  let graph = P.graph first profile in
  let parent = P.first_block original graph members first 0.001 certify in
  let opening = run (S.state_hash original) and start = amount original "total_supply" in
  let expected_commit = run (S.get_commit_hash original) |> Option.get in
  let a, b = Opening_cipher.owners () in
  let signing = K.Tx_signature.of_graph graph in
  let txs = List.map (fun w ->
    let tx = Cipher_payment.deposit ~fee:1301 ~timestamp:0.25 w (Cipher_payment.seed 'e') (Cipher_payment.seed 'i') in
    K.Tx_signature.sign signing tx w.signing) [a; b] |> K.Transaction.consensus_order in
  let branch name groups =
    let dir = Filename.concat dir name in
    Unix.mkdir dir 0o700;
    let copy = Filename.concat dir "replay" in
    Unix.mkdir copy 0o700;
    List.iter (fun root ->
      let target = Filename.concat root "irmin_store" in
      ignore (run (S.create_compact_store original ~expected_commit ~target) |> ok);
      Opening_cipher.copy original target) [dir; copy];
    Opening_chain.save (Filename.concat dir "11") parent [];
    let heads = Fee_store_case.open_store dir (fun store ->
      need "price histories have different parents" (run (S.state_hash store) = opening);
      let step (prior, supply) (stamp, inputs) =
        let header = prior.Octra_consensus.C_types.certificate.header in
        let height = Int64.to_int (Int64.succ header.epoch_id) in
        Price_delay.check_time graph height ~previous:header.ts ~entry:stamp;
        let cert = P.advance dir graph store members certify prior height stamp inputs in
        Opening_chain.save (Filename.concat dir (string_of_int height)) cert inputs;
        let next = Z.sub supply (z (261 * List.length inputs)) in
        money store next;
        cert, next in
      let point (cert, _) =
        let header = cert.Octra_consensus.C_types.certificate.header in
        P.point store (Int64.to_int header.epoch_id) header.ts in
      need "price histories have different deposits" (List.concat_map snd groups = txs);
      let busy = List.fold_left step (parent, start) groups in
      let a = point busy in
      let hot = step busy (60., []) in
      let b = point hot in
      let quiet = step hot (120., []) in
      let heads = [a; b; point quiet] in
      prices graph store heads;
      funds store (Z.sub start (z 522));
      heads) in
    let exe = Unix.realpath Sys.executable_name in
    let rows = `List (List.map (fun head -> `String (H.to_json head)) heads) |> Yojson.Safe.to_string in
    need "stored price history differs" (run (Lwt_process.exec
      (exe, [|exe; "--read-price-cadence"; dir; H.to_json first; rows|])) = Unix.WEXITED 0);
    List.map (fun head -> head.H.epoch_id) heads in
  let packed = branch "packed" [0.25, txs] in
  let split = branch "split" ([0.125, []] @ List.map (fun tx -> 0.25, [tx]) txs @ [0.25, []]) in
  need "price histories have the same cadence" (packed = [12; 13; 14] && split = [15; 16; 17]);
  print_endline "event = price_cadence work = 2 fees = 2602 burn = 522 first_height = 14 last_height = 17 cold = passed"