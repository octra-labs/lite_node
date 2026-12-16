(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module B = Fee_store_case
module K = Octra_core
module F = K.Fee_policy
module W = K.Fee_state
module T = K.Transaction

let rows = {|[["claim","17"],["decrypt","1100"],["encrypt","1300"],["private","2300"],["stealth","2500"]]|}
let pin = "e505343283eb44ddb282515ef52e553fbdc8b8e66333e9e2f22055ca0240a388"
let prices = F.tariff B.market ~expected:pin rows |> B.ok
let z = Z.of_int

let services = T.[ValidatorReady; ValidatorEvidence]

let offer = Fee_input.offer

let malformed series raw = Result.is_error (F.tariff series ~expected:(F.tariff_id series raw) raw)

let cells = {|[["circle_balance_cell_put","23"],["circle_register_cell_put","11000"],["key_switch","19"],["recrypt","29"]]|}

let terms () =
  B.need "verification tariff checks changed order"
    (F.tariff B.market ~expected:pin "[]" = Error "verification tariff digest differs"
      && F.tariff B.market ~expected:pin (String.make 4097 '0') = Error "invalid verification tariffs");
  let changed = String.map (function '7' -> '8' | c -> c) rows in
  B.need "unassigned verification tariffs accepted" (Result.is_error (F.tariff B.market ~expected:pin changed)
    && Result.is_error (F.tariff (B.series ~target:3 ()) ~expected:pin rows)
    && Result.is_error (F.tariff (B.series ~activation:16L ()) ~expected:pin rows));
  B.need "malformed verification tariffs accepted" (List.for_all (malformed B.market)
    ["[]"; rows ^ " ";
     {|[["claim","17"],["decrypt","0"],["encrypt","1"],["private","1"],["stealth","1"]]|};
     {|[["claim","17"],["decrypt","1"],["encrypt","1"],["private","1"],["private","2"]]|}]);
  B.need "other lane accepted verification tariffs" (List.for_all (fun lane -> malformed (B.series ~lane ()) rows)
    K.Resource_lanes.[Circle_compute; Fhe; Standard]);
  let series = B.series ~lane:Fhe () in
  let table = F.tariff series ~expected:(F.tariff_id series cells) cells |> B.ok in
  List.iter (fun (op, size, cost) ->
    let tx = offer ~encrypted_data:(String.make size 'A') op 15000 in
    let q = F.quote table ~price:(z 9) tx |> B.ok in
    B.need "cell size price differs" (q.minimum_fee = z cost && q.surcharge = z 2 && q.required = z (cost + 2)))
    T.[CircleBalanceCellPut, 5460, 5000; CircleBalanceCellPut, 5464, 10000;
      CircleRegisterCellPut, 5464, 11000; KeySwitch, 0, 19; RecryptOp, 0, 29]

let lane_rows = K.Resource_lanes.[
  Circle_compute, {|[["circle_call","26"]]|}, "672b98acdfbda93baa63f09ad808aefa3abc425d5373017cc83e511d17a5f6e7", T.[CircleCall, 26];
  Pvac, rows, pin, T.[ClaimOp, 17; DecryptOp, 1100; EncryptOp, 1300; PrivateOp, 2300; StealthOp, 2500];
  Fhe, cells, "df35002ad3b8732be51a16381e95112e5b967c18f57d0decc16e502781f7eb5b",
    T.[CircleBalanceCellPut, 23; CircleRegisterCellPut, 11000; KeySwitch, 19; RecryptOp, 29]]

let sized = function T.CircleBalanceCellPut | T.CircleRegisterCellPut -> true | _ -> false

let kept_rows () =
  List.iter (fun (lane, raw, id, floors) ->
    let series = B.series ~lane () in
    let table = F.tariff series ~expected:id raw |> B.ok in
    B.need "recorded tariff id differs" (table.priced.id = id);
    B.need "recorded floors differ" (table.floors = List.map (fun (op, floor) -> op, z floor) floors);
    List.iter (fun (op, floor) -> List.iter (fun price ->
      let q = F.quote table ~price:(z price) (offer op 1) |> B.ok in
      B.need "recorded quote differs" (q.minimum_fee = z floor && q.surcharge = z (price - 7) && q.required = z (floor + price - 7)))
      [7; 9; 50]) (List.filter (fun (op, _) -> not (sized op)) floors)) lane_rows

let listed_rows () =
  let series = B.series ~lane:Standard () in
  let raw = {|[["standard","1000"],["validator_bond","1200"],["validator_evidence","1100"],["validator_ready","900"]]|} in
  let table = F.tariff series ~expected:(F.tariff_id series raw) raw |> B.ok in
  let floors = T.[Standard, 1000; ValidatorBond, 1200; ValidatorEvidence, 1100; ValidatorReady, 900] in
  B.need "standard row floors differ" (table.priced.lane = K.Resource_lanes.Standard
    && table.floors = List.map (fun (op, floor) -> op, z floor) floors);
  List.iter (fun (op, floor) -> List.iter (fun price ->
    let q = F.quote table ~price:(z price) (offer op 1) |> B.ok in
    let surcharge = if List.mem op services then 0 else price - 7 in
    B.need "standard quote differs" (q.minimum_fee = z floor && q.surcharge = z surcharge && q.required = z (floor + surcharge)))
    [7; 9; 50]) floors;
  let evidence = F.quote table ~price:(z 50) (offer T.ValidatorEvidence 1) |> B.ok in
  B.need "service charge differs" (F.due (F.basis T.ValidatorEvidence) ~required:evidence.required ~signed:(z 5000)
    = Ok {F.required = z 1100; charge = z 1100});
  B.need "unlisted operation quoted" (F.quote table ~price:(z 7) (offer ValidatorExit 1) = Error "operation not in verification tariffs");
  let part = {|[["claim","17"],["stealth","2500"]]|} in
  let subset = F.tariff B.market ~expected:(F.tariff_id B.market part) part |> B.ok in
  B.need "listed operations differ" (subset.floors = T.[ClaimOp, z 17; StealthOp, z 2500]);
  let spaced = {|[["standard", "1000"]]|} in
  B.need "spaced encoding read" (F.tariff series ~expected:(F.tariff_id series spaced) spaced = Error "verification tariff encoding differs");
  List.iter (fun (why, raw) -> B.need why (malformed series raw)) [
    "operation of another lane listed", {|[["claim","17"],["standard","1000"]]|};
    "descending operations listed", {|[["validator_bond","1200"],["standard","1000"]]|};
    "repeated operation listed", {|[["standard","1000"],["standard","1000"]]|};
    "row without operations read", "[]";
    "leading zero read", {|[["standard","01000"]]|};
    "unknown operation listed", {|[["transfer","1000"]]|};
    "row with extra field read", {|[["standard","1000","1"]]|};
    "numeric floor read", {|[["standard",1000]]|};
    "zero floor read", {|[["standard","0"]]|};
    "negative floor read", {|[["standard","-5"]]|}]

let within seconds work =
  let prior = Sys.signal Sys.sigalrm (Sys.Signal_handle (fun _ -> failwith "price walk passed the time limit")) in
  ignore (Unix.alarm seconds);
  Fun.protect work ~finally:(fun () -> ignore (Unix.alarm 0); Sys.set_signal Sys.sigalrm prior)

let ahead_model () =
  List.iter (fun (target, capacity, speed, floor, ceiling) ->
    let market = F.market ~target:(z target) ~capacity:(z capacity) ~speed:(z speed) ~floor:(z floor) ~ceiling:(z ceiling) |> B.ok in
    let full price = if capacity = target then price
      else min ceiling (price + max 1 (price * (capacity - target) / (target * speed))) in
    let rec later price windows = if windows = 0 then price else later (full price) (windows - 1) in
    List.iter (fun price -> List.iter (fun windows ->
      let expected = later price windows in
      let repeated = List.fold_left (fun paid () -> F.advance market ~price:paid ~used:(z capacity) |> B.ok)
        (z price) (List.init windows (fun _ -> ())) in
      B.need "price after full windows differs" (F.ahead market ~price:(z price) ~windows = Ok (z expected)
        && repeated = z expected && expected <= ceiling && expected >= price))
      [0; 1; 4; 9; 64];
      let last = later price (ceiling - floor) in
      B.need "price after every window differs" (last = (if capacity = target then price else ceiling)
        && within 10 (fun () -> F.ahead market ~price:(z price) ~windows:max_int) = Ok (z last)))
      [floor; floor + 1; (floor + ceiling) / 2; ceiling - 1; ceiling];
    B.need "window count or price outside range read" (Result.is_error (F.ahead market ~price:(z floor) ~windows:(-1))
      && Result.is_error (F.ahead market ~price:(z (floor - 1)) ~windows:0)
      && Result.is_error (F.ahead market ~price:(z (ceiling + 1)) ~windows:1)))
    [2, 4, 8, 7, 50; 4, 16, 8, 7, 50; 100, 200, 8, 1, 1_000_000; 1, 2, 1, 3, 48; 3, 4, 5, 1000, 1009; 5, 5, 8, 7, 50]

let due_basis () =
  List.iter (fun op ->
    let work = List.mem op T.[CircleCall; CircleDeploy; CircleProgramUpdate; ComputeFund; ComputeSettle; LegacyDeploy; LegacyCall;
      ProgramExec; MultiExec; LegacyUpgrade; ProgramDeploy; ProgramUpgrade] in
    B.need ("charge basis differs: " ^ T.op_type_to_string op) (F.basis op = (if work then F.Work else F.Listed));
    let service = List.mem op services in
    B.need "load rule differs" (F.counts_load op = not service && F.service op = service);
    List.iter (fun (required, signed) ->
      let charge = if work then signed else required in
      B.need "charge differs" (F.due (F.basis op) ~required:(z required) ~signed:(z signed)
        = (if signed < required then Error "verification fee is insufficient"
          else Ok {F.required = z required; charge = z charge})))
      [1000, 999; 1000, 1000; 1000, 5000; 1, 0; 7, 70000]) T.all_ops

let unread store =
  let module G = K.Rule_graph in
  let module E = Octra_net.Oce1 in
  let chain_id = "octra-mainnet" and root = String.make 64 'a' and round_epoch = Some 8L in
  let plan = G.{anchor_epoch = 7; anchor_state_root = root; activation_epoch = 8} in
  let root_at height = if height = 7 then G.Root root else G.Missing in
  let active = ["validator_quorum"; "stake"; "seatless"; "standard"; "math"; "proof_key"; "cipher_migration"; "epoch_time"; "private_payload"] in
  let entries = G.startup_checks (G.create ~chain_id ~root_at)
    |> List.map (fun (row : G.check) -> row.name, if List.mem row.name active then Some plan else None) |> List.sort compare in
  let table_hash = Octra_net.Hash_domain.hash_encoded_hex "octra:continuation_rules" (fun buf ->
    E.put_string buf chain_id; E.put_u64 buf 7L; E.put_string buf root; E.put_u64 buf 8L;
    E.put_option E.put_u64 buf round_epoch;
    E.put_list (fun buf (name, rule) -> E.put_string buf name; E.put_bool buf (Option.is_some rule)) buf entries;
    E.put_string buf "private_work"; E.put_u64 buf 1L;
    E.put_string buf "verification_prices"; E.put_string buf "[]") in
  let graph = G.open_table ~private_work:1 ~fee_rows:"[]" ~chain_id ~table_hash ~root_at entries ~round_epoch |> B.ok in
  B.need "book without a profile read" (K.Fee_opening.read graph = Error "verification prices require opening profile");
  List.iter (fun op ->
    B.need "unread book left an operation unpriced" (K.Fee_opening.assigned (Some (graph, 8L)) op
      && not (K.Fee_opening.assigned (Some (graph, 7L)) op));
    B.need "unread book accepted an operation" (B.run (W.pin store None ~head:(fun () -> None) ~at:(Some (graph, 8L)) (offer op 1000))
      = Error "verification fee parent differs")) T.[Standard; ClaimOp; ValidatorReady]

let edges store parent delta =
  List.iter (fun (op, floor) ->
    let expected = floor + delta in
    let tx = offer op expected in
    let fee = B.run (W.quote store prices ~parent tx) |> B.ok in
    B.need "operation price differs" (fee.minimum_fee = z floor && fee.surcharge = z delta && fee.required = z expected);
    B.need "wrong first accepted fee" (B.run (W.check store prices ~parent tx) = Ok fee
      && B.run (W.check store prices ~parent (offer op (expected - 1))) = Error "verification fee is insufficient"
      && B.run (W.check store prices ~parent (offer op (expected + 70000))) = Ok fee))
    T.[ClaimOp, 17; DecryptOp, 1100; EncryptOp, 1300; PrivateOp, 2300; StealthOp, 2500];
  B.need "system transaction given verification price" (Result.is_error (B.run (W.quote store prices ~parent (offer ValidatorReady 1000))))

let receipt_price op local =
  let module L = K.Resource_lanes in
  let module Q = K.Preverify_queue in
  let tx = offer op 5000 and work = 8123 in
  let row = Fee_input.receipt ~private_work:work tx in
  let read n rows = K.Preverify_commit.check_strings ~private_work:n (K.Preverify_worker.json_of_receipts rows) [tx] in
  let admit limit = Q.admit (Q.create ~private_work:work ~budgets:(fun lane ->
    {(L.default_budget lane) with max_ou = z limit}) ()) tx in
  B.need "assigned and local work not distinguished" (T.ou_cost tx = local && row.cost.ou = z work && tx.ou = z 5000);
  B.need "assigned receipt rejected" (read work [row] = Ok ());
  let state = {(Option.get row.state) with transition_hash = None} in
  let earlier = K.Preverify_worker.state_receipt ~private_work:work tx state |> B.ok in
  B.need "transition missing from priced operation" (read work [earlier] = Error ("payment_receipt_transition_missing:" ^ T.hash tx));
  B.need "different work assignment accepted" (read (work + 1) [row] = Error ("receipt_cost_mismatch:" ^ T.hash tx));
  B.need "missing receipt accepted" (read work [] = Error ("missing_receipt:" ^ T.hash tx));
  B.need "queue limit differs" (admit (work - 1) = Q.Rejected "ou" && match admit work with
    | Q.Queued queue -> (Q.used queue Pvac).ou = z work | _ -> false)

let cold dir parent =
  B.open_store ~readonly:true dir (fun store ->
    let local = Sys.getenv "OCTRA_STEALTH_MIN_OU" |> Z.of_string in
    List.iter (fun op -> receipt_price op local) T.[PrivateOp; StealthOp];
    B.need "control process did not load its local fee" (T.ou_cost (offer PrivateOp 2301) = local);
    edges store parent 1;
    let other = String.map (function '7' -> '8' | c -> c) rows in
    let table = F.tariff B.market ~expected:(F.tariff_id B.market other) other |> B.ok in
    B.need "stored prices accepted other operation floors"
      (B.run (W.quote store table ~parent (offer ClaimOp 90)) = Error "stored fee window differs"))

let check () = Test_workspace.with_dir "operation-prices" (fun dir ->
  kept_rows ();
  listed_rows ();
  ahead_model ();
  due_basis ();
  terms ();
  let hot = B.open_store dir (fun store ->
    unread store;
    let first = B.batch store (fun () -> B.finish store 16 0.) in
    edges store first 0;
    let write = B.write ~scope:prices.priced store in
    let busy = write first 0.1 4 7 4 in
    let hot = write busy 1. 0 8 0 in
    edges store hot 1;
    let quiet = write hot 2. 0 7 0 in
    edges store quiet 0; hot) in
  let exe = Unix.realpath Sys.executable_name in
  List.iter (fun value ->
    let name = "OCTRA_STEALTH_MIN_OU=" in
    let env = Unix.environment () |> Array.to_list |> List.filter (fun field -> not (String.starts_with ~prefix:name field)) in
    let args = [|exe; "read-tariff"; dir; K.Head_record.to_json hot|] in
    B.need "tariff reader failed" (B.run (Lwt_process.exec ~env:(Array.of_list ((name ^ value) :: env)) (exe, args)) = Unix.WEXITED 0))
    ["41"; "74001"])