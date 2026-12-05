(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module G = K.Rule_graph
module F = K.Fee_policy
module B = K.Fee_opening
module T = K.Transaction
module P = Opening_pair
module W = Octra_net.Oce1
module J = Yojson.Safe

let require = Opening_chain.require
let ok = Opening_chain.get

let names = ["standard"; "encrypt"; "decrypt"; "private"; "deploy"; "program_deploy"; "call"; "program_exec"; "multi_exec";
  "upgrade"; "deploy_circle"; "circle_program_update"; "circle_asset_put"; "circle_asset_put_encrypted"; "circle_sealed_slot_put";
  "circle_slot_policy_put"; "circle_state_descriptor_put"; "circle_balance_cell_put"; "circle_register_cell_put";
  "circle_transport_policy_put"; "circle_hfhe_policy_put"; "circle_key_policy_put"; "circle_key_grant"; "circle_key_extend";
  "circle_key_revoke"; "circle_key_erase"; "circle_outbox_open"; "circle_relay_claim"; "circle_relay_cancel";
  "circle_ingress_commit"; "circle_call"; "validator_set_update"; "validator_ready"; "validator_bond"; "validator_exit";
  "validator_withdraw"; "validator_evidence"; "stealth"; "claim"; "recrypt"; "key_switch"; "op01_burn"; "compute_fund";
  "compute_return"; "compute_settle"]

let index = function
  | T.Standard -> 0 | EncryptOp -> 1 | DecryptOp -> 2 | PrivateOp -> 3 | LegacyDeploy -> 4 | ProgramDeploy -> 5
  | LegacyCall -> 6 | ProgramExec -> 7 | MultiExec -> 8 | LegacyUpgrade -> 9 | CircleDeploy -> 10
  | CircleProgramUpdate -> 11 | CircleAssetPut -> 12 | CircleAssetPutEncrypted -> 13 | CircleSealedSlotPut -> 14
  | CircleSlotPolicyPut -> 15 | CircleStateDescriptorPut -> 16 | CircleBalanceCellPut -> 17 | CircleRegisterCellPut -> 18
  | CircleTransportPolicyPut -> 19 | CircleHfhePolicyPut -> 20 | CircleKeyPolicyPut -> 21 | CircleKeyGrant -> 22
  | CircleKeyExtend -> 23 | CircleKeyRevoke -> 24 | CircleKeyErase -> 25 | CircleOutboxOpen -> 26 | CircleRelayClaim -> 27
  | CircleRelayCancel -> 28 | CircleIngressCommit -> 29 | CircleCall -> 30 | ValidatorSetUpdate -> 31 | ValidatorReady -> 32
  | ValidatorBond -> 33 | ValidatorExit -> 34 | ValidatorWithdraw -> 35 | ValidatorEvidence -> 36 | StealthOp -> 37
  | ClaimOp -> 38 | RecryptOp -> 39 | KeySwitch -> 40 | Op01Burn -> 41 | ComputeFund -> 42 | ComputeReturn -> 43
  | ComputeSettle -> 44

let all_ops () =
  let count = List.length names in
  require "operation list differs from the type" (List.sort compare (List.map index T.all_ops) = List.init count Fun.id
    && List.length T.all_ops = count);
  List.iteri (fun i name ->
    match T.op_type_of_string name with
    | Ok op -> require ("operation name differs: " ^ name) (index op = i && List.mem op T.all_ops && T.op_type_to_string op = name)
    | Error why -> failwith why) names;
  List.iter (fun op ->
    require "listed operation not read back" (T.op_type_of_string (T.op_type_to_string op) = Ok op
      && List.nth names (index op) = T.op_type_to_string op)) T.all_ops;
  require "unknown operation name read" (List.for_all (fun name -> Result.is_error (T.op_type_of_string name))
    [""; "Standard"; "program"; "circle_compute"; "keyswitch"; "standard "])

let permitted = T.[Standard; EncryptOp; DecryptOp; CircleDeploy; CircleProgramUpdate; CircleCall; ValidatorSetUpdate;
  ValidatorReady; ValidatorBond; ValidatorExit; ValidatorWithdraw; ValidatorEvidence; StealthOp; ClaimOp; KeySwitch; ComputeReturn]

let proof_ops = T.[EncryptOp; DecryptOp; CircleCall; StealthOp; ClaimOp; KeySwitch]

let standard = ["compute_return", "1000"; "standard", "1000"; "validator_bond", "1200"; "validator_evidence", "1100";
  "validator_exit", "1100"; "validator_ready", "900"; "validator_set_update", "1300"; "validator_withdraw", "1100"]
let circle = ["circle_call", "26"]
let metadata = ["circle_program_update", "2000"; "deploy_circle", "4000"]
let pvac = ["claim", "17"; "decrypt", "1100"; "encrypt", "1300"; "stealth", "2500"]
let fhe = ["key_switch", "19"]
let full = ["standard", standard; "circle_compute", circle; "circle_metadata", metadata; "pvac", pvac; "fhe", fhe]

let terms = function
  | "circle_compute" | "pvac" | "fhe" -> ["2"; "4"; "8"; "7"; "50"]
  | _ -> ["4"; "16"; "8"; "1000"; "100000"]

let pairs ops = `List (List.map (fun (op, floor) -> `List [`String op; `String floor]) ops)
let row (name, values, ops) = `List [`String name; `List (List.map (fun v -> `String v) values); pairs ops]
let encode rows = J.to_string (`List (List.map row rows))
let rows lanes = encode (List.map (fun (name, ops) -> name, terms name, ops) lanes)

let wire ?(settle = false) ~entry prices head =
  let extra = ["circle"; "wasm_compute"; "scalar_work"; "proof_exec"; "circle_batch"; "private_payload"; "vm_bytes"] in
  P.table ~extra:(if settle then "settle" :: extra else extra) head
  ^ W.encode (fun buf ->
    W.put_string buf "circle_calls";
    W.put_string buf "circle_code";
    W.put_string buf "first_output";
    W.put_u64 buf 1L;
    W.put_string buf "wallet_outputs";
    if entry then W.put_string buf "wallet_entry";
    W.put_string buf "private_result_epoch";
    W.put_u64 buf 0L;
    W.put_string buf "private_work";
    W.put_u64 buf 8123L;
    W.put_string buf "verification_prices";
    W.put_string buf prices)

type source = { raw : string; head : K.Head_manifest.t; profile : string; ready : string }

let opening ?(entry = true) ?(renew = false) ?settle source prices =
  let wire = wire ?settle ~entry prices in
  let pin = P.payment_record ~head_bytes:source.raw source.head ~wire ~ready:source.ready ~profile:source.profile ~payments:true in
  let pin = if renew then Octra_net.Hash_domain.hash_hex "octra:wallet_renewal" pin else pin in
  K.Opening_rules.read ~chain_id:P.chain ~head:source.raw ~profile:source.profile ~table:(wire source.head)
    ~ready_config_hash:source.ready ~encrypt:true ~decrypt:true ~renew ~continuation_hash:pin

let book graph = Option.get (ok (B.read graph))
let first graph = Int64.of_int (book graph).plan.activation_epoch
let sorted ops = List.sort compare ops

let lane_room graph =
  let module L = K.Resource_lanes in
  match G.deploy_capacity ~rules:graph ~chain_id:(G.chain_id graph) (Int64.to_int (first graph)) with
  | Ok capacity -> L.deploy_fits (L.Signed {capacity})
  | Error _ -> false

let keys = ["OCTRA_BFT_RELEASE_PROFILE"; "OCTRA_BFT_CRYPTO_PROFILE"; "OCTRA_BFT_ADMIT_OPS"]

let profiles =
  let tokens = String.concat "," ("circle_noncall" :: names) in
  [[""; ""; ""]; ["devnet_private_v1"; ""; ""]; ["devnet_full_v1"; ""; ""]; [""; "private_v1"; ""];
   [""; ""; tokens]; [""; "private_v1"; tokens]; ["devnet_full_v1"; "private_v1"; tokens]]

let under read =
  let prior = List.map Sys.getenv_opt keys in
  Fun.protect ~finally:(fun () -> List.iter2 (fun key value -> Unix.putenv key (Option.value value ~default:"")) keys prior)
    (fun () -> List.map (fun values -> List.iter2 Unix.putenv keys values; read ()) profiles)

let quote held op = B.least held op, B.limit held op

let services = ["validator_evidence"; "validator_ready"]

let quotes held lanes = List.for_all (fun (name, ops) ->
  match List.map int_of_string (terms name) with
  | [_; _; _; floor; ceiling] -> List.for_all (fun (op, price) ->
      let low = int_of_string price and listed = ok (T.op_type_of_string op) in
      let high = if List.mem op services then low else low + ceiling - floor in
      quote held listed = (Ok (Z.of_int low), Ok (Z.of_int high))) ops
  | _ -> false) lanes

let table_ops source =
  let graph = ok (opening source (rows full)) in
  let ops = K.Tx_envelope.table_ops graph ~epoch:(first graph) in
  require "permitted operations differ" (sorted ops = sorted permitted);
  let admitted = under (fun () -> List.filter T.bft_consensus_admits_op T.all_ops) in
  require "release profiles admit the same operations" (List.length (List.sort_uniq compare admitted) > 1);
  require "permitted operations follow the release profile"
    (List.for_all (( = ) ops) (under (fun () -> K.Tx_envelope.table_ops graph ~epoch:(first graph))));
  require "permitted operations before the table" (K.Tx_envelope.table_ops graph ~epoch:(Int64.pred (first graph))
    |> List.for_all (fun op -> op <> T.EncryptOp && op <> T.CircleCall && op <> T.KeySwitch));
  let keyed ~entry ~renew = List.mem T.KeySwitch (K.Tx_envelope.table_ops (ok (opening ~entry ~renew source (rows full)))
    ~epoch:(first graph)) in
  require "key switch permission differs" (keyed ~entry:true ~renew:false && keyed ~entry:false ~renew:true
    && not (keyed ~entry:false ~renew:false));
  let held = book graph in
  require "full table lost a lane" (List.map (fun (t : F.tariff) -> K.Resource_lanes.to_string t.priced.lane) held.tariffs
    = List.map fst full);
  require "full table needs differ" (sorted (B.needs held ops) = sorted permitted && B.covers held ops = Ok ());
  require "table quotes differ" (quotes held full && quote held T.Standard = (Ok (Z.of_int 1000), Ok (Z.of_int 100000))
    && quote held T.ValidatorReady = (Ok (Z.of_int 900), Ok (Z.of_int 900))
    && quote held T.ValidatorEvidence = (Ok (Z.of_int 1100), Ok (Z.of_int 1100))
    && quote held T.CircleCall = (Ok (Z.of_int 26), Ok (Z.of_int 69))
    && quote held T.RecryptOp = (Error "operation has no price", Error "operation has no price")
    && quote held T.ProgramExec = (Error "operation has no price", Error "operation has no price"));
  graph

let cells = ["circle_balance_cell_put", "23"; "circle_register_cell_put", "11000"; "key_switch", "19"; "recrypt", "29"]

let opened source =
  let proof = rows ["circle_compute", circle; "pvac", List.sort compare (("private", "2300") :: pvac); "fhe", cells] in
  let graph = ok (opening source proof) in
  let held = book graph in
  require "proof rows need differ" (sorted (B.needs held (K.Tx_envelope.table_ops graph ~epoch:(first graph))) = sorted proof_ops);
  let sized = Error "price needs the operation size" in
  require "cell quote read without its size" (quote held T.CircleBalanceCellPut = (sized, sized)
    && quote held T.CircleRegisterCellPut = (sized, sized)
    && quotes held ["fhe", List.filter (fun (op, _) -> op = "key_switch" || op = "recrypt") cells]);
  List.iter (fun lanes -> require "unpermitted operation row refused" (Result.is_ok (opening source (rows lanes)))) [
    List.concat_map (fun (name, ops) -> if name = "pvac" then ["circle_assets", ["circle_asset_put", "10"]; name, ops] else [name, ops]) full;
    List.map (fun (name, ops) -> name, if name = "standard" then List.sort compare (("op01_burn", "5") :: ops) else ops) full]

let without name op = List.map (fun (lane, ops) -> lane, if lane = name then List.filter (fun (o, _) -> o <> op) ops else ops) full

let refused source =
  let missing op = "operation has no price: " ^ op in
  let program name = List.concat_map (fun (lane, ops) -> if lane = "circle_compute" then [name, ["program_exec", "10"]; lane, ops]
    else [lane, ops]) full in
  let swap = List.map (fun (lane, ops) -> match lane with "pvac" -> "fhe", fhe | "fhe" -> "pvac", pvac | _ -> lane, ops) full in
  let drop lane = List.filter (fun (name, _) -> name <> lane) full in
  let zero op = List.map (fun (lane, ops) -> lane, List.map (fun (o, floor) -> o, if o = op then "0" else floor) ops) full in
  let cases = [
    "no standard row", without "standard" "standard", missing "standard";
    "no withdraw row", without "standard" "validator_withdraw", missing "validator_withdraw";
    "no decrypt row", without "pvac" "decrypt", missing "decrypt";
    "no claim row", without "pvac" "claim", missing "claim";
    "no key switch row", List.map (fun (lane, ops) -> lane, if lane = "fhe" then ["recrypt", "29"] else ops) full, missing "key_switch";
    "no circle call row", drop "circle_compute", missing "circle_call";
    "no key switch lane", drop "fhe", missing "key_switch";
    "program row", program "program", "lane has no verification price";
    "program deploy row", program "program_deploy", "lane has no verification price";
    "lane twice", ("standard", standard) :: full, "opening price lane differs";
    "lanes out of order", swap, "opening price lane differs";
    "one flat row", drop "circle_metadata", missing "deploy_circle";
    "other flat row only", drop "standard", missing "standard";
    "zero ready floor", zero "validator_ready", "invalid verification tariffs";
    "zero evidence floor", zero "validator_evidence", "invalid verification tariffs"] in
  List.iter (fun (why, lanes, expected) ->
    require ("opening accepted " ^ why) (opening source (rows lanes) = Error expected)) cases;
  let settled lanes = opening ~settle:true source (rows lanes) in
  let shown = Result.fold ~ok:(fun _ -> "opened") ~error:Fun.id in
  let line = ["circle_compute", circle; "pvac", pvac; "fhe", fhe] in
  require ("full table with settled compute: " ^ shown (settled full)) (settled full = settled line);
  require ("three rows with settled compute: " ^ shown (settled line)) (settled line = Error "work settlement requires a funded opening");
  List.length cases + 1

let digests source =
  let base = ok (opening source (rows full)) in
  let bump text = Z.to_string (Z.succ (Z.of_string text)) in
  let edit i f = List.mapi (fun n item -> if n = i then f item else item) in
  let lanes = List.map (fun (name, ops) -> name, terms name, ops) full in
  let changes = List.concat (List.mapi (fun i (_, values, ops) ->
    List.init (List.length values) (fun j -> edit i (fun (name, v, o) -> name, edit j bump v, o) lanes)
    @ List.init (List.length ops) (fun j -> edit i (fun (name, v, o) -> name, v, edit j (fun (op, floor) -> op, bump floor) o) lanes))
    lanes) in
  let identity graph = Option.get (G.table_hash graph), Option.get (G.balance_record graph) in
  let seen = List.map (fun lanes ->
    let graph = ok (opening source (encode lanes)) in
    let ids = List.map (fun (t : F.tariff) -> t.priced.id) (book graph).tariffs in
    let prior = List.map (fun (t : F.tariff) -> t.priced.id) (book base).tariffs in
    require "changed table kept a tariff" (List.length ids = 5 && List.for_all2 (<>) ids prior);
    identity graph) changes in
  require "table digest kept a changed number" (List.length changes = 41
    && List.length (List.sort_uniq compare (identity base :: seen)) = 42
    && List.for_all (fun (table, record) -> table <> fst (identity base) && record <> snd (identity base)) seen);
  List.length changes

let saved source graph =
  let held = book graph in
  let epoch = held.plan.activation_epoch and stamp = source.head.ts in
  let clock = (ok (K.Reward_profile.decode ~chain_id:P.chain source.profile)).context.clock in
  let at = ok (K.Reward_time.fee_slot clock ~epoch_ts:stamp) in
  let leaf (t : F.tariff) = "work_price:" ^ K.Resource_lanes.to_string t.priced.lane,
    F.encode (ok (F.open_window t.priced ~height:(Int64.of_int epoch) ~at ~work:Z.zero)) in
  let rows = List.map leaf held.tariffs in
  let check rows = Lwt_main.run (K.Fee_state.check_saved graph ~read:(fun name -> Lwt.return (List.assoc_opt name rows)) ~epoch ~stamp) in
  let name = "work_price:standard" in
  let others = List.remove_assoc name rows in
  require "saved standard window refused" (List.mem_assoc name rows && check rows = Ok ());
  require "missing standard window read" (check others = Error ("fee window missing: " ^ name));
  require "altered standard window read" (check ((name, List.assoc name rows ^ "0") :: others) = Error ("stored fee window differs: " ^ name))

let step (target, capacity, speed, floor, ceiling) price work =
  let used = min capacity work in
  let change = price * abs (used - target) / (target * speed) in
  let next = if used > target then price + max 1 change else if used = 0 then price - max 1 change else price - change in
  min ceiling (max floor next)

let windows source graph =
  let held = book graph in
  let height = Int64.of_int held.plan.activation_epoch in
  let clock = (ok (K.Reward_profile.decode ~chain_id:P.chain source.profile)).context.clock in
  let start = ok (K.Reward_time.fee_slot clock ~epoch_ts:source.head.ts) in
  let slot n = ok (K.Reward_time.slot_at clock (Z.add start.index (Z.of_int n))) in
  let market name = match List.map int_of_string (terms name) with
    | [target; capacity; speed; floor; ceiling] -> target, capacity, speed, floor, ceiling
    | _ -> failwith "lane terms differ" in
  let walk (tariff : F.tariff) model loads =
    let first = List.hd loads and (_, _, _, floor, _) = model in
    let opened = ok (F.open_window tariff.priced ~height ~at:(slot 0) ~work:(Z.of_int first)) in
    let _, _, prices = List.fold_left (fun ((state : F.window), price, seen) load ->
      let next = ok (F.observe state ~height:(Int64.succ state.height) ~at:(slot (List.length seen + 1)) ~work:(Z.of_int load)) in
      let expected = step model price (List.nth loads (List.length seen)) in
      require ("lane price differs: " ^ K.Resource_lanes.to_string tariff.priced.lane) (next.next_price = Z.of_int expected);
      next, expected, seen @ [expected]) (opened, floor, []) (List.tl loads @ [0]) in
    prices in
  let rec moves order prior = function [] -> true | price :: rest -> order price prior && moves order price rest in
  List.iter2 (fun (name, _) (tariff : F.tariff) ->
    let (_, capacity, _, floor, _) as model = market name in
    let prices = walk tariff model (List.init 3 (fun _ -> capacity) @ List.init 60 (fun _ -> 0)) in
    let rising = List.filteri (fun i _ -> i < 3) prices and falling = List.filteri (fun i _ -> i >= 3) prices in
    require ("lane price did not rise and return: " ^ name) (moves ( > ) floor rising
      && moves (fun price prior -> price < prior || price = floor) (List.nth rising 2) falling
      && List.nth prices (List.length prices - 1) = floor)) full held.tariffs;
  let standard = List.hd held.tariffs and model = market "standard" in
  let load sent =
    let confirmed, rows = Fee_input.outcome sent in
    let demand = ok (K.Fee_state.demand ~rules:graph ~height ~parent_root:source.head.state_root ~confirmed rows) in
    Z.to_int (K.Fee_state.units demand K.Resource_lanes.Standard) in
  let marks = load (Fee_input.sent ~first:90 T.ValidatorReady 7) and sends = load (Fee_input.sent T.Standard 7) in
  let evidence = load (Fee_input.sent ~first:97 T.ValidatorEvidence 7) in
  let mixed = load (Fee_input.sent ~first:90 T.ValidatorReady 3 @ Fee_input.sent ~first:97 T.ValidatorEvidence 3
    @ Fee_input.sent ~first:20 T.Standard 4) in
  let (_, _, _, floor, _) = model in
  require "marks cannot show a price change" (marks = 0 && sends = 7 && step model floor sends > floor);
  require "marks moved the standard price" (List.for_all (( = ) floor) (walk standard model [marks; marks; marks]));
  require "evidence moved the standard price" (evidence = 0 && mixed = 4
    && List.for_all (( = ) floor) (walk standard model [evidence; evidence; evidence]));
  List.length held.tariffs

let draft op_type = T.{from = ""; to_ = ""; amount = Z.zero; nonce = 1; ou = Z.zero; timestamp = 0.; signature = "";
  public_key = None; message = None; op_type; encrypted_data = None}

let charges source graph =
  let lanes names = book (ok (opening source (rows (List.filter (fun (name, _) -> List.mem name names) full)))) in
  let held = book graph and line = lanes ["circle_compute"; "pvac"; "fhe"] in
  require "full table predicate differs" (B.full held && not (B.full line));
  let ready = draft T.ValidatorReady and at = Some (graph, first graph) in
  require "full table duty quotes differ" (B.limit_at at ready = Ok (Z.of_int 900) && B.least_at at ready = Ok (Z.of_int 900)
    && B.limit_at ~book:held at ready = Ok (Z.of_int 900)
    && B.limit_at (Some (graph, Int64.pred (first graph))) ready = Ok (T.ou_cost ready) && B.least_at None ready = Ok (T.ou_cost ready));
  let due op ~required ~signed = F.due (F.basis op) ~required:(Z.of_int required) ~signed:(Z.of_int signed) in
  let charged op ~required ~signed charge = due op ~required ~signed = Ok {F.required = Z.of_int required; charge = Z.of_int charge} in
  require "charge basis differs" (charged T.Standard ~required:1062 ~signed:5310 1062 && charged T.ValidatorReady ~required:900 ~signed:99900 900
    && charged T.CircleCall ~required:69 ~signed:5000 5000 && charged T.CircleDeploy ~required:4062 ~signed:4062 4062
    && due T.ValidatorReady ~required:900 ~signed:899 = Error "verification fee is insufficient");
  require "signed Program path differs" (List.for_all (fun op -> B.signed held op && not (B.signed line op)) T.[ComputeFund;
      ComputeSettle; LegacyDeploy; LegacyCall; ProgramExec; MultiExec; LegacyUpgrade; ProgramDeploy]
    && not (B.signed held T.Standard || B.signed held T.CircleCall)
    && B.least_at at (draft T.ProgramExec) = Ok (Z.of_int 1000)
    && B.limit_at at {(draft T.ProgramDeploy) with encrypted_data = Some (String.make 2049 'A')} = Ok (Z.of_int 203000)
    && charged T.ProgramExec ~required:1000 ~signed:5000 5000 && charged T.ProgramDeploy ~required:203000 ~signed:210000 210000)

let sizes source =
  let assets = ["circle_asset_put", "5000"; "circle_asset_put_encrypted", "5000"; "circle_sealed_slot_put", "5000"] in
  let lanes = List.concat_map (fun (name, ops) -> if name = "pvac" then ["circle_assets", assets; name, ops] else [name, ops]) full in
  let held = book (ok (opening source (rows lanes)))
  and line = book (ok (opening source (rows ["circle_compute", circle; "pvac", pvac; "fhe", fhe]))) in
  let large = 3_000_000 and sized = Error "price needs the operation size" and none = Error "operation has no price" in
  List.iter (fun (name, _) ->
    let op = ok (T.op_type_of_string name) in
    let tariff = Option.get (B.find held op) in
    let body n = {(draft op) with encrypted_data = Some (String.make n 'A')} in
    let at price n = Result.map (fun (q : F.quote) -> Z.to_int q.required) (F.quote tariff ~price:(Z.of_int price) (body n)) in
    require ("asset size quote differs: " ^ name) (at 1000 5460 = Ok 5000 && at 1000 5461 = Ok 10000 && at 1003 5461 = Ok 10003
      && Result.fold ~error:(fun _ -> false) ~ok:(fun fee -> Z.geq (Z.of_int fee) (T.ou_cost (body large))) (at 1000 large));
    require ("asset quote read without its size: " ^ name) (quote held op = (sized, sized) && quote line op = (none, none))) assets

let profile graph =
  let module Profile = Octra_node_runtime.Consensus_profile in
  let chain_id = G.chain_id graph and none _ = None in
  let source = ok (Profile.assigned_profile (Some graph) ~chain_id ~height:0L none) in
  let standard, _, _ = Profile.report source ~chain_id ~epoch:max_int none in
  Digestif.SHA256.(to_hex (of_raw_string standard))

let check path =
  let fields = J.from_file path |> J.Util.to_assoc in
  let field name = List.assoc name fields |> J.Util.to_string in
  let raw = field "head" in
  let source = {raw; head = K.Head_manifest.of_json raw; profile = field "profile"; ready = field "ready"} in
  all_ops ();
  let graph = table_ops source in
  let standard = profile graph in
  require "full table did not assign the check price"
    (B.call_rate ~rules:graph ~chain_id:(G.chain_id graph) (first graph) = Ok (K.Resource_lanes.Signed {capacity = None}));
  require ("signed check profile differs = " ^ standard)
    (standard = "b5dd6bfa979b33727d0a5ee687687825e2f6ccef9830fe23f55b135b5305c50a"
      && K.Resource_lanes.check_work = 148_201);
  Printf.printf "event = circle_checks_profile digest = %s work = %d\n%!" standard K.Resource_lanes.check_work;
  charges source graph;
  opened source;
  sizes source;
  let refusals = refused source in
  let changes = digests source in
  saved source graph;
  let lanes = windows source graph in
  Printf.printf "event = table_cover lanes = %d permitted = %d refused = %d digests = %d windows = %d profiles = %d status = passed\n"
    (List.length full) (List.length permitted) refusals changes lanes (List.length profiles)

let rehearsal path =
  if path = "" then failwith "line opening package missing";
  let raw = In_channel.with_open_bin path In_channel.input_all in
  let sha256 = Opening_chain.digest raw in
  let head = J.(Util.to_string (Util.member "head" (from_string raw))) in
  let rules = ok (Octra_node_runtime.Opening_release.stopped ~sha256 ~head raw) in
  let held = book rules in
  require "rehearsal capacity exceeds deployment lane" (lane_room rules);
  require "rehearsal opening differs" (sha256 = "706a4aadf0c2439db2761d6590bb2a56da2bb0f77dca6e3283272d1ff1c8f7f5"
    && G.table_hash rules = Some "ce089594862b0c887af8b95b651f561b2c87ddab88b580e2940b80f99de56e90"
    && G.balance_record rules = Some "454efd6d115176cf2ab63170ded428746d7fbd147d79f42695ff1df9bbecdc7f"
    && List.map (fun (t : F.tariff) -> t.priced.id) held.tariffs = [
      "40041fc88b5021d652cff9b1aa87a473a86ed944919163d0c03f1e51fac3f87e";
      "a510d99315a4efbdfbac45daa655da1c97f7448fc4ca882abd122190aa43eef3";
      "33a509e899c563b6b858e3bc66ff29b847c3f216374ea11430633114086ba406"]);
  let ops = K.Tx_envelope.table_ops rules ~epoch:(first rules) in
  require "rehearsal permitted operations differ" (sorted ops = sorted permitted);
  require "rehearsal cover differs" (sorted (B.needs held ops) = sorted proof_ops && B.covers held ops = Error "operation has no price: standard"
    && B.covers held (B.needs held ops) = Ok ());
  require "rehearsal quotes differ" (B.least held T.EncryptOp = Ok (Z.of_int 3000) && B.limit held T.EncryptOp = Ok (Z.of_int 6000)
    && B.least held T.CircleCall = Ok (Z.of_int 1000000) && B.limit held T.CircleCall = Ok (Z.of_int 2000000)
    && B.least held T.Standard = Error "operation has no price");
  let at = Some (rules, first rules) and ready = draft T.ValidatorReady in
  require "rehearsal table counts as full" (not (B.full held) && B.limit_at at ready = Ok (T.ou_cost ready)
    && B.least_at at ready = Ok (T.ou_cost ready) && B.limit_at at (draft T.EncryptOp) = Ok (Z.of_int 3000)
    && B.least_at at (draft T.EncryptOp) = Ok (Z.of_int 3000));
  let standard = profile rules in
  require ("rehearsal profile differs = " ^ standard) (standard = "73c3c6523d592e1a2459e41f9c5e32ed3207d4627af4b67154ea03f9ec39f5ae");
  Printf.printf "event = table_rehearsal sha256 = %s permitted = %d priced = %d profile = %s status = passed\n" sha256 (List.length ops)
    (List.length (B.needs held ops)) standard