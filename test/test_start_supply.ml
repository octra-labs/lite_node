(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module N = Octra_node_runtime
module B = N.Startup_node_boot_shell
module R = K.Reward_cycle
module S = K.Store_irmin
module G = K.Rule_graph
module H = K.Head_record
module E = K.Emission_schedule
module P = Opening_pair

let run = Lwt_main.run
let get = Opening_chain.get
let need = Opening_chain.require
let digest = Opening_chain.digest
let read file = In_channel.with_open_bin file In_channel.input_all

let measured_rules profile voters head =
  let record = H.of_json head in
  let amounts = Opening_chain.amounts P.chain head in
  let table h = P.table h ^ Octra_net.Oce1.encode (fun _ -> ()) in
  let wire = Price_import.linked table (String.make 128 '1') (digest "read") (digest amounts) in
  let pin = P.payment_record ~head_bytes:head record ~wire ~ready:P.ready ~profile ~payments:false in
  let rules = K.Opening_rules.read ~chain_id:P.chain ~head ~profile ~table:(wire record)
    ~ready_config_hash:P.ready ~encrypt:false ~decrypt:false ~renew:false ~continuation_hash:pin |> get in
  G.bind_stopped rules ~head ~sha256:(digest "test package") ~voters |> get

let marker = "event = supply_guard reason = "

let reason_in line =
  let m = String.length marker and n = String.length line in
  let rec scan i =
    if i + m > n then None
    else if String.sub line i m = marker then Some (String.sub line (i + m) (n - i - m))
    else scan (i + 1) in
  scan 0

let captured file action =
  flush stdout;
  let saved = Unix.dup Unix.stdout in
  let target = Unix.openfile file [Unix.O_WRONLY; Unix.O_CREAT; Unix.O_TRUNC; Unix.O_CLOEXEC] 0o600 in
  Unix.dup2 target Unix.stdout;
  Unix.close target;
  let result = Fun.protect action ~finally:(fun () ->
    flush stdout;
    Unix.dup2 saved Unix.stdout;
    Unix.close saved) in
  result, read file

type head = At of int | Absent | Broken

type case = {
  name : string;
  head : head;
  entries : (string * string) list;
  public : Z.t option;
  settings : (string * string) list;
  expected : (unit, string) result;
}

let total = Z.of_string "637403077620054"
let reserve = Z.of_string "321596921479946"
let retired = Z.of_string "41000000900000"
let unit_oct = Z.of_int 1000000
let origin_value = String.make 64 'd'

let show = function Ok () -> "accepted" | Error why -> "refused: " ^ why

let start ~rules ~chain ~who dir case observer =
  let data = K.Store_chaindata.open_chaindata ~rules (Filename.concat dir "chaindata") in
  Fun.protect ~finally:(fun () -> K.Store_chaindata.close data) (fun () ->
    let db = run (S.open_store (Filename.concat dir "store")) in
    Fun.protect ~finally:(fun () -> run (S.close db)) (fun () ->
      let ledger = K.Ledger.of_accounts ~rules db [] in
      Option.iter (fun amount -> get (K.Ledger.add_account ledger who amount)) case.public;
      let deps = B.{data_dir = dir; store = db; chaindata = data; total_tx_count = ref 0;
        observer_mode = observer; wallet = {address = who; pub = ""}; consensus_mode = true;
        voting_consensus_mode = not observer; consensus_port_configured = (fun () -> true);
        validators = (fun () -> []); int_value = (fun _ n -> n);
        env = (fun key -> List.assoc_opt key case.settings); exit_fatal = (fun () -> raise Exit)} in
      let finished, text = captured (Filename.concat dir (if observer then "observer.log" else "voter.log"))
        (fun () -> match B.check_supply deps ~chain ledger with () -> true | exception Exit -> false) in
      print_string text;
      if finished then Ok ()
      else
        let reasons = String.split_on_char '\n' text |> List.filter_map reason_in in
        Error (match List.rev reasons with last :: _ -> last | [] -> "no supply_guard line")))

let prepare ~rules ~parent dir case =
  Unix.mkdir dir 0o700;
  let db = run (S.open_store (Filename.concat dir "store")) in
  Fun.protect ~finally:(fun () -> run (S.close db)) (fun () ->
    List.iter (fun (key, value) -> run (S.set_meta db key value)) case.entries);
  let data = K.Store_chaindata.open_chaindata ~rules (Filename.concat dir "chaindata") in
  K.Store_chaindata.close data;
  match case.head with
  | At epoch -> K.Head_manifest.atomic_write dir {parent with H.epoch_id = epoch}; case.expected
  | Absent -> case.expected
  | Broken ->
    Out_channel.with_open_bin (K.Head_manifest.path dir) (fun channel -> output_string channel "{");
    match K.Head_manifest.load_result dir, case.expected with
    | K.Head_manifest.Corrupt why, Error _ -> Error why
    | _ -> failwith "broken HEAD was readable"

let check ~rules ~chain ~parent ~who root case =
  let dir = Filename.concat root (String.map (function ' ' -> '_' | c -> c) case.name) in
  let expected = prepare ~rules ~parent dir case in
  let observer = start ~rules ~chain ~who dir case true in
  let voter = start ~rules ~chain ~who dir case false in
  let same = observer = expected && voter = expected in
  Printf.printf "case = %s expected = %s observer = %s voter = %s result = %s\n%!" case.name
    (show expected) (show observer) (show voter) (if same then "ok" else "differs");
  same

let money_entries epoch state =
  (K.Reward_payout.money_key, R.encode state) :: (K.Reward_epoch.epoch_key, string_of_int epoch)
  :: ("current_epoch", string_of_int epoch) :: R.counters state

let replace key value entries = (key, value) :: List.remove_assoc key entries

let cases ~timed ~prior_epoch ~policy =
  let fresh = get (R.create policy ~supply:(Z.add total retired) ~remaining:reserve ~credit:Z.zero) in
  let fresh_burn = get (R.burn fresh unit_oct) in
  let earlier = get (R.retire fresh retired) in
  let earlier_burn = get (R.burn earlier unit_oct) in
  need "capacity differs" (Z.equal Z.(total + reserve + retired) K.Denomination.max_supply);
  need "retired state differs" (R.total earlier = Some total && Z.equal earlier.remaining reserve
    && Z.equal earlier.retired retired);
  need "burn on retired differs" (R.total earlier_burn = Some (Z.of_string "637403076620054")
    && Z.equal earlier_burn.remaining (Z.of_string "321596922479946") && Z.equal earlier_burn.retired retired);
  need "burn kept retired amount" (R.counters fresh_burn |> List.mem_assoc E.retired_key |> not);
  let money = money_entries timed in
  let case ?(head = At timed) ?(public = Some Z.one) ?(settings = []) name entries expected =
    {name; head; entries; public; settings; expected} in
  let accepted = Ok () in
  let refused why = Error why in
  let migration = refused "restart reward requires supply migration" in
  let schedule = refused "unexpected emission schedule with timed rewards" in
  let historical_total = Z.of_int 9000000 in
  let historical = ["current_epoch", string_of_int prior_epoch; "total_supply", Z.to_string historical_total;
    "emission_remaining", Z.to_string (Z.sub K.Denomination.max_supply historical_total)] in
  let both = ["without retired", fresh; "with retired", earlier] in
  [case "measured clean" (money fresh) accepted;
   case "measured clean at ceiling" ~public:(Some (Z.add total retired)) (money fresh) accepted;
   case "one burn on clean" (money fresh_burn) accepted;
   case "retired supply" (money earlier) accepted;
   case "retired supply at ceiling" ~public:(Some total) (money earlier) accepted;
   case "burn on retired" (money earlier_burn) accepted;
   case "burn on retired at ceiling" ~public:(Some (Z.sub total unit_oct)) (money earlier_burn) accepted;
   case "fresh node" ~head:Absent ~public:None [] accepted;
   case "prior height with counters" ~head:(At prior_epoch) historical accepted;
   case "prior height with retired amount" ~head:(At prior_epoch)
     (replace E.retired_key (Z.to_string retired) historical) (refused "unexpected issuance metadata before opening");
   case "prior height without total" ~head:(At prior_epoch) (List.remove_assoc "total_supply" historical)
     (refused "consensus mode rejects legacy supply bootstrap");
   case "retired amount absent" (List.remove_assoc E.retired_key (money earlier)) migration;
   case "retired amount without retired state" (replace E.retired_key "5" (money fresh)) migration;
   case "zero retired amount" (replace E.retired_key "0" (money fresh)) (refused "unexpected empty retired amount");
   case "zero retired amount after burn" (replace E.retired_key "0" (money fresh_burn))
     (refused "unexpected empty retired amount");
   case "retired amount one below" (replace E.retired_key (Z.to_string (Z.pred retired)) (money earlier)) migration;
   case "retired amount one above" (replace E.retired_key (Z.to_string (Z.succ retired)) (money earlier)) migration;
   case "total one below" (replace "total_supply" (Z.to_string (Z.pred total)) (money earlier))
     (refused "restart value differs: total_supply");
   case "total one above" (replace "total_supply" (Z.to_string (Z.succ total)) (money earlier))
     (refused "restart value differs: total_supply");
   case "remaining one above" (replace "emission_remaining" (Z.to_string (Z.succ reserve)) (money earlier))
     (refused "restart value differs: emission_remaining");
   case "remaining one below" (replace "emission_remaining" (Z.to_string (Z.pred reserve)) (money earlier))
     (refused "restart value differs: emission_remaining");
   case "reward epoch behind head" (replace K.Reward_epoch.epoch_key (string_of_int (timed - 1)) (money earlier))
     (refused "restart value differs: reward_epoch");
   case "reward epoch ahead of head" (replace K.Reward_epoch.epoch_key (string_of_int (timed + 1)) (money earlier))
     (refused "restart value differs: reward_epoch");
   case "public above ceiling with retired" ~public:(Some (Z.succ total)) (money earlier)
     (refused "public balances exceed observed ceiling");
   case "public above ceiling without retired" ~public:(Some (Z.succ (Z.add total retired))) (money fresh)
     (refused "public balances exceed observed ceiling");
   case "issuance origin present" (replace K.Opening_funds.origin origin_value (money fresh))
     (refused "restart issuance origin differs");
   case "issuance origin present with retired" (replace K.Opening_funds.origin origin_value (money earlier))
     (refused "restart issuance origin differs");
   case "corrupt head" ~head:Broken (money earlier) (refused "corrupt");
   case "missing head with ledger" ~head:Absent (money earlier) (refused "supply head missing");
   case "missing head with empty ledger and counters" ~head:Absent ~public:None (money earlier)
     (refused "supply head missing");
   case "missing head with empty ledger and one field" ~head:Absent ~public:None
     ["current_epoch", string_of_int timed] (refused "supply head missing")]
  @ List.concat_map (fun (label, state) ->
    List.map (fun key -> case (key ^ " " ^ label) (replace key "1" (money state)) schedule)
      [E.standard_key; E.activation_key; E.initial_key]
    @ [case ("OCTRA_EMISSION_PROFILE " ^ label) ~settings:["OCTRA_EMISSION_PROFILE", "1"] (money state)
         (refused "OCTRA_EMISSION_PROFILE is not supported");
       case ("OCTRA_EMISSION_ACTIVATION_EPOCH " ^ label) ~settings:["OCTRA_EMISSION_ACTIVATION_EPOCH", "1"] (money state)
         (refused "mainnet rejects epoch-based emission")]) both

let () =
  match Array.to_list Sys.argv with
  | [_; package] ->
    let json = Yojson.Safe.from_string (read package) in
    let field key = Yojson.Safe.Util.(member key json |> to_string) in
    let profile = field "profile" and head = field "head" in
    let voters = (get (K.Reward_profile.decode ~chain_id:P.chain profile)).context.validators in
    let rules = measured_rules profile voters head in
    let chain = G.chain_id rules in
    let parent = H.of_json head in
    let prior_epoch = parent.epoch_id and timed = parent.epoch_id + 1 in
    let who = (List.hd voters.validators).address in
    let policy = (get (K.Reward_profile.decode_at (Some rules) ~chain_id:chain ~epoch:timed
      (Option.get (G.opening_profile rules)))).policy in
    need "opening is not measured" (K.Opening_funds.assigned (Some rules) = None);
    need "opening has no table" (G.has_table rules);
    need "opening height is not timed" (N.Supply_read.period rules ~chain_id:chain (fun () -> Some timed)
      = Ok (N.Supply_read.Timed timed));
    need "prior height is not historical" (N.Supply_read.period rules ~chain_id:chain (fun () -> Some prior_epoch)
      = Ok N.Supply_read.Historical);
    let results = Test_workspace.with_dir "start-supply" (fun root ->
      List.map (check ~rules ~chain ~parent ~who root) (cases ~timed ~prior_epoch ~policy)) in
    let failed = List.length (List.filter not results) in
    Printf.printf "cases = %d differs = %d\n%!" (List.length results) failed;
    if failed > 0 then exit 1;
    print_endline "status = pass case = start_supply"
  | _ -> failwith "expected opening package"