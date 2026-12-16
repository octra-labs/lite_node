(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module V = Octra_vm
module N = Octra_node_runtime
module S = K.Store_irmin
module T = K.Transaction

let run = Lwt_main.run
let ok = Opening_chain.get
let require reason value = if not value then failwith reason
type sample = {name : string; body : string; fee : int; field : string; value : string; credit : int}

let file_capacity = 16_000_000
let source = "program Meter { state { n: u128 } constructor() { self.n = 7 } "
  ^ "public view fn read(): u128 { return self.n } }" ^ String.make 16000 ' '

let sample = function
  | None -> {name = "main.aml"; body = source; fee = 1_500_001; field = "n"; value = "7"; credit = 0}
  | Some spec ->
    let open Yojson.Safe.Util in
    let json = Yojson.Safe.from_file spec in
    let file = member "source" json |> to_string in
    let fee = member "fee" json |> to_int in
    require "invalid deployment sample fee" (fee > K.Resource_lanes.vm_floor && fee <= file_capacity);
    let body = In_channel.with_open_bin file In_channel.input_all in
    {name = Filename.basename file; body; fee;
      field = member "field" json |> to_string; value = member "value" json |> to_string; credit = 40000000}

let file_arg = function [] -> None | [file] -> Some file | _ -> invalid_arg "expected one Program sample"

let capacity s = if s.credit = 0 then 2_000_000 else file_capacity
let wallet s = if s.credit = 0 then 2, 3 else 12, 1

let wire cap head =
  let module W = Octra_net.Oce1 in
  let extra = ["program_source"; "scalar_work"; "proof_exec"; "program_result"; "tx_envelope";
    "vm_bytes"; "circle"; "wasm_compute"; "fhe_work"; "program_records"] in
  Opening_pair.table ~extra head ^ W.encode (fun buf ->
    W.put_string buf "program_slots"; W.put_string buf V.Source_stamp.id;
    W.put_string buf "deploy_capacity"; W.put_u64 buf (Int64.of_int cap))

let input s =
  let file = `Assoc ["path", `String s.name; "source", `String s.body] in
  `Assoc ["main", `String s.name; "program", `Bool true; "files", `List [file]]

let artifact ~compiler ~point_ops ~loops ~slots (value : Yojson.Safe.t) : N.Program_read_rpc.rpc_result =
  V.Program_rpc.compile_aml_files ~compiler ~slots ~point_ops ~loops ~json:(Some value)

let checkpoint s ~release ~old_head ~ready ~profile ~config ~validators ~exporters cp dir =
  let read bytes = N.Opening_release.read bytes |> ok in
  let other = Opening_pair.snapshot ~wire:(wire (capacity s + 1)) old_head ~ready ~profile ~config ~validators ~exporters in
  let verify bytes =
    let rules = (read bytes).rules in
    let execution_profile = N.Consensus_profile.execution_reader rules Sys.getenv_opt |> ok in
    run (Octra_bootstrap.State_sync_verify.verify ?rules ~execution_profile cp dir) in
  ignore (verify release |> ok);
  let before = Opening_pair.files dir in
  require "changed deployment table accepted" (verify other = Error "execution profile hash differs");
  require "deployment profile refusal changed store" (before = Opening_pair.files dir)

let image value = Yojson.Safe.Util.(member "program_envelope" value |> to_string |> Base64.decode_exn)

type plan = {tx : T.t; receipts : string list; root : string; code : string}

let prepare s ~key ~address ~dir ~rules ~store ~ledger ~head ~parent set =
  let epoch = head.K.Head_manifest.epoch_id + 1 and chain_id = Opening_pair.chain in
  require "deployment height or allowance differs" (epoch = 13
    && K.Rule_graph.deploy_capacity ~rules ~chain_id epoch = Ok (Some (capacity s)));
  let value = match run (N.Program_read_rpc.compile_at ~rules ~chain_id ~epoch artifact (input s)) with
    | Ok v -> v | Error e -> failwith e.K.Rpc.message in
  let payload = Yojson.Safe.Util.(member "deploy_payload" value |> to_string) and code = image value in
  let work = V.Program_package.scalar_cost payload |> Option.get |> Z.to_int in
  require "deployment does not cross prior budget" (work > K.Resource_lanes.vm_floor && work < s.fee);
  let i, nonce = wallet s in
  let owner = address i and stamp = head.ts +. 1. and signer = key i in
  let public = Mirage_crypto_ec.Ed25519.(pub_of_priv signer |> pub_to_octets) in
  let tx = T.{from = owner; to_ = V.Program.addr_from_code code owner nonce; amount = Z.zero; nonce;
    ou = Z.of_int s.fee; timestamp = stamp; signature = ""; public_key = Some (Base64.encode_exn public);
    op_type = ProgramDeploy; encrypted_data = Some payload; message = Some "[]"} in
  let signing = K.Tx_signature.assigned (Some rules) ~chain_id ~epoch:(Int64.of_int epoch) |> ok in
  let tx = K.Tx_signature.sign signing tx (Mirage_crypto_ec.Ed25519.priv_to_octets signer |> Base64.encode_exn) in
  K.Tx_signature.check signing tx |> ok;
  let shell, request = Proof_request.request ~dir rules store ledger set (Some parent) head stamp [tx] in
  let planned = run (N.Consensus_proposal_preview_shell.prepare shell ~catch_exn:true request) |> ok in
  List.iter (fun (row : K.Epoch_exec.tx_reject) -> failwith row.reason) planned.execution.artifacts.rejected;
  require "preview omitted deployment" (List.map fst planned.execution.artifacts.confirmed = [tx]);
  {tx; receipts = Proof_request.receipt planned; root = planned.execution.post_state_root; code}

let accounts s store ~owner ~code ~prior ~author =
  let _, nonce = wallet s in
  let target = V.Program.addr_from_code code owner nonce in
  let meta = run (S.get_program_meta store target) |> Option.get in
  let fields = run (S.load_program_storage store target) in
  require "installed Program differs" (meta.owner = owner && meta.code_hash = Digestif.SHA256.(digest_string code |> to_hex)
    && run (S.load_bytecode store target) = Some (Base64.encode_exn code));
  require "installed Program storage differs" (Hashtbl.find_opt fields s.field = Some s.value);
  let wallet = run (S.get_account store owner) |> Option.get in
  let tip who reward = if who = owner then reward else 0 in
  let burn = (s.fee + 4) / 5 in
  let before = if s.credit = 0 then 2023000 else s.credit in
  require "deployment charge differs" (wallet.nonce = nonce
    && wallet.balance = Z.of_int (before + tip prior 480 - s.fee + tip author ((s.fee - burn) / 10)));
  let supply = Z.of_int (9073800 + s.credit - burn) in
  let meta key = run (S.get_meta store key) |> Option.get |> Z.of_string in
  require "deployment supply differs" (meta "total_supply" = supply
    && meta "emission_remaining" = Z.sub K.Denomination.max_supply supply
    && Z.add (run (S.sum_balances store)) (Z.of_int 600000) = supply)

let inspect s ~address dir prior author root =
  let owner = address (fst (wallet s)) in
  let value = match run (artifact ~compiler:V.Program_package.Preview ~slots:true ~point_ops:true ~loops:true (input s)) with
    | Ok v -> v | Error e -> failwith e.K.Rpc.message in
  let store = run (S.open_store ~readonly:true (Filename.concat dir "irmin_store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    require "reopened deployment root differs" (run (S.state_hash store) = root);
    accounts s store ~owner ~code:(image value) ~prior ~author)