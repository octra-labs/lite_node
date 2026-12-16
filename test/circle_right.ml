(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module N = Octra_node_runtime
module G = K.Rule_graph
module T = K.Transaction

let writes = T.all_ops |> List.filter (fun op -> T.is_circle_noncall op && not (K.Tx_envelope.circle_code_op op))
let names ops = List.map T.op_type_to_string ops |> List.sort String.compare

let write_prices omit =
  let module L = K.Resource_lanes in
  let lanes = List.filter_map (fun lane ->
    let name = L.to_string lane in
    let prior = Option.value (List.assoc_opt name Table_cover.full) ~default:[] in
    let assigned = List.filter_map (fun op ->
      if L.of_op op = lane && Some op <> omit then Some (T.op_type_to_string op,"5000") else None) writes in
    let rows = List.sort compare (prior @ assigned) in
    if rows = [] then None else Some (name, rows)) L.all in
  Table_cover.rows lanes

let write_table src ?(scoped = true) ?(priced = true) ?omit rows =
  let module P = Opening_pair in
  let module W = Octra_net.Oce1 in
  let field k = Yojson.Safe.Util.(member k src |> to_string) in
  let raw = field "head" and ready = field "ready" and profile = field "profile" in
  let head = K.Head_manifest.of_json raw in
  let extra = ["circle"; "tx_envelope"; "proof_exec"; "wasm_compute"; "scalar_work"; "vm_bytes"; "private_payload"]
    @ (if scoped then ["tx_network"] else []) in
  let wire head = P.table ~extra head ^ W.encode (fun b ->
    W.put_string b "circle_calls"; W.put_string b "circle_code";
    Option.iter (fun names -> W.put_string b "circle_writes"; W.put_list W.put_string b names) rows;
    W.put_string b "private_work"; W.put_u64 b 8123L;
    if priced then (W.put_string b "verification_prices"; W.put_string b (write_prices omit));
    if scoped then (W.put_string b "tx_domain"; W.put_string b "circle-write-test")) in
  let pin = P.payment_record ~head_bytes:raw head ~wire ~ready ~profile ~payments:false in
  K.Opening_rules.read ~chain_id:P.chain ~head:raw ~profile ~table:(wire head) ~ready_config_hash:ready
    ~encrypt:false ~decrypt:false ~renew:false ~continuation_hash:pin

let check_writes src height =
  let require = Opening_chain.require and get = Opening_chain.get in
  let all = names writes and first = Int64.of_int height in
  require "Circle write count differs" (List.length all = 18);
  let permits g epoch op = K.Tx_envelope.permits ~rules:g ~chain_id:Opening_pair.chain ~epoch op in
  let closed = get (write_table src None) in
  let key, public, sender = Source_case.identity 125 in
  List.iter (fun chosen ->
    let graph = get (write_table src (Some chosen)) in
    let book = Option.get (get (K.Fee_opening.read graph)) in
    require "Circle write table pin unchanged" (G.table_hash graph <> G.table_hash closed);
    List.iter (fun op ->
      let assigned = List.mem (T.op_type_to_string op) chosen and chain_id = Opening_pair.chain in
      let signing = get (K.Tx_signature.assigned (Some graph) ~chain_id ~epoch:first) in
      let tx = K.Tx_signature.sign signing {(Table_cover.draft op) with from = sender; to_ = sender;
        ou = Z.of_int 5000; public_key = Some public} key in
      require "historical Circle write changed" (permits graph (Int64.pred first) op = permits closed (Int64.pred first) op);
      require "Circle write permission differs" (permits graph first op = assigned);
      require "Circle RPC write differs" (Result.is_ok (N.Tx_view.bft_op_check ~at:(graph, first) ~bft_mode:true tx) = assigned);
      require "Circle proposal write differs" (Option.is_none
        (N.Consensus_proposal.first_disabled_bft_tx ~rules:graph ~chain_id ~epoch:first [tx]) = assigned);
      let verdict = if assigned then Ok () else Error "circle operation not assigned" in
      require "Circle block write differs" (K.Tx_envelope.check_epoch ~rules:graph ~chain_id ~epoch:first [tx] = verdict);
      require "Circle replay write differs" (K.Tx_envelope.check_outcome ~rules:graph ~chain_id ~epoch:first ~receipts:[] [tx] = verdict);
      require "unassigned Circle write accepted" (not (permits closed first op));
      let tariff = Option.get (K.Fee_opening.find book op) in
      let price = K.Fee_policy.minimum tariff.priced in
      List.iter (fun (wire_len, floor) ->
        let quote = get (K.Fee_policy.quote_size tariff ~price op ~wire_len) in
        require ("Circle operation price differs: " ^ T.op_type_to_string op) (Z.equal quote.required (Z.of_int floor)))
        [4, 5000; 8192, (if K.Fee_policy.sized op then 10000 else 5000)]) writes)
    (all :: List.map (fun name -> [name]) all);
  List.iter (fun rows -> require "invalid Circle write names accepted" (Result.is_error (write_table src (Some rows))))
    [[]; ["standard"]; ["circle_call"]; ["circle_program_update"]; ["deploy_circle"]; List.rev all; [List.hd all; List.hd all]];
  let row = Some ["circle_balance_cell_put"] in
  require "Circle write without domain accepted" (Result.is_error (write_table src ~scoped:false row));
  require "Circle write without prices accepted" (Result.is_error (write_table src ~priced:false row));
  require "Circle write without its price accepted" (Result.is_error (write_table src ~omit:T.CircleBalanceCellPut row))

let check ~key ~address ~old_issue =
  let require = Opening_chain.require in
  let read input = N.Opening_release.read (Yojson.Safe.to_string input) in
  match Yojson.Safe.from_channel stdin with
  | `List [old; closed; opened; swapped; missing; unmetered; duplicate; slots; both; reversed] ->
    let rules input = (read input |> Opening_chain.get).rules |> Option.get in
    let off = rules closed and on = rules opened in
    let head = K.Head_manifest.of_json Yojson.Safe.Util.(member "head" opened |> to_string) in
    let chain_id = G.chain_id on in
    require "circle assignment not anchored" (G.table_hash off <> G.table_hash on && G.balance_record off <> G.balance_record on);
    require "wrong circle assignment accepted" (read swapped = Error "balance continuation hash differs");
    require "missing circle execution accepted" (read missing = Error "circle calls require circle execution");
    require "missing Circle byte rule accepted" (read unmetered = Error "circle calls require vm_bytes at opening");
    require "duplicate circle assignment accepted" (Result.is_error (read duplicate));
    let call = Proof_request.payment key address 0 K.Transaction.CircleCall 7 20_000_000 Proof_request.circle in
    K.Tx_signature.check (Network Opening_payment.chain) call |> Opening_chain.get;
    require "reordered assignments accepted" (Result.is_error (read reversed));
    let slots = rules slots and both = rules both in
    let start = head.epoch_id + 1 in
    if not old_issue then check_writes old start;
    let stamp = String.make 64 'a' in
    List.iter (fun graph -> require "compiler assignment lost" (G.program_slots graph ~epoch:start ~stamp = Ok G.Active)) [slots; both];
    let profile graph epoch =
      N.Consensus_profile.assigned_profile (Some graph) ~chain_id ~height:(Int64.of_int epoch) Sys.getenv_opt
      |> Result.map (fun profile -> N.Consensus_profile.peer_hash ?profile ~chain_id ~epoch Sys.getenv_opt) in
    if old_issue then
      List.iter (fun graph -> List.iter (fun epoch ->
        require "epoch issue accepted for circle profile" (profile graph epoch = Error "mainnet rejects epoch-based emission"))
        [head.epoch_id; start]) [off; on]
    else begin
      let digest graph epoch = profile graph epoch |> Opening_chain.get in
      require "circle peer profile height differs" (digest off head.epoch_id = digest on head.epoch_id
        && digest off start <> digest on start)
    end;
    let row = K.Tx_outcome.encode_rejection {position = 0; tx = call; charged = true;
      error_type = "circle_call_failed"; reason = "call refused"} in
    let cases = [rules old, false, false; off, false, false; on, true, false; slots, false, true; both, true, true] in
    List.iter (fun (graph, authorized, charges) -> List.iter (fun delta ->
      let epoch = Int64.of_int (head.epoch_id + delta) in
      let expected = authorized && delta > 0 in
      let at = graph, epoch in
      require "circle RPC permission differs" (Result.is_ok (N.Tx_view.bft_op_check ~at ~bft_mode:true call) = expected);
      require "circle sender height differs" (Result.is_ok (N.Tx_view.bft_op_check ~at ~bft_mode:false call) = (delta = 0));
      let filtered = N.Consensus_proposal.first_disabled_bft_tx ~rules:graph ~chain_id ~epoch [call] in
      require "circle proposal permission differs" (Option.is_none filtered = expected);
      let verdict = if expected then Ok () else Error "circle calls not active" in
      require "circle execution permission differs" (K.Tx_envelope.check_epoch ~rules:graph ~chain_id ~epoch [call] = verdict);
      require "circle replay permission differs" (K.Tx_envelope.check_outcome ~rules:graph ~chain_id ~epoch ~receipts:[] [call] = verdict);
      let fee = if delta > 0 && not charges then Error "charged outcome not active" else verdict in
      require "circle fee permission differs" (K.Tx_envelope.check_outcome ~rules:graph ~chain_id ~epoch ~receipts:[row] [] = fee);
      List.iter (fun op -> require "circle right changed code permission" (K.Tx_envelope.permits ~rules:graph ~chain_id ~epoch op
        = K.Tx_envelope.permits ~rules:off ~chain_id ~epoch op)) [K.Transaction.CircleDeploy; CircleProgramUpdate]) [0; 1; 2]) cases;
    print_endline "status = pass test = circle_right"
  | _ -> failwith "circle cases missing"