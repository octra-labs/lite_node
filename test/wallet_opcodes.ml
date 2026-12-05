(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module V = Octra_vm.Program_vm
module M = Octra_vm.Fhe_memory
module E = Octra_circle_runtime.Circle_exec
module P = Octra_core.Circle_hfhe_policy

let owner = "oct" ^ String.make 44 '1'
let read path = In_channel.with_open_bin path In_channel.input_all
let require why value = if not value then failwith why
let image raw = Pvac_ffi.deserialize_pubkey (Bytes.of_string raw) |> Octra_core.Fhe_image.of_key

let opcode ~wallet ~async ~import ~limit source input =
  let memory = M.create () in
  let ctx = {V.default_ctx with wallet_keys = wallet; async_exec = async;
    proof_exec = Octra_core.Rule_graph.Active; fhe_memory = Some memory;
    get_fhe_pubkey = (fun address -> if address = owner then Some source else None)} in
  let st = V.create_state ~ctx ~limit ~caller:owner ~origin:owner ~address:"program"
    ~value:Z.zero ~storage:(Hashtbl.create 1) () in
  let op = if import then V.FHE_DESER_PK (1, 0) else V.FHE_LOAD_PK (1, 0) in
  st.regs.(0) <- V.VString (if import then Base64.encode_exn input else owner);
  let code = [|op; V.STOP|] in
  let ok = if async then Lwt_main.run (V.run_async st code) else V.run st code in
  let result = match ok, st.regs.(1) with true, V.VPubKey key -> Some key
    | false, V.VPubKey _ | true, _ -> failwith "key result and execution differ"
    | false, _ -> None in
  result, M.used memory

let wasm ~wallet ~view ~limit source =
  let memory = M.create () in
  let exec_ctx = {V.default_ctx with wallet_keys = wallet; fhe_memory = Some memory;
    get_fhe_pubkey = (fun addr -> if addr = owner then Some source else None)} in
  let policy = {P.default with load_pk_mode = Any_registered; pk_allowlist = Some [owner]} in
  let runtime = E.{exec_ctx; policy; calls = false; owner; active_relay = None} in
  let result = Lwt_main.run (E.wasm_keys ~limit ~view ~circle_id:"circle" runtime owner) in
  result, M.used memory

let check packed raw other =
  let good = image packed and alt = image other in
  require "key inputs indistinguishable" (good.data = packed && alt.data <> good.data && raw <> packed);
  let check_vm async =
    let run wallet import source input = opcode ~wallet ~async ~import ~limit:100_000_000 source input |> fst in
    List.iter (fun import ->
      require "historical import changed" (run false import (V.Key_bytes other) other = Some alt);
      require "other profile returned from bytes" (run true import (V.Key_bytes other) other = None);
      List.iter (fun bytes ->
        require "wallet opcode changed key" (run true import (V.Key_bytes bytes) bytes = Some good)) [packed; raw]) [false; true];
    let saved = V.Key_value {alt with data = packed; size = Some 0} in
    let opening = V.Opening_bytes other in
    require "opening registry key unreadable" (run true false opening "" = Some alt);
    require "byte import used registry rules" (run true true opening other = None);
    require "wallet byte import refused" (run true true opening packed = Some good);
    require "VM used supplied image fields" (run true false saved "" = Some good);
    require "other resident key returned" (run true false (V.Key_value alt) "" = None);
    let cost = Option.get (M.key_read_effort ~active:true packed) in
    let result, memory = opcode ~wallet:true ~async ~import:false ~limit:(cost - 1) saved "" in
    require "VM reserved memory before charging key" (result = None && Z.equal memory Z.zero) in
  List.iter check_vm [false; true];
  List.iter (fun view ->
    let run wallet source = wasm ~wallet ~view ~limit:100_000_000 source |> fst in
    let keys result = match result with Ok (rows, None, _) -> rows | _ -> failwith "WASM key preparation refused" in
    let expected data = [owner, Base64.encode_exn data] in
    require "historical WASM key changed" (keys (run false (V.Key_value alt)) = expected alt.data);
    require "WASM returned other resident key" (keys (run true (V.Key_value alt)) = []);
    require "WASM returned other key bytes" (keys (run true (V.Key_bytes other)) = []);
    require "WASM refused opening key" (keys (run true (V.Opening_bytes other)) = expected alt.data);
    require "WASM refused raw monetary key" (keys (run true (V.Key_bytes raw)) = expected packed);
    let read_cost = Option.get (M.key_read_effort ~active:true packed) in
    let write_cost = Option.get (M.key_write_effort ~active:true good) in
    let admitted, used = wasm ~wallet:true ~view ~limit:(read_cost + write_cost) (V.Key_value good) in
    require "WASM key cost or memory differs" (keys admitted = expected packed && used = Option.get (M.key_decode packed));
    let result, used = wasm ~wallet:true ~view ~limit:(read_cost + write_cost - 1) (V.Key_value good) in
    require "WASM reserved memory before charging key" (result = Error "wasm key effort exceeds limit" && Z.equal used Z.zero))
    [false; true];
  Printf.printf "event = wallet_opcodes status = pass\n%!"

let () = match Array.to_list Sys.argv with
  | [_; packed; raw; other] -> check (read packed) (read raw) (read other)
  | _ -> invalid_arg "expected three public keys"