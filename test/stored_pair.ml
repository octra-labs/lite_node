(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_core
module S = C.Store_irmin
module V = Octra_vm
module VM = V.Program_vm
module J = V.Program_journal
module N = Octra_node_runtime

let run = Lwt_main.run
let need why good = if not good then failwith why

let child_source =
  "program Counter { state { n: int who: address } constructor() { self.n = 7 self.who = caller } " ^
  "public fn place(opened: bool): int { self.n += 1 self.who = caller require(opened, \"order closed\") return self.n } }"

let parent_source =
  "program Relay { state { n: int peer: address } constructor(child: address) { self.n = 7 self.peer = child } " ^
  "public fn place(opened: bool) { self.n += 1 let seen = call(self.peer, \"place\", true) " ^
  "require(to_int(seen) == self.n, \"child count differs\") require(opened, \"order closed\") } }"

let install store owner child =
  let image = V.Oct_compile.compile parent_source in
  Option.iter failwith image.error;
  let journal = J.create () in
  let address, made = V.Program.deploy ~journal ~params:[`String child] store owner "CUSTOM" [||] image.bytecode 9 in
  need "relay was not stored" made.success;
  run (S.begin_epoch_batch store);
  V.Program_store.stage store journal;
  run (S.commit_epoch_batch store "relay before opening");
  address

let fields store target = run (S.load_program_storage store target) |> S.sorted_storage_pairs

let installed store parent child =
  let relay = fields store parent in
  need "relay points to a different child" (List.assoc "peer" relay = child);
  let counter = fields store child in
  need "relay and child changes differ" (List.assoc "n" relay = "8" && List.assoc "n" counter = "8");
  need "child recorded a different caller" (List.assoc "who" counter = parent)

let hosts graph plain off store ledger owner parent child checked =
  let raw = run (S.load_bytecode store child) |> Option.get |> Base64.decode_exn in
  let one epoch async table target expected =
    let effects = V.Tx_effects.create ~ledger ~store in
    Fun.protect ~finally:(fun () -> V.Tx_effects.discard effects) (fun () ->
      let journal = V.Tx_effects.program effects in
      let later, made = V.Program.deploy ~journal store owner "CUSTOM" [||] raw 39 in
      need "later child was not created" (made.success && later <> child && later <> checked && later <> parent);
      let target = match target with `Old -> child | `Source -> checked | `Later -> later in
      let ctx = N.Consensus_epoch_vm_shell.make_live_program_ctx ~rules:(Some table) ~scalar_work:true {
        value_journal = V.Tx_effects.value effects; program_journal = journal; store; get_fhe_pubkey = (fun _ -> None);
        trusted_program_keys = V.Program_trust.empty; proof_mode = Active; fhe_work = Active; proof_exec = Active;
        proof_key = Active; vm_bytes = Active; wasm_float = Prior; math = true; object_cost = false;
        current_epoch = epoch; epoch_time_ms = 8000L; tree_hash = ""; node_id = parent; tx_hash = ""} in
      let scope = VM.{site = None; depth = 1; limit = Some 1000000; memory = None; bytes = None} in
      let params = [VM.VBool true] in
      let answer = if async then run (ctx.call_async parent target "place" params scope)
        else ctx.call_contract parent target "place" params scope in
      match expected, answer with
      | Ok (), Ok result ->
        need "child returned a different count" (VM.to_string result.return_value = "8");
        Some result.return_value
      | Error why, Error reason when why = reason -> None
      | _ -> failwith (Printf.sprintf "child selection differs: async = %b epoch = %d target = %s result = %s" async epoch target
          (match answer with Ok _ -> "accepted" | Error why -> why))) in
  List.iter (fun async ->
    let old = one 7 async graph `Old (Ok ()) and checked_value = one 7 async plain `Source (Ok ()) in
    need "later image differs before opening" (one 7 async graph `Later (Ok ()) = old);
    need "stored child result type changed" (one 8 async graph `Old (Ok ()) = old);
    need "checked child result type changed" (one 8 async plain `Source (Ok ()) = checked_value);
    ignore (one 8 async off `Source (Error "program calls not assigned"));
    ignore (one 8 async graph `Later (Error "target has no checked Program profile"));
    ignore (one 8 async plain `Old (Error "target has no checked Program profile"))) [false; true]