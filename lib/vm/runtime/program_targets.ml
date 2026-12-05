(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module VM = Contract_vm
module Flow = Program_type_flow
module Sites = Map.Make(Int)

let read raw calls =
  let add sites (call : Flow.xcall) pin = match pin with
    | `List [`String target; `String hash] when Octra_core.Crypto.is_octra_address target
      && Octra_core.Store_chaindata.valid_program_hash hash && not (Sites.mem call.pc sites) ->
      Sites.add call.pc (call, target, hash) sites
    | _ -> raise Exit in
  match Program_envelope.decode raw with
  | Error _ -> Error "caller envelope differs"
  | Ok image ->
    try match Yojson.Safe.from_string image.cert with
      | `Assoc fields ->
        (match List.filter (fun (name, _) -> name = "call_targets") fields with
         | [] -> Ok None
         | [_, `List pins] when List.length pins = List.length calls ->
           Ok (Some (List.fold_left2 add Sites.empty calls pins))
         | _ -> Error "caller target pins differ")
      | _ -> Error "caller certificate differs"
    with Exit | Yojson.Json_error _ -> Error "caller target pins differ"

let scalar value = VM.scalar_valid value && match value with
  | VM.VAddr address -> Octra_core.Crypto.is_octra_address address
  | VU64 n -> Z.sign n >= 0 && Z.numbits n <= 64
  | VU128 n -> Z.sign n >= 0 && Z.numbits n <= 128
  | VU256 n -> Z.sign n >= 0 && Z.numbits n <= 256
  | VBytes32 raw -> String.length raw = 32
  | _ -> true

let context ~address ~hash ~raw profile (ctx : VM.exec_ctx) =
  match profile with
  | Code_check.Program {xcalls = _ :: _ as calls; _} when ctx.program_xcalls ->
    (match read raw calls with
     | Ok None -> ctx
     | pins ->
       let prepare caller target name args (scope : VM.call_scope) =
         let ( let* ) = Result.bind in
         let* sites = pins in
         let* call, to_, digest = Option.bind sites
           (fun sites -> Option.bind scope.site (fun pc -> Sites.find_opt pc sites))
           |> Option.to_result ~none:"external call site differs" in
         if caller <> address || target <> to_ || name <> call.method_name ||
           scope.depth <= 0 || scope.depth > 8 then Error "external call identity differs"
         else if not (List.for_all scalar args && Result.is_ok (Program_input.validate call.inputs args))
           then Error "external argument differs"
         else if hash target <> Some digest then Error "external image changed"
         else Ok call.output in
       let result kind (sub : VM.subcall_result) =
         if scalar sub.return_value && Result.is_ok (Program_input.validate [kind] [sub.return_value])
         then Ok sub else Error "external result differs" in
       {ctx with call_contract = (fun caller target name args scope ->
         Result.bind (prepare caller target name args scope) (fun output ->
           Result.bind (ctx.call_contract caller target name args scope) (result output)));
         call_async = (fun caller target name args scope ->
           match prepare caller target name args scope with
           | Error reason -> Lwt.return_error reason
           | Ok output -> Lwt.map (fun sub -> Result.bind sub (result output))
             (ctx.call_async caller target name args scope))})
  | _ -> ctx