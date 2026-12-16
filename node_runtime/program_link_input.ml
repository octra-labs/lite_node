(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module V = Octra_vm
module Link = Program_link

type action = Build | Check
type target = Source of string | Stored of string list * string
type stored = string -> (string * (unit -> ([ `Binary of bool | `Source ], string) result), string) result
type checked = {
  targets : Link.t list;
  caller : Link.caller;
  package : V.Program_package.admitted;
  program : V.Code_check.t;
  image : string;
  spent : Z.t;
  limit : Z.t;
}

let ( let* ) = Result.bind

let fields ~sites action raw =
  let same names rows = List.sort String.compare (List.map fst rows) = List.sort String.compare names in
  let keys = ["address"; "method"; "target_package"] in
  let base = match action with Build -> ["source"] | Check -> ["source";"caller_image"] in
  let string rows key = match List.assoc key rows with
    | `String s -> Ok s | _ -> Error "linked input must be text" in
  let call rows =
    let* addr = string rows "address" in
    let* name = string rows "method" in
    if List.mem_assoc "target_package" rows then
      Result.map (fun package -> addr, name, Source package) (string rows "target_package")
    else match List.assoc_opt "inputs" rows with
      | Some (`List args) ->
        let* output = string rows "output" in
        let rec kinds acc = function
          | [] -> Ok (List.rev acc)
          | `String s :: rest -> kinds (s :: acc) rest
          | _ -> Error "stored call input kind differs" in
        Result.map (fun inputs -> addr, name, Stored (inputs, output)) (kinds [] args)
      | _ -> Error "stored call inputs required" in
  try match Octra_net.Json_depth.read raw with
    | `Assoc rows ->
      let rec calls result = function
        | [] -> Ok (List.rev result)
        | `Assoc item :: rest when same keys item || same ["address";"method";"inputs";"output"] item ->
          let* t = call item in calls (t :: result) rest
        | _ -> Error "linked target fields differ" in
      let* targets = if same (keys @ base) rows then Result.map (fun t -> [t]) (call rows)
        else if sites && same ("calls" :: base) rows then match List.assoc "calls" rows with
          | `List (_ :: _ as items) when List.length items <= V.Program_limits.max_external_calls -> calls [] items
          | _ -> Error "external ABI count outside Program limit"
        else Error "linked input fields differ" in
      let* source = string rows "source" in
      let* image = match action with Build -> Ok None | Check -> Result.map Option.some (string rows "caller_image") in
      Ok (source, image, targets)
    | _ -> Error "linked input fields differ"
  with Yojson.Json_error _ -> Error "invalid linked input"

let deduct limit work =
  if Z.leq work limit then Ok (Z.sub limit work) else Error "linked input exceeds requested work"

let decoded reason encoded = match Base64.decode encoded with
  | Ok bytes when Base64.encode_exn bytes = encoded -> Ok bytes
  | _ -> Error reason

let json_payload encoded =
  String.length encoded >= 4 && match Base64.decode (String.sub encoded 0 4) with
    | Ok first -> String.starts_with ~prefix:"{\"" first
    | Error _ -> false

let valid_payload graph ~epoch ~fee encoded =
  let module R = Octra_core.Rule_graph in
  match R.program_xcalls graph ~epoch with
  | Ok Active when json_payload encoded ->
    let check () =
      let chain_id = R.chain_id graph in
      let* capacity = Program_work.policy ~rules:graph ~chain_id epoch in
      let* rate = Octra_core.Fee_opening.call_rate ~rules:graph ~chain_id (Int64.of_int epoch) in
      let minimum = Octra_core.Transaction.program_deploy_min_ou_from_wire_len (String.length encoded) in
      let grant = Octra_core.Resource_lanes.deploy_grant rate ~ou:fee ~minimum in
      let* _ = deduct (Z.of_int (Program_work.grant_limit ~capacity true ~ou:fee grant)) (Link.image_load encoded) in
      let* raw = decoded "invalid linked deployment encoding" encoded in
      let* _, image, targets = fields ~sites:true Check raw in
      let* bytes = decoded "invalid linked caller image encoding" (Option.get image) in
      if V.Program_envelope.is_program bytes && List.for_all (fun (address, name, target) ->
        Octra_core.Crypto.is_octra_address address && name <> "" &&
        (match target with Source package -> Result.is_ok (V.Program_package.validate_base64 package)
         | Stored (inputs, output) -> List.for_all (fun s -> Option.is_some (V.Program_type_flow.kind_of_name s)) (output :: inputs))) targets then Ok ()
      else Error "invalid linked target" in
    Result.is_ok (check ())
  | _ -> false

let stored_target ~rules ~epoch load address =
  match load address with
  | Some ("binary", image) ->
    Ok (image, fun () ->
      let module R = Octra_core.Rule_graph in
      let* matches = R.stored_image rules ~epoch ~address ~mode:"binary" image |> Result.map_error R.fault_message in
      if not matches then Error "stored Program differs from opening" else
        Result.map (fun reader -> `Binary (Option.is_some reader)) (R.archived_reader rules ~epoch |> Result.map_error R.fault_message))
  | Some ("source", image) -> Ok (image, fun () -> Ok `Source)
  | _ -> Error "binary Program missing at target"

let resolve ~stored ~sites action ~compiler ~lookup ~limit raw =
  let* limit = deduct limit (V.Scalar_work.load (String.length raw)) in
  let* source, caller_image, targets = fields ~sites action raw in
  let rec read available parsed links = function
    | [] -> Ok (source, caller_image, targets, List.rev links, available)
    | (target, name, input) :: rest ->
      let* () = if Octra_core.Crypto.is_octra_address target then Ok () else Error "invalid target address" in
      let* image, check = match input with
        | Source package -> Result.map (fun image -> image, fun limit ->
            Link.installed ~sites ~compiler ~target ~name ~limit ~package ~image) (lookup target)
        | Stored (inputs, output) ->
          let* load = Option.to_result ~none:"stored calls are not active" stored in
          let* image, proof = load target in
          Ok (image, fun limit -> let* origin = proof () in
            match origin with
            | `Binary archived -> Link.stored_method ~archived ~target ~name ~inputs ~output ~limit image
            | `Source when sites -> Link.installed_method ~target ~name ~inputs ~output ~limit image
            | `Source -> Error "Program call sites are not active") in
      let* available = deduct available (Link.image_load image) in
      let* limit = deduct available parsed in
      let* link = check limit in
      read available (Z.add parsed (Link.package_work link)) (link :: links) rest in
  read limit Z.zero [] targets

let build ?stored ?(sites = false) ~compiler ~lookup ~limit raw =
  let* source, _, targets, links, limit = resolve ~stored ~sites Build ~compiler ~lookup ~limit raw in
  let* bytes = Link.compile_caller ~persist:sites links ~limit source in
  let fields (addr, name, input) = ["address", `String addr; "method", `String name] @
    (match input with Source package -> ["target_package", `String package]
     | Stored (inputs, output) -> ["inputs", `List (List.map (fun s -> `String s) inputs); "output", `String output]) in
  let calls = match targets with [(_, _, Source _) as one] -> fields one | many -> ["calls", `List (List.map (fun t -> `Assoc (fields t)) many)] in
  Ok (`Assoc (calls @ ["source", `String source; "caller_image", `String (Base64.encode_exn bytes)]))

let check ?stored ?(sites = false) ~compiler ~lookup ~limit raw =
  let* source, encoded, _, targets, available = resolve ~stored ~sites Check ~compiler ~lookup ~limit raw in
  let* encoded = Option.to_result ~none:"linked caller image required" encoded in
  let* image = decoded "invalid linked caller image encoding" encoded in
  let* caller, package, left = Link.read_caller ~persist:sites targets ~limit:available ~source ~image in
  Ok {targets; caller; package; program = package.program; image; spent = Z.sub limit left; limit}

let check_signed ?(upgrade = false) ~rules ~epoch ~store ~journal ~scalar ~limit (tx : Octra_core.Transaction.t) =
  let module R = Octra_core.Rule_graph in
  let* payload = match tx.op_type, tx.encrypted_data with
    | ProgramDeploy, Some input when not upgrade -> Ok input
    | ProgramUpgrade, Some input when upgrade -> Ok input
    | _ -> Error "linked deployment payload required" in
  let chain_id = R.chain_id rules in
  let at rule = Local_fault.rule (rule rules ~epoch) in
  let () = if R.has_table rules then ignore (at R.tx_network) in
  let* signature = Octra_core.Tx_signature.assigned (Some rules) ~chain_id ~epoch:(Int64.of_int epoch) in
  let source = at R.program_source in
  let preview = at R.fhe_work in
  let standard = at R.standard in
  let proof = at R.proof_exec in
  let compiler = V.Program_package.compiler_mode ~preview source in
  let* () = if compiler <> V.Program_package.Protocol && standard = R.Active && proof = R.Active then Ok ()
    else Error "checked source calls are not active" in
  let* () = if scalar then Ok () else Error "Program scalar work is not active" in
  let* _ = deduct limit (Link.image_load payload) in
  let* () = Octra_core.Tx_signature.check signature tx in
  let* () = if not upgrade then Ok () else
    if Program_launch.from_opening (Some rules) ~epoch tx.to_ then Error Octra_core.Program_message.stopped else
    let* message = Option.to_result ~none:"program upgrade payload missing" tx.message in
    let* expected_code_hash = Octra_core.Program_message.expected message in
    Result.map ignore (V.Program.upgrade_owner ~journal store ~address:tx.to_ ~caller:tx.from
      ~expected_code_hash) in
  let* raw = decoded "invalid linked deployment encoding" payload in
  let lookup addr = match V.Program.encoded_with_overlay journal store addr with
    | Some ("source", image) -> Ok image | _ -> Error "source Program missing at target" in
  let sites = at R.program_xcalls in
  let* () = if sites = R.Prior then Ok () else
    let mode = at (R.program_slots ~stamp:V.Source_stamp.id) in
    if mode = R.Active then Ok () else Error "Program call sites require the assigned VM" in
  let stored = stored_target ~rules ~epoch (V.Program.encoded_with_overlay journal store) in
  let* checked = check ~stored ~sites:(sites = R.Active) ~compiler ~lookup ~limit raw in
  if upgrade || V.Program.addr_from_code checked.image tx.from tx.nonce = tx.to_ then Ok checked
  else Error "linked deployment address differs"

let deploy_signed ~rules ~epoch ~store ~journal ~limit ~(ctx : V.Program_vm.exec_ctx) tx =
  if not (ctx.scalar_work && ctx.point_ops && ctx.proof_exec = Octra_core.Rule_graph.Active) then
    Lwt.return_error "checked deployment needs metered execution"
  else match check_signed ~rules ~epoch ~store ~journal ~scalar:ctx.scalar_work ~limit tx with
    | Error reason -> Lwt.return_error reason
    | Ok checked ->
      let params = V.Call_plan.parse_deploy_params tx.message in
      let spent = Z.to_int checked.spent and limit = Z.to_int checked.limit in
      let open Lwt.Syntax in
      let* _, receipt = V.Program.deploy_async ~ctx ~journal ~admitted:checked.program ~params ~spent ~limit
        store tx.from "CUSTOM" (V.Code_check.code checked.program) checked.image tx.nonce in
      Lwt.return_ok (checked, receipt)

let report ~root compiled =
  let targets = match compiled.targets with
    | [one] -> "target", Link.report one ~root
    | many -> "targets", `List (List.map (Link.report ~root) many) in
  `Assoc [targets; "caller_sha256", `String Digestif.SHA256.(to_hex (digest_string compiled.image))]