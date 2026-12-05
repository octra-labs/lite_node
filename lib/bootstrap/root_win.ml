(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Checkpoint = State_sync_checkpoint
module C_codec = Octra_consensus.C_codec
module C_config = Octra_consensus.C_config
module C_hash = Octra_consensus.C_hash
module C_types = Octra_consensus.C_types
module O = Octra_net.Oce1
module Parent = Octra_consensus.C_parent_commit

let width = Octra_core.Reward_roots.depth
let name = "ready_roots"
let max_item = 4_000_000
let max_file = 32_000_000

let ( let* ) value f =
  match value with
  | Ok item -> f item
  | Error _ as error -> error

let protect f =
  try Ok (f ()) with exn -> Error (Printexc.to_string exn)

let encode values =
  O.encode (fun buffer ->
    O.put_list
      (fun target value ->
        O.put_bytes target (C_codec.encode_finalize value))
      buffer
      values)

let decode payload =
  let* values =
    protect (fun () ->
      O.decode
        (fun cursor ->
          O.get_list_limited
            ~max:width
            (fun source ->
              O.get_bytes_limited ~max:max_item source
              |> C_codec.decode_finalize)
            cursor)
        payload)
  in
  if encode values = payload then Ok values
  else Error "ready root window encoding is not exact"

let expected (parent : C_types.parent_commit) =
  let certificate = parent.certificate in
  Parent.{
    chain_id = certificate.chain_id;
    epoch_id = certificate.epoch_id;
    proposal_id = certificate.proposal_id;
    state_root = certificate.header.proposed_state_root;
    validator_set_hash = C_config.validator_set_hash parent.validator_set;
  }

let same_parent expected_parent finalize =
  let got = C_types.{
    certificate = C_types.certificate_of_finalize finalize;
    validator_set = expected_parent.C_types.validator_set;
  }
  in
  Parent.encode got = Parent.encode expected_parent

let bind ?policy ~current ~validator_set prior =
  match current.C_types.parent_commit with
  | None -> Error "ready root parent commit is missing"
  | Some parent ->
      let got = C_types.{
        certificate = C_types.certificate_of_finalize prior;
        validator_set;
      }
      in
      if C_hash.parent_commit_hash_opt prior.parent_commit
         <> prior.header.parent_commit_hash then
        Error "ready root stored parent hash differs"
      else if not (Parent.same_block parent got) then
        Error "ready root stored block differs"
      else
        match Parent.validate ?policy (expected parent) got with
        | Parent.Invalid reason -> Error ("ready root stored qc " ^ reason)
        | Parent.Valid ->
            let certificate = parent.certificate in
            Ok C_types.{
              chain_id = certificate.chain_id;
              epoch_id = certificate.epoch_id;
              commit_round = certificate.commit_round;
              header = certificate.header;
              proposal_id = certificate.proposal_id;
              precommits = certificate.precommits;
              parent_commit = prior.parent_commit;
            }

let link ?policy (current : C_types.finalize) (prior : C_types.finalize) =
  match current.C_types.parent_commit with
  | None -> Error "ready root parent commit is missing"
  | Some parent ->
      let expected_epoch = Int64.pred current.epoch_id in
      if Int64.compare current.epoch_id 0L <= 0 then
        Error "ready root epoch underflows"
      else if prior.epoch_id <> expected_epoch
           || prior.header.epoch_id <> expected_epoch then
        Error "ready root epochs are not consecutive"
      else if current.chain_id <> prior.chain_id
           || current.header.chain_id <> prior.header.chain_id then
        Error "ready root chain differs"
      else if current.header.prev_state_root
              <> prior.header.proposed_state_root then
        Error "ready root state link differs"
      else if C_hash.parent_commit_hash_opt current.parent_commit
              <> current.header.parent_commit_hash then
        Error "ready root parent hash differs"
      else if not (same_parent parent prior) then
        Error "ready root certificate differs"
      else
        match Parent.validate ?policy (expected parent) parent with
        | Parent.Invalid reason -> Error ("ready root qc " ^ reason)
        | Parent.Valid -> Ok ()

let root (finalize : C_types.finalize) =
  if Int64.compare finalize.C_types.epoch_id 0L < 0
     || Int64.compare finalize.epoch_id (Int64.of_int max_int) > 0 then
    Error "ready root epoch exceeds platform range"
  else
    Ok
      (Int64.to_int finalize.epoch_id,
       Checkpoint.raw_to_hex finalize.header.proposed_state_root)

let verify ?policy ~anchor values =
  let rec loop current roots = function
    | [] -> Ok (List.rev roots)
    | prior :: rest ->
        let* () = link ?policy current prior in
        let* item = root prior in
        loop prior (item :: roots) rest
  in
  if List.length values > width then Error "ready root window is too wide"
  else
    let* item = root anchor in
    loop anchor [item] values

let opening_name = "opening_parents"

module G = Octra_core.Rule_graph

let history_length rules epoch =
  let first = match Option.bind rules G.stopped_parent with
    | None -> 0L | Some s -> G.successor_height s in
  if epoch < first then Error "snapshot precedes signed history"
  else Ok (Int64.min (Int64.sub epoch first) (Int64.of_int width) |> Int64.to_int)

let opening_edge ~rules (plan : G.activation) anchor values =
  let height = Int64.of_int plan.anchor_epoch in
  let rec find (current : C_types.finalize) voters rest =
    if current.epoch_id <= height && Option.is_some (G.stopped_parent rules) then
      Error "snapshot precedes signed history"
    else if current.epoch_id = height then
      let root = Checkpoint.raw_to_hex current.header.proposed_state_root in
      if root = plan.anchor_state_root then Ok (`At root)
      else Error "snapshot rule anchor differs"
    else if current.epoch_id <= height || current.header.proto_version <> C_types.proto_version_current then
      Error "snapshot opening height or protocol differs"
    else match rest with
      | prior :: remaining ->
          let* parent = Option.to_result ~none:"ready root parent commit is missing" current.parent_commit in
          find prior parent.validator_set remaining
      | [] -> Ok (`After (current, voters)) in
  find (Sync_anchor.finality anchor) (Sync_anchor.validator_set anchor) values

let walk_opening ~rules (plan : G.activation) ((edge : C_types.finalize), voters) read =
  let height = Int64.of_int plan.anchor_epoch in
  let rec walk first (proof : C_types.parent_commit) =
    let cert = proof.certificate in
    let header = cert.header in
    if header.proto_version <> C_types.proto_version_current || header.epoch_id <= height then
      Error "snapshot opening header differs"
    else if header.epoch_id = Int64.succ height then
      (match G.stopped_parent rules with
       | None ->
           let root = Checkpoint.raw_to_hex header.prev_state_root in
           if root = plan.anchor_state_root then Ok root else Error "snapshot rule anchor differs"
       | Some s ->
           if s.head.epoch_id <> plan.anchor_epoch || s.head.state_root <> plan.anchor_state_root
             || (first && Option.is_some edge.parent_commit) then Error "snapshot stopped parent differs"
           else
             let* () = Octra_core.Opening_successor.parent (Some rules) proof in
             match Parent.validate ?policy:(G.table_quorum rules) (expected proof) proof with
               | Parent.Invalid reason -> Error ("snapshot opening qc " ^ reason)
               | Parent.Valid -> Ok s.head.state_root)
    else
      let* parent = if first then Option.to_result ~none:"snapshot opening parent missing" edge.parent_commit
        else read header.epoch_id in
      let cert = parent.C_types.certificate in
      if Parent.hash parent <> header.parent_commit_hash || cert.header.proposed_state_root <> header.prev_state_root
        || cert.epoch_id <> Int64.pred header.epoch_id || cert.header.epoch_id <> cert.epoch_id
        || cert.chain_id <> header.chain_id || cert.header.chain_id <> cert.chain_id
        || cert.header.proto_version <> C_types.proto_version_current
        || cert.proposal_id <> C_hash.proposal_id cert.header || cert.header.txid_hi > header.txid_hi then
        Error "snapshot opening parent differs"
      else walk false parent in
  walk true C_types.{certificate = certificate_of_finalize edge; validator_set = voters}

let opening_count plan epoch =
  Int64.max 0L (Int64.sub epoch (Int64.add (Int64.of_int plan.Octra_core.Rule_graph.anchor_epoch) (Int64.of_int (width + 2))))

let opening_file plan ((edge : C_types.finalize), _) =
  edge.epoch_id > Int64.add (Int64.of_int plan.Octra_core.Rule_graph.anchor_epoch) 2L

let opening_size ~count size =
  size > 0L && count > 0L && count <= Int64.div size 5L
  && Int64.div (Int64.pred size) (Int64.of_int (max_item + 4)) < count

let saved_parent ~checkpoint ~size ~sha256 path =
  let read = Opening_input.reader ~size ~sha256 path in
  let next = ref (Int64.sub checkpoint (Int64.of_int (width + 1))) in
  let left = ref size and failed = ref None in
  fun epoch ->
    if epoch < 1L || epoch > !next then Error "snapshot opening record missing" else
    let rec find () =
      if !left < 4L then Error "saved snapshot parent record missing" else
      let* length = protect (fun () -> Int32.to_int (String.get_int32_be (read 4) 0)) in
      if length <= 0 || length > max_item || Int64.of_int length > Int64.sub !left 4L
      then Error "saved snapshot parent record size differs" else
      let* raw = protect (fun () -> read length) in
      let height = !next in
      left := Int64.sub !left (Int64.of_int (4 + length));
      next := Int64.pred height;
      if epoch < height then find () else
      let* parent = protect (fun () -> Parent.decode raw) in
      if parent.certificate.epoch_id <> Int64.pred epoch then Error "saved snapshot parent height differs" else Ok parent in
    match !failed with Some reason -> Error reason | None ->
      (match find () with Error reason -> failed := Some reason; Error reason | ok -> ok)

let write_opening ~rules ~plan ~anchor ~values ~read directory =
  let* edge = opening_edge ~rules plan anchor values in
  match edge with
  | `At _ -> Ok ()
  | `After edge when not (opening_file plan edge) -> Result.map ignore (walk_opening ~rules plan edge read)
  | `After edge ->
    let* result = protect (fun () ->
      let path = Filename.concat directory opening_name in
      let fd = Unix.openfile path [Unix.O_WRONLY; Unix.O_CREAT; Unix.O_EXCL; Unix.O_CLOEXEC] 0o600 in
      let channel = Unix.out_channel_of_descr fd in
      Fun.protect ~finally:(fun () -> close_out_noerr channel) (fun () ->
        let* _ = walk_opening ~rules plan edge (fun epoch ->
          let* parent = read epoch in
          let raw = Parent.encode parent in
          if String.length raw > max_item then Error "snapshot opening record exceeds limit"
          else (output_binary_int channel (String.length raw); output_string channel raw; Ok parent)) in
        flush channel;
        Unix.fsync fd;
        Ok ())) in
    result

let check_opening ~rules ~plan ~anchor ~values directory =
  let* edge = opening_edge ~rules plan anchor values in
  let absent _ = Error "snapshot opening parent missing" in
  match edge with
  | `At root -> Ok root
  | `After edge when not (opening_file plan edge) -> walk_opening ~rules plan edge absent
  | `After edge ->
    let* result = protect (fun () ->
      let path = Filename.concat directory opening_name in
      let fd = Unix.openfile path [Unix.O_RDONLY; Unix.O_NONBLOCK; Unix.O_CLOEXEC] 0 in
      let channel = Unix.in_channel_of_descr fd in
      Fun.protect ~finally:(fun () -> close_in_noerr channel) (fun () ->
        let stat = Unix.LargeFile.fstat fd in
        let count = Int64.sub (fst edge).epoch_id (Int64.add (Int64.of_int plan.anchor_epoch) 2L) in
        if stat.st_kind <> Unix.S_REG || not (opening_size ~count stat.st_size) then Error "snapshot opening file differs" else
        let* root = walk_opening ~rules plan edge (fun _ ->
          let length = input_binary_int channel in
          if length <= 0 || length > max_item then Error "snapshot opening record exceeds limit"
          else Ok (Parent.decode (really_input_string channel length))) in
        match input_char channel with
        | exception End_of_file -> Ok root
        | _ -> Error "snapshot opening has extra records")) in
    result

let select ~stored ~signed =
  match stored, signed with
  | None, None -> Ok None
  | Some root, None | None, Some root -> Ok (Some root)
  | Some stored, Some signed when stored = signed -> Ok (Some stored)
  | Some _, Some _ -> Error "ready root sources differ"

let read path =
  match
    protect (fun () ->
      let fd = Unix.openfile path [Unix.O_RDONLY; Unix.O_NONBLOCK; Unix.O_CLOEXEC] 0 in
      let channel = Unix.in_channel_of_descr fd in
      Fun.protect
        ~finally:(fun () -> close_in_noerr channel)
        (fun () ->
          let stat = Unix.fstat fd in
          if stat.st_kind <> Unix.S_REG then failwith "ready roots are not a regular file";
          let size = stat.st_size in
          if size < 0 || size > max_file then
            failwith "ready root window exceeds byte limit";
          really_input_string channel size))
  with
  | Error _ as error -> error
  | Ok payload -> decode payload