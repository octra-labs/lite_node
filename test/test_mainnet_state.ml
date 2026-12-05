(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module S = Octra_core.Store_irmin
module X = Octra_core.Epoch_exec

let require name value = if not value then failwith name

let profile ~chain_id ~epoch =
  if chain_id <> "octra-mainnet" then failwith "unexpected chain";
  if epoch < 43 then None else Some (String.make 32 '\001')

let marker epoch byte =
  match X.execution_marker_to_string {epoch; profile = String.make 32 byte} with
  | Ok value -> value
  | Error reason -> failwith reason

let test_reopen () =
  List.iter (fun (epoch, last, current, saved, expected) ->
    Test_workspace.with_dir "mainnet-state" (fun directory ->
      let path = Filename.concat directory "store" in
      let opened action =
        let store = Lwt_main.run (S.open_store path) in
        Fun.protect ~finally:(fun () -> Lwt_main.run (S.close store))
          (fun () -> action store) in
      let root = opened (fun store ->
        List.iter (fun (key, value) -> Lwt_main.run (S.set_meta store key value))
          ["last_epoch", last; "current_epoch", current];
        Option.iter (fun value ->
          Lwt_main.run (S.set_meta store X.execution_meta_key value)) saved;
        Lwt_main.run (S.state_hash store)) in
      List.iter (fun _ -> opened (fun store ->
        require "restart changed state" (Lwt_main.run (S.state_hash store) = root);
        require "execution state verdict differs"
          (Lwt_main.run (X.check_execution_state ~profile
            ~chain_id:"octra-mainnet" ~epoch store) = expected);
        require "execution check changed state" (Lwt_main.run (S.state_hash store) = root))) [0; 1])) [
    42, "42", "43", None, Ok ();
    43, "43", "44", Some (marker 43 '\001'), Ok ();
    44, "44", "45", Some (marker 44 '\001'), Ok ();
    42, "42", "43", Some (marker 42 '\001'), Error "execution profile marker is unexpected";
    43, "43", "44", None, Error "execution profile marker is missing";
    43, "43", "44", Some (marker 42 '\001'), Error "execution profile epoch differs";
    44, "44", "45", Some (marker 43 '\001'), Error "execution profile epoch differs";
    43, "43", "44", Some (marker 43 '\002'), Error "execution profile hash differs";
    43, "43", "44", Some "{}", Error "execution profile marker is invalid";
    43, "42", "44", Some (marker 43 '\001'), Error "execution profile last epoch differs";
    43, "43", "43", Some (marker 43 '\001'), Error "execution profile current epoch differs";
    43, "043", "44", Some (marker 43 '\001'), Error "execution profile last epoch differs";
    43, "43", "+44", Some (marker 43 '\001'), Error "execution profile current epoch differs";
  ]

let () =
  test_reopen ();
  print_endline "event = test name = mainnet_state status = passed"