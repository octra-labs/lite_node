(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type t = Before_opening

type binding = {
  initial : Z.t;
  remaining : Z.t;
  retired : Z.t;
  active : bool;
  activated : bool;
  writes : (string * string) list;
}

let standard_key = "emission_standard"
let activation_key = "emission_activation_epoch"
let initial_key = "emission_initial"
let retired_key = "supply_retired"

let inactive = Before_opening
let activation_epoch Before_opening = None
let consensus_id Before_opening = "inactive"
let check_chain ~chain_id:_ Before_opening = Ok ()

let of_env ?chain_id:_ env =
  match env "OCTRA_EMISSION_PROFILE", env "OCTRA_EMISSION_ACTIVATION_EPOCH" with
  | (None | Some ""), (None | Some "") -> Ok Before_opening
  | (None | Some ""), Some _ -> Error "mainnet rejects epoch-based emission"
  | Some _, _ -> Error "OCTRA_EMISSION_PROFILE is not supported"

let of_env_exn env = match of_env env with
  | Ok stage -> stage
  | Error why -> failwith why

let bind ~schedule:Before_opening ~epoch_id:_ ~remaining ~headroom ~stored_standard
    ~stored_activation ~stored_initial ~stored_retired =
  match stored_standard, stored_activation, stored_initial, stored_retired with
  | None, None, None, None when Z.sign remaining >= 0 && Z.leq remaining headroom ->
    Ok {initial = remaining; remaining; retired = Z.zero; active = false; activated = false; writes = []}
  | None, None, None, None -> Error "invalid reserve before opening"
  | _ -> Error "unexpected issuance metadata before opening"

let reward ~schedule:Before_opening ~epoch_id:_ _ = Ok Z.zero