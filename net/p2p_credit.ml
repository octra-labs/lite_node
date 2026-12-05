(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type t = {
  mutable binding : string option;
  mutable session : string option;
  mutable pending : (string * float) option;
  mutable deadline : float;
  mutable issued : bool;
  mutable answered : float;
}

let create () = {
  binding = None;
  session = None;
  pending = None;
  deadline = neg_infinity;
  issued = false;
  answered = neg_infinity;
}
let prefix = "octra/credit:"
let lifetime = 25.
let zero = String.make 32 '\000'
let tagged p = String.starts_with ~prefix p

let bind t ~(local : P2p_handshake.hello) ~(remote : P2p_handshake.hello) =
  let left,right = if local.node_id < remote.node_id then local,remote else remote,local in
  let binding = Hash_domain.hash_encoded "octra:p2p_credit_session" (fun b ->
    Oce1.put_string b local.chain_id;
    Oce1.put_hash32 b local.consensus_config_hash;
    List.iter (fun (h : P2p_handshake.hello) ->
      Oce1.put_string b h.node_id; Oce1.put_hash32 b h.nonce) [left;right]) in
  t.binding <- Some binding;
  t.session <- Some binding

let switch t ~epoch ~target =
  t.session <- Option.map (fun binding ->
    Hash_domain.hash_encoded "octra:p2p_credit_profile" (fun b ->
      Oce1.put_hash32 b binding;
      Oce1.put_u64 b epoch;
      Oce1.put_hash32 b target)) t.binding

let view active planned =
  let sort = List.sort String.compare in
  let active = sort active and planned = sort planned in
  Hash_domain.hash_encoded "octra:p2p_credit_roster" (fun b ->
    let put = Oce1.put_list Oce1.put_hash32 b in
    put active; put (if planned = active then [] else planned))

let probe t ~now =
  Option.map (fun _ ->
    let token = Mirage_crypto_rng.generate 32 in
    t.pending <- Some (token,now +. lifetime);
    P2p_frame.{msg_type=msg_ping;payload=prefix ^ token}) t.session

let reply session ~sign flag token view =
  let body = flag ^ token ^ view in
  let msg = Hash_domain.hash "octra:p2p_credit_reply" (session ^ body) in
  P2p_frame.{msg_type=msg_pong;payload=prefix ^ body ^ sign msg}

let answer t ~now ~sign ~allow ~view p =
  match t.session with
  | Some session when tagged p && String.length p = String.length prefix + 32
      && now -. t.answered >= 1. ->
    t.answered <- now;
    t.issued <- t.issued || allow;
    Some (reply session ~sign (if allow then "+" else "-")
      (String.sub p (String.length prefix) 32) view)
  | _ -> None

let clear t = t.pending <- None; t.deadline <- neg_infinity

let revoke t ~sign =
  clear t;
  let issued = t.issued in
  t.issued <- false;
  if issued then Option.map (fun s -> reply s ~sign "!" zero zero) t.session else None

let receive t ~now ~pubkey ~allow ~view p =
  let n = String.length prefix in
  match t.session with
  | Some session when tagged p && String.length p = n + 129 ->
    let token = String.sub p (n+1) 32 in
    let until = match t.pending with
      | Some (k,d) when k = token && now < d -> Some d
      | _ -> None in
    let revoke = p.[n] = '!' && token = zero in
    if not revoke && Option.is_none until then false else
    let msg = Hash_domain.hash "octra:p2p_credit_reply" (session ^ String.sub p n 65) in
    if not (P2p_handshake.verify_signature ~pubkey ~message:msg ~signature:(String.sub p (n+65) 64))
    then false
    else begin
      clear t;
      if p.[n] = '+' && allow && view = String.sub p (n+33) 32 then
        Option.iter (fun d -> t.deadline <- d) until;
      true
    end
  | _ -> false