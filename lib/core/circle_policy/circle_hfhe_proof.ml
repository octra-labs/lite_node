(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type t =
  | No_proof
  | Zero_receipt
  | Range_proof
  | Range_receipt
  | Amount_zero
  | Amount_zero_receipt

let string_of_t = function
  | No_proof -> "none"
  | Zero_receipt -> "zero_receipt_v1"
  | Range_proof -> "range_v1"
  | Range_receipt -> "range_receipt_v1"
  | Amount_zero -> "bound_zero_v1"
  | Amount_zero_receipt -> "bound_zero_receipt_v1"

let of_string = function
  | "none" -> Ok No_proof
  | "zero_receipt_v1" -> Ok Zero_receipt
  | "range_v1" -> Ok Range_proof
  | "range_receipt_v1" -> Ok Range_receipt
  | "bound_zero_v1" -> Ok Amount_zero
  | "bound_zero_receipt_v1" -> Ok Amount_zero_receipt
  | other -> Error ("unknown hfhe proof kind: " ^ other)