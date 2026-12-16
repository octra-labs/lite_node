(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module E = Octra_core.Epoch_exec
module FB = Octra_core.Crypto.FheBalance
module C = Octra_consensus.C_types
module CE = Octra_consensus.C_engine
module CH = Octra_consensus.C_hash
module J = Octra_node_runtime.Consensus_finality_journal
module JR = Octra_node_runtime.Consensus_finality_journal_recovery
module PC = Octra_node_runtime.Preverify_cache
module P = Pvac_ffi
module PL = Octra_core.Private_ledger
module R = Octra_core.Preverify_receipt
module T = Octra_core.Transaction
module VP = Octra_core.Pvac_verify_protocol
module VW = Octra_core.Pvac_verify_worker
module W = Octra_core.Preverify_worker

external deserialize_cipher_legacy : bytes -> P.cipher
  = "caml_pvac_deserialize_cipher"

let () =
  Mirage_crypto_rng_unix.use_default ()

let fail reason =
  failwith ("test_private_transition_receipt: " ^ reason)

let expect value reason =
  if not value then fail reason

let bytes value =
  Bytes.make 32 value

let cipher_depth_case () =
  let pk, sk = P.keygen_from_seed (P.default_params ()) (bytes '\011') in
  let left = P.enc_value_seeded pk sk 2L (bytes '\012') in
  let right = P.enc_value_seeded pk sk 3L (bytes '\013') in
  expect (P.cipher_mul_depth left = 0) "cipher input depth";
  let sum = P.ct_add pk left right in
  expect (P.cipher_mul_depth sum = 0) "cipher addition depth";
  let product = P.ct_mul_seeded pk left right (bytes '\014') in
  expect (P.cipher_mul_depth product = 1) "cipher product depth";
  let nested = P.ct_mul_seeded pk product sum (bytes '\015') in
  expect (P.cipher_mul_depth nested = 2) "cipher nested depth";
  let square = P.ct_square_seeded pk left (bytes '\016') in
  expect (P.cipher_mul_depth square = 1) "cipher square depth"

let pubkey_error_case () =
  let malformed = Bytes.of_string "PVAC\005\001" in
  begin
    match P.deserialize_pubkey_result malformed with
    | Error _ -> ()
    | Ok _ -> fail "malformed pubkey accepted"
  end;
  let rejected =
    try
      P.deserialize_pubkey malformed |> ignore;
      false
    with Failure _ -> true
  in
  expect rejected "malformed pubkey legacy accepted";
  let pubkey, _ = P.keygen_from_seed (P.default_params ()) (bytes '\020') in
  let image = P.serialize_pubkey pubkey in
  match P.deserialize_pubkey_result image with
  | Error reason -> fail reason
  | Ok decoded ->
    expect (P.serialize_pubkey decoded = image) "pubkey recovery after error"

let image_u64 image offset =
  let rec fold index value =
    if index = 8 then Int64.to_int value
    else
      let octet = Char.code (Bytes.get image (offset + index)) in
      fold
        (index + 1)
        Int64.(logor value (shift_left (of_int octet) (8 * index)))
  in
  fold 0 0L

let image_set_u64 image offset value =
  let value = Int64.of_int value in
  for index = 0 to 7 do
    let octet =
      Int64.(to_int (logand (shift_right_logical value (8 * index)) 0xffL))
    in
    Bytes.set image (offset + index) (Char.chr octet)
  done

let wire_cipher version slots size =
  let image = Bytes.make size '\000' in
  Bytes.blit_string "PVAC" 0 image 0 4;
  Bytes.set image 4 (Char.chr version);
  Bytes.set image 5 (Char.chr 0);
  image_set_u64 image 6 slots;
  if size >= 22 then image_set_u64 image 14 1;
  image

let wire_range version slots =
  let image = Bytes.make 526 '\000' in
  Bytes.blit_string "PVAC" 0 image 0 4;
  Bytes.set image 4 (Char.chr version);
  Bytes.set image 5 (Char.chr 4);
  image_set_u64 image 6 64;
  image_set_u64 image 14 slots;
  image

let wire_public_cipher slots layers =
  let image = Bytes.make (38 + (25 * layers)) '\000' in
  Bytes.blit_string "PVAC" 0 image 0 4;
  Bytes.set image 4 (Char.chr 4);
  Bytes.set image 5 (Char.chr 0);
  image_set_u64 image 6 slots;
  image_set_u64 image 14 layers;
  image

let expect_cipher_error name image =
  let expected = "pvac_ser: cipher slots exceed maximum" in
  begin
    match P.deserialize_cipher_result image with
    | Error reason -> expect (reason = expected) (name ^ " result reason")
    | Ok _ -> fail (name ^ " result accepted")
  end;
  begin
    try
      deserialize_cipher_legacy image |> ignore;
      fail (name ^ " legacy accepted")
    with
    | Failure reason -> expect (reason = expected) (name ^ " legacy reason")
  end;
  let encoded = "hfhe_v1|" ^ Base64.encode_exn (Bytes.to_string image) in
  expect
    (Result.is_error (FB.decode_cipher ~strict:true encoded))
    (name ^ " balance decode")

let cipher_wire_case () =
  expect_cipher_error "base wire slot limit" (wire_cipher 1 max_int 63);
  expect_cipher_error "committed wire slot limit" (wire_cipher 2 max_int 63);
  expect_cipher_error "keyed wire slot limit" (wire_cipher 3 max_int 63);
  expect_cipher_error "public wire slot limit" (wire_cipher 4 max_int 63);
  expect_cipher_error "public wire nine slot limit" (wire_cipher 4 9 63);
  expect_cipher_error "profiled wire slot limit" (wire_cipher 5 9 63);
  let prior_public = wire_cipher 4 9 63 in
  begin
    match P.deserialize_cipher_prior_result prior_public with
    | Error reason -> fail reason
    | Ok decoded ->
      expect ((P.cipher_shape decoded).slots = 9) "prior public slot shape"
  end;
  begin
    match P.deserialize_cipher_cap_result prior_public with
    | Error reason -> fail reason
    | Ok decoded ->
      expect ((P.cipher_shape decoded).slots = 9) "capped public slot shape"
  end;
  let too_many_cells = wire_public_cipher 8 513 in
  begin
    match P.deserialize_cipher_prior_result too_many_cells with
    | Error reason -> fail reason
    | Ok decoded ->
      let shape = P.cipher_shape decoded in
      expect (shape.slots = 8 && shape.layers = 513) "prior public cell shape"
  end;
  begin
    match P.deserialize_cipher_cap_result too_many_cells with
    | Error reason ->
      expect
        (reason = "pvac_ser: public cipher size exceeds maximum")
        "capped public cell reason"
    | Ok _ -> fail "capped public cell limit accepted"
  end;
  begin
    match P.deserialize_cipher_result too_many_cells with
    | Error reason ->
      expect
        (reason = "pvac_ser: public cipher size exceeds maximum")
        "active public cell reason"
    | Ok _ -> fail "active public cell limit accepted"
  end;
  begin
    match P.deserialize_cipher_result (wire_cipher 4 8 30) with
    | Error _ -> ()
    | Ok _ -> fail "truncated public wire cipher accepted"
  end;
  begin
    try
      P.deserialize_range_proof (wire_range 4 9) |> ignore;
      fail "nested range cipher accepted"
    with
    | Failure reason ->
      expect
        (reason = "pvac_ser: cipher slots exceed maximum")
        "nested range cipher reason"
  end;
  let pk, sk = P.keygen_from_seed (P.default_params ()) (bytes '\017') in
  let values = [|1L; 2L; 3L; 4L; 5L; 6L; 7L; 8L|] in
  let cipher = P.enc_values_seeded pk sk values (bytes '\018') in
  let image = P.serialize_cipher cipher in
  let decoded = P.deserialize_cipher image in
  expect ((P.cipher_shape decoded).slots = 8) "eight slot wire shape";
  expect (P.serialize_cipher decoded = image) "eight slot wire bytes";
  expect (P.dec_values pk sk decoded = values) "eight slot wire values";
  let wide_values = Array.init 9 (fun index -> Int64.of_int (index + 1)) in
  let wide = P.enc_values_seeded pk sk wide_values (bytes '\019') in
  let wide_image = P.serialize_cipher wide in
  let wide_decoded = P.deserialize_cipher wide_image in
  expect ((P.cipher_shape wide_decoded).slots = 9) "wide wire shape";
  expect (P.serialize_cipher wide_decoded = wide_image) "wide wire bytes";
  expect (P.dec_values pk sk wide_decoded = wide_values) "wide wire values"

let image_skip_layers image count offset =
  let rec fold index offset =
    if index = count then offset
    else
      let rule = Char.code (Bytes.get image offset) in
      let offset = offset + 1 + if rule = 0 then 24 else 8 in
      let offset = offset + 32 in
      let r_pc = image_u64 image offset in
      let offset = offset + 8 + (32 * r_pc) in
      let pc = image_u64 image offset in
      fold (index + 1) (offset + 8 + (32 * pc))
  in
  fold 0 offset

let image_edge_end image offset =
  let weights = image_u64 image (offset + 7) in
  let bits = offset + 15 + (16 * weights) in
  let words = image_u64 image (bits + 8) in
  bits + 16 + (8 * words)

let amount_value_image cipher amount =
  let image = P.serialize_cipher cipher in
  expect (Bytes.length image >= 22) "cipher image size";
  expect (Char.code (Bytes.get image 4) = 3) "cipher image version";
  expect (Char.code (Bytes.get image 5) = 0) "cipher image tag";
  let layers = image_u64 image 14 in
  let c0_count = image_skip_layers image layers 22 in
  expect (image_u64 image c0_count = 1) "cipher image slot";
  image_set_u64 image (c0_count + 8) (Int64.to_int amount);
  image_set_u64 image (c0_count + 16) 0;
  let edge_count = c0_count + 24 in
  expect (image_u64 image edge_count > 0) "cipher image edge";
  image, edge_count

let amount_image cipher amount cancel =
  let image, edge_count = amount_value_image cipher amount in
  if not cancel then begin
    let result = Bytes.sub image 0 (edge_count + 8) in
    image_set_u64 result edge_count 0;
    result
  end else begin
    let edge_start = edge_count + 8 in
    let edge_size = image_edge_end image edge_start - edge_start in
    let result = Bytes.create (edge_start + (2 * edge_size)) in
    Bytes.blit image 0 result 0 edge_start;
    image_set_u64 result edge_count 2;
    Bytes.blit image edge_start result edge_start edge_size;
    Bytes.blit image edge_start result (edge_start + edge_size) edge_size;
    Bytes.set result (edge_start + 6) (Char.chr 0);
    Bytes.set result (edge_start + edge_size + 6) (Char.chr 1);
    result
  end

let amount_cipher cipher amount =
  let image, _ = amount_value_image cipher amount in
  P.deserialize_cipher image

let empty_amount_proof =
  String.concat
    ""
    [
      "Kk8ITJf0iUeUnCLDwmGimuhD7Q9QYbcnxaCb/sfL/Tpy28U0o1Ejxe8ooTOQA+BEt/hzy7UdjpJtT/dqJk7IFFo6arH1t2Yk";
      "kFhzCnbg9vhkbkhFBOa8sfpYcCIckR8E6s3v5KTo3V9LUdfBMDHSVxLQB9scBaLhan82sQ3BCzEiLhIo+o70D7GgyvbEP3KG";
      "v7J9skxpQC8Cc1/d/EoPY8qw0kJ2xftN2Qv6jKONdUq0/z323aN1ohmE9TaEVuB4dk20uTzcThPCRnvkMyFkNTzUm7HgjuUK";
      "ZDZbc/Xj5nKU/vuVI6DMuD6iDcNKg6J1HBctIY8V7AZG401V9EPrJK2rTYbfTvlz9IT4Q0Ye4UQk5e/9+IChOEL1kx1dy80J";
      "Y8EDdwYWbakjxDhmMV90UusUOgLoKZ6oOusgRqQ5PA7OCXxIz545Ma+zEdKnCdQ+VLnW14gfHUs5DRrbXJOmAhIAAAAAAAAA";
      "2kGq3zyXfOfoaVExyqrUbIdlLtulOK2d1laQ8PFfGGsoxtKBe20sM0A8Gohpigkbde9J8pZmUPSkMBv0rOL9ZxbK0ufhfrmE";
      "os6NVY419EkWu28JIqltWP2sDmCAmOZyiB7k4i4NbhjiY8YdYEQs1HVht5HmnF/ViA6Tju0Xn3JaWfRR4rCdOHTS27/TwHPi";
      "LshF/2MfD2ddB/V3wbnSWABxF1uxA0yyaTGOGyNL6aTciWqN26uGZKw3VWIaRLkUmmP7GfCP/pCaGvCsMgt8ksfet9jjr2cS";
      "CTjv39n7wSM4cqbmub7wgYvScKMpuNUBIzsxofUcvvhs4MbtN/GLbr7PB0Ad/2DG3B4IP75P3reghhVTSY2nWXVeW1w36nZG";
      "PLLA8QmFvDyQu7+ojCgB5c7RjlgftV5sysYYB1tcsWL6EDL0cEEXHqCScHzF06bvvVTc3ft89nB9agJY7Be4HuoomFQ+K6fn";
      "28K8xiFwtkyctq2ZcjVkKbjos6pFE+kkLoz3bC4pJJfiRGNoWHmAdB7sbYUrwQKeDhoX3974D0hcQnp5rSiw33ahgiTuw5h+";
      "3yWYWGV6yMP0UYnmU38vJ06l0oC2mTY9ry1MOFCCc7gdiCoyb+i5wCvNJM88OzUV1CvnQ80B05K8eyvoCdqySqc13kPvU+78";
      "EAwNxngAmUQqVfpOjH17fWaIXAM5r1R1D4B5xNASKCgwYiBYGqjqXxz5/J/hv9vS164y6X7KUe5lgoNEatQMdMxi0rz8y/EO";
      "1hROTd+oCDXlVf9Kl41vSUbK8q2s1NjL0zqAoxffUjdaF0YtpKFk1RUqLvAOiQYUD86RdKpN6cDmSXR61P5JHnyzjtaENEak";
      "Jp3BADng8F8PWS8th0qcB4n/NwfEWL9c9P/vvmE9MbwQTBAKkFT+VE5eQNiWs02K9cCNZWqmYRcyoqxrK4Oziui8vbvtGEhR";
      "fxbny264sKda/P/ZwGwcYVY4MdIZTA9ijWjHMSPkAUYTSkgiaiC0n9i223BqjFM3tDK8FBXBonhLU23a/mIdCwjrlhUy6frk";
      "XV4ZPp0Rkhy8ke0Bsio3Nnz0kw02NklC59kXMlQVa0MyCY0tGSx3fZxwTmLMfiOC6dvDbIBzOVpQhKMb5Pq2Rj+XM9DE7mBW";
      "2qqyI2ooe1WCrzihllpI7vcviaxFUKgLt5XUHzQT6DbqoEnYrDEtr4NtcZmWlS78gx+gb9DoUhGrFvEpmGmNTcZyjY6e/Wfb";
      "hq8qDXBzUXX1WZmpXD8CymsPbwNJhHdpHuqhnkhICPwCwVGpTmoMWOcnsEPQ5KbghosaburV+AQWLolbAsU1IUmCK+YfVPdw";
      "QkG98wmHhxhuR1IENdPDRFaMn90so+FdZPqmgsb5VFPX77KYAHczVt1KYu2wmfF1yqwSQ6Ep343XwY+WdOxRT8av+VCf9rZD";
      "ncRVtaXJKHVqju92C9TerMyN8eiddSkBL5/tjf5VIhTm1phoAeKvdvT9O9UBj69b2l1t/N+kH4R7fGWa0WY5Lp5AA8fGcQwx";
      "xSxVOL/fGtR9UgGobV3LhbsZjkKieatFVLnWZTwkWQ6p+rZQs9dLMG3kgb858GoCN9qjzSGG22mF+D02QQXhDQYAAAAAAAAA";
      "3Pk6KgU4No2IN0wkpWBl47DD6Us3jXjobKTsXri7cyg4bFtnom2ph7iYwNP1DAgG8I+sBk1VGPVrkjQC6aG/Z87CS+QpuSOb";
      "riqizeY+ZY4ZDMHFr3t5gIhIC7+sBm5Bdsf2APWIG4PGBlGyzb4fhip9Br7lRWw+nlKd45F/WAAOOKkKUGDJYrOMWIwpctWp";
      "yi4uqNKVFikUg2s8WIafDUISk5fA4Nd8XlrqvR20x4cDO2f5uWnhmzs9x/rnA0R5AQ==";
    ]

let cancelled_amount_proof =
  String.concat
    ""
    [
      "kFMp2u7wB1voTmAekG2BxEuuCwy+cMAIqU0ZzJ0Q33jqYWoVr1uHsRwUSo01ompKf2xOiEIdAvX8XhwgtSCxW9yNR/pPoyDu";
      "Tq2J+jzNO7Zw0DcNfdqLNvzwaFFDQfcHtjBTguqbMQmEY4+ehqCbwjsY7uZGxNSzuLQoxwVCVW+qS1m7YL1A4rdKbi1hNLQJ";
      "Ul/JcMg5Tm3Yf4B1wXAwfuCK+udbMxc6Hs1LKR3zjXw7S5DOM6u9/U4JJc4DXgI0WkrpCF4K09bmnT7vyaOBRUn1Txk5+MaP";
      "ddTq2a78YC0QEzBBnLi5c7df/vU3TISlanMUABYz+Ye6yB4laro9Qn7OugJiTvNj4Gfz0eFZUpqMNEITq0VWWvomdqZY1boC";
      "MWOK+WzZW4R/ujQy3V673SaUhFh4+lSw7G6MnfrpIAHVQGwkPIm+9YSivBZU7n7bzhTkWF3RiOYieOrjmpdYBhIAAAAAAAAA";
      "/LCDH0NvLry6h+w8XA85tObfwKM3Ab0rYD+fWRqc6xOEw7xmU/aL5vkMBQ7mP13zRHEryeTXPt6yh2kbgGRlNEQRa6gQDFd2";
      "9JTjMpBd2PKJeBXYG3pC9rl20reN+NkkyGtrup6ObzmuPFjyC3o2w2Ip1meJ9IhPziwm8Gt0uEggza1WQooDTsg1vOMQ+ij4";
      "AHSWTM/VVusqjbrBf4ecX956/RPX7vwHIpz4vpzImpHBBMwvKE2ewSZCffx2D15JDtXg1Efzxi7X09c9lY2Sl2nBo2kMGh1d";
      "D87/xNm8dB0CY/gvXTxdndsXKobnbNCWzzfqCRCt9ukV/PFP3npJKoy4sDd0NHxrBe/LSJjhHoAlE1yweFnrwCKhEsu71zIV";
      "HFRvcFijcFV+zVxe5VHgRCns1fwcXlYZZ3DS0xE1RF7u/9bBRtFAPUu1e7kfAZY0Hi9ofpUgdZeBcCmVq9LRF1TmDEnrTc0W";
      "RuxdRYv4IlRuMfh1pGmJAIeyRZRXVCN4SmsW6WjM74PvfhDzQMlg9BF1EPdY4pW6nNbVoEnQlDfiyrRMYVwzbQGHMQD678X2";
      "u03QXX2xW28cLdYezbzpSK75LjqIWLJny5wR5BIadYsnZfUR4PHGjlYN9VLS0B8EpqJxpS0+iuv+vk8g/vb50PD3/CFLUZr+";
      "hxAHdHoHBkLIWUauvBflAwcagubLH/a3G/AiJXVFt0ymjwQJZB4VT8zGqHXocbW6FnzEP9rL8D+R9UnXEanb070P3mpmmfJC";
      "JFLlFT40pzMeGPstfz2lqq/GvTn1Az1SvpfNkiuW4AyIIPsl6bfuFmhW6FMhmXE1yuLPYn1PdjzMYYsM5/0xKsruSaVO3KJD";
      "L9f//ZoGVAGeWC/EpnBtoXirdGEbQAU9jLJr8H06Xgsp/efQd9D0WtbqFM/R7W8NYMhB0T7IgWVYgPdN61qi4CxWJL2R0gug";
      "gNX5oFu1TRJLzD+O/0TqRVw9j9lFb8cgEXN8B9hCmSimqnVLPj8+6zyeLNyhvvp0wOhM29eipLTxrsHLB0Qs5OhoE5KRXayo";
      "JCp3/NK3HUsA5c5R6jZARPve2HNgf0CnI3wQttxsGURoJtQGtBNvNMKhHkm0CNcbnNApVhFv793CsdZKwwchvWcB9lSC6104";
      "7EanC48BPo0SvwIRpzfL9nwxcPCmopxeEB8jHAQgIQromyUOFeAWrPPd0JNkTHJiLcCt5JCEsOdJyt+y4tYEecCxchFPdSdc";
      "2PUceUEcGAWaxL9H4JU88edQV/vPXD9rDECKDEn+CiSVMybajYqmj6cT4d5OOdHv91zsWEu6yk1SbSuVg+Z7JG8ihUAJ4ajj";
      "pR67DhUfS3P9aKD6ilUKdoTG4q1sBESFX/FOpmLtqDOQP+oDBZ/gpZLdEUWivTR2vDhIA8TDhPN2wk8LpjVjguZfxY3b0iRg";
      "mERfapRw7ERmAW5xi+19J3znACCt73lTxzdXGB62pEitR2EBG9lbe5pWeisSN9hPvFOIeNq1eXzG1aMMfkAtCh73L6m9FHRN";
      "pyco6cr7+7WCkik8Q7S8xpHu6XeYFrW6VeXbm/vaMQcY9ZSfydVHkqG0Eocvh9ExcPZJCMWWjxdducpHh9e6CwYAAAAAAAAA";
      "3Pk6KgU4No2IN0wkpWBl47DD6Us3jXjobKTsXri7cyg4bFtnom2ph7iYwNP1DAgG8I+sBk1VGPVrkjQC6aG/Z87CS+QpuSOb";
      "riqizeY+ZY4ZDMHFr3t5gIhIC7+sBm5Bdsf2APWIG4PGBlGyzb4fhip9Br7lRWw+nlKd45F/WAAOOKkKUGDJYrOMWIwpctWp";
      "yi4uqNKVFikUg2s8WIafDUISk5fA4Nd8XlrqvR20x4cDO2f5uWnhmzs9x/rnA0R5AQ==";
    ]

let duplicate_layer_amount_proof =
  String.concat
    ""
    [
      "3svoMgoUtceYMSLix6gmlgOG5vwpNN0dqcqm+zO/TGtkuhmGCkR4pEptQmszkaP3WDX0aA1WTgoPox/BSKe5aZbdlUMXbK4UcoTP7q/X";
      "TOv+psEfyunPoMGteyLq4t5xML6nMbAbG+1+OGJCuK61TGK1qT+xL4gZwokvA7mGljHOlql5jbR55ZmB2tvXmou/pgYIV6vwqmGbYYnb";
      "FpZ8WNwaAmfk/N9heRGWL9zCChECwLQd7MGOi1d1Ey8vE+4A7pFcBcDaq17uORKDZoGUS7j/iV6Yf+6AX7On5lkJg1WaybV810lVllVj";
      "99MWgGfK0nh97Vy83G79fqCdXzoRIZYDYoWfmNODJmelmv4gF4sEOVjmkSNqzQ/iUYNmtu0FhdgVhNnYBxhq/dObDhAzSFeGeElPN9GI";
      "PJHtmvyIkQy6juq+G8btNYGs07aFqqdh2H2zR32Y1fvKIeuoRMPxCRMAAAAAAAAAYLcU5KKz/XD6pF4aApOoRng74662oqqGtI5Xrn5A";
      "sUB+czBWkZdEAcVlrh2bPnVbX8z2Rr7CqJPB3pvQ/2v9TRgQhT62kW6X+9bP8Q25+3mmbb2DGR+PVeWvUJlSe9xxQFgkz/Wp+/ll+z2H";
      "+swRQPiyUjxeq3YzGETBBCsC1jUehilhEeuphfgLkNpAcZtyUGdiESH7gMuWoLwHcpmpCwh0deMysy0DhtAfGGZzOQXo90DGOOY8i0fT";
      "opOaTRogPtqJUNGHrEH4vWLEggSKYTCsTab0CdQtMRq9+qipnVNSyijKRuahfq930rbb2X7VRM1CRWHuTzCI0iLONTd2WpDIE4XA3ofn";
      "m/SBA8DbyLWDYuGR67ZyateCpox+upxwItZYrQ/m4LrZrw7SZzbaR/4Jjn3rNX95BcOlE7KV80701Od6Y5L5KTErgsxe/kRuafn2lAgu";
      "JPTgyNvEr5xiS9hXeFXqXdeck5wXIZIcy4vvL1kPur91DQFjO4i+SGF4LCyEFUbBuDmI+O3kRwhX3cW+jDj/eaSU4RDJ8jgpz34Y9CVc";
      "8G04Nox/RjxcCcAzpjm49nfpWuESQ86AIgA7ZwDsjJMYjgkhNCAGbZL28vPixKuEe0G3kuG8i9f5keUuAPCCbovU55N2ttNc1GCGMa3a";
      "UEO2YBeApyowGIp110hKeB3CTVo2tD+6CI9RtHysG6worCJK6huyGUPPILTefrjboKLCoCHy6RRQLyNGSss3i/hpotq2WBtuaqLChEEG";
      "GrdvsfYZsXrDuI+DAOvWgWudW1bOLcXwRaAEPufnZQZwCsaAa+8AGCrF0d/w29jsR+XOVqfkC8hK4Ecqo7vFPliktVtYnX+opqAONBre";
      "b9wRYMQv0iXEoqQV/i2Fge4HbMZlEqSIzxUKKTsjq56D2xXKmC32Vwv05zO5D9hfKG2iZjL7i/MGP/5VGMYzbcELMPZo2GGBy70vrdhm";
      "maslegQAETuU6OVR7O/725YdYcoN4du0nynddKr/tl9CRDspQJNgn1aKYZgYN4lzOTzsJVUBT+tfLCCwjUlkAqTXFGcAOXSZEzdi8Qn+";
      "s3SZMrkh5mjo8DO78CJg76FpXa63IS6mi5M5ug8oQbDlg6h7tuV2ACz83Hne2fx8SN7+eGYHrJcx8nefafMd4TUmYkitSXWH2i92Hn2x";
      "uyhc7z6rVl8mJfiitIfoktTnalHhT8ML8om/cH00ah+hPv5ZFsgXdpjXg/Qxd0YGCTpMh0HwtnXHjUZzkI8U0E7o41aOpitWfG7x1Dho";
      "sRJOUhRLBDDh0QVxoPIMjqDG9ZmJ0vsJ+DKwyXcHXzhc4GmLEaRLtaUkQmsz65sfwOtvR6N5ojspQm5r3jQQPIlmPLdhGtVZjAsF95Ad";
      "7DhCRHLgi5CFl09ojH3+KxaTwg+iPgn4dN2bE6ZSttU5lIP2uoFNu3n99QrWVTfLSfmCEqDiSfCZLZBH/PaxUUnHfe38ytyYXNmrOTzB";
      "JUSDwLz12Jp2wbXm411FvGCuXo3hXOETMG6W4TBB/q0G6p5qT8Kl4W6qEhGOZIql2Z8/U9iDTzLMJ3vLQ1O6qSlckHfa/wEJDnIKQy1p";
      "YQKkWC6gh0f3emIG/8aodv8KGedBbTIDcY5gMRW7TGfcl4GnLAR1IBMta80IhksMRRRECUnOc2cj853b0imhuD0i74d0HsjOB/kHcRBI";
      "JA8KAAAAAAAAANz5OioFODaNiDdMJKVgZeOww+lLN4146Gyk7F64u3MoOGxbZ6JtqYe4mMDT9QwIBvCPrAZNVRj1a5I0Aumhv2fOwkvk";
      "Kbkjm64qos3mPmWOGQzBxa97eYCISAu/rAZuQXbH9gD1iBuDxgZRss2+H4YqfQa+5UVsPp5SneORf1gADjipClBgyWKzjFiMKXLVqcou";
      "LqjSlRYpFINrPFiGnw04bFtnom2ph7iYwNP1DAgG8I+sBk1VGPVrkjQC6aG/Z87CS+QpuSObriqizeY+ZY4ZDMHFr3t5gIhIC7+sBm5B";
      "dsf2APWIG4PGBlGyzb4fhip9Br7lRWw+nlKd45F/WAAOOKkKUGDJYrOMWIwpctWpyi4uqNKVFikUg2s8WIafDUISk5fA4Nd8XlrqvR20";
      "x4cDO2f5uWnhmzs9x/rnA0R5AQ==";
    ]

let amount_proof image =
  image
  |> Base64.decode_exn
  |> Bytes.of_string
  |> P.deserialize_zero_proof

let protocol_mode_case () =
  let pubkey = "key" in
  let prior =
    VP.Claim {
      pubkey;
      cipher = "cipher";
      proof = "proof";
      commitment = "commitment";
      strict = false;
    }
  in
  let expected =
    Yojson.Safe.to_string
      (`Assoc [
        "schema", `String "octra_pvac_verify";
        "op", `String "claim";
        "pubkey", `String (Base64.encode_exn pubkey);
        "cipher", `String "cipher";
        "proof", `String "proof";
        "commitment", `String "commitment";
      ])
  in
  expect
    (String.equal (VP.request_bytes prior) expected)
    "prior request bytes";
  begin
    match VP.request_of_string expected with
    | Ok (VP.Claim value) -> expect (not value.strict) "prior request mode"
    | Ok _ -> fail "prior request operation"
    | Error reason -> fail reason
  end;
  let active =
    VP.Claim {
      pubkey;
      cipher = "cipher";
      proof = "proof";
      commitment = "commitment";
      strict = true;
    }
  in
  expect
    (not (String.equal (VP.request_hash prior) (VP.request_hash active)))
    "proof mode request hash";
  let prior_range =
    VP.Range {
      pubkey;
      cipher = "cipher";
      proof = "proof";
      strict = false;
    }
  in
  let expected_range =
    Yojson.Safe.to_string
      (`Assoc [
        "schema", `String "octra_pvac_verify";
        "op", `String "range";
        "pubkey", `String (Base64.encode_exn pubkey);
        "cipher", `String "cipher";
        "proof", `String "proof";
      ])
  in
  expect
    (String.equal (VP.request_bytes prior_range) expected_range)
    "prior range request bytes";
  begin
    match VP.request_of_string expected_range with
    | Ok (VP.Range value) -> expect (not value.strict) "prior range request mode"
    | Ok _ -> fail "prior range request operation"
    | Error reason -> fail reason
  end;
  let active_range =
    VP.Range {
      pubkey;
      cipher = "cipher";
      proof = "proof";
      strict = true;
    }
  in
  expect
    (not
       (String.equal
          (VP.request_hash prior_range)
          (VP.request_hash active_range)))
    "range proof mode request hash"

let cache_mode_case () =
  let hash = String.make 64 'c' in
  let sender_enc_snapshot = "cipher" in
  let result : PC.result = {
    delta_ok = true;
    balance_ok = true;
    strict = false;
    math = false;
    keyed = false;
    sender_enc_snapshot;
  } in
  PC.remove hash;
  PC.insert_with_cap ~registered:false ~keyed:false hash (Lwt.return (PC.Checked result));
  expect
    (Option.is_some
       (PC.ready_result ~registered:false ~keyed:false hash ~strict:false ~sender_enc_snapshot))
    "prior cache result";
  expect
    (Option.is_none
       (PC.ready_result ~registered:false ~keyed:false hash ~strict:true ~sender_enc_snapshot))
    "active cache isolation";
  expect
    (Option.is_none
       (PC.ready_result ~registered:false ~keyed:false hash ~strict:false ~sender_enc_snapshot:"other"))
    "cipher cache isolation";
  PC.remove hash

let amount_link_case () =
  let pk, sk = P.keygen_from_seed (P.default_params ()) (bytes '\021') in
  let amount = 29L in
  let blind = bytes '\022' in
  let source = P.enc_value_seeded pk sk amount (bytes '\023') in
  let commitment = P.pedersen_commit_amount amount blind in
  let check name cancel proof_image =
    let cipher = P.deserialize_cipher (amount_image source amount cancel) in
    let proof = amount_proof proof_image in
    expect (not (P.verify_zero_amount ~keyed:false pk cipher proof commitment)) name
  in
  check "empty edge amount link" false empty_amount_proof;
  check "cancelled edge amount link" true cancelled_amount_proof;
  let duplicate = P.ct_sub pk source source |> fun cipher -> amount_cipher cipher amount in
  let duplicate_proof = amount_proof duplicate_layer_amount_proof in
  expect
    (not (P.verify_zero_amount ~keyed:false pk duplicate duplicate_proof commitment))
    "duplicate layer amount link";
  let cipher = P.deserialize_cipher (amount_image source amount false) in
  let proof = amount_proof empty_amount_proof in
  expect
    (P.verify_zero_amount_prior ~keyed:false pk cipher proof commitment)
    "prior empty edge amount link";
  let request =
    VP.Circle_cell {
      pubkey = P.serialize_pubkey pk |> Bytes.to_string;
      cipher = FB.encode_cipher cipher;
      ciphertext_commitment =
        P.commit_ct pk cipher
        |> Bytes.to_string
        |> Base64.encode_exn;
      proof_kind = VP.Circle_keyed_zero;
      proof = FB.encode_zero_proof proof;
      amount_commitment =
        commitment
        |> Bytes.to_string
        |> Base64.encode_exn;
      strict = true;
    }
  in
  match Lwt_main.run (VW.classified_result ~keyed:false request) with
  | Error (VW.Proof_rejected _) -> ()
  | Error failure -> fail (VW.verification_failure_message failure)
  | Ok () -> fail "unlinked circle amount accepted"

let zero_proof_cache = ref None

let zero_proof pk sk cipher amount blind =
  let digest bytes = Digestif.SHA256.(digest_bytes bytes |> to_hex) in
  let key = digest (P.serialize_pubkey pk), digest (P.serialize_cipher cipher),
    amount, digest blind in
  match !zero_proof_cache with
  | Some (saved, proof) when saved = key -> proof
  | _ ->
    let proof =
      P.make_zero_proof_amount ~keyed:false pk sk cipher amount blind
      |> FB.encode_zero_proof
    in
    zero_proof_cache := Some (key, proof);
    proof

let rec remove_tree path =
  if Sys.file_exists path then
    match (Unix.lstat path).Unix.st_kind with
    | Unix.S_DIR ->
      Sys.readdir path
      |> Array.iter (fun name ->
        remove_tree (Filename.concat path name));
      Unix.rmdir path
    | _ ->
      Unix.unlink path

let clear_case path =
  remove_tree path;
  remove_tree (path ^ "_pvac")

let addr =
  "oct" ^ String.make 44 '1'

let tx encrypted_data =
  T.{
    from = addr;
    to_ = addr;
    amount = Z.of_int 10;
    nonce = 1;
    ou = Z.one;
    timestamp = 1.;
    signature = "sig";
    public_key = Some "pub";
    message = None;
    op_type = EncryptOp;
    encrypted_data = Some encrypted_data;
  }

let pending_case () =
  let first = { (tx "first") with T.op_type = DecryptOp } in
  let second = {
    first with
    T.nonce = 2;
    timestamp = 2.;
    signature = "sig2";
    op_type = StealthOp;
    encrypted_data = Some "second";
  } in
  let check txs =
    match W.isolate_private_transitions txs with
    | [ready], [skip] ->
      expect (T.hash ready = T.hash first) "pending first";
      expect (T.hash skip.W.tx = T.hash second) "pending second";
      expect
        (skip.reason = "private_transition_dependency_deferred")
        "pending reason";
      expect (skip.kind = W.Deferred) "pending kind"
    | _ -> fail "pending shape"
  in
  check [first; second];
  check [second; first];
  let other = {
    second with
    T.from = "oct" ^ String.make 44 '2';
    to_ = "oct" ^ String.make 44 '2';
    nonce = 1;
  } in
  match W.isolate_private_transitions [first; other] with
  | ready, [] -> expect (List.length ready = 2) "pending independent"
  | _ -> fail "pending independent shape"

let payload pk sk proof_ok =
  let amount = 10L in
  let blind = bytes '\003' in
  let cipher = P.enc_value_seeded pk sk amount (bytes '\002') in
  let zero_proof =
    if proof_ok then
      zero_proof pk sk cipher amount blind
    else
      "invalid"
  in
  Yojson.Safe.to_string
    (`Assoc [
      "cipher", `String (FB.encode_cipher cipher);
      "amount_commitment",
      `String
        (P.pedersen_commit_amount amount blind
         |> Bytes.to_string
         |> Base64.encode_exn);
      "zero_proof", `String zero_proof;
      "blinding", `String (Base64.encode_exn (Bytes.to_string blind));
    ])

let legacy_replay ~epoch:_ ~address:_ ~cipher:_ =
  {
    Octra_core.Pvac_legacy_public_replay.audit_class =
      Octra_core.Pvac_legacy_public_replay.Poisoned;
    can_public_migrate = false;
    public_net = None;
    commitment_net = None;
    blockers = ["unused"];
    effects = [];
    reason = "unused";
  }

let setup ?(owner = addr) name =
  let path =
    Filename.concat
      "runtime_data/private_transition_receipt"
      (Printf.sprintf
         "private_transition_receipt_%s_%d"
         name
         (Unix.getpid ()))
  in
  clear_case path;
  let store =
    Lwt_main.run (Octra_core.Store_irmin.open_store path)
  in
  let ledger = Octra_core.Ledger.create store in
  let pk, sk =
    P.keygen_from_seed (P.default_params ()) (bytes '\001')
  in
  begin
    match Octra_core.Ledger.add_account ledger owner (Z.of_int 1_000_000) with
    | Ok () -> ()
    | Error e -> fail e
  end;
  Lwt_main.run
    (Octra_core.Ledger.set_pvac_pubkey
       ledger
       owner
       (P.serialize_pubkey pk |> Bytes.to_string));
  Lwt_main.run (Octra_core.Ledger.flush_dirty_lwt ledger);
  path, store, ledger, pk, sk

let collect_ops () =
  let path, store, ledger, _, _ = setup "collect" in
  let module Pool = Octra_node_runtime.Consensus_private_preverify in
  Fun.protect
    ~finally:(fun () ->
      Lwt_main.run (Octra_core.Store_irmin.close store);
      clear_case path)
    (fun () ->
      List.iter (fun (op_type, waits) ->
        let pool = Pool.create ~registered:(fun () -> false) ~keyed:(fun () -> false) ~math:(fun () -> false)
          ~field_policy:(fun () -> PL.Unique_fields)
          ~strict:(fun () -> true)
          ~result_policy:(fun () -> Octra_core.Private_result_policy.Recoverable)
          ledger in
        let transaction = { (tx "{}") with T.op_type } in
        ignore (Pool.admit pool transaction);
        let collected = Pool.collect pool [transaction] in
        expect (Lwt.is_sleeping collected = waits) "collection operation filter";
        if not waits then
          expect (Lwt.state collected = Lwt.Return []) "unused collection is immediate";
        ignore (Lwt_main.run (Pool.await pool transaction));
        expect (Lwt_main.run collected = []) "invalid input has no artifact")
        [T.StealthOp, true; T.ClaimOp, true; T.EncryptOp, true; T.DecryptOp, true;
         T.KeySwitch, false])

let cache_key_mode_case () =
  let path, store, ledger, _, _ = setup "cache_key_mode" in
  let transaction = { (tx "switch") with T.op_type = T.KeySwitch } in
  let key ?(keyed = false) ?(math = false) ?(cipher_mode = Octra_core.Rule_graph.Prior) cap =
    Lwt_main.run (PL.key_switch_cache_key ~registered:false ~keyed ~math ~cipher_mode
      PL.Unique_fields cap ledger transaction)
  in
  expect (String.equal (key false) (key false)) "prior cache key stable";
  expect (String.equal (key true) (key true)) "active cache key stable";
  expect (not (String.equal (key false) (key true))) "cache key mode isolation";
  List.iter (fun cap ->
    expect (key ~math:false cap <> key ~math:true cap) "cache arithmetic isolation";
    expect (key cap = key ~math:false cap) "cache prior arithmetic";
    expect (key ~keyed:true cap <> key ~keyed:false cap) "cache proof key isolation";
    expect (key cap = key ~keyed:false cap) "cache prior key context";
    List.iter (fun math ->
      let prior = key ~math ~cipher_mode:Octra_core.Rule_graph.Prior cap in
      let active = key ~math ~cipher_mode:Octra_core.Rule_graph.Active cap in
      expect (prior <> active) "cache cipher rule isolation";
      expect (prior = key ~math cap) "cache prior cipher key unchanged"
    ) [false; true]) [false; true];
  Lwt_main.run (Octra_core.Store_irmin.close store);
  clear_case path

let switch_rule () =
  let path, store, ledger, pk, sk = setup "switch_rule" in
  let module G = Octra_core.Rule_graph in
  Fun.protect ~finally:(fun () ->
    Lwt_main.run (Octra_core.Store_irmin.close store);
    clear_case path) (fun () ->
    expect (Octra_core.Ledger.update_enc_balance ledger addr "0" = Ok ()) "empty source";
    let key = P.serialize_pubkey pk |> Bytes.to_string |> Base64.encode_exn in
    let blind = Octra_core.Pvac_registry.owner_blinding addr in
    let cipher = P.enc_value_seeded pk sk 0L (bytes '\002') in
    let proof = P.make_zero_proof_amount ~keyed:true pk sk cipher 0L blind in
    let owner = [
      "owner_cipher", `String (FB.encode_cipher cipher);
      "owner_proof", `String (FB.encode_zero_proof proof)] in
    let fields valid = [
      "new_pubkey", `String key;
      "aes_kat", `String (if valid then FB.aes_kat_hex () else "invalid")]
      @ owner in
    List.iter (fun mode ->
      List.iter (fun strict ->
        List.iter (fun valid ->
          List.iter (fun keyed ->
            let payload = Yojson.Safe.to_string (`Assoc (fields valid)) in
            let transaction = {(tx payload) with T.op_type = T.KeySwitch; amount = Z.zero} in
            let artifact = match Lwt_main.run (PL.preverify_key_switch_artifact ~registered:false ~keyed
                ~cipher_mode:mode ~field_policy:PL.Unique_fields ~strict ledger transaction) with
              | Ok value -> value
              | Error error -> fail error.PL.reason in
            let bind ?(keyed = keyed) cipher_mode = Lwt_main.run (PL.bind_key_switch_artifact ~registered:false ~keyed
              ~cipher_mode ~field_policy:PL.Unique_fields ~strict ledger transaction artifact) in
            expect (match bind mode with
              | PL.Key_switch_prepared _ -> valid
              | PL.Key_switch_artifact_invalid _ -> not valid
              | PL.Key_switch_source_changed -> false) "same rule artifact";
            let other = match mode with G.Prior -> G.Active | G.Active -> G.Prior in
            expect (bind other = PL.Key_switch_source_changed) "changed rule artifact";
            expect (bind ~keyed:(not keyed) mode = PL.Key_switch_source_changed)
              "changed key policy artifact"
          ) [false; true]
        ) [false; true]
      ) [false; true]
    ) [G.Prior; G.Active];
    let module Pool = Octra_node_runtime.Consensus_key_switch_preverify in
    let mode = ref G.Prior in
    let keyed = ref false in
    let transaction = {(tx (Yojson.Safe.to_string (`Assoc (fields true)))) with
      T.op_type = T.KeySwitch; amount = Z.zero} in
    let pool = Pool.create ~registered:(fun () -> false) ~keyed:(fun () -> !keyed) ~field_policy:(fun () -> PL.Unique_fields)
      ~strict:(fun () -> true) ~math:(fun () -> false)
      ~cipher_mode:(fun () -> !mode) ledger in
    let ready () = match Lwt_main.run (Pool.await pool transaction) with
      | Octra_core.Preverify_availability.Ready _ -> ()
      | _ -> fail "pool did not verify current rule" in
    ready ();
    let prior = Pool.artifacts pool [transaction] in
    expect (List.length prior = 1) "prior pool artifact";
    mode := G.Active;
    ready ();
    let active = Pool.artifacts pool [transaction] in
    expect (List.length active = 1 && prior <> active) "pool replaced prior artifact";
    keyed := true;
    ready ();
    let key_active = Pool.artifacts pool [transaction] in
    expect (List.length key_active = 1 && key_active <> active)
      "pool reused prior key policy";
    keyed := false;
    ready ();
    let module Queue = Octra_node_runtime.Consensus_preverify_pool in
    let prior_artifact = snd (List.hd prior) in
    let pending, resolve = Lwt.wait () in
    let calls = ref 0 in
    let queued = Queue.create {
      eligible = (fun _ -> true);
      verify = (fun _ _ -> incr calls;
        if !calls = 1 then pending else
        Lwt.return_ok (Queue.Verification_ready (snd (List.hd active))));
      bind = (fun tx artifact ->
        let open Lwt.Syntax in
        let* result = PL.bind_key_switch_artifact ~registered:false ~keyed:false ~cipher_mode:!mode
          ~field_policy:PL.Unique_fields ~strict:true ledger tx artifact in
        Lwt.return (match result with
          | PL.Key_switch_prepared plan -> Queue.Prepared plan
          | PL.Key_switch_source_changed -> Queue.Source_changed
          | PL.Key_switch_artifact_invalid error -> Queue.Source_invalid error.PL.reason));
    } in
    ignore (Queue.admit queued transaction);
    Lwt_main.run (Lwt.pause ());
    let waiting = Queue.await queued transaction in
    Lwt.wakeup resolve (Ok (Queue.Verification_ready prior_artifact));
    expect (match Lwt_main.run waiting with
      | Octra_core.Preverify_availability.Ready _ -> !calls = 2
      | _ -> false) "late prior result rechecked";
    let zero = {transaction with T.encrypted_data = Some (Yojson.Safe.to_string (`Assoc [
      "new_pubkey", `String key; "aes_kat", `String (FB.aes_kat_hex ());
      "migration_mode", `String "verified_zero_reset"]))} in
    List.iter (fun (cipher_mode, active) ->
      expect (PL.key_switch_requests_legacy_audit ~cipher_mode
        ~field_policy:PL.Unique_fields zero = active) "zero history rule edge";
      if active then begin
        let pool = Pool.create ~registered:(fun () -> false) ~keyed:(fun () -> false) ~field_policy:(fun () -> PL.Unique_fields)
          ~strict:(fun () -> true) ~math:(fun () -> false)
          ~cipher_mode:(fun () -> cipher_mode) ledger in
        expect (Pool.admit pool zero = Octra_core.Preverify_availability.Unmanaged)
          "zero history pool edge"
      end) [G.Prior, false; G.Active, true];
    let reused = ref false in
    let prepared = Lwt_main.run (Pool.await pool transaction) in
    let result = Lwt_main.run (Octra_core.Preverify_worker.run ~registered:false ~keyed:false
      ~cipher_mode:G.Active ~field_policy:PL.Unique_fields ~strict:true ~ledger
      ~prepared:(fun _ -> reused := true; Lwt.return prepared) zero) in
    expect (not !reused) "zero history bypassed prepared result";
    expect (match result with Octra_core.Preverify_worker.Skip _ -> true | _ -> false)
      "zero history required before proof")

let math_artifact () =
  let path, store, ledger, pk, sk = setup "math_artifact" in
  Fun.protect
    ~finally:(fun () ->
      Lwt_main.run (Octra_core.Store_irmin.close store);
      clear_case path)
    (fun () ->
      let valid = tx (payload pk sk true) in
      let invalid = { valid with T.amount = Z.of_int 11 } in
      List.iter (fun math ->
        List.iter (fun (transaction, accepted) ->
          let artifact =
            match Lwt_main.run (PL.preverify_private_artifact ~registered:false ~keyed:false ~math
                ~field_policy:PL.Unique_fields ~strict:true ledger transaction) with
            | Ok artifact -> artifact
            | Error error -> fail error.PL.reason
          in
          let bind math = Lwt_main.run (PL.bind_private_artifact ~registered:false ~keyed:false ~math
            ~field_policy:PL.Unique_fields ~strict:true ledger transaction artifact) in
          expect
            (match bind math with
             | PL.Private_prepared _ -> accepted
             | PL.Private_artifact_invalid _ -> not accepted
             | PL.Private_source_changed -> false)
            "artifact same arithmetic";
          expect (bind (not math) = PL.Private_source_changed)
            "artifact crossed arithmetic activation")
          [valid, true; invalid, false]) [false; true])

let migration_case () =
  let module M = Octra_core.Pvac_migration in
  let pk, sk = P.keygen_from_seed (P.default_params ()) (bytes '\001') in
  let pubkey = Some (P.serialize_pubkey pk |> Bytes.to_string) in
  let cipher = P.enc_value_seeded pk sk 7L (bytes '\002') |> FB.encode_cipher in
  List.iter
    (fun cap ->
      expect (M.classify_cipher ~cap "0" = M.Empty) "empty migration cipher";
      expect (M.classify_cipher ~cap cipher = M.Proven_cipher) "current migration cipher";
      let status = M.status_of_state ~cap ~cipher ~pubkey in
      expect (status.cipher_class = M.Proven_cipher) "migration status cipher";
      expect (status.key_class = M.Current) "migration status key";
      expect (M.can_keyed_migrate status) "migration status route")
    [false; true];
  expect
    (M.classify_cipher cipher = M.classify_cipher ~cap:true cipher)
    "migration rpc policy"

let circle_policy_case () =
  let module H = Octra_core.Circle_wasm_hfhe_backend in
  expect (H.require_cap [] = Error "missing cap") "circle mode missing";
  expect
    (H.require_cap ["cap", `String "false"] = Error "invalid cap")
    "circle mode type";
  List.iter
    (fun cap ->
      expect (H.require_cap ["cap", `Bool cap] = Ok cap) "circle explicit mode")
    [false; true]

let receipt_lwt ledger transaction transition_hash =
  let open Lwt.Syntax in
  let* root = Octra_core.Ledger.hash ledger in
  let pre_state_hash = W.state_hash root in
  let* source = W.source_binding ledger pre_state_hash transaction in
  let state =
    match source with
    | Ok state ->
      {
        state with
        R.transition_hash = Some transition_hash;
      }
    | Error e -> fail e
  in
  match
    R.for_tx_state
      ~input_hash:(W.state_input_hash transaction state)
      ~output_hash:(W.state_output_hash transaction state "ok")
      ~state
      ~ok:true
      ~reason:""
      transaction
  with
  | Ok value -> Lwt.return value
  | Error e -> fail e

let receipt ledger transaction transition_hash =
  Lwt_main.run (receipt_lwt ledger transaction transition_hash)

let env =
  E.{
    chain_id = "octra-transition-receipt";
    epoch_id = 1;
    proposer_addr = addr;
    validator_addrs = [addr];
    validator_pubkeys = [];
    prev_state_root = String.make 64 '0';
    epoch_ts = 1.;
    ready_state_root_at = None;
    ready_max_lag = 0;
  }

let process_lwt ?(env = env) ?(math = false) ?(artifacts = []) ?(keys = [])
    ?(before = fun () -> Lwt.return_unit)
    ?(field_policy = PL.Unique_fields)
    ?(result_policy = Octra_core.Private_result_policy.Recoverable)
    proof_mode store ledger transaction receipt =
  let open Lwt.Syntax in
  let gate =
    Octra_core.Preverify_commit.create [receipt]
    |> Octra_core.Preverify_commit.with_artifacts artifacts
    |> Octra_core.Preverify_commit.with_keys keys
  in
  let* checked =
    Octra_core.Preverify_commit.check_unpaid ledger gate [transaction]
  in
  begin
    match checked with
    | Ok () -> ()
    | Error e -> fail e
  end;
  let* () = before () in
  let transition =
    Octra_core.Private_transition.create ~rules:None ~registered:false ~keyed:false ~math
      ~preverify:(Some gate)
      ~ledger
      ~epoch_id:env.epoch_id
      ~owner_migration_mode:Octra_core.Rule_graph.Active
      ~cipher_mode:Octra_core.Rule_graph.Prior
      ~proof_mode
      ~field_policy
      ~result_policy
      ~legacy_replay
      ~limits:Octra_core.Private_transition.{
        max_fhe = 1;
        max_stealth = 1;
      }
  in
  Octra_core.Private_transition.process
    transition
    ~backend:(E.make_live_backend ~math store ledger)
    ~env
    transaction

let process ?env ?math ?artifacts ?keys ?field_policy ?result_policy
    proof_mode store ledger transaction receipt =
  Lwt_main.run
    (process_lwt ?env ?math ?artifacts ?keys ?field_policy ?result_policy
       proof_mode store ledger transaction receipt)

let batch_case () =
  let module L = Octra_core.Ledger in
  let module S = Octra_core.Store_irmin in
  let module Gate = Octra_core.Preverify_commit in
  let module Apply = Octra_core.Private_transition in
  let path, store, ledger, pk, sk = setup "batch" in
  Fun.protect
    ~finally:(fun () ->
      Lwt_main.run (S.close store);
      clear_case path)
    (fun () ->
      let pk2, sk2 = P.keygen_from_seed (P.default_params ()) (bytes '\061') in
      let first = tx (payload pk sk true) in
      let second = {first with T.from = "oct" ^ String.make 44 '2';
        to_ = "oct" ^ String.make 44 '2'; encrypted_data = Some (payload pk2 sk2 true)} in
      let third = {first with T.from = "oct" ^ String.make 44 '3';
        to_ = "oct" ^ String.make 44 '3'} in
      let poor = {first with T.from = "oct" ^ String.make 44 '4';
        to_ = "oct" ^ String.make 44 '4'} in
      let inputs = [poor; first; second; third] in
      List.iter (fun (item, key, balance) ->
        expect (L.add_account ledger item.T.from balance = Ok ()) "batch account";
        Lwt_main.run (L.set_pvac_pubkey ledger item.from
          (P.serialize_pubkey key |> Bytes.to_string)))
        [second, pk2, Z.of_int 1_000_000;
         third, pk, Z.of_int 1_000_000; poor, pk, Z.zero];
      Lwt_main.run (L.flush_dirty_lwt ledger);
      let original = List.map (fun item -> L.find ledger item.T.from) inputs in
      let root = Lwt_main.run (L.hash ledger) in
      let artifacts = List.map (fun item ->
        match Lwt_main.run (PL.preverify_private_artifact ~registered:false ~keyed:false ~math:true
            ~field_policy:PL.Unique_fields ~strict:true ledger item) with
        | Ok artifact -> T.hash item, artifact
        | Error error -> fail error.PL.reason) inputs in
      let prepared item =
        match List.assoc_opt (T.hash item) artifacts with
        | None -> Lwt.return Octra_core.Preverify_availability.Unmanaged
        | Some artifact ->
          let open Lwt.Syntax in
          let* result = PL.bind_private_artifact ~registered:false ~keyed:false ~math:true
            ~field_policy:PL.Unique_fields ~strict:true ledger item artifact in
          match result with
          | PL.Private_prepared plan ->
            Lwt.return (Octra_core.Preverify_availability.Ready plan)
          | PL.Private_source_changed -> fail "batch artifact source differs"
          | PL.Private_artifact_invalid error ->
            fail ("batch artifact rejected: " ^ error.PL.private_preverify_reason)
      in
      let dependent = {first with T.nonce = 2} in
      let payment = {first with T.nonce = 3; op_type = T.Standard;
        amount = Z.one; encrypted_data = None} in
      let checked = Lwt_main.run (W.run_many ~registered:false ~keyed:false ~math:true ~ledger ~prepared
        ~field_policy:PL.Unique_fields ~strict:true
        [poor; first; dependent; payment; second; third]) in
      expect (W.txs checked = inputs) "independent private batch was isolated";
      expect (List.map (fun (item : W.skip) -> item.tx) checked.skipped
        = [dependent; payment]) "private dependency order differs";
      expect (List.for_all (fun (item : W.skip) -> item.kind = W.Deferred)
        checked.skipped) "private dependency became invalid";
      let receipts = List.filter_map (fun (item : W.ready) -> item.receipt) checked.ready in
      let run limit txs =
        let open Lwt.Syntax in
        let selected = List.map T.hash txs in
        let gate = Gate.create (List.filter (fun receipt ->
          List.mem receipt.R.tx_hash selected) receipts)
          |> Gate.with_artifacts artifacts in
        let result = Lwt_main.run (Octra_core.State_preview.with_state
          ~base_store:store ~base_ledger:ledger ~epoch_id:env.epoch_id
          ~proposal_id:"private_batch" (fun store ledger ->
            let* checked = Gate.check_unpaid ledger gate txs in
            begin match checked with Ok () -> () | Error error -> fail error end;
            let transition = Apply.create ~rules:None ~registered:false ~keyed:false ~math:true ~preverify:(Some gate)
              ~ledger ~epoch_id:env.epoch_id
              ~owner_migration_mode:Octra_core.Rule_graph.Active
              ~cipher_mode:Octra_core.Rule_graph.Prior
              ~proof_mode:Octra_core.Rule_graph.Active
              ~field_policy:PL.Unique_fields
              ~result_policy:Octra_core.Private_result_policy.Recoverable
              ~legacy_replay ~limits:Apply.{max_fhe = limit; max_stealth = limit} in
            let backend = E.make_live_backend ~math:true store ledger in
            let accounts () = List.map (fun item -> L.find ledger item.T.from) inputs in
            let spent () = Hashtbl.fold (fun key () all -> key :: all)
              ledger.L.spent_nonces [] |> List.sort compare in
            let* () = S.begin_epoch_batch store in
            let* results = Lwt_list.map_s (fun item ->
              let before = accounts () in
              let nonces = spent () in
              let supply = ledger.total_supply in
              let* result = Octra_core.Tx_savepoint.run ~ledger ~store (fun () ->
                Apply.process transition ~backend ~env item) in
              if Result.is_error result then begin
                expect (spent () = nonces) "private refusal changed spent nonces";
                expect (Z.equal ledger.total_supply supply) "private refusal changed supply";
                expect (accounts () = before) "private refusal changed account state"
              end;
              Lwt.return (T.hash item, result)) txs in
            let state = accounts () in
            let* () = L.flush_dirty_lwt ledger in
            let* () = S.commit_epoch_batch store "private_batch" in
            let* saved = Lwt_list.map_s (fun item -> S.get_account store item.T.from) inputs in
            expect (saved = List.map Option.some state) "private batch was not persisted";
            let* root = L.hash ledger in
            Lwt.return_ok (results, state, root))) in
        expect (List.map (fun item -> L.find ledger item.T.from) inputs = original)
          "private batch changed live accounts";
        expect (Lwt_main.run (L.hash ledger) = root) "private batch changed live root";
        match result with Ok result -> result | Error error -> fail error
      in
      let check limit txs successes =
        let results, accounts, post_root = run limit txs in
        let ok = List.filter_map (fun (hash, result) ->
          match result with Ok _ -> Some hash | Error _ -> None) results in
        expect (ok = List.map T.hash successes) "private batch success set differs";
        let fees = List.fold_left (fun sum (_, result) ->
          match result with Ok fee -> Z.add sum fee | Error _ -> sum) Z.zero results in
        expect (Z.equal fees (Z.of_int (List.length successes))) "private batch fees differ";
        List.iter2 (fun item (account : Octra_core.Ledger_types.account) ->
          let before = List.assoc item.T.from (List.map2 (fun item account ->
            item.T.from, account) inputs original) in
          if List.mem (T.hash item) ok then begin
            expect (account.Octra_core.Ledger_types.nonce = 1) "batch nonce differs";
            expect (Z.equal account.balance (Z.sub before.balance (Z.of_int 11)))
              "batch public debit differs";
            match account.encrypted_balance with
            | None -> fail "batch encrypted balance missing"
            | Some cipher ->
              let key, secret = if item.from = second.from then pk2, sk2 else pk, sk in
              let cipher = match FB.decode_cipher cipher with
                | Ok cipher -> cipher
                | Error error -> fail error in
              let value = P.dec_value key secret cipher in
              expect (value = 10L) "batch encrypted value differs"
          end else expect (account = before) "batch changed refused account") inputs accounts;
        List.iter (fun (hash, result) ->
          match result with
          | Ok _ -> ()
          | Error (tag, _) ->
            let expected = if hash = T.hash poor && limit > 0 then
              "insufficient_balance" else "fhe_epoch_cap" in
            expect (tag = expected) "batch refusal reason differs") results;
        accounts, post_root
      in
      expect (check 0 inputs [] = (original, root)) "private refusals changed stored state";
      ignore (check 1 inputs [first]);
      let pair = check 2 inputs [first; second] in
      expect (snd pair <> root) "private batch did not change stored root";
      expect (pair = check 2 [first; second] [first; second])
        "private refusals changed successful state";
      expect (pair = check 2 [poor; second; first; third] [second; first])
        "independent private order changed state";
      expect (pair = check 2 inputs [first; second]) "private replay changed state";
      ignore (check 2 [poor; second; third] [second; third]);
      ignore (check 3 inputs [first; second; third]))

let migration_retry () =
  let path, store, ledger, pk, sk = setup "migration_retry" in
  let module L = Octra_core.Ledger in
  let module M = Octra_core.Pvac_migration in
  Fun.protect ~finally:(fun () ->
    Lwt_main.run (Octra_core.Store_irmin.close store);
    clear_case path) (fun () ->
    let worker = VW.worker_path () |> Option.get in
    let next_pk, next_sk = P.keygen_from_seed (P.default_params ()) (bytes '\071') in
    let old_key = P.serialize_pubkey_historical pk |> Bytes.to_string in
    Lwt_main.run (L.set_pvac_pubkey ledger addr old_key);
    List.iter (fun (mode, amount) ->
      let source = P.enc_value_seeded pk sk amount (bytes '\072') |> FB.encode_cipher in
      expect (L.update_enc_balance ledger addr source = Ok ()) "migration source refused";
      expect (M.needs_history_migration (M.status_of_state ~cap:true
        ~cipher:source ~pubkey:(Some old_key))) "migration test used direct route";
      let next = P.enc_value_seeded next_pk next_sk amount (bytes '\073') in
      let blind = bytes '\074' in
      let b64 value = Base64.encode_exn (Bytes.to_string value) in
      let commitment = b64 (P.pedersen_commit_amount amount blind) in
      let proof = P.make_zero_proof_amount ~keyed:false next_pk next_sk next amount blind |> FB.encode_zero_proof in
      let payload proof = Yojson.Safe.to_string (`Assoc [
        "new_pubkey", `String (b64 (P.serialize_pubkey next_pk));
        "aes_kat", `String (FB.aes_kat_hex ());
        "migration_mode", `String mode;
        "new_cipher", `String (FB.encode_cipher next);
        "new_zero_proof", `String proof;
        "amount_commitment", `String commitment;
        "amount_blinding", `String (b64 blind);
      ]) in
      let transaction proof = {(tx (payload proof)) with T.op_type = T.KeySwitch; amount = Z.zero} in
      let replay = Octra_core.Pvac_legacy_public_replay.{audit_class = Public_clean;
        can_public_migrate = true; public_net = Some (Z.of_int64 amount);
        commitment_net = Some commitment; blockers = []; effects = []; reason = ""} in
      Lwt_main.run (L.flush_dirty_lwt ledger);
      let account = L.find_opt ledger addr in
      let root = Lwt_main.run (L.hash ledger) in
      let plan proof = PL.key_switch_plan ~registered:false ~keyed:false ~strict:true ~field_policy:PL.Unique_fields
        ~history:(fun ~address:_ ~cipher:_ -> replay) ledger (transaction proof) in
      Fun.protect ~finally:(fun () -> Unix.putenv "OCTRA_PVAC_VERIFY_WORKER" worker) (fun () ->
        Unix.putenv "OCTRA_PVAC_VERIFY_WORKER" "runtime_data/absent_worker";
        begin match Lwt_main.run (plan proof) with
        | Error error -> expect (PL.failure_action error = PL.Retry) "migration worker became rejection"
        | Ok _ -> fail "migration skipped worker"
        end;
        if mode = "verified_zero_reset" then
          match Lwt_main.run (PL.preverify_key_switch_artifact ~registered:false ~keyed:false ~strict:true
              ~field_policy:PL.Unique_fields ledger (transaction proof)) with
          | Error error -> expect (PL.failure_action error = PL.Retry) "worker became rejected artifact"
          | Ok _ -> fail "worker failure produced artifact");
      expect (L.find_opt ledger addr = account) "migration failure changed account";
      expect (Lwt_main.run (L.get_pvac_pubkey ledger addr) = Some old_key)
        "migration failure changed key";
      expect (Lwt_main.run (L.hash ledger) = root) "migration failure changed root";
      begin match Lwt_main.run (plan "invalid") with
      | Error error -> expect (PL.failure_action error = PL.Reject) "invalid proof became retry"
      | Ok _ -> fail "invalid migration proof accepted"
      end;
      expect (Result.is_ok (Lwt_main.run (plan proof))) "migration did not retry")
      ["verified_zero_reset", 0L; "public_history", 17L; "commitment_history", 17L])

let switch_reuse () =
  let path, store, ledger, pk, sk = setup "switch_reuse" in
  Fun.protect
    ~finally:(fun () ->
      Lwt_main.run (Octra_core.Store_irmin.close store);
      clear_case path)
    (fun () ->
      let module L = Octra_core.Ledger in
      let module Pool = Octra_node_runtime.Consensus_key_switch_preverify in
      let next_pk, next_sk = P.keygen_from_seed (P.default_params ()) (bytes '\049') in
      let amount = 17L in
      let source = P.enc_value_seeded pk sk amount (bytes '\050') in
      let next = P.enc_value_seeded next_pk next_sk amount (bytes '\051') in
      let blind = bytes '\052' in
      let b64 value = Base64.encode_exn (Bytes.to_string value) in
      let proof pk sk cipher =
        P.make_zero_proof_amount ~keyed:false pk sk cipher amount blind |> FB.encode_zero_proof
      in
      let source_bytes = FB.encode_cipher source in
      let payload = Yojson.Safe.to_string (`Assoc [
        "new_pubkey", `String (b64 (P.serialize_pubkey next_pk));
        "aes_kat", `String (FB.aes_kat_hex ());
        "new_cipher", `String (FB.encode_cipher next);
        "old_zero_proof", `String (proof pk sk source);
        "new_zero_proof", `String (proof next_pk next_sk next);
        "amount_commitment", `String (b64 (P.pedersen_commit_amount amount blind));
        "source_cipher_hash", `String Digestif.SHA256.(digest_string source_bytes |> to_hex);
      ]) in
      let transaction = { (tx payload) with T.op_type = T.KeySwitch; amount = Z.zero } in
      expect (L.update_enc_balance ledger addr source_bytes = Ok ()) "switch source";
      Lwt_main.run (L.flush_dirty_lwt ledger);
      let pool = Pool.create ~registered:(fun () -> false) ~keyed:(fun () -> false) ~math:(fun () -> false) ~field_policy:(fun () -> PL.Unique_fields)
        ~cipher_mode:(fun () -> Octra_core.Rule_graph.Prior)
        ~strict:(fun () -> true) ledger in
      let prepared = match Lwt_main.run (Pool.await pool transaction) with
        | Octra_core.Preverify_availability.Ready plan -> plan
        | _ -> fail "switch pool did not verify plan"
      in
      let keys = Pool.artifacts pool [transaction] in
      expect (List.length keys = 1) "switch artifact missing";
      let hash = PL.hash_prepared prepared in
      let root = Lwt_main.run (L.hash ledger) in
      let old_key = Lwt_main.run (L.get_pvac_pubkey ledger addr) in
      let prior = match Lwt_main.run
          (PL.preverify_key_switch_artifact ~registered:false ~keyed:false ~field_policy:PL.Unique_fields
             ~strict:false ledger transaction) with
        | Ok artifact -> [T.hash transaction, artifact]
        | Error e -> fail e.PL.reason
      in
      let run ?(math = false) ?(fields = PL.Unique_fields) ?(mode = Octra_core.Rule_graph.Active)
          ?(cipher = source_bytes) ?(key = old_key) step keys tx hash =
        let open Lwt.Syntax in
        Lwt_main.run (Octra_core.State_preview.with_state
          ~base_store:store ~base_ledger:ledger ~epoch_id:1 ~proposal_id:"switch_reuse"
          (fun store ledger ->
            expect (L.credit ledger "octOther" (Z.of_int step) = Ok ()) "other credit";
            expect (L.update_enc_balance ledger addr cipher = Ok ()) "preview source";
            let* () = match key with
              | Some key -> L.set_pvac_pubkey ledger addr key
              | None -> L.delete_pvac_pubkey ledger addr
            in
            let* () = L.flush_dirty_lwt ledger in
            let* changed = L.hash ledger in
            expect (changed <> root) "preview root did not change";
            let* cert = receipt_lwt ledger tx hash in
            let* result = process_lwt ~math ~keys ~field_policy:fields mode store ledger tx cert in
            let* key = L.get_pvac_pubkey ledger addr in
            let account = L.find_opt ledger addr in
            let* () = L.flush_dirty_lwt ledger in
            let* root = L.hash ledger in
            Lwt.return_ok (result, account, key, root)))
      in
      let timed f =
        let start = Mtime_clock.elapsed_ns () in
        let value = f () in
        value, Int64.to_float (Int64.sub (Mtime_clock.elapsed_ns ()) start) /. 1_000_000.
      in
      let expected, full_ms = timed (fun () -> run 1 [] transaction hash) in
      begin match expected with
      | Ok (Ok fee, Some account, Some _, _) ->
        expect (Z.equal fee Z.one && account.nonce = 1) "switch fee and nonce";
        expect (account.encrypted_balance = Some (FB.encode_cipher next)) "switch value"
      | _ -> fail "direct switch did not apply"
      end;
      let open Lwt.Syntax in
      let prior_check = Lwt_main.run (Octra_core.State_preview.with_state
        ~base_store:store ~base_ledger:ledger ~epoch_id:1 ~proposal_id:"switch_prior"
        (fun store ledger ->
          let cipher = FB.encode_cipher (P.enc_value_seeded pk sk 18L (bytes '\054')) in
          let transaction = { transaction with T.nonce = 3 } in
          let check hash reason =
            expect (L.update_enc_balance ledger addr source_bytes = Ok ()) "restore prior source";
            let account = L.find ledger addr in
            let* cert = receipt_lwt ledger transaction hash in
            let before () =
              expect (L.update_enc_balance ledger addr cipher = Ok ()) "change prior source";
              let* current = L.hash ledger in
              expect (current = root) "prior store root changed";
              Lwt.return_unit
            in
            let* result = process_lwt ~before ~field_policy:PL.First_field
              Octra_core.Rule_graph.Prior store ledger transaction cert in
            expect (result = Error reason) "prior refusal order differs";
            let* key = L.get_pvac_pubkey ledger addr in
            expect (key = old_key) "prior refusal changed key";
            expect (L.find_opt ledger addr = Some { account with encrypted_balance = Some cipher })
              "prior refusal changed account";
            Lwt.return_unit
          in
          let* () = check hash ("key_switch_rejected",
            "encrypted balance changed before key switch verification") in
          expect (L.update_enc_balance ledger addr source_bytes = Ok ()) "restore pool source";
          let pool = Pool.create ~registered:(fun () -> false) ~keyed:(fun () -> false) ~math:(fun () -> false) ~field_policy:(fun () -> PL.First_field)
            ~cipher_mode:(fun () -> Octra_core.Rule_graph.Prior)
            ~strict:(fun () -> false) ledger in
          let* prepared = Pool.await pool transaction in
          begin match prepared with
          | Octra_core.Preverify_availability.Ready plan ->
            expect (PL.hash_prepared plan = hash) "prior receipt bytes differ"
          | _ -> fail "prior pool did not verify plan"
          end;
          let* () = check hash ("key_switch_rejected",
            "encrypted balance changed during key switch verification") in
          let* () = check (String.make 64 'f') ("preverify_transition_mismatch",
            "private transition does not match the certified receipt") in
          Lwt.return_ok ())) in
      expect (prior_check = Ok ()) "prior check failed";
      let worker = VW.worker_path () |> Option.get in
      Fun.protect ~finally:(fun () -> Unix.putenv "OCTRA_PVAC_VERIFY_WORKER" worker)
        (fun () ->
          Unix.putenv "OCTRA_PVAC_VERIFY_WORKER" "runtime_data/private_transition_receipt/absent_worker";
          let needs_worker name f =
            expect (try ignore (f ()); false with PL.Worker_retry _ -> true)
              ("switch source requires verification: " ^ name)
          in
          begin match Lwt_main.run
              (PL.key_switch_plan ~registered:false ~keyed:false ~field_policy:PL.Unique_fields
                 ~strict:true ledger transaction) with
          | Error error when PL.key_switch_failure_retryable error -> ()
          | _ -> fail "artifact binding populated the plan cache"
          end;
          needs_worker "missing" (fun () -> run 2 [] transaction hash);
          let actual, reuse_ms = timed (fun () -> run 1 keys transaction hash) in
          expect (actual = expected) "switch replay result and root";
          Printf.printf
            "event = plan_sample case = switch_reuse full_ms = %.3f reuse_ms = %.3f\n%!"
            full_ms reuse_ms;
          begin match run 2 keys transaction hash, expected with
          | Ok (result, account, key, _), Ok (full, original, target, _) ->
            expect ((result, account, key) = (full, original, target)) "switch after other credit"
          | _ -> fail "switch artifact not carried"
          end;
          needs_worker "mode" (fun () -> run 3 prior transaction hash);
          needs_worker "math" (fun () -> run ~math:true 3 keys transaction hash);
          needs_worker "fields" (fun () -> run ~fields:PL.First_field 4 keys transaction hash);
          let changed = { transaction with T.nonce = 2 } in
          let wrong = List.map (fun (_, artifact) -> T.hash changed, artifact) keys in
          needs_worker "transaction" (fun () -> run 5 wrong changed hash);
          needs_worker "key" (fun () -> run ~key:(Some (Bytes.to_string (P.serialize_pubkey next_pk)))
            6 keys transaction hash);
          let cipher = FB.encode_cipher (P.enc_value_seeded pk sk 18L (bytes '\053')) in
          expect (run ~cipher 7 keys transaction hash = run ~cipher 7 [] transaction hash)
            "changed cipher refusal differs";
          begin match run 8 keys transaction (String.make 64 'f') with
          | Ok (Error ("preverify_transition_mismatch", _), Some account, key, _) ->
            expect (account.nonce = 0 && key = old_key) "receipt mismatch changed state"
          | _ -> fail "switch receipt mismatch accepted"
          end;
          expect (run ~mode:Octra_core.Rule_graph.Prior 9 keys transaction hash
            = run ~mode:Octra_core.Rule_graph.Prior 9 [] transaction hash) "prior switch differs");
      expect (Lwt_main.run (L.hash ledger) = root) "switch preview changed base";
      expect (Lwt_main.run (L.get_pvac_pubkey ledger addr) = old_key) "switch preview changed key")

let reuse_case op =
  let name = T.op_type_to_string op ^ "_reuse" in
  let path, store, ledger, pk, sk = setup name in
  Fun.protect
    ~finally:(fun () ->
      Lwt_main.run (Octra_core.Store_irmin.close store);
      clear_case path)
    (fun () ->
      let source = P.enc_value_seeded pk sk 20L (bytes '\004') in
      let source = FB.encode_cipher source in
      let set_cipher cipher =
        match Octra_core.Ledger.update_enc_balance ledger addr cipher with
        | Ok () -> ()
        | Error e -> fail e
      in
      set_cipher source;
      let transaction = tx (payload pk sk true) in
      let transaction =
        if op = T.StealthOp || op = T.ClaimOp then
          let delta = P.enc_value_seeded pk sk 10L (bytes '\002') in
          let cipher = FB.encode_cipher delta in
          let commitment = P.commit_ct pk delta |> Bytes.to_string |> Base64.encode_exn in
          let fields = transaction.T.encrypted_data |> Option.get
            |> Yojson.Safe.from_string |> Yojson.Safe.Util.to_assoc in
          let amount_commitment = List.assoc "amount_commitment" fields in
          let proof = List.assoc "zero_proof" fields in
          let secret = String.make 32 '\011' in
          let hex value = String.to_seq value |> Seq.map (fun c -> Printf.sprintf "%02x" (Char.code c))
            |> List.of_seq |> String.concat "" in
          let claim_pub = Octra_core.Crypto.StealthAddress.compute_claim_pub secret addr |> hex in
          let fields = if op = T.StealthOp then
            let current = P.enc_value_seeded pk sk 20L (bytes '\004') in
            let remaining = P.ct_sub pk current delta in
            let range ct blind = P.make_zero_proof_amount_range ~keyed:false pk sk ct 10L blind
              |> FB.encode_keyed_range_proof in
            ["delta_cipher", `String cipher; "commitment", `String commitment;
             "range_proof_delta", `String (range delta (bytes '\007'));
             "range_proof_balance", `String (range remaining (bytes '\010'));
             "eph_pub", `String "eph"; "stealth_tag", `String (String.make 32 'a');
             "enc_amount", `String "enc"; "claim_pub", `String claim_pub;
             "amount_commitment", amount_commitment; "send_zero_proof", proof]
          else
            let output = Lwt_main.run (Octra_core.Ledger.create_stealth_output ledger
              ~stealth_tag:(String.make 32 'a') ~eph_pub:"eph" ~enc_amount:"enc"
              ~amount:Z.zero ~epoch_id:0 ~tx_hash:"proof-reuse-output"
              ~sender_addr:addr ~claim_pub ~delta_cipher_stored:cipher
              ~amount_hash:PL.keyed_stealth_output_marker
              ~amount_commitment:(Yojson.Safe.Util.to_string amount_commitment) ()) in
            let id = match output with Ok id -> Int64.to_int id | Error e -> fail e in
            ["output_id", `Int id; "claim_cipher", `String cipher;
             "commitment", `String commitment; "claim_secret", `String (hex secret);
             "zero_proof", proof]
          in
          { transaction with T.op_type = op; amount = Z.zero;
            to_ = (if op = T.StealthOp then "stealth" else addr);
            encrypted_data = Some (Yojson.Safe.to_string (`Assoc (("version", `Int 5) :: fields))) }
        else if op = T.EncryptOp then transaction
        else
          let delta = P.enc_value_seeded pk sk 10L (bytes '\002') in
          let current = P.enc_value_seeded pk sk 20L (bytes '\004') in
          let remaining = P.ct_sub pk current delta in
          let range =
            P.make_zero_proof_amount_range ~keyed:false pk sk remaining 10L (bytes '\007')
            |> FB.encode_keyed_range_proof
          in
          let fields =
            transaction.T.encrypted_data
            |> Option.get
            |> Yojson.Safe.from_string
            |> Yojson.Safe.Util.to_assoc
          in
          { transaction with
            T.op_type = T.DecryptOp;
            encrypted_data = Some (Yojson.Safe.to_string
              (`Assoc (("range_proof_balance", `String range) :: fields)));
          }
      in
      let make_artifact strict =
        match Lwt_main.run
          (PL.preverify_private_artifact ~registered:false ~keyed:false
             ~field_policy:PL.Unique_fields
             ~strict
             ledger
             transaction)
        with
        | Ok artifact -> artifact
        | Error e -> fail e.PL.reason
      in
      let module Pool = Octra_node_runtime.Consensus_private_preverify in
      let pool = Pool.create ~registered:(fun () -> false) ~keyed:(fun () -> false) ~math:(fun () -> false)
        ~field_policy:(fun () -> PL.Unique_fields)
        ~strict:(fun () -> true)
        ~result_policy:(fun () -> Octra_core.Private_result_policy.Recoverable)
        ledger
      in
      let prepared =
        match Lwt_main.run (Pool.await pool transaction) with
        | Octra_core.Preverify_availability.Ready plan -> plan
        | _ -> fail "private pool did not verify plan"
      in
      let artifact =
        match Pool.artifacts pool [transaction] with
        | [hash, artifact] when hash = T.hash transaction -> artifact
        | _ -> fail "private pool did not return artifact"
      in
      expect
        (match Lwt_main.run (Pool.collect pool [transaction]) with
         | [hash, collected] -> hash = T.hash transaction && collected == artifact
         | _ -> false)
        "collection preserves the balance artifact";
      let prior = make_artifact false in
      let plan_hash = PL.hash_prepared prepared in
      let run ?math ?field_policy ?result_policy artifacts tx hash =
        let open Lwt.Syntax in
        Lwt_main.run (Octra_core.Ledger.flush_dirty_lwt ledger);
        match Lwt_main.run (Octra_core.State_preview.with_state
          ~base_store:store ~base_ledger:ledger ~epoch_id:1 ~proposal_id:name
          (fun store ledger ->
            let* receipt = receipt_lwt ledger tx hash in
            let* result = process_lwt ?math ~artifacts ?field_policy ?result_policy
              Octra_core.Rule_graph.Active store ledger tx receipt in
            let account = Octra_core.Ledger.find_opt ledger addr in
            let* () = Octra_core.Ledger.flush_dirty_lwt ledger in
            let* root = Octra_core.Ledger.hash ledger in
            Lwt.return_ok (result, (account, root)))) with
        | Ok result -> result
        | Error reason -> fail reason
      in
      let timed f =
        let start = Mtime_clock.elapsed_ns () in
        let result = f () in
        let elapsed = Int64.sub (Mtime_clock.elapsed_ns ()) start in
        result, Int64.to_float elapsed /. 1_000_000.
      in
      let expected, full_ms = timed (fun () -> run [] transaction plan_hash) in
      expect (fst expected = Ok Z.one) "direct plan result";
      let entries tx artifact = [T.hash tx, artifact] in
      let worker = VW.worker_path () |> Option.get in
      Fun.protect
        ~finally:(fun () -> Unix.putenv "OCTRA_PVAC_VERIFY_WORKER" worker)
        (fun () ->
          Unix.putenv "OCTRA_PVAC_VERIFY_WORKER"
            "runtime_data/private_transition_receipt/absent_worker";
          let actual, reuse_ms = timed (fun () ->
            run (entries transaction artifact) transaction plan_hash) in
          expect (actual = expected) "reused plan result";
          Printf.printf
            "event = plan_sample case = %s full_ms = %.3f reuse_ms = %.3f\n%!"
            name full_ms reuse_ms;
          let mismatch =
            run (entries transaction artifact) transaction (String.make 64 'f')
          in
          expect
            (fst mismatch = Error ("preverify_transition_mismatch",
              "private transition does not match the certified receipt"))
            "reused plan receipt mismatch";
          let refuses_cache label ?math ?field_policy ?result_policy entries tx =
            let check entries =
              try
                match run ?math ?field_policy ?result_policy entries tx plan_hash with
                | Ok _, _ -> fail (label ^ " accepted without verification")
                | Error error, account -> `Rejected (error, account)
              with PL.Worker_retry _ -> `Retry
            in
            let expected = check [] in
            expect (check entries = expected) (label ^ " differs from uncached check")
          in
          refuses_cache "missing" [] transaction;
          refuses_cache "proof mode" (entries transaction prior) transaction;
          refuses_cache "math" ~math:true (entries transaction artifact) transaction;
          refuses_cache "fields" ~field_policy:PL.First_field
            (entries transaction artifact) transaction;
          refuses_cache "result policy" ~result_policy:Octra_core.Private_result_policy.Legacy
            (entries transaction artifact) transaction;
          let changed = { transaction with T.nonce = 2 } in
          refuses_cache "transaction" (entries changed artifact) changed;
          set_cipher (FB.encode_cipher
            (P.enc_value_seeded pk sk 21L (bytes '\005')));
          refuses_cache "cipher" (entries transaction artifact) transaction;
          set_cipher source;
          let other_pk, _ = P.keygen_from_seed (P.default_params ()) (bytes '\006') in
          let set_key key = Lwt_main.run
            (Octra_core.Ledger.set_pvac_pubkey ledger addr
               (P.serialize_pubkey key |> Bytes.to_string)) in
          Fun.protect
            ~finally:(fun () -> set_key pk)
            (fun () ->
              set_key other_pk;
              refuses_cache "key" (entries transaction artifact) transaction)))

let valid_case () =
  let path, store, ledger, pk, sk = setup "valid" in
  Fun.protect
    ~finally:(fun () ->
      Lwt_main.run (Octra_core.Store_irmin.close store);
      clear_case path)
    (fun () ->
      let transaction = tx (payload pk sk true) in
      let plan =
        match
          Lwt_main.run
            (PL.prepare_encrypt_plan ~registered:false
               ~field_policy:PL.Unique_fields
               ledger
               transaction)
        with
        | Ok plan -> plan
        | Error e -> fail e.PL.reason
      in
      let prior_artifact =
        match
          Lwt_main.run
            (PL.preverify_private_artifact ~registered:false ~keyed:false
               ~field_policy:PL.Unique_fields
               ~strict:false
               ledger
               transaction)
        with
        | Ok artifact -> artifact
        | Error e -> fail e.PL.reason
      in
      begin
        match
          Lwt_main.run
            (PL.bind_private_artifact ~registered:false ~keyed:false
               ~field_policy:PL.Unique_fields
               ~strict:true
               ledger
               transaction
               prior_artifact)
        with
        | PL.Private_source_changed -> ()
        | PL.Private_prepared _ -> fail "prior artifact crossed proof activation"
        | PL.Private_artifact_invalid rejection ->
          fail rejection.PL.private_preverify_reason
      end;
      let transition_hash =
        PL.hash_prepared (PL.Prepared_encrypt plan)
      in
      let receipt = receipt ledger transaction transition_hash in
      begin
        match
          process
            Octra_core.Rule_graph.Active
            store
            ledger
            transaction
            receipt
        with
        | Ok fee -> expect (Z.equal fee Z.one) "certified fee"
        | Error (_, reason) -> fail reason
      end;
      match Octra_core.Ledger.find_opt ledger addr with
      | Some account ->
        expect (account.Octra_core.Ledger_types.nonce = 1) "certified nonce";
        expect
          (account.encrypted_balance = Some plan.PL.next_cipher)
          "certified cipher"
      | None -> fail "certified account missing")

let mismatch_case () =
  let path, store, ledger, pk, sk = setup "mismatch" in
  Fun.protect
    ~finally:(fun () ->
      Lwt_main.run (Octra_core.Store_irmin.close store);
      clear_case path)
    (fun () ->
      let transaction = tx (payload pk sk true) in
      let receipt =
        receipt ledger transaction (String.make 64 'f')
      in
      begin
        match
          process
            Octra_core.Rule_graph.Active
            store
            ledger
            transaction
            receipt
        with
        | Error ("preverify_transition_mismatch", _) -> ()
        | Error (_, reason) -> fail ("unexpected mismatch: " ^ reason)
        | Ok _ -> fail "mismatched transition accepted"
      end;
      match Octra_core.Ledger.find_opt ledger addr with
      | Some account ->
        expect (account.Octra_core.Ledger_types.nonce = 0) "mismatch nonce";
        expect
          (account.encrypted_balance = None)
          "mismatch cipher"
      | None -> fail "mismatch account missing")

let altered_case () =
  let path, store, ledger, pk, sk = setup "altered" in
  Fun.protect
    ~finally:(fun () ->
      Lwt_main.run (Octra_core.Store_irmin.close store);
      clear_case path)
    (fun () ->
      let transaction = tx (payload pk sk false) in
      let plan =
        match
          Lwt_main.run
            (PL.prepare_encrypt_plan ~registered:false
               ~field_policy:PL.Unique_fields
               ledger
               transaction)
        with
        | Ok plan -> plan
        | Error e -> fail e.PL.reason
      in
      let transition_hash =
        PL.hash_prepared (PL.Prepared_encrypt plan)
      in
      let receipt = receipt ledger transaction transition_hash in
      begin
        match
          process
            Octra_core.Rule_graph.Active
            store
            ledger
            transaction
            receipt
        with
        | Error ("bad_zero_proof", _) -> ()
        | Error (tag, _) -> fail ("unexpected altered result: " ^ tag)
        | Ok _ -> fail "altered proof accepted"
      end;
      match Octra_core.Ledger.find_opt ledger addr with
      | Some account ->
        expect (account.Octra_core.Ledger_types.nonce = 0) "altered nonce";
        expect (account.encrypted_balance = None) "altered cipher"
      | None -> fail "altered account missing")

let signing_wallet seed =
  let module Ed = Mirage_crypto_ec.Ed25519 in
  let secret = Bytes.to_string (bytes seed) in
  let public = Ed.priv_of_octets secret |> Result.get_ok |> Ed.pub_of_priv
    |> Ed.pub_to_octets |> Base64.encode_exn in
  Octra_core.Crypto.Address.address_from_pubkey public, public, Base64.encode_exn secret

let signed_self env (address, public, key) item =
  Octra_core.Tx_signature.sign (Network env.E.chain_id)
    {item with T.from = address; to_ = address; public_key = Some public; signature = ""} key

let preview_usage () =
  let module Core = Octra_core in
  let module L = Core.Ledger in
  let module S = Core.Store_irmin in
  let module Gate = Core.Preverify_commit in
  let module Apply = Core.Private_transition in
  let module Work = Core.Exec_resource in
  let alice = signing_wallet '\073' and bob = signing_wallet '\072' in
  let owner, _, _ = alice in
  let env = {env with E.proposer_addr = owner; validator_addrs = [owner]} in
  let path, store, ledger, pk, sk = setup ~owner "preview_usage" in
  Fun.protect ~finally:(fun () -> Lwt_main.run (S.close store); clear_case path) (fun () ->
    let first = signed_self env alice (tx (payload pk sk false)) in
    let second = signed_self env bob {(tx (Yojson.Safe.to_string (`Assoc [
      "new_pubkey", `String (Base64.encode_exn (Bytes.to_string (P.serialize_pubkey pk)));
      "aes_kat", `String (FB.aes_kat_hex ())]))) with
      amount = Z.zero; op_type = T.KeySwitch} in
    expect (L.add_account ledger second.from (Z.of_int 1000) = Ok ()) "preview usage account";
    Lwt_main.run (L.flush_dirty_lwt ledger);
    Lwt_main.run (S.set_meta store "total_supply" (Z.to_string (L.get_total_supply ledger)));
    Lwt_main.run (S.set_meta store "emission_remaining" "0");
    let root = Lwt_main.run (L.hash ledger) in
    let encrypt = Lwt_main.run (PL.prepare_encrypt_plan ~registered:false
      ~field_policy:PL.Unique_fields ledger first) |> Result.map PL.(fun plan -> Prepared_encrypt plan) in
    let switched = Lwt_main.run (PL.prepare_key_switch_plan ~registered:false ~keyed:false
      ~field_policy:PL.Unique_fields ~cap:false ledger second)
      |> Result.map PL.(fun plan -> Prepared_key_switch plan) in
    let receipts = List.map (fun (item, plan) ->
      let plan = match plan with Ok plan -> plan | Error error -> fail error.PL.reason in
      receipt ledger item (PL.hash_prepared plan)) [first, encrypt; second, switched] in
    expect (T.consensus_order [first; second] = [first; second]) "preview usage input order";
    let execute limited inputs =
      let omitted = ref [] and visited = ref [] and now = ref 0. in
      let gate = Gate.create (List.filter (fun receipt ->
        List.exists (fun item -> T.hash item = receipt.R.tx_hash) inputs) receipts) in
      let result = Lwt_main.run (Core.State_preview.with_preview ~base_store:store ~base_ledger:ledger
        ~proof_mode:Core.Rule_graph.Prior ~fold:E.prior_fold ~epoch_id:env.epoch_id
        ~proposal_id:"preview_usage" (fun backend ->
          let transition = Apply.create ~rules:None ~registered:false ~keyed:false ~math:false
            ~preverify:(Some gate) ~ledger:backend.E.ledger ~epoch_id:env.epoch_id
            ~owner_migration_mode:Core.Rule_graph.Active ~cipher_mode:Core.Rule_graph.Prior
            ~proof_mode:Core.Rule_graph.Prior ~field_policy:PL.Unique_fields
            ~result_policy:Core.Private_result_policy.Recoverable ~legacy_replay
            ~limits:Apply.{max_fhe = 1; max_stealth = 1} in
          let run () = E.run_core_with ~capture:false ~checkpoint:(Some (fun () -> Apply.checkpoint transition))
            ~reward:None ~preverify:(Some gate) ~backend ~env:{env with E.prev_state_root = root}
            ~txs:inputs ~process_tx:(fun ~backend ~env item ->
              Work.run ~hash:(T.hash item) (fun () -> Work.interrupt (fun () ->
                let open Lwt.Syntax in
                let* () = Lwt.pause () in
                visited := item :: !visited;
                let* result = Apply.process transition ~backend ~env item in
                if limited && item = first then begin
                  expect (result = Ok Z.one) "preview interrupted before private success";
                  now := !now +. 2.
                end;
                Lwt.return (Result.map (fun fee -> E.Confirmed fee) result)))) in
          if not limited then run () else
            let open Lwt.Syntax in
            let* result, partial = Work.preview ~accept:(fun () -> true)
              ~defer:(fun hash resource ->
                expect (resource = Work.Time) "preview private cut cause";
                omitted := hash :: !omitted)
              (fun () -> Work.select ~limit:1. ~clock:(fun () -> !now) ~running:(fun () -> true) run) in
            expect partial "preview private cut not marked";
            Lwt.return result)) in
      let value = match result with Ok value -> value | Error reason -> fail reason in
      expect (Lwt_main.run (L.hash ledger) = root) "preview usage changed base";
      value, List.rev !visited, List.rev !omitted in
    let selected, visited, omitted = execute true [first; second] in
    expect (visited = [first; second] && omitted = [T.hash first]) "preview usage execution order";
    expect (selected.E.artifacts.rejected = [] && selected.artifacts.confirmed = [second, 0])
      "preview retained private usage";
    let replay, _, _ = execute false [second] in
    expect (selected = replay) "preview private usage replay differs")

let preview_shell () =
  let module Core = Octra_core in
  let module L = Core.Ledger in
  let module S = Core.Store_irmin in
  let module G = Core.Rule_graph in
  let module Gate = Core.Preverify_commit in
  let module Work = Core.Exec_resource in
  let module Shell = Octra_node_runtime.Consensus_proposal_preview_shell in
  let module Reward = Octra_node_runtime.Consensus_reward_attribution in
  let alice = signing_wallet '\073' and bob = signing_wallet '\072' in
  let owner, _, _ = alice in
  let env = {env with E.proposer_addr = owner; validator_addrs = [owner]} in
  let path, store, ledger, pk, _ = setup ~owner "preview_shell" in
  Fun.protect ~finally:(fun () -> Lwt_main.run (S.close store); clear_case path) (fun () ->
    let data = Yojson.Safe.to_string (`Assoc [
      "new_pubkey", `String (Base64.encode_exn (Bytes.to_string (P.serialize_pubkey pk)));
      "aes_kat", `String (FB.aes_kat_hex ())]) in
    let switch wallet = signed_self env wallet {(tx data) with T.amount = Z.zero; op_type = T.KeySwitch} in
    let first = switch alice and second = switch bob in
    expect (T.consensus_order [first; second] = [first; second]) "shell input order";
    expect (L.add_account ledger second.from (Z.of_int 1000) = Ok ()) "shell account";
    Lwt_main.run (L.flush_dirty_lwt ledger);
    Lwt_main.run (S.set_meta store "total_supply" (Z.to_string (L.get_total_supply ledger)));
    Lwt_main.run (S.set_meta store "emission_remaining" "0");
    let root = Lwt_main.run (L.hash ledger) in
    let commit = Lwt_main.run (S.get_commit_hash store) in
    let accounts = List.map (fun item -> item.T.from, L.find ledger item.from) [first; second] in
    let keys = List.map (fun item -> item.T.from,
      Lwt_main.run (L.get_pvac_pubkey ~registered:false ledger item.from)) [first; second] in
    let receipts = List.map (fun item ->
      let plan = Lwt_main.run (PL.prepare_key_switch_plan ~registered:false ~keyed:false
        ~field_policy:(PL.field_policy_of_mode G.Prior) ~cap:false ledger item) in
      let plan = match plan with Ok plan -> plan | Error error -> fail error.PL.reason in
      receipt ledger item (PL.hash_prepared (PL.Prepared_key_switch plan))) [first; second] in
    let rules = G.create ~chain_id:env.E.chain_id ~root_at:(fun _ -> G.Missing) in
    let backend = Shell.node_backend ~program_trust:Octra_vm.Program_trust.empty ~rules
      ~legacy_replay ~private_result_policy:(fun _ -> Core.Private_result_policy.Recoverable)
      ~max_fhe:1 ~max_stealth:1 store ledger in
    let reward = Reward.{proposer_addr = env.proposer_addr; proposer_public_key = None;
      validators = [E.{address = env.proposer_addr; public_key = None; weight = Z.one}]} in
    let first_hash = T.hash first in
    let kats = List.map (fun item -> item.T.from, L.get_pvac_kat ledger item.from) [first; second] in
    expect (List.for_all (fun (_, kat) -> Option.is_none kat) kats) "shell initial key data";
    List.iter2 (fun item receipt ->
      let observed = Lwt_main.run (Core.State_preview.with_state ~base_store:store ~base_ledger:ledger
        ~epoch_id:env.epoch_id ~proposal_id:"shell_key" ~expected_prev_root:root (fun view local ->
          let open Lwt.Syntax in
          let* result = process_lwt ~field_policy:(PL.field_policy_of_mode G.Prior) G.Prior view local item receipt in
          expect (result = Ok item.T.ou) "shell view operation";
          Lwt.return_ok (L.get_pvac_kat local item.from))) in
      expect (observed = Ok (Some (FB.aes_kat_hex ()))) "shell view key data";
      expect (L.get_pvac_kat ledger item.from = None) "shell changed base key data")
      [first; second] receipts;
    let execute limited inputs =
      let cut = ref false and omitted = ref [] in
      let record hash _ =
        if limited && hash = first_hash then begin
          expect (not !cut) "shell duplicate completion";
          cut := true;
          raise (Work.Exhausted (hash, Work.Time))
        end in
      let preverify = Gate.create (List.filter (fun receipt ->
        List.exists (fun item -> T.hash item = receipt.R.tx_hash) inputs) receipts) in
      let result, partial = Lwt_main.run (Work.preview ~accept:(fun () -> true)
        ~defer:(fun hash resource ->
          expect (resource = Work.Time) "shell cut resource";
          omitted := hash :: !omitted)
        (fun () -> Work.select ~limit:1. ~clock:(fun () -> 0.) ~record ~running:(fun () -> true) (fun () ->
          backend.run ~epoch_id:env.epoch_id ~proposal_id:"preview-shell"
            ~expected_prev_root:(Some root) ~preverify ~parent_commit:None ~reward
            ~env:{env with E.prev_state_root = root} ~txs:inputs))) in
      let result = match result with Ok result -> result | Error reason -> fail reason in
      expect (!cut = limited && partial = limited) "shell final cut absent";
      expect (List.rev !omitted = if limited then [T.hash first] else []) "shell cut identity";
      expect (Lwt_main.run (L.hash ledger) = root) "shell changed base root";
      expect (Lwt_main.run (S.get_commit_hash store) = commit) "shell changed base commit";
      List.iter (fun (address, account) ->
        expect (L.find ledger address = account) "shell changed base account") accounts;
      List.iter (fun (address, key) ->
        expect (Lwt_main.run (L.get_pvac_pubkey ~registered:false ledger address) = key)
          "shell changed base key") keys;
      List.iter (fun (address, kat) ->
        expect (L.get_pvac_kat ledger address = kat) "shell changed base key data") kats;
      result in
    let full = execute false [first; second] in
    expect (full.E.artifacts.confirmed = [first, 0]) "shell first private operation failed";
    expect (List.map (fun (row : E.tx_reject) -> row.tx, row.error_type, row.charged)
      full.artifacts.rejected = [second, "fhe_epoch_cap", false]) "shell private usage absent";
    let selected = execute true [first; second] in
    expect (selected.E.artifacts.confirmed = [second, 0] && selected.artifacts.rejected = [])
      "shell private usage not restored";
    expect (selected.artifacts.tx_count = 1 && Z.equal selected.artifacts.confirmed_fees second.ou)
      "shell cut fee retained";
    expect (selected.post_state_root <> full.post_state_root) "shell distinct sender roots";
    let replay = execute false [second] in
    expect (selected.post_state_root = replay.post_state_root) "shell retained root differs";
    expect (selected.artifacts = replay.artifacts) "shell retained artifacts differ")

let account_retry () =
  let module L = Octra_core.Ledger in
  let module S = Octra_core.Store_irmin in
  let module G = Octra_core.Rule_graph in
  let module A = Octra_node_runtime.Consensus_epoch_apply_shared in
  let path, store, ledger, pk, _ = setup "account_retry" in
  Fun.protect ~finally:(fun () ->
    Lwt_main.run (S.close store);
    clear_case path) (fun () ->
    let payload = Yojson.Safe.to_string (`Assoc [
      "new_pubkey", `String (Base64.encode_exn (Bytes.to_string (P.serialize_pubkey pk)));
      "aes_kat", `String (FB.aes_kat_hex ())]) in
    let signed seed =
      let address, public, secret = signing_wallet seed in
      let item = T.sign_with_privkey {(tx payload) with T.from = address; to_ = address;
        amount = Z.zero; op_type = T.KeySwitch; public_key = Some public; signature = ""}
        secret in
      expect (T.verify item public) "retry transaction signature";
      expect (L.add_account ledger address (Z.of_int 1000) = Ok ()) "retry account";
      item in
    let prior = signed '\072' and first = signed '\073' in
    Lwt_main.run (L.flush_dirty_lwt ledger);
    let root = Lwt_main.run (L.hash ledger) in
    let run mode retries =
      let open Lwt.Syntax in
      Lwt_main.run (Octra_core.State_preview.with_state ~base_store:store ~base_ledger:ledger
        ~epoch_id:env.epoch_id ~proposal_id:"account_retry" (fun store ledger ->
          let* () = S.begin_epoch_batch store in
          let base = E.make_live_backend ~proof_mode:mode store ledger in
          let attempts = ref 0 in
          let backend = {base with E.private_result_policy = Octra_core.Private_result_policy.for_epoch ~activation_epoch:0;
            ops = {base.ops with E.register_public_key = (fun address key ->
              if address = first.T.from then begin
                incr attempts;
                if !attempts <= retries then
                  raise (Octra_core.Exec_resource.Unavailable Memory)
              end;
              base.ops.register_public_key address key)}} in
          let shared = (A.runtime_deps A.{
            consensus_mode = true; current_epoch = (fun () -> env.epoch_id);
            log_shared = (fun ~tx_count:_ -> ()); short = Fun.id; fatal = fail;
            exit = (fun () -> fail "unexpected retry exit");
            backend = (fun () -> backend); env = (fun () -> env);
            max_fhe_per_epoch = 2; max_stealth_per_epoch = 2;
            process_sender = (fun _ -> fail "unexpected sender path");
            confirm_tx = (fun _ ~fee:_ -> ()); reject_tx = (fun _ ~fee:_ _ _ -> ());
            notify_confirmed = (fun _ _ -> ()); notify_rejected = (fun _ _ -> ());
            program_trust = Octra_vm.Program_trust.empty;
            circle_mode = G.Prior; wasm_compute_mode = G.Prior; object_cost = false;
            owner_migration_mode = G.Active; cipher_mode = G.Prior; proof_mode = mode;
            math = false; private_field_policy = PL.Unique_fields;
            private_result_policy = (fun _ -> Octra_core.Private_result_policy.Recoverable);
            legacy_replay;
            advance_validator_set = (fun () -> Lwt.return_unit)}).A.shared in
          let* previous = shared.process prior in
          expect (previous = Ok (E.Confirmed Z.one)) "prior private operation failed";
          let* result = shared.process first in
          expect (result = Ok (E.Confirmed Z.one)) "private retry retained consumed capacity";
          expect (!attempts = retries + 1) "private retry attempt count";
          let accounts = List.map (fun item -> L.find ledger item.T.from) [prior; first] in
          List.iter (fun (account : Octra_core.Ledger_types.account) ->
            expect (account.nonce = 1 && Z.equal account.balance (Z.of_int 999))
              "private retry charged more than once") accounts;
          let* refused = shared.process {first with T.nonce = 2} in
          expect (match refused with Error ("fhe_epoch_cap", _) -> true | _ -> false)
            "private retry forgot committed capacity";
          expect (List.map (fun item -> L.find ledger item.T.from) [prior; first] = accounts)
            "private cap refusal changed accounts";
          expect (not (L.journal_active ledger)) "private retry retained journal";
          let* () = L.flush_dirty_lwt ledger in
          let* state = S.get_batch_tree_hash store in
          let* keys = Lwt_list.map_s (fun item -> L.get_pvac_pubkey ledger item.T.from)
            [prior; first] in
          let kats = List.map (fun item -> L.get_pvac_kat ledger item.T.from) [prior; first] in
          let nonces = Hashtbl.fold (fun nonce () all -> nonce :: all) ledger.L.spent_nonces []
            |> List.sort compare in
          S.abort_epoch_batch store;
          Lwt.return_ok (accounts, state, keys, kats, nonces))) in
    List.iter (fun mode ->
      expect (run mode 0 = run mode 2) "private retry state differs";
      expect (Lwt_main.run (L.hash ledger) = root) "private retry changed source")
      [G.Prior; G.Active])

let prior_receipt_case () =
  let path, store, ledger, pk, sk = setup "prior_receipt" in
  Fun.protect
    ~finally:(fun () ->
      Lwt_main.run (Octra_core.Store_irmin.close store);
      clear_case path)
    (fun () ->
      let transaction = tx (payload pk sk false) in
      let plan =
        match
          Lwt_main.run
            (PL.prepare_encrypt_plan ~registered:false
               ~field_policy:PL.Unique_fields
               ledger
               transaction)
        with
        | Ok plan -> plan
        | Error e -> fail e.PL.reason
      in
      let receipt =
        receipt
          ledger
          transaction
          (PL.hash_prepared (PL.Prepared_encrypt plan))
      in
      match
        process
          Octra_core.Rule_graph.Prior
          store
          ledger
          transaction
          receipt
      with
      | Ok fee -> expect (Z.equal fee Z.one) "prior receipt fee"
      | Error (tag, _) -> fail ("prior receipt rejected: " ^ tag))

let worker_retry_case () =
  let path, store, ledger, pk, sk = setup "worker_retry" in
  Fun.protect
    ~finally:(fun () ->
      Lwt_main.run (Octra_core.Store_irmin.close store);
      clear_case path)
    (fun () ->
      let transaction = tx (payload pk sk true) in
      let plan =
        match
          Lwt_main.run
            (PL.prepare_encrypt_plan ~registered:false
               ~field_policy:PL.Unique_fields
               ledger
               transaction)
        with
        | Ok plan -> plan
        | Error e -> fail e.PL.reason
      in
      let transition_hash =
        PL.hash_prepared (PL.Prepared_encrypt plan)
      in
      let receipt = receipt ledger transaction transition_hash in
      let worker =
        Octra_core.Pvac_verify_worker.worker_path ()
        |> Option.get
      in
      let module Cache = Octra_node_runtime.Consensus_bundle_cache in
      let cache = Cache.create ~cap:4 in
      let calls = ref 0 in
      let root = Lwt_main.run (Octra_core.Ledger.hash ledger) in
      let check transaction =
        Lwt_main.run (Cache.run_preverify_once cache
          ~purpose:Cache.Validate_proposal ~state_root:root
          ~tx_hashes:[T.hash transaction] ~txs:[transaction]
          (fun _ inputs ->
            incr calls;
            W.run_many ~registered:false ~keyed:false ~field_policy:PL.Unique_fields ~strict:true
              ~ledger inputs))
      in
      let retried =
        Fun.protect
          ~finally:(fun () ->
            Unix.putenv "OCTRA_PVAC_VERIFY_WORKER" worker)
          (fun () ->
            Unix.putenv
              "OCTRA_PVAC_VERIFY_WORKER"
              "runtime_data/private_transition_receipt/absent_worker";
            List.iter (fun _ ->
              let batch = check transaction in
              match batch.W.ready, batch.skipped with
              | [], [skip] ->
                expect (not (W.checked_cacheable (W.Checked_skip skip)))
                  "worker failure cached as invalid"
              | _ -> fail "worker failure batch") [0; 1];
            expect (!calls = 2) "worker failure did not retry";
            let module A = Octra_core.Preverify_availability in
            List.iter (fun available ->
              let batch = Lwt_main.run
                (W.run_many ~registered:false ~keyed:false ~field_policy:PL.Unique_fields ~strict:true ~ledger
                  ~prepared:(fun _ -> Lwt.return available) [transaction]) in
              match batch.W.ready, batch.skipped with
              | [], [skip] ->
                expect (skip.kind = W.Unavailable) "prepared retry became invalid"
              | _ -> fail "prepared retry batch")
              [A.Unmanaged; A.Ready (PL.Prepared_encrypt
                {plan with current_cipher = "changed"})];
            try
              ignore
                (process
                   Octra_core.Rule_graph.Active
                   store
                   ledger
                   transaction
                   receipt);
              false
            with
            | PL.Worker_retry _ -> true)
      in
      expect retried "worker failure became a transaction rejection";
      let ready = check transaction in
      expect (W.txs ready = [transaction] && ready.skipped = [])
        "worker recovery did not verify";
      ignore (check transaction);
      expect (!calls = 3) "verified result was not reused";
      let invalid = tx (payload pk sk false) in
      let rejected = check invalid in
      begin
        match rejected.W.ready, rejected.skipped with
        | [], [skip] ->
          expect (skip.kind = W.Invalid) "invalid proof did not reject";
          expect (W.checked_cacheable (W.Checked_skip skip))
            "invalid proof was not cacheable"
        | _ -> fail "invalid proof batch"
      end;
      ignore (check invalid);
      expect (!calls = 4) "invalid proof was not reused";
      let failure tag = Error PL.{tag; reason = "worker offline"; user_reason = "worker offline"} in
      List.iter (fun tag ->
        match W.prepared_result (failure tag) with
        | Octra_core.Preverify_availability.Pending -> ()
        | _ -> fail "worker failure tag became invalid")
        ["private_worker_retry"; "key_switch_worker_retry"];
      begin
        match W.prepared_result (failure "key_switch_rejected") with
        | Octra_core.Preverify_availability.Invalid reason ->
          expect (reason = "worker offline") "invalid reason changed"
        | _ -> fail "invalid proof reason was treated as retry tag"
      end;
      expect (Lwt_main.run (Octra_core.Ledger.hash ledger) = root)
        "preverify changed state";
      match Octra_core.Ledger.find_opt ledger addr with
      | Some account ->
        expect (account.Octra_core.Ledger_types.nonce = 0) "retry nonce";
        expect (account.encrypted_balance = None) "retry cipher"
      | None -> fail "retry account missing")

let circle_reject_case () =
  let request =
    VP.Circle_cell {
      pubkey = "invalid";
      cipher = "invalid";
      ciphertext_commitment = "invalid";
      proof_kind = VP.Circle_keyed_zero;
      proof = "invalid";
      amount_commitment = "invalid";
      strict = true;
    }
  in
  match Lwt_main.run (VW.classified_result ~keyed:false request) with
  | Error (VW.Proof_rejected _) -> ()
  | Error failure -> fail (VW.verification_failure_message failure)
  | Ok () -> fail "altered circle proof accepted"

let validator_keys =
  ["octA"; "octB"; "octC"; "octD"]
  |> List.map (fun address ->
    let private_key, public_key = Mirage_crypto_ec.Ed25519.generate () in
    C.{
      address;
      pubkey = Mirage_crypto_ec.Ed25519.pub_to_octets public_key;
    },
    private_key)

let validator_set =
  validator_keys
  |> List.map fst
  |> C.make_validator_set

let sign address value =
  let _, private_key =
    List.find
      (fun (validator, _) ->
        String.equal validator.C.address address)
      validator_keys
  in
  Mirage_crypto_ec.Ed25519.sign ~key:private_key value

let finalized ~chain_id transaction receipt =
  let receipt_json = R.receipt_text receipt in
  let tx_hashes = [T.hash transaction] in
  let header =
    C.{
      proto_version = proto_version_current;
      chain_id;
      epoch_id = 1L;
      prev_state_root = String.make 32 '\x11';
      tx_list_hash = CE.tx_list_hash_for_header tx_hashes;
      receipt_root = CH.receipt_root [receipt_json];
      proposed_state_root = String.make 32 '\x22';
      parent_commit_hash = Octra_net.Hash_domain.nil_hash;
      creator_addr = "octA";
      txid_hi = 1L;
      ts = 1.;
    }
  in
  let proposal_id = CH.proposal_id header in
  let vote address =
    let unsigned =
      C.{
        chain_id = header.chain_id;
        epoch_id = header.epoch_id;
        round = 0;
        vote_type = Precommit;
        proposal_id;
        validator = address;
        signature = String.make 64 '\x00';
      }
    in
    {
      unsigned with
      signature = sign address (CH.vote_sign_bytes unsigned);
    }
  in
  C.{
    chain_id = header.chain_id;
    epoch_id = header.epoch_id;
    commit_round = 0;
    header;
    proposal_id;
    precommits = List.map vote ["octA"; "octB"; "octC"];
    parent_commit = None;
  },
  J.{
    tx_hashes;
    txs = [T.Exact transaction];
    receipts_json = [receipt_json];
  }

let recovered_bundle result =
  let stored = ref None in
  let recovery =
    JR.{
      read_journal = (fun () -> Ok result);
      read_pending_epoch = (fun () -> Ok None);
      drop_invalid_unapplied = (fun ~head_epoch:_ -> Ok 0);
      head_epoch = (fun () -> 0);
      root_at_epoch = (fun _ -> None);
      current_root = (fun () -> Some (String.make 32 '\x11'));
      parent_root = (fun r -> Ok r.finalize.header.prev_state_root);
      write_finality = (fun _ -> ());
      store_finalized = (fun ~epoch:_ ~validator_set:_ _ -> ());
      store_proposer = (fun _ -> ());
      store_expected_root = (fun ~epoch:_ ~root:_ -> ());
      store_bundle =
        (fun ~proposal_id:_ ~tx_hashes ~txs ~receipts_json ->
          stored := Some J.{ tx_hashes; txs; receipts_json });
      set_proposal = (fun _ _ -> ());
      reset_proposal_state = (fun () -> ());
      set_consensus_finalized = (fun _ -> ());
      clear_state_attested = (fun () -> ());
      commit_journal = (fun ~epoch:_ ~state_root:_ -> ());
      mark_quarantine = (fun reason -> fail reason);
      require_sync = (fun _ -> ());
    }
  in
  expect (JR.run recovery = JR.Armed) "journal recovery armed";
  match !stored with
  | Some bundle -> bundle
  | None -> fail "journal recovery bundle missing"

let recovery_case () =
  let wallet = signing_wallet '\071' in
  let owner, _, _ = wallet in
  let env = {env with E.chain_id = "octra-transition-recovery"} in
  let path, store, ledger, pk, sk = setup ~owner "recovery" in
  let transaction = signed_self env wallet (tx (payload pk sk true)) in
  let plan =
    match
      Lwt_main.run
        (PL.prepare_encrypt_plan ~registered:false
           ~field_policy:PL.Unique_fields
           ledger
           transaction)
    with
    | Ok plan -> plan
    | Error e -> fail e.PL.reason
  in
  let transition_hash =
    PL.hash_prepared (PL.Prepared_encrypt plan)
  in
  let receipt = receipt ledger transaction transition_hash in
  let finalize, bundle = finalized ~chain_id:env.chain_id transaction receipt in
  J.persist_certificate path ~validator_set finalize;
  J.persist_bundle path finalize bundle;
  Lwt_main.run (Octra_core.Store_irmin.close store);
  let reopened =
    Lwt_main.run (Octra_core.Store_irmin.open_store path)
  in
  Fun.protect
    ~finally:(fun () ->
      Lwt_main.run (Octra_core.Store_irmin.close reopened);
      clear_case path)
    (fun () ->
      let recovered =
        J.read_validated
          ~chain_id:env.chain_id
          ~validator_set
          path
        |> recovered_bundle
      in
      let recovered_receipt =
        match
          Octra_core.Preverify_commit.receipts_of_strings
            recovered.J.receipts_json
        with
        | Ok [value] -> value
        | Ok _ -> fail "journal receipt count"
        | Error e -> fail e
      in
      let recovered_tx =
        match recovered.J.txs with
        | [T.Exact value] -> value
        | _ -> fail "journal transaction count"
      in
      let recovered_ledger = Octra_core.Ledger.create reopened in
      expect (recovered_tx = transaction && recovered_receipt = receipt) "journal payment differs";
      begin
        match
          process ~env
            Octra_core.Rule_graph.Active
            reopened
            recovered_ledger
            recovered_tx
            recovered_receipt
        with
        | Ok fee -> expect (Z.equal fee Z.one) "recovered fee"
        | Error (_, reason) -> fail reason
      end;
      Lwt_main.run
        (Octra_core.Ledger.flush_dirty_lwt recovered_ledger);
      let post_root =
        Lwt_main.run (Octra_core.Ledger.hash recovered_ledger)
      in
      let gate =
        Octra_core.Preverify_commit.create [recovered_receipt]
      in
      begin
        match
          Lwt_main.run
            (Octra_core.Preverify_commit.check_unpaid
               recovered_ledger
               gate
               [recovered_tx])
        with
        | Error _ -> ()
        | Ok () -> fail "duplicate receipt remained applicable"
      end;
      expect
        (Lwt_main.run (Octra_core.Ledger.hash recovered_ledger) = post_root)
        "duplicate recovery changed root";
      match Octra_core.Ledger.find_opt recovered_ledger owner with
      | Some account ->
        expect (account.Octra_core.Ledger_types.nonce = 1) "recovered nonce";
        expect
          (account.encrypted_balance = Some plan.PL.next_cipher)
          "recovered cipher"
      | None -> fail "recovered account missing")

let () =
  if not (Sys.file_exists "runtime_data") then Unix.mkdir "runtime_data" 0o755;
  if not (Sys.file_exists "runtime_data/private_transition_receipt") then
    Unix.mkdir "runtime_data/private_transition_receipt" 0o755;
  Unix.putenv "OCTRA_BFT_CRYPTO_PROFILE" "private_v1";
  match Array.to_list Sys.argv with
  | [_; "pubkey_error"] ->
    pubkey_error_case ();
    print_endline "status = pass test = private_transition_receipt case = pubkey_error"
  | [_; "preview_shell"] ->
    preview_shell ();
    print_endline "status = pass test = private_transition_receipt case = preview_shell"
  | [_; "account_retry"] ->
    preview_usage ();
    preview_shell ();
    account_retry ();
    print_endline "status = pass test = private_transition_receipt case = account_retry"
  | [_; "batch"] ->
    batch_case ();
    print_endline "status = pass test = private_transition_receipt case = batch"
  | [_; "collect"] ->
    collect_ops ();
    print_endline "status = pass test = private_transition_receipt case = collect"
  | [_; "cache_key"] ->
    cache_key_mode_case ();
    print_endline "status = pass test = private_transition_receipt case = cache_key"
  | [_; "switch_rule"] ->
    switch_rule ();
    print_endline "status = pass test = private_transition_receipt case = switch_rule"
  | [_; "migration"] ->
    migration_case ();
    print_endline "status = pass test = private_transition_receipt case = migration"
  | [_; "math"] ->
    math_artifact ();
    print_endline "status = pass test = private_transition_receipt case = math"
  | [_; "circle_policy"] ->
    circle_policy_case ();
    print_endline "status = pass test = private_transition_receipt case = circle_policy"
  | [_; "valid"] ->
    valid_case ();
    print_endline "status = pass test = private_transition_receipt case = valid"
  | [_; "reuse"] ->
    reuse_case T.EncryptOp;
    reuse_case T.DecryptOp;
    print_endline "status = pass test = private_transition_receipt case = reuse"
  | [_; "stealth_reuse"] ->
    reuse_case T.StealthOp;
    print_endline "status = pass test = private_transition_receipt case = stealth_reuse"
  | [_; "claim_reuse"] ->
    reuse_case T.ClaimOp;
    print_endline "status = pass test = private_transition_receipt case = claim_reuse"
  | [_; "switch_reuse"] ->
    switch_reuse ();
    print_endline "status = pass test = private_transition_receipt case = switch_reuse"
  | [_; "migration_retry"] ->
    migration_retry ();
    print_endline "status = pass test = private_transition_receipt case = migration_retry"
  | [_; "worker_retry"] ->
    worker_retry_case ();
    print_endline "status = pass test = private_transition_receipt case = worker_retry"
  | [_] ->
    switch_rule ();
    batch_case ();
    collect_ops ();
    migration_case ();
    circle_policy_case ();
    cipher_depth_case ();
    pubkey_error_case ();
    cipher_wire_case ();
    protocol_mode_case ();
    cache_mode_case ();
    cache_key_mode_case ();
    math_artifact ();
    amount_link_case ();
    pending_case ();
    preview_usage ();
    preview_shell ();
    account_retry ();
    prior_receipt_case ();
    altered_case ();
    valid_case ();
    mismatch_case ();
    worker_retry_case ();
    circle_reject_case ();
    migration_retry ();
    recovery_case ();
    reuse_case T.EncryptOp;
    reuse_case T.DecryptOp;
    reuse_case T.StealthOp;
    reuse_case T.ClaimOp;
    switch_reuse ();
    print_endline "status = pass test = private_transition_receipt"
  | _ -> fail "unknown test case"