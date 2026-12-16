(subdir result_reader
 (rule
  (target opening_input.ml)
  (action (with-stdout-to %{target}
   (run python3 -B %{dep:../../lib/opening_input/embed.py} %{dep:../result_opening.json}))))
 (library (name result_page_opening) (implements opening_input) (modules opening_input)))

(rule
 (targets result_ready.ml result_replay.ml)
 (action (progn (copy %{dep:test_time_ready.ml} result_ready.ml) (copy %{dep:replay.ml} result_replay.ml))))

(executable (name result_ready) (modules result_ready) (libraries opening_cases result_page_opening))

(executable
 (name result_replay)
 (modules result_replay)
 (libraries page_replay epoch_issue_archive result_page_opening))

(subdir factory_reader
 (rule
  (target opening_input.ml)
  (action (with-stdout-to %{target}
   (run python3 -B %{dep:../../lib/opening_input/embed.py} %{dep:../factory_opening.json}))))
 (library (name factory_page_opening) (implements opening_input) (modules opening_input)))

(rule
 (targets factory_ready.ml factory_replay.ml)
 (action (progn (copy %{dep:test_time_ready.ml} factory_ready.ml) (copy %{dep:replay.ml} factory_replay.ml))))

(executable (name factory_ready) (modules factory_ready) (libraries opening_cases factory_page_opening))

(executable
 (name factory_replay)
 (modules factory_replay)
 (libraries page_replay epoch_issue_archive factory_page_opening))

(subdir circle_reader
 (rule
  (target opening_input.ml)
  (action (with-stdout-to %{target}
   (run python3 -B %{dep:../../lib/opening_input/embed.py} %{dep:../circle_code_opening.json}))))
 (library (name circle_page_opening) (implements opening_input) (modules opening_input)))

(rule
 (targets circle_ready.ml circle_replay.ml)
 (action (progn (copy %{dep:test_time_ready.ml} circle_ready.ml) (copy %{dep:replay.ml} circle_replay.ml))))

(executable (name circle_ready) (modules circle_ready) (libraries opening_cases circle_page_opening))

(executable
 (name circle_replay)
 (modules circle_replay)
 (libraries page_replay epoch_issue_archive circle_page_opening))

(subdir program_reader
 (rule
  (target opening_input.ml)
  (action (with-stdout-to %{target}
   (run python3 -B %{dep:../../lib/opening_input/embed.py} %{dep:../program_opening.json}))))
 (library (name program_page_opening) (implements opening_input) (modules opening_input)))

(rule
 (targets program_ready.ml program_replay.ml)
 (action (progn (copy %{dep:test_time_ready.ml} program_ready.ml) (copy %{dep:replay.ml} program_replay.ml))))

(executable (name program_ready) (modules program_ready) (libraries opening_cases program_page_opening))

(executable
 (name program_replay)
 (modules program_replay)
 (libraries page_replay epoch_issue_archive program_page_opening))

(subdir inspect_reader
 (library (name inspect_page_opening) (implements opening_input) (modules opening_input))
 (rule (target opening_input.ml)
  (action (with-stdout-to %{target}
   (run python3 -B %{dep:../../lib/opening_input/embed.py} %{dep:../observer_opening.json})))))

(rule (target inspect_page_node.ml) (action (copy %{dep:../bin/octra_node.ml} %{target})))
(executable (name inspect_page_node) (modules inspect_page_node) (libraries inspect_page_opening opening_issue octra_core octra_node_runtime octra_bootstrap octra_circle_runtime octra_vm octra_net octra_consensus pvac_ffi lwt.unix cohttp-lwt-unix base64 yojson zarith uri str digestif digestif.c mirage-crypto mirage-crypto-ec mirage-crypto-rng.unix eqaf cstruct))

(rule (target inspect_page_replay.ml) (action (copy %{dep:replay.ml} %{target})))
(executable (name inspect_page_replay) (modules inspect_page_replay) (libraries inspect_page_opening page_replay epoch_issue_archive))

(rule (target inspect_page_sync.ml) (action (copy %{dep:../bin/octra_state_sync_client.ml} %{target})))
(executable (name inspect_page_sync) (modules inspect_page_sync) (libraries inspect_page_opening octra_node_runtime lwt.unix unix))

(subdir settled_reader
 (library (name settled_page_opening) (implements opening_input) (modules opening_input))
 (rule (target opening_input.ml)
  (action (with-stdout-to %{target}
   (run python3 -B %{dep:../../lib/opening_input/embed.py} %{dep:../history_opening.json})))))

(rule (target settled_page_node.ml) (action (copy %{dep:../bin/octra_node.ml} %{target})))
(executable (name settled_page_node) (modules settled_page_node) (libraries settled_page_opening opening_issue octra_core octra_node_runtime octra_bootstrap octra_circle_runtime octra_vm octra_net octra_consensus pvac_ffi lwt.unix cohttp-lwt-unix base64 yojson zarith uri str digestif digestif.c mirage-crypto mirage-crypto-ec mirage-crypto-rng.unix eqaf cstruct))

(rule (target settled_page_replay.ml) (action (copy %{dep:replay.ml} %{target})))
(executable (name settled_page_replay) (modules settled_page_replay) (libraries settled_page_opening page_replay epoch_issue_archive))

(rule (target settled_page_sync.ml) (action (copy %{dep:../bin/octra_state_sync_client.ml} %{target})))
(executable (name settled_page_sync) (modules settled_page_sync) (libraries settled_page_opening octra_node_runtime lwt.unix unix))

(subdir first_reader
 (library (name first_page_opening) (implements opening_input) (modules opening_input))
 (rule (target opening_input.ml)
  (action (with-stdout-to %{target}
   (run python3 -B %{dep:../../lib/opening_input/embed.py} %{dep:../first_window.json})))))

(rule (target first_page_ready.ml) (action (copy %{dep:test_time_ready.ml} %{target})))
(executable (name first_page_ready) (modules first_page_ready) (libraries first_page_opening opening_cases))

(rule (target first_page_replay.ml) (action (copy %{dep:replay.ml} %{target})))
(executable (name first_page_replay) (modules first_page_replay) (libraries first_page_opening page_replay epoch_issue_archive))

(subdir wallet_reader
 (library (name wallet_page_opening) (implements opening_input) (modules opening_input))
 (rule (target opening_input.ml)
  (action (with-stdout-to %{target}
   (run python3 -B %{dep:../../lib/opening_input/embed.py} %{dep:../wallet_opening.json})))))

(rule (target wallet_page_node.ml) (action (copy %{dep:../bin/octra_node.ml} %{target})))
(executable (name wallet_page_node) (modules wallet_page_node) (libraries wallet_page_opening opening_issue octra_core octra_node_runtime octra_bootstrap octra_circle_runtime octra_vm octra_net octra_consensus pvac_ffi lwt.unix cohttp-lwt-unix base64 yojson zarith uri str digestif digestif.c mirage-crypto mirage-crypto-ec mirage-crypto-rng.unix eqaf cstruct))

(rule (target wallet_step_node.ml) (action (copy %{dep:../bin/octra_node.ml} %{target})))
(executable (name wallet_step_node) (modules wallet_step_node) (libraries signer_commit_step wallet_page_opening opening_issue octra_core octra_node_runtime octra_bootstrap octra_circle_runtime octra_vm octra_net octra_consensus pvac_ffi lwt.unix cohttp-lwt-unix base64 yojson zarith uri str digestif digestif.c mirage-crypto mirage-crypto-ec mirage-crypto-rng.unix eqaf cstruct))

(rule (target inspect_page_ready.ml) (action (copy %{dep:test_time_ready.ml} %{target})))
(executable (name inspect_page_ready) (modules inspect_page_ready) (libraries inspect_page_opening opening_cases))

(rule (target paid_page_ready.ml) (action (copy %{dep:test_time_ready.ml} %{target})))
(executable (name paid_page_ready) (modules paid_page_ready) (libraries paid_page_opening opening_cases))

(rule (target settled_page_ready.ml) (action (copy %{dep:test_time_ready.ml} %{target})))
(executable (name settled_page_ready) (modules settled_page_ready) (libraries settled_page_opening opening_cases))

(rule (target wallet_page_ready.ml) (action (copy %{dep:test_time_ready.ml} %{target})))
(executable (name wallet_page_ready) (modules wallet_page_ready) (libraries wallet_page_opening opening_cases))

(subdir funded_reader
 (library (name funded_page_opening) (implements opening_input) (modules opening_input))
 (rule (target opening_input.ml)
  (action (with-stdout-to %{target}
   (run python3 -B %{dep:../../lib/opening_input/embed.py} %{dep:../payout_opening.json})))))

(rule (target funded_page_node.ml) (action (copy %{dep:../bin/octra_node.ml} %{target})))
(executable (name funded_page_node) (modules funded_page_node) (libraries funded_page_opening opening_issue octra_core octra_node_runtime octra_bootstrap octra_circle_runtime octra_vm octra_net octra_consensus pvac_ffi lwt.unix cohttp-lwt-unix base64 yojson zarith uri str digestif digestif.c mirage-crypto mirage-crypto-ec mirage-crypto-rng.unix eqaf cstruct))

(rule (target funded_page_ready.ml) (action (copy %{dep:test_time_ready.ml} %{target})))
(executable (name funded_page_ready) (modules funded_page_ready) (libraries funded_page_opening opening_cases))

(subdir distinct_reader
 (library (name distinct_page_opening) (implements opening_input) (modules opening_input))
 (rule (target opening_input.ml)
  (action (with-stdout-to %{target}
   (run python3 -B %{dep:../../lib/opening_input/embed.py} %{dep:../distinct_opening.json})))))

(rule (target distinct_page_node.ml) (action (copy %{dep:../bin/octra_node.ml} %{target})))
(executable (name distinct_page_node) (modules distinct_page_node) (libraries distinct_page_opening opening_issue octra_core octra_node_runtime octra_bootstrap octra_circle_runtime octra_vm octra_net octra_consensus pvac_ffi lwt.unix cohttp-lwt-unix base64 yojson zarith uri str digestif digestif.c mirage-crypto mirage-crypto-ec mirage-crypto-rng.unix eqaf cstruct))

(rule (target distinct_page_ready.ml) (action (copy %{dep:test_time_ready.ml} %{target})))
(executable (name distinct_page_ready) (modules distinct_page_ready) (libraries distinct_page_opening opening_cases))

(subdir proof_reader
 (library (name proof_page_opening) (implements opening_input) (modules opening_input))
 (rule (target opening_input.ml)
  (action (with-stdout-to %{target}
   (run python3 -B %{dep:../../lib/opening_input/embed.py} %{dep:../circle_opening.json})))))

(rule (target proof_page_node.ml) (action (copy %{dep:../bin/octra_node.ml} %{target})))
(executable (name proof_page_node) (modules proof_page_node) (libraries proof_page_opening opening_issue octra_core octra_node_runtime octra_bootstrap octra_circle_runtime octra_vm octra_net octra_consensus pvac_ffi lwt.unix cohttp-lwt-unix base64 yojson zarith uri str digestif digestif.c mirage-crypto mirage-crypto-ec mirage-crypto-rng.unix eqaf cstruct))

(rule (target proof_page_ready.ml) (action (copy %{dep:test_time_ready.ml} %{target})))
(executable (name proof_page_ready) (modules proof_page_ready) (libraries proof_page_opening opening_cases))

(rule (target paid_page_node.ml) (action (copy %{dep:../bin/octra_node.ml} %{target})))
(executable (name paid_page_node) (modules paid_page_node) (libraries paid_page_opening opening_issue octra_core octra_node_runtime octra_bootstrap octra_circle_runtime octra_vm octra_net octra_consensus pvac_ffi lwt.unix cohttp-lwt-unix base64 yojson zarith uri str digestif digestif.c mirage-crypto mirage-crypto-ec mirage-crypto-rng.unix eqaf cstruct))

(rule (target result_page_node.ml) (action (copy %{dep:../bin/octra_node.ml} %{target})))
(executable (name result_page_node) (modules result_page_node) (libraries result_page_opening opening_issue octra_core octra_node_runtime octra_bootstrap octra_circle_runtime octra_vm octra_net octra_consensus pvac_ffi lwt.unix cohttp-lwt-unix base64 yojson zarith uri str digestif digestif.c mirage-crypto mirage-crypto-ec mirage-crypto-rng.unix eqaf cstruct))