(rule
 (target shared_ready.ml)
 (action (copy %{dep:test_time_ready.ml} %{target})))

(rule
 (target shared_replay.ml)
 (action (copy %{dep:replay.ml} %{target})))

(rule
 (target shared_node.ml)
 (action (copy %{dep:../bin/octra_node.ml} %{target})))

(rule
 (target shared_stop_node.ml)
 (action (copy %{dep:../bin/octra_node.ml} %{target})))

(executable
 (name shared_ready)
 (modules shared_ready)
 (libraries opening_cases shared_opening))

(executable
 (name shared_replay)
 (modules shared_replay)
 (libraries page_replay opening_issue shared_opening))

(executable
 (name shared_node)
 (modules shared_node)
 (libraries shared_opening opening_issue octra_core octra_node_runtime octra_bootstrap octra_circle_runtime
  octra_vm octra_net octra_consensus pvac_ffi lwt.unix cohttp-lwt-unix base64 yojson zarith uri str
  digestif digestif.c mirage-crypto mirage-crypto-ec mirage-crypto-rng.unix eqaf cstruct))

(executable
 (name shared_stop_node)
 (modules shared_stop_node)
 (libraries signer_commit_step shared_opening opening_issue octra_core octra_node_runtime octra_bootstrap octra_circle_runtime
  octra_vm octra_net octra_consensus pvac_ffi lwt.unix cohttp-lwt-unix base64 yojson zarith uri str
  digestif digestif.c mirage-crypto mirage-crypto-ec mirage-crypto-rng.unix eqaf cstruct))

(rule
 (targets archive_opening.json archive_pins.json archive_parent.tar.gz)
 (action
  (run %{exe:test_time_ready.exe} --archive-parent %{exe:../bin/store_copy.exe}
   archive_opening.json archive_pins.json archive_parent.tar.gz)))

(rule
 (targets signer_opening.json signer_pins.json signer_stores.tar.gz)
 (action
  (run %{exe:test_time_ready.exe} --archive-signers %{exe:../bin/store_copy.exe}
   signer_opening.json signer_pins.json signer_stores.tar.gz)))

(rule
 (targets archive_donor.json archive_donor_pins.json archive_stores.tar.gz)
 (action
  (run %{exe:test_time_ready.exe} --price-bridge-archive %{exe:../bin/store_copy.exe} %{exe:../bin/octra_node.exe}
   archive_donor.json archive_donor_pins.json archive_stores.tar.gz)))

(rule
 (alias archive_pair)
 (action
  (progn
   (diff archive_opening.json archive_donor.json)
   (diff archive_pins.json archive_donor_pins.json))))

(rule
 (targets stopped_opening.json stopped_pins.json stopped_stores.tar.gz)
 (action (run %{exe:test_time_ready.exe} --stopped-archive %{exe:../bin/store_copy.exe}
  stopped_opening.json stopped_pins.json stopped_stores.tar.gz)))

(rule
 (target stopped_node.ml)
 (action (copy %{dep:../bin/octra_node.ml} %{target})))

(rule
 (targets roster_opening.json roster_pins.json roster_stores.tar.gz)
 (action (run %{exe:test_time_ready.exe} --roster-archive %{exe:../bin/store_copy.exe}
  roster_opening.json roster_pins.json roster_stores.tar.gz)))

(rule
 (target roster_node.ml)
 (action (copy %{dep:../bin/octra_node.ml} %{target})))

(rule (target roster_case.ml) (action (copy %{dep:test_time_ready.ml} %{target})))

(executable
 (name roster_case)
 (modules roster_case)
 (libraries opening_cases roster_opening))

(rule (target switch_case.ml) (action (copy %{dep:test_time_ready.ml} %{target})))

(executable
 (name switch_case)
 (modules switch_case)
 (libraries opening_cases switch_opening))

(rule (target mark_case.ml) (action (copy %{dep:test_time_ready.ml} %{target})))

(executable
 (name mark_case)
 (modules mark_case)
 (libraries opening_cases mark_opening))

(rule
 (targets switch_opening.json switch_pins.json)
 (action (run %{exe:roster_case.exe} --switch-inputs %{dep:roster_opening.json} %{dep:roster_pins.json}
  switch_opening.json switch_pins.json)))

(executable
 (name table_document)
 (modules table_document)
 (libraries opening_cases roster_opening))

(rule
 (targets switch_document.json unchanged_pins.json mark_document.json mark_pins.json)
 (action (run %{exe:table_document.exe} %{dep:switch_opening.json} %{dep:switch_pins.json} switch_document.json unchanged_pins.json
  mark_document.json mark_pins.json)))

(rule (target unchanged_node.ml) (action (copy %{dep:../bin/octra_node.ml} %{target})))

(executable
 (name unchanged_node)
 (modules unchanged_node)
 (libraries prior_table opening_issue octra_core octra_node_runtime octra_bootstrap octra_circle_runtime
  octra_vm octra_net octra_consensus pvac_ffi lwt.unix cohttp-lwt-unix base64 yojson zarith uri str
  digestif digestif.c mirage-crypto mirage-crypto-ec mirage-crypto-rng.unix eqaf cstruct))

(rule
 (target switch_node.ml)
 (action (copy %{dep:../bin/octra_node.ml} %{target})))

(executable
 (name switch_node)
 (modules switch_node)
 (libraries switch_opening opening_issue octra_core octra_node_runtime octra_bootstrap octra_circle_runtime
  octra_vm octra_net octra_consensus pvac_ffi lwt.unix cohttp-lwt-unix base64 yojson zarith uri str
  digestif digestif.c mirage-crypto mirage-crypto-ec mirage-crypto-rng.unix eqaf cstruct))

(rule
 (target switch_store.ml)
 (action (copy %{dep:../bin/check_store.ml} %{target})))

(rule (target unchanged_store.ml) (action (copy %{dep:../bin/check_store.ml} %{target})))

(executable
 (name unchanged_store)
 (modules unchanged_store)
 (libraries archive_review prior_table opening_issue octra_core octra_node_runtime lwt.unix unix yojson zarith base64 digestif))

(executable
 (name switch_store)
 (modules switch_store)
 (libraries archive_review switch_opening opening_issue octra_core octra_node_runtime lwt.unix unix yojson zarith base64 digestif))

(rule
 (target switch_reader.ml)
 (action (copy %{dep:../bin/octra_state_sync_client.ml} %{target})))

(executable
 (name switch_reader)
 (modules switch_reader)
 (libraries switch_opening octra_node_runtime lwt.unix unix))

(rule (target switch_copy.ml) (action (copy %{dep:../bin/store_copy.ml} %{target})))
(rule (target stopped_journal.ml) (action (copy %{dep:../bin/stopped_journal.ml} %{target})))
(rule (target program_inventory.ml) (action (copy %{dep:../bin/program_inventory.ml} %{target})))
(executable
 (name switch_copy)
 (modules switch_copy stopped_journal program_inventory)
 (libraries switch_opening octra_core octra_consensus octra_node_runtime lwt.unix unix base64 yojson irmin zarith digestif digestif.c))

(rule
 (alias roster_reads)
 (deps (source_tree archive_pin) snapshot_observer.py roster_start.py observer_link.py (source_tree ../controls/lib))
 (action (run python3 -B %{dep:archive_pin/read_wait.py})))

(rule
 (alias roster_cold_vote)
 (locks roster_processes)
 (deps (alias roster_reads) (source_tree archive_pin) snapshot_observer.py roster_start.py observer_link.py (source_tree ../controls/lib))
 (action (run python3 -B %{dep:archive_pin/roster_job.py} %{dep:archive_pin/roster_quorum.py} --cold-vote
  %{exe:unchanged_node.exe} %{exe:unchanged_store.exe} %{exe:switch_copy.exe}
  %{exe:switch_node.exe} %{exe:../bin/octra_pvac_worker.exe} %{exe:switch_store.exe} %{exe:switch_case.exe}
  %{dep:../controls/start.sh} %{dep:roster_stores.tar.gz} %{dep:switch_opening.json} %{dep:switch_pins.json})))

(rule
 (target mark_node.ml)
 (action (copy %{dep:../bin/octra_node.ml} %{target})))

(executable
 (name mark_node)
 (modules mark_node)
 (libraries mark_opening opening_issue octra_core octra_node_runtime octra_bootstrap octra_circle_runtime
  octra_vm octra_net octra_consensus pvac_ffi lwt.unix cohttp-lwt-unix base64 yojson zarith uri str
  digestif digestif.c mirage-crypto mirage-crypto-ec mirage-crypto-rng.unix eqaf cstruct))

(rule (target mark_store.ml) (action (copy %{dep:../bin/check_store.ml} %{target})))

(executable
 (name mark_store)
 (modules mark_store)
 (libraries archive_review mark_opening opening_issue octra_core octra_node_runtime lwt.unix unix yojson zarith base64 digestif))

(rule
 (alias roster_paid_vote)
 (locks roster_processes)
 (deps (source_tree archive_pin) snapshot_observer.py roster_start.py observer_link.py (source_tree ../controls/lib))
 (action (run python3 -B %{dep:archive_pin/roster_job.py} %{dep:archive_pin/roster_quorum.py} --paid-vote
  %{exe:unchanged_node.exe} %{exe:unchanged_store.exe} %{exe:switch_copy.exe}
  %{exe:mark_node.exe} %{exe:../bin/octra_pvac_worker.exe} %{exe:mark_store.exe} %{exe:mark_case.exe}
  %{dep:../controls/start.sh} %{dep:roster_stores.tar.gz} %{dep:switch_opening.json} %{dep:mark_pins.json})))

(rule
 (alias roster_switch)
 (locks roster_processes)
 (deps (alias roster_cold_vote) (alias roster_paid_vote) (source_tree archive_pin) snapshot_observer.py roster_start.py observer_link.py (source_tree ../controls/lib))
 (action (run python3 -B %{dep:archive_pin/roster_job.py} %{dep:archive_pin/roster_quorum.py} --table
  %{exe:switch_reader.exe} %{exe:switch_copy.exe} %{exe:unchanged_node.exe} %{exe:wallet_peers.exe} %{exe:switch_node.exe} %{exe:../bin/octra_pvac_worker.exe}
  %{exe:switch_store.exe} %{exe:switch_case.exe} %{dep:../controls/start.sh}
  %{dep:roster_stores.tar.gz} %{dep:switch_opening.json} %{dep:switch_pins.json})))

(executable
 (name roster_node)
 (modules roster_node)
 (libraries roster_opening opening_issue octra_core octra_node_runtime octra_bootstrap octra_circle_runtime
  octra_vm octra_net octra_consensus pvac_ffi lwt.unix cohttp-lwt-unix base64 yojson zarith uri str
  digestif digestif.c mirage-crypto mirage-crypto-ec mirage-crypto-rng.unix eqaf cstruct))

(rule
 (alias roster_parent)
 (locks roster_processes)
 (deps archive_pin/check.py snapshot_observer.py roster_start.py observer_link.py (source_tree ../controls/lib))
 (action (run python3 -B %{dep:archive_pin/roster.py} %{exe:roster_node.exe} %{exe:../bin/octra_pvac_worker.exe}
  %{dep:roster_stores.tar.gz} %{dep:roster_opening.json} %{dep:roster_pins.json})))

(rule
 (target roster_store.ml)
 (action (copy %{dep:../bin/check_store.ml} %{target})))

(executable
 (name roster_store)
 (modules roster_store)
 (libraries archive_review roster_opening opening_issue octra_core octra_node_runtime lwt.unix unix yojson zarith base64 digestif))

(rule
 (target roster_reader.ml)
 (action (copy %{dep:../bin/octra_state_sync_client.ml} %{target})))

(executable
 (name roster_reader)
 (modules roster_reader)
 (libraries roster_opening octra_node_runtime lwt.unix unix))

(rule
 (alias roster_member)
 (locks roster_processes)
 (deps ../bin/proof_points.img (source_tree archive_pin) snapshot_observer.py roster_start.py observer_link.py (source_tree ../controls/lib))
 (action (run python3 -B %{dep:archive_pin/roster_job.py} %{dep:archive_pin/roster_quorum.py} --member %{exe:roster_reader.exe}
  %{exe:roster_node.exe} %{exe:../bin/octra_pvac_worker.exe} %{exe:roster_store.exe} %{exe:roster_case.exe} %{dep:../controls/start.sh}
  %{dep:roster_stores.tar.gz} %{dep:roster_opening.json} %{dep:roster_pins.json})))

(rule
 (alias roster_receive)
 (locks roster_processes)
 (deps (source_tree archive_pin) snapshot_observer.py roster_start.py observer_link.py (source_tree ../controls/lib))
 (action (run python3 -B %{dep:archive_pin/roster_job.py} %{dep:archive_pin/roster_quorum.py} --receive %{exe:roster_reader.exe}
  %{exe:roster_node.exe} %{exe:../bin/octra_pvac_worker.exe} %{exe:roster_store.exe} %{exe:roster_case.exe} %{dep:../controls/start.sh}
  %{dep:roster_stores.tar.gz} %{dep:roster_opening.json} %{dep:roster_pins.json})))

(rule
 (alias roster_download)
 (locks roster_processes)
 (deps (source_tree archive_pin) snapshot_observer.py roster_start.py observer_link.py (source_tree ../controls/lib))
 (action (run python3 -B %{dep:archive_pin/roster_job.py} %{dep:archive_pin/roster_quorum.py} --download %{exe:roster_reader.exe}
  %{exe:roster_node.exe} %{exe:../bin/octra_pvac_worker.exe} %{exe:roster_store.exe} %{exe:roster_case.exe} %{dep:../controls/start.sh}
  %{dep:roster_stores.tar.gz} %{dep:roster_opening.json} %{dep:roster_pins.json})))

(rule
 (alias roster_install)
 (deps (source_tree archive_pin) snapshot_observer.py roster_start.py observer_link.py (source_tree ../controls/lib))
 (action (run python3 -B %{dep:archive_pin/installed_files.py})))

(rule
 (alias roster_stop)
 (deps (source_tree archive_pin) snapshot_observer.py roster_start.py observer_link.py (source_tree ../controls/lib))
 (action (run python3 -B %{dep:archive_pin/member_lifetime.py})))

(rule
 (alias roster_quorum)
 (locks roster_processes)
 (deps (source_tree archive_pin) snapshot_observer.py roster_start.py observer_link.py (source_tree ../controls/lib))
 (action (run python3 -B %{dep:archive_pin/roster_job.py} %{dep:archive_pin/roster_quorum.py} %{exe:roster_node.exe} %{exe:../bin/octra_pvac_worker.exe}
  %{exe:roster_store.exe} %{exe:roster_case.exe} %{dep:../controls/start.sh}
  %{dep:roster_stores.tar.gz} %{dep:roster_opening.json} %{dep:roster_pins.json})))

(rule
 (alias roster_entry)
 (locks roster_processes)
 (deps ../bin/proof_points.img (source_tree archive_pin) snapshot_observer.py roster_start.py observer_link.py (source_tree ../controls/lib))
 (action (run python3 -B %{dep:archive_pin/roster_job.py} %{dep:archive_pin/roster_quorum.py} --join %{exe:roster_node.exe} %{exe:../bin/octra_pvac_worker.exe}
  %{exe:roster_store.exe} %{exe:roster_case.exe} %{dep:../controls/start.sh}
  %{dep:roster_stores.tar.gz} %{dep:roster_opening.json} %{dep:roster_pins.json})))

(rule
 (alias roster_resume)
 (locks roster_processes)
 (deps (source_tree archive_pin) snapshot_observer.py roster_start.py observer_link.py (source_tree ../controls/lib))
 (action (run python3 -B %{dep:archive_pin/roster_job.py} %{dep:archive_pin/roster_quorum.py} --resume %{exe:roster_node.exe} %{exe:../bin/octra_pvac_worker.exe}
  %{exe:roster_store.exe} %{exe:roster_case.exe} %{dep:../controls/start.sh}
  %{dep:roster_stores.tar.gz} %{dep:roster_opening.json} %{dep:roster_pins.json})))

(executable
 (name opening_exchange)
 (modules opening_exchange)
 (modes byte)
 (libraries octra_consensus octra_net digestif digestif.c lwt.unix base64 mirage-crypto-rng.unix))

(rule
 (alias roster_cut)
 (locks roster_processes)
 (deps (alias roster_reads) (source_tree archive_pin) snapshot_observer.py roster_start.py observer_link.py (source_tree ../controls/lib))
 (action (run python3 -B %{dep:archive_pin/roster_job.py} %{dep:archive_pin/roster_quorum.py} --cut %{exe:roster_node.exe} %{exe:../bin/octra_pvac_worker.exe}
  %{exe:roster_store.exe} %{exe:roster_case.exe} %{dep:../controls/start.sh}
  %{dep:roster_stores.tar.gz} %{dep:roster_opening.json} %{dep:roster_pins.json})))

(rule
 (alias opening_exchange)
 (deps (source_tree ../controls/lib) ../net/dlloctra_net_stubs.so)
 (action (setenv CAML_LD_LIBRARY_PATH "../net:%{env:CAML_LD_LIBRARY_PATH=}"
  (run python3 -B %{dep:archive_pin/exchange.py} %{dep:opening_exchange.bc}))))

(executable
 (name stopped_node)
 (modules stopped_node)
 (libraries stopped_opening opening_issue octra_core octra_node_runtime octra_bootstrap octra_circle_runtime
  octra_vm octra_net octra_consensus pvac_ffi lwt.unix cohttp-lwt-unix base64 yojson zarith uri str
  digestif digestif.c mirage-crypto mirage-crypto-ec mirage-crypto-rng.unix eqaf cstruct))

(rule
 (target stopped_writer.ml)
 (action (copy %{dep:../bin/octra_node.ml} %{target})))

(executable
 (name stopped_writer)
 (modules stopped_writer)
 (libraries signer_commit_step stopped_opening opening_issue octra_core octra_node_runtime octra_bootstrap octra_circle_runtime
  octra_vm octra_net octra_consensus pvac_ffi lwt.unix cohttp-lwt-unix base64 yojson zarith uri str
  digestif digestif.c mirage-crypto mirage-crypto-ec mirage-crypto-rng.unix eqaf cstruct))

(rule
 (target stopped_store.ml)
 (action (copy %{dep:../bin/check_store.ml} %{target})))

(executable
 (name stopped_store)
 (modules stopped_store)
 (libraries archive_review stopped_opening opening_issue octra_core octra_node_runtime lwt.unix unix yojson zarith base64 digestif))

(executable
 (name opening_engine)
 (modules opening_engine)
 (libraries stopped_opening opening_issue octra_core octra_node_runtime octra_consensus base64))

(rule
 (alias stopped_archive)
 (deps archive_pin/check.py archive_pin/quorum.py archive_pin/member.py archive_pin/decisions.py archive_pin/engines.py archive_pin/positions.py
  opening_engine.exe snapshot_observer.py roster_start.py observer_link.py (source_tree ../controls/lib))
 (action (run python3 -B %{dep:archive_pin/stopped.py} %{exe:stopped_node.exe} %{exe:../bin/octra_node.exe}
  %{exe:../bin/octra_pvac_worker.exe} %{dep:stopped_opening.json} %{dep:stopped_pins.json} %{dep:stopped_stores.tar.gz}
  %{exe:stopped_writer.exe} %{exe:test_time_ready.exe} %{exe:stopped_store.exe} %{dep:../controls/start.sh})))

(rule
 (target archive_node.ml)
 (action (copy %{dep:../bin/octra_node.ml} %{target})))

(executable
 (name archive_node)
 (modules archive_node)
 (libraries archive_opening opening_issue octra_core octra_node_runtime octra_bootstrap octra_circle_runtime
  octra_vm octra_net octra_consensus pvac_ffi lwt.unix cohttp-lwt-unix base64 yojson zarith uri str
  digestif digestif.c mirage-crypto mirage-crypto-ec mirage-crypto-rng.unix eqaf cstruct))

(rule
 (target interrupted_archive.ml)
 (action (copy %{dep:../bin/octra_node.ml} %{target})))

(executable
 (name interrupted_archive)
 (modules interrupted_archive)
 (libraries signer_commit_step archive_opening opening_issue octra_core octra_node_runtime octra_bootstrap octra_circle_runtime
  octra_vm octra_net octra_consensus pvac_ffi lwt.unix cohttp-lwt-unix base64 yojson zarith uri str
  digestif digestif.c mirage-crypto mirage-crypto-ec mirage-crypto-rng.unix eqaf cstruct))

(rule
 (alias archive_pins)
 (deps (alias opening_bytes) (alias archive_pair) snapshot_observer.py roster_start.py observer_link.py (source_tree ../controls/lib))
 (action
  (run python3 -B %{dep:archive_pin/check.py} %{exe:archive_node.exe} %{exe:../bin/octra_node.exe}
   %{exe:../bin/octra_pvac_worker.exe} %{dep:archive_opening.json} %{dep:archive_pins.json} %{dep:archive_stores.tar.gz}
   %{dep:../lib/opening_input/embed.py} %{exe:../bin/check_store.exe} %{exe:interrupted_archive.exe} %{dep:vectors/predecessor.json})))

(rule
 (alias archive_parent)
 (deps archive_pin/check.py snapshot_observer.py roster_start.py observer_link.py (source_tree ../controls/lib))
 (action
  (run python3 -B %{dep:archive_pin/quorum.py} parent %{exe:archive_node.exe} %{exe:../bin/octra_pvac_worker.exe}
   %{dep:archive_opening.json} %{dep:archive_parent.tar.gz})))

(rule
 (target signer_node.ml)
 (action (copy %{dep:../bin/octra_node.ml} %{target})))

(executable
 (name signer_node)
 (modules signer_node)
 (libraries signer_opening opening_issue octra_core octra_node_runtime octra_bootstrap octra_circle_runtime
  octra_vm octra_net octra_consensus pvac_ffi lwt.unix cohttp-lwt-unix base64 yojson zarith uri str
  digestif digestif.c mirage-crypto mirage-crypto-ec mirage-crypto-rng.unix eqaf cstruct))

(rule
 (target interrupted_node.ml)
 (action (copy %{dep:../bin/octra_node.ml} %{target})))

(executable
 (name interrupted_node)
 (modules interrupted_node)
 (libraries signer_commit_step signer_opening opening_issue octra_core octra_node_runtime octra_bootstrap octra_circle_runtime
  octra_vm octra_net octra_consensus pvac_ffi lwt.unix cohttp-lwt-unix base64 yojson zarith uri str
  digestif digestif.c mirage-crypto mirage-crypto-ec mirage-crypto-rng.unix eqaf cstruct))

(rule
 (target opening_deposit.json)
 (action (run %{exe:test_time_ready.exe} --opening-deposit %{dep:signer_opening.json} %{dep:signer_pins.json} %{target})))

(rule
 (targets signer_store.ml result_review.ml)
 (action
  (progn
   (copy %{dep:../bin/check_store.ml} signer_store.ml)
   (copy %{dep:../bin/result_review.ml} result_review.ml))))

(library
 (name archive_review)
 (wrapped false)
 (modules result_review)
 (libraries octra_core octra_node_runtime lwt.unix unix yojson zarith base64 digestif))

(executable
 (name signer_store)
 (modules signer_store)
 (libraries archive_review signer_opening opening_issue octra_core octra_node_runtime lwt.unix unix yojson zarith base64 digestif))

(rule
 (target archive_store.ml)
 (action (copy %{dep:../bin/check_store.ml} %{target})))

(executable
 (name archive_store)
 (modules archive_store)
 (libraries archive_review archive_opening opening_issue octra_core octra_node_runtime lwt.unix unix yojson zarith base64 digestif))

(rule
 (alias archive_quorum)
 (deps archive_pin/check.py snapshot_observer.py roster_start.py observer_link.py (source_tree ../controls/lib))
 (action
  (run python3 -B %{dep:archive_pin/quorum.py} first %{exe:signer_node.exe} %{exe:../bin/octra_pvac_worker.exe}
   %{dep:signer_opening.json} %{dep:signer_stores.tar.gz} %{exe:test_time_ready.exe} %{dep:signer_pins.json}
   %{dep:opening_deposit.json} %{exe:signer_store.exe})))

(rule
 (alias archive_signer_restart)
 (deps archive_pin/check.py snapshot_observer.py roster_start.py observer_link.py (source_tree ../controls/lib))
 (action
  (run python3 -B %{dep:archive_pin/quorum.py} restart %{exe:signer_node.exe} %{exe:../bin/octra_pvac_worker.exe}
   %{dep:signer_opening.json} %{dep:signer_stores.tar.gz} %{exe:test_time_ready.exe} %{dep:signer_pins.json} %{dep:opening_deposit.json} %{exe:interrupted_node.exe} %{exe:../bin/history_read.exe})))

(rule
 (alias archive_signer_cut)
 (deps archive_pin/check.py snapshot_observer.py roster_start.py observer_link.py (source_tree ../controls/lib))
 (action
  (run python3 -B %{dep:archive_pin/quorum.py} cut %{exe:signer_node.exe} %{exe:../bin/octra_pvac_worker.exe}
   %{dep:signer_opening.json} %{dep:signer_stores.tar.gz} %{exe:test_time_ready.exe} %{dep:signer_pins.json} %{dep:opening_deposit.json} %{exe:interrupted_node.exe} %{exe:../bin/history_read.exe})))

(rule
 (alias archive_votes)
 (deps (alias archive_pair) archive_pin/check.py snapshot_observer.py roster_start.py observer_link.py (source_tree ../controls/lib))
 (action
  (run python3 -B %{dep:archive_pin/quorum.py} join %{exe:archive_node.exe} %{exe:../bin/octra_pvac_worker.exe}
   %{dep:archive_opening.json} %{dep:archive_stores.tar.gz})))

(rule
 (alias opening_bytes)
 (action
  (run python3 -B %{dep:archive_pin/compile.py} %{dep:../lib/opening_input/embed.py}
   %{dep:../lib/opening_input/opening_input.mli} %{ocamlc})))

(alias
 (name runtest)
 (deps (alias roster_quorum) (alias roster_parent) (alias stopped_archive) (alias archive_pins) (alias archive_votes) (alias archive_parent) (alias archive_quorum) (alias archive_signer_restart)
  (alias archive_signer_cut) (alias roster_resume) (alias roster_cut) (alias opening_exchange)))

(rule
 (alias shared_history)
 (action
  (run %{exe:shared_ready.exe} --shared-pages %{dep:record_check.py} %{exe:shared_replay.exe}
   %{exe:../bin/octra_pvac_worker.exe} %{dep:shared_opening.json} %{dep:factory.wasm})))

(rule
 (alias shared_restart)
 (deps snapshot_observer.py observer_link.py roster_start.py roster_reopen.py shared_restart/resume.py (source_tree ../controls/lib))
 (action
  (run %{exe:shared_ready.exe} --shared-node %{dep:record_check.py} %{exe:shared_replay.exe}
   %{exe:../bin/octra_pvac_worker.exe} %{dep:shared_opening.json} %{dep:factory.wasm}
   %{dep:shared_restart/check.py} %{exe:shared_node.exe} %{exe:../bin/octra_node.exe} %{exe:shared_stop_node.exe})))

(alias
 (name runtest)
 (deps (alias shared_restart)))