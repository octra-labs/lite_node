(executables
 (names relay_links relay_counts)
 (modules relay_links relay_counts relay_schedule)
 (libraries octra_net octra_consensus lwt.unix mirage-crypto-ec mirage-crypto-rng.unix))

(rule
 (alias relay)
 (action (progn (run %{exe:relay_counts.exe}) (run %{exe:relay_links.exe}))))

(alias
 (name runtest)
 (deps (alias relay)))

(rule
 (alias fanout)
 (action (run %{exe:relay_links.exe} --fanout)))

(rule
 (alias relay_frames)
 (deps (alias ../ready_refusal/runtest))
 (action (progn
  (run %{exe:relay_links.exe} --frames-direct)
  (run %{exe:relay_links.exe} --frames-copy)
  (run %{exe:relay_links.exe} --frames-own)
  (run %{exe:relay_links.exe} --frames-pressure)
  (run %{exe:relay_links.exe} --frames-role)
  (run %{exe:relay_links.exe} --credit-renew)
  (run %{exe:relay_links.exe} --frames-switch))))

(rule
 (alias service_credit)
 (action (run %{exe:relay_links.exe} --service-credit)))

(rule
 (alias choose_credit)
 (action (progn
  (run %{exe:relay_links.exe} --choose-frames)
  (run %{exe:relay_links.exe} --choose-bytes)
  (run %{exe:relay_links.exe} --choose-close))))