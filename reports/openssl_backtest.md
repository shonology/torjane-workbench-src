# Risk predictor v2: backtest on OpenSSL's history

*Run on 2026-12-24 against the openssl/openssl `master` branch (last commit 2026-12-23, 42,070 commits).
Commands: `python -m minicomp backtest <clone> --start 2010-01 --end 2024-12` and
`python -m minicomp risk-repo <clone> --as-of 2024-01`. Full output is in `openssl_backtest_output.txt` and `openssl_risk_2024.txt`.*

## The question

Once a year (on 1 January, from 2013 to 2024), and for each non-test `.c` file in OpenSSL: will this file get a security-fix commit in the next 24 months? A security fix is a commit whose message names a CVE.

## How look-ahead bias is avoided

- **Point-in-time features.** Each feature uses only commits made before the date. That covers the file's size at that date, its churn, its authors, its past fixes and its co-change partners.
- **Walk-forward training.** The model that scores date T is trained only on earlier dates whose 24-month outcome was already known at T. The L2 penalty is chosen on the latest of those dates, not on the test year.
- **The Brier baseline is point-in-time too.** It is the base rate seen in the training data, not the test year's actual rate.
- **Renames are followed.** A fix made in `ssl/statem/statem_srvr.c` counts for the file that had another name at the snapshot date.

## Results (12 scored years, 742 to 1,184 files a year, 11 to 47 fixed)

| Ranking | Mean AUC | Recall in top 10% of files | Recall in top 20% of files | Recall reading 20% of the code |
|---|---|---|---|---|
| **Model** (logistic regression, 9 features) | **0.81** | 0.41 | 0.57 | 0.30 |
| Model probability per KB | 0.49 | 0.06 | 0.12 | 0.36 |
| Biggest files first | 0.79 | 0.42 | 0.60 | 0.13 |
| Most changed (last 12 months) first | 0.76 | 0.30 | 0.49 | 0.26 |
| Files fixed before, first | 0.67 | 0.42 | 0.49 | **0.40** |
| Random | 0.50 | 0.11 | 0.24 | 0.23 |

- **Calibration:** the Brier score was 0.0270, against 0.0282 for always guessing the training base rate. That is a skill of +4.2%: the probabilities are slightly better than knowing nothing.
- **Out-of-sample check at 2024-01:** 5 of the model's top 15 files got a fix in 2024 or 2025. The base rate is 22 of 1,184 files (1.9%), so the top-15 hit rate of 33% is about 17 times the base rate. Those 15 files were predicted to get 5.8 fixed files between them, and 5 actually did.
- **Weights in the last model** (per standard deviation): size +0.55, partner +0.22, past fixes +0.16, commits +0.15, churn +0.13. Risky-call density is about 0.

## What this means, honestly

1. **Most of the ranking comes from file size.** The model's AUC is only 0.02 above "biggest files first". This is the usual finding in vulnerability-prediction research: big files have more code in which a bug can hide.
2. **When you count the effort of reading code, "files fixed before" is the best simple rule.** It finds 40% of the next fixes while reading 20% of the code. The model does not beat it on that measure.
3. **The pairs-divergence feature (`partner`) adds a little.** `partner` is set when a twin file got a security fix and this file did not. Taking it out lowers the AUC from 0.807 to 0.803 and the Brier skill from 4.2% to 3.1%. It is the second-largest weight. This matches a real pattern: after a fix, the copied code in a twin file often still has the same bug. The effect is small and comes from one project, so it needs more projects before it counts as a result.
4. **Risky-call counts (memcpy, n2s, ...) did not help at file level.** File-level counting is too coarse for this. The function-level tools in the workbench (check-c, the prover) are the right place for those patterns.
5. **The Absorption Ratio rose from about 0.6 (2010 to 2014) to about 0.85 (2016 to 2023).** A high Absorption Ratio means that changes across OpenSSL's directories move together more, for example during the 1.1.0 and 3.0 rewrites. Its Spearman correlation with the next year's fix commits is 0.38, but there are only 15 points and the trend dominates. Treat it as a hint.
6. **A false positive to know about:** `crypto/ec/ecp_sm2p256_table.c` ranks 9th only because it is a large generated table. A real tool should exclude generated files.

## Limits

- **The labels miss some fixes.** Fixes that do not name their CVE are missed, and commits that only mention a CVE (such as tests or changelog edits that touch a `.c` file) are counted. So the labels are noisy.
- **This is one project on one branch.** Fixes that landed only on release branches are missed.
- **Results from a single repository may not generalise.** The next step would be the same backtest on other C projects with CVE histories, such as curl, libxml2 or GnuTLS.

## Next steps worth doing

- Rank functions instead of files, using the workbench's check-c findings as features.
- Remove generated files.
- Run the backtest on several projects to see whether `partner` and "fixed before" hold up.
