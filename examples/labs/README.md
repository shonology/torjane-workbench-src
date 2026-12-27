# Torjane 2 labs

Each lab is one `.tj` file: a short story at the top, the attack, the fix, and
`test` blocks that check the claims.  Run them with:

```
python -m minicomp run        examples/labs/<lab>.tj     # the demo
python -m minicomp test       examples/labs/<lab>.tj     # the checks
python -m minicomp experiment examples/labs/<lab>.tj     # charts (where there are any)
python -m minicomp workbench  examples/labs/<lab>.tj     # all tools in one window
```

Everything is simulated and offline: no lab talks to a network or to real hardware.

| # | Track | Lab | File | Real-world case |
|---|---|---|---|---|
| 1.1 | Modern cryptanalysis | Hash collisions (birthday attack) | `../tj2/collision16.tj` | MD5 and SHA-1 collisions |
| 1.2 | Modern cryptanalysis | Length extension on sha256(key ‖ msg), and HMAC | `1_2_length_extension.tj` | Flickr API signatures, 2009 |
| 1.3 | Modern cryptanalysis | RSA: small e, Hastad broadcast, shared primes, Wiener (and Fermat in `../tj2/crypto_lab.tj`) | `1_3_rsa_attacks.tj` | "Mining your Ps and Qs", 2012 |
| 1.4 | Modern cryptanalysis | A repeated nonce in DSA/ECDSA gives away the key; deterministic nonces | `1_4_nonce_reuse.tj` | PlayStation 3 (2010), Android Bitcoin wallets (2013) |
| 2.1 | PQC | LWE by hand in dimension 8: elimination, brute force, Regev encryption | `2_1_lwe.tj` | the problem under ML-KEM and ML-DSA |
| 2.2 | PQC | The NTT and a toy ML-KEM (Kyber) | `2_2_ntt_toy_kyber.tj` | FIPS 203 |
| 2.3 | PQC | KyberSlash: division by a secret leaks time | `../tj2/kyberslash_lab.tj` | KyberSlash, 2024 |
| 2.4 | PQC | Decryption failures: noise and compression (du, dv) | `2_4_decryption_failures.tj` | "failure boosting" attacks, 2019 |
| 2.5 | PQC | Lattice reduction (2D Gauss) breaks a toy NTRU-style cipher | `2_5_lattice_reduction.tj` | LLL/BKZ against lattice schemes |
| 3.1 | Side channels | Timing: early-exit compare | `../tj2/kyberslash_lab.tj`, `../tj2/overflow_lab.tj` | password and MAC checks |
| 3.2 | Side channels | Cache (Flush+Reload): a secret table index leaks AES key bits | `3_2_cache_attack.tj` | Osvik, Shamir and Tromer, 2006 |
| 3.3 | Side channels | Correlation power analysis on the AES S-box | `3_3_power_analysis_aes.tj` | smart cards, ChipWhisperer |
| 3.4 | Side channels | Fault attack on RSA-CRT (Bellcore) and the verify-before-output fix | `3_4_rsa_crt_fault.tj` | TLS servers leaking keys, 2015 |
| 4.1 | Block ciphers | A toy SPN, AES-128 round by round, the avalanche effect | `4_1_spn_and_aes.tj` | FIPS 197 |
| 4.2 | Block ciphers | Modes: the ECB "penguin", CBC, CTR nonce reuse | `4_2_modes.tj` | WEP, KRACK (2017) |
| 4.3 | Block ciphers | The CBC padding oracle | `4_3_padding_oracle.tj` | ASP.NET (2010), POODLE (2014) |
| 4.4 | Block ciphers | Differential and linear cryptanalysis of the toy SPN | `4_4_differential_linear.tj` | Biham-Shamir (1990), Matsui (1993) on DES |

All 17 labs are ready.  Sizes are tiny on purpose (256-bit RSA, dimension 8
LWE, a 16-bit block cipher) so that each demo runs in a few seconds on the
VM; the maths is the same as at full size, and each lab says what the real
parameters are.

The ready-made functions the labs use come from `use` libraries in
`minicomp/lib/`: `sha256`, `aes` (the S-box, and since stage 7 full AES-128:
`aes128_expand_key`, `aes128_encrypt`, `aes128_decrypt` and the round steps),
`ntt` and `bits`.  They are plain Torjane 2
too: open them to see how they work, and run their own tests with
`python -m minicomp test minicomp/lib/aes.tj`.
