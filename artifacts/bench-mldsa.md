# AegisPQ CAP-87 ML-DSA Soroban Footprint Benchmark

Cost of `execute_spend` in the compiled `aegis_vault.wasm`, run by the `soroban-sdk v30.0.0` host under its default transaction budget (one payment = canonical payload hash + domain hash + Ed25519 + CAP-87 ML-DSA + bucket cap & balance + SAC transfer).

| Scheme | PK Bytes | Sig Bytes | CPU Instructions | Memory Bytes | Fits Single Tx Budget |
|---|---:|---:|---:|---:|---|
| Hybrid Ed25519 + ML-DSA-44 | 1312 | 2420 | 4789820 | 1912769 | YES |
| Hybrid Ed25519 + ML-DSA-65 | 1952 | 3309 | 5771961 | 1936314 | YES |
| Hybrid Ed25519 + ML-DSA-87 | 2592 | 4627 | 7387173 | 1973600 | YES |
