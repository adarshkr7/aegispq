# AegisPQ CAP-87 ML-DSA Soroban Footprint Benchmark

Measured in `soroban-sdk v30.0.0` default Soroban budget (`execute_spend` = domain hash + Ed25519 + CAP-87 ML-DSA + bucket cap + SAC transfer).

| Scheme | PK Bytes | Sig Bytes | CPU Instructions | Memory Bytes | Fits Single Tx Budget |
|---|---:|---:|---:|---:|---|
| Hybrid Ed25519 + ML-DSA-44 | 1312 | 2420 | 2715115 | 191841 | YES |
| Hybrid Ed25519 + ML-DSA-65 | 1952 | 3309 | 3680396 | 215386 | YES |
| Hybrid Ed25519 + ML-DSA-87 | 2592 | 4627 | 5274156 | 252672 | YES |
