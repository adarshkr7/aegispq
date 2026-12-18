# AegisPQ CAP-87 ML-DSA Soroban Footprint Benchmark

Measured in `soroban-sdk v30.0.0` default Soroban budget (`execute_spend` = canonical payload hash + domain hash + Ed25519 + CAP-87 ML-DSA + bucket cap & balance + SAC transfer).

| Scheme | PK Bytes | Sig Bytes | CPU Instructions | Memory Bytes | Fits Single Tx Budget |
|---|---:|---:|---:|---:|---|
| Hybrid Ed25519 + ML-DSA-44 | 1312 | 2420 | 3251374 | 327579 | YES |
| Hybrid Ed25519 + ML-DSA-65 | 1952 | 3309 | 4216655 | 351124 | YES |
| Hybrid Ed25519 + ML-DSA-87 | 2592 | 4627 | 5810415 | 388410 | YES |
