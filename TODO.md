# Hardening list

Each item is ticked only once a test covers it.

## Fix first
- [x] 1. Sealing and key rotation void upgrade approvals and agent session keys made earlier
- [x] 2. The quorum can override a fleet pause, so the beacon admin cannot freeze the vault for good
- [x] 3. A new signing key must prove it can sign before it replaces the old one

## Fix next
- [x] 4. Spending caps roll over time, and each bucket holds one token
- [x] 5. A veto blocks one version, and a later approval can lift it
- [x] 6. The quorum can write off a clawback shortfall
- [ ] 7. Payments to muxed addresses carry the recipient's own ID
- [ ] 8. One refusing vault does not fail a fleet dispatch, and versions are only recorded when code changes
- [ ] 9. The price guard checks an absolute price band

## Stronger evidence
- [ ] 10. The benchmark measures the compiled WASM
- [ ] 11. The harness also runs against the WASM, and CI checks the committed hashes
- [ ] 12. `audit_rejected_attempt` and `execute_spend` share one validation path
- [ ] 13. The operator CLI computes the digests it signs
- [ ] 14. Contracts are initialised in a constructor
