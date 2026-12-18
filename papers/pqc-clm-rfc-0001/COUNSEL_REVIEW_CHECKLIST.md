# Paper 1 Legal & Export Counsel Review Checklist

**Target Bundle:** `papers/pqc-clm-rfc-0001/`
**Status:** Pending External Counsel Sign-Off (`ga_eligible = false`).
**Release Track:** `PAPER_FIRST_PRIVATE_IMPL` (`foss_steward_exemption_claimed = false`).

- [ ] Verify zero digital encryption source code appears in any public artifact (`15 CFR 742.15(b)`).
- [ ] Verify zero defense-controlled or restricted profile parameters appear (export-control counsel review).
- [ ] Verify zero customer, prime-contractor, or site identifiers appear.
- [ ] Verify `DFARS 252.227-7018` restrictive legends remain attached to private SBIR deliverables (not waived by Paper 1).
- [ ] Verify commercial EU `CRA` manufacturer disclosures align with Art. 14 active reporting (`2026-09-11`), 10-year technical file retention, and main enforcement (`2027-12-11`).
- [ ] Verify every benchmark table lists exact CPU, OS, build digest, `n`, `p50`, `p99.9`, and marks unmeasured targets `[TARGET]`.
- [ ] Re-run automated `paper-check` gate across every file in `papers/pqc-clm-rfc-0001/` before publication.
