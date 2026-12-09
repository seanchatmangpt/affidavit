# Evidence receipts: affidavit v26.12.8 records

Standing: PARTIAL
As of: 2026-12-09T04:09:56-0800

Document ID: RECEIPTS-AFFI-26.12.8. Every row below was produced by `run_receipts.py`:
the command ran, its exit code is the un-piped exit status of the process, and the key
output lines are quoted from its stdout. One row (the pack engine) is a capture written by
`pack_engine_court.sh`, quoted verbatim with its own exit codes. A receipt cannot carry the
SHA of the commit that
contains it; each row names the HEADs the courts ran against.

## 1. Subjects

| Repository | HEAD at the run | Working tree |
|---|---|---|
| `affidavit` | `e3f742da406b` | 606 changed entries (another sessions v26.12.8 work in progress) |
| `ggen_igniter` | `bf06b03e6725` | 0 changed entries |
| `fmam` | `1bda4599e09f` | 3 changed entries |
| `cgap` | `7722aaf20d9a` | 9 changed entries |
| `ggen-marketplace` | `28a5eda8765d` | 0 changed entries |
| `fnox` | `5f840e2bd4d4` | 0 changed entries |
| `arcus` | `d357fe932411` | 0 changed entries |
| `smalt` | `b8309cdb1ff4` | 0 changed entries |

## 2. Courts that ran

| Court | What it proves | Exit | Seconds | Key output |
|---|---|---|---|---|
| crosswalk merge | receipts + audits -> claims-merged.jsonl | 0 | 0.1 | receipt rows 1016 - dropped 5 = kept 1011; flips 72; missed added 200 |
| record build | work order, witness, crosswalk document, README | 0 | 0.1 | staged: work-order.ttl (digest 3838753e628b…, 103 lines), claims-crosswalk.md (542 lines), READM |
| SHACL court (pyshacl) | closed-shape admission with four planted mutants | 0 | 1.2 | work-order.ttl conforms=True shapes=753 triples<br>mutant identifier-not-uppercase conforms=False refused-as-planted=True []<br>mutant alive-without-receipt    conforms=False refused-as-planted=True ['ALIVE requires an indep<br>mutant origin-without-digest    conforms=False refused-as-planted=True ['REFUSED(NON_SEMANTIC_WO<br>mutant extra-predicate          conforms=False refused-as-planted=True [] |
| SHACL court (pack engine capture) | the semantic-jira pack's own engine: reads stage/shacl-pack-receipt.txt written by pack_engine_court.sh | 0 | 0.0 | captured: 2026-12-09T04:07:36-0800<br>mix deps.get exit=0<br>mix compile exit=0<br>exit=0<br>output: conforms True shapes_checked 27 focus_nodes 9 violations 0 unsupported 0 |
| AoQ vectors | RFC test vectors, two library paths | 0 | 0.3 | two library paths agree on the GMAC tag (Python cryptography, Node crypto); both bind OpenSSL |
| AoQ RFC build and lint | RFC assembled from parts, placeholders injected, lint | 0 | 0.0 | aoq-rfc-v26.12.8.md: 1240 lines, 81856 octets, 6 code blocks |
| AoQ RFC courts | reference constants, implementation independence, registry collisions, rule literals, row references, session model, audit ledgers | 0 | 0.7 | NOTE A: 56 reference constants checked against the RFC text<br>NOTE B: 28 implementation terms scanned over sections 1-16: 0 hits<br>NOTE C: registry affidavit-core refuse.rs is uncommitted work; not a collision authority<br>NOTE C: affidavit-core aod/refuse.rs is tracked but modified in the working tree; the HEAD blob <br>NOTE C: ggen-marketplace aoq-pack: 59 committed files scanned |
| AoQ RFC court selftest | twenty planted text mutations, each refused by court_rfc.py in a scratch copy | 0 | 15.2 | ack not an answer          exit 1  FAIL D5: rule text absent: "The initiator's Ack is not retran<br>  frame type by payload      exit 1  FAIL D5: rule text absent: 'never a handshake frame, whatev<br>  checks after the settle    exit 1  FAIL D5: rule text absent: 'run before any settle'<br>  m1 number is not a claim   exit 1  FAIL D5: rule text absent: 'is an unauthenticated claim'<br>  ack stopped by any frame   exit 1  FAIL D5: rule text absent: 'not until any frame of epoch N+ |
| AoQ session model | sections 5.5, 6.3 and 7.1 to 7.4 executed: 39 scripted networks, 46 planted rule mutations | 0 | 0.5 | scenarios: 39; baseline failures: 0<br>MODEL COURT PASS |
| reference reproduction | a git-archive copy of the AOQ4 reference at fmam 11b1d9b, built offline in isolation, reproduces the RFC frame vector and passes its own courts | 0 | 107.4 | reference: 36 test binaries, 231 passed, 0 failed<br>vector court: test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finish<br>test baselines_open_and_survive_nothing_vacuously ... ok<br>   Compiling fmam-aoq4 v26.12.8 (/Users/sac/.gemini/antigravity-cli/brain/4e39934a-a625-49f2-98e |
| AoQ census document | census tables from the content census and the extracts | 0 | 5.7 | aoq-spec-census.md: 759 lines; 242 artifacts; 105 conflicts; 96 open decisions; 132 couplings; l |
| landing stage assembly | the exact landing tree, every file hash-compared against its source | 0 | 0.1 | f3dcb4c73841c078     64791  aoq-audits/rfc-protocol-round10.audit.json<br>2985d22eceaabcd5      8445  aoq-audits/rfc-protocol-round11.audit.json<br>a8d1dd2acb5b52e7     50529  aoq-audits/rfc-protocol-round9.audit.json<br>5cbf7a14e7dc1a0d     74559  aoq-model/aoq4_session_model.py<br>5c156af2525a4d75     81903  aoq-rfc-v26.12.8.md |
| document lint | one H1, Standing and As-of lines, 100-column prose, fences, tabs, over the landing tree | 0 | 0.0 | aoq-rfc-v26.12.8.md: clean<br>aoq-spec-census.md: clean<br>6 landed documents linted, 0 findings (the witness copy is a verbatim byte copy and is exempt) |

## 3. Commands, verbatim

**crosswalk merge** (exit 0, 0.1 s)

```sh
/opt/homebrew/opt/python@3.15/bin/python3.15 merge_crosswalk.py
```

**record build** (exit 0, 0.1 s)

```sh
/opt/homebrew/opt/python@3.15/bin/python3.15 build_sjira.py
```

**SHACL court (pyshacl)** (exit 0, 1.2 s)

```sh
~/.venvs/tai-py/bin/python shacl_court.py
```

**SHACL court (pack engine capture)** (exit 0, 0.0 s)

```sh
bash pack_engine_court.sh (captured; see receipt text)
```

**AoQ vectors** (exit 0, 0.3 s)

```sh
~/.venvs/tai-py/bin/python make_vectors.py
```

**AoQ RFC build and lint** (exit 0, 0.0 s)

```sh
/opt/homebrew/opt/python@3.15/bin/python3.15 build_rfc.py
```

**AoQ RFC courts** (exit 0, 0.7 s)

```sh
/opt/homebrew/opt/python@3.15/bin/python3.15 court_rfc.py
```

**AoQ RFC court selftest** (exit 0, 15.2 s)

```sh
/opt/homebrew/opt/python@3.15/bin/python3.15 court_selftest.py
```

**AoQ session model** (exit 0, 0.5 s)

```sh
/opt/homebrew/opt/python@3.15/bin/python3.15 aoq-model/aoq4_session_model.py
```

**reference reproduction** (exit 0, 107.4 s)

```sh
cargo test --offline --no-fail-fast
```

**AoQ census document** (exit 0, 5.7 s)

```sh
/opt/homebrew/opt/python@3.15/bin/python3.15 build_census.py
```

**landing stage assembly** (exit 0, 0.1 s)

```sh
/opt/homebrew/opt/python@3.15/bin/python3.15 pack_stage.py
```

**document lint** (exit 0, 0.0 s)

```sh
document lint
```

## 4. Not run, with the reason

- `just validate` and the six courts of the release: the implementation was uncommitted work
  in a live checkout of another session; running the gate there would have built a moving
  tree and contended for its build directory. Nothing about the gate's result is claimed.
- The release implementation itself: not committed, not built, not pushed by this record.
- Any court against a committed SHA of the v26.12.8 implementation: none exists yet.
- The pack SHACL engine inside the canonical ggen_igniter checkout: its dependencies are not
  fetched there, and fetching them would mutate a checkout this record does not own. It ran
  instead from a `git archive` of that checkout at `bf06b03` in this session's scratch space
  (`pack_engine_court.sh`), which deleted its own build directories afterwards.

## 5. Standing

13 of 13 courts exited 0. The record's standing is PARTIAL: its
own courts pass, and the release it documents has not been executed on an admitted subject.
