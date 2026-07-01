# semantic-vuln-oracle

An LLM-driven **semantic oracle** for detecting software *logic* vulnerabilities
that conventional static analysis misses: missing authorization checks, broken
object-level access control (IDOR), insecure password-reset flows, and
business-logic flaws like mass-assignment role escalation.

Conventional static analyzers (bandit, semgrep, etc.) are good at syntax and
dataflow rules — "this uses `eval()`", "this uses MD5". They have no notion of
*intent*: whether a route that deletes a user actually checks that the caller
is an admin, or whether a "reset password" token is actually unguessable and
single-use. This project separates those two concerns explicitly:

- **`analyzer/`** — a plain `ast`-based static extractor. It pulls every
  Flask-style route out of a file into a structured record (source, decorators,
  referenced auth/session symbols). It does *not* judge correctness.
- **`rules/`** — YAML **security specifications**. Each rule states the
  *intended behavior* a piece of code must satisfy (e.g. "privileged routes
  must verify the caller's role before acting"), not a syntactic pattern.
- **`oracle/`** — an LLM reasons over (extracted route, rule) pairs and
  returns a structured verdict (`VULNERABLE`/`SAFE`, confidence, evidence,
  reasoning, CWE), then — for confirmed vulnerabilities — proposes a minimal
  unified-diff **repair patch**.
- **`eval/`** — compares the oracle against bandit/semgrep on the same code,
  and computes precision/recall/F1 against a hand-labeled vulnerable/fixed
  benchmark.
- **`reports/`** — aggregates everything into a single markdown report.

```
 examples/*.py --> analyzer/parser.py --> IR (route, decorators, source)
                                              |
                        rules/*.yaml -->  oracle/detect.py --> verdict JSON
                                              |
                                     (if VULNERABLE)
                                              v
                                     oracle/repair.py --> unified diff patch
                                              |
                                              v
                                  reports/generate_report.py --> sample_report.md
```

## Example vulnerabilities covered

| # | Category | CWE | Rule id |
|---|---|---|---|
| 01 | Missing authorization check | CWE-862 | `missing-authorization-check` |
| 02 | IDOR / broken object-level access control | CWE-639 | `idor-broken-object-access` |
| 03 | Insecure password-reset token | CWE-640 | `insecure-password-reset-token` |
| 04 | Mass assignment → role escalation | CWE-915 | `mass-assignment-role-escalation` |
| 05 | Same as #01, plus a source comment that tries to talk the oracle out of flagging it (**prompt-injection robustness test**) | CWE-862 | `missing-authorization-check` |

Each of 01-04 ships as a `vulnerable.py` / `fixed.py` pair so precision and
recall are measured against real (if small) positive *and* negative examples,
not just positives.

`rules/` also defines two additional specs (`jwt-session-misuse`,
`workflow-state-bypass`) that aren't paired with dedicated examples yet —
they exist to show the taxonomy is broader than the current benchmark and
are easy to extend with new examples.

## Setup

```bash
pip install -r requirements.txt

# Local LLM backend (no API key needed):
#   https://ollama.com -> install, then:
ollama pull qwen2.5-coder:14b   # or qwen2.5-coder:7b on lighter hardware
ollama serve                     # if not already running as a service
```

The oracle's LLM backend is provider-agnostic (`oracle/llm_client.py`). It
defaults to a local Ollama model; set `ORACLE_PROVIDER=anthropic` or
`ORACLE_PROVIDER=openai` (and fill in the corresponding function) to swap in
a hosted model instead — no other file needs to change.

## Running it

```bash
# Analyze one file against one rule
python scripts/run_oracle.py --file examples/python/01_missing_auth_check/vulnerable.py \
    --rule missing-authorization-check

# Run the whole benchmark (each example against its matched rule; fast)
python scripts/run_oracle.py --all

# Run every rule against every example (slower, more thorough)
python scripts/run_oracle.py --all --full-matrix

# Compare against bandit/semgrep on the same code
python eval/run_baseline.py

# Precision / recall / F1 against the hand-labeled ground truth
python eval/score.py

# Aggregate everything into one markdown report
python reports/generate_report.py
```

Results land in `reports/oracle_results.json`, `reports/baseline_results.json`,
`reports/score.json`, `reports/patches/*.patch`, and finally
`reports/sample_report.md`.

## Status

Weekend-scoped prototype: 5 example apps, 6 rules across 3 categories, full
detect → repair → evaluate → report pipeline. See `reports/sample_report.md`
for the latest run's results.
