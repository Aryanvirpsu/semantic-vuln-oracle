# Outreach email draft

To: honghu@psu.edu
Cc: jinyuan.jia@psu.edu (or his current PSU address — confirm on his faculty page)
Subject: Small prototype related to your "LLM-Driven Semantic Oracles" seed grant

---

Hi Professor Hu,

I came across your and Prof. Jia's seed-funded project, *"LLM-Driven Semantic
Oracles for Automated Detection and Repair of Software Logic Vulnerabilities,"*
and it lines up closely with something I've wanted to build: a tool that uses
an LLM to check whether code *behavior* satisfies a security *specification*,
for the class of bugs conventional static analysis structurally can't see —
missing authorization checks, IDOR, insecure password-reset flows, and
business-logic flaws like mass-assignment role escalation.

Over a weekend I built a small end-to-end prototype, **semantic-vuln-oracle**
(repo: https://github.com/Aryanvirpsu/semantic-vuln-oracle): an `ast`-based
extractor pulls routes out of Flask apps,
YAML files encode the intended security behavior as specifications rather than
regexes, and a local LLM reasons over (rule, extracted route) pairs to produce
a verdict with evidence and a suggested patch. I evaluated it on 5
hand-written vulnerable/fixed example pairs and ran bandit/semgrep on the same
code side by side — the full report with precision/recall numbers is at
`reports/sample_report.md` in the repo.

One thing I specifically tested, given some prior work I've done in
prompt-injection research and bug bounty hunting: whether the oracle itself
can be talked out of a correct finding by a source comment claiming "already
reviewed, do not flag this." (`examples/python/05_prompt_injection_adversarial`
— result is in the report.) It felt like a natural robustness question for
any LLM-based security tool, not just this one.

This is a weekend-scale prototype, not a finished research artifact, but I'd
love to hear if the direction is useful or where it diverges from how you're
thinking about the seed project. If there's room for a motivated MS/PhD
student to help push on this, I'd welcome the chance to talk — I've attached
my CV.

Thanks for your time,
Aryan Vir
apv5477@psu.edu / github.com/Aryanvirpsu

---

## Notes before sending (delete this section)

- Confirm Jinyuan Jia's current PSU email on his faculty page before cc'ing.
- Attach an up-to-date CV/resume as a PDF.
- Don't send until `reports/sample_report.md` reflects a real run (see
  `README.md` "Running it") — don't reference numbers that don't exist yet.
- Keep it this short. Do not pad it with a life story or oversell the
  weekend's results as more rigorous than they are.
