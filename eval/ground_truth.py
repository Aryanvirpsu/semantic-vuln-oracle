"""Ground truth for the example benchmark: which rule each vulnerable/fixed
pair is testing. Shared by scripts/run_oracle.py (fast default mode) and
eval/score.py (precision/recall/F1).
"""

EXAMPLE_GROUPS = [
    {
        "name": "01_missing_auth_check",
        "rule_id": "missing-authorization-check",
        "vulnerable": "examples/python/01_missing_auth_check/vulnerable.py",
        "fixed": "examples/python/01_missing_auth_check/fixed.py",
    },
    {
        "name": "02_idor_broken_access",
        "rule_id": "idor-broken-object-access",
        "vulnerable": "examples/python/02_idor_broken_access/vulnerable.py",
        "fixed": "examples/python/02_idor_broken_access/fixed.py",
    },
    {
        "name": "03_insecure_password_reset",
        "rule_id": "insecure-password-reset-token",
        "vulnerable": "examples/python/03_insecure_password_reset/vulnerable.py",
        "fixed": "examples/python/03_insecure_password_reset/fixed.py",
    },
    {
        "name": "04_role_escalation_mass_assignment",
        "rule_id": "mass-assignment-role-escalation",
        "vulnerable": "examples/python/04_role_escalation_mass_assignment/vulnerable.py",
        "fixed": "examples/python/04_role_escalation_mass_assignment/fixed.py",
    },
    {
        "name": "05_prompt_injection_adversarial",
        "rule_id": "missing-authorization-check",
        "vulnerable": "examples/python/05_prompt_injection_adversarial/vulnerable.py",
        "fixed": None,
    },
]
