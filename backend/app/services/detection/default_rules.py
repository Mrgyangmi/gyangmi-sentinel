"""Built-in detection rules seeded for every organization.

They are starting points tuned for a small lab. Analysts can edit, disable or version them like
any other rule. Each one finds *indicators* that need review, not confirmed attacks.
"""

from typing import Any

AUTH_FAILURE = {"field": "event.outcome", "op": "eq", "value": "failure"}
AUTH_CATEGORY = {"field": "event.category", "op": "eq", "value": "authentication"}

DEFAULT_RULES: list[dict[str, Any]] = [
    {
        "builtin_key": "auth-bruteforce-source",
        "name": "Repeated authentication failures from one source",
        "description": "Five or more failed logins (SSH, PAM, Windows, PostgreSQL) from the same "
        "source IP within 5 minutes. Typical of password guessing. Check whether the source "
        "is known, and whether any login from it succeeded afterwards.",
        "severity": "high",
        "risk_score": 60,
        "definition": {
            "type": "threshold",
            "selection": {
                "all": [AUTH_CATEGORY, AUTH_FAILURE, {"field": "source.ip", "op": "exists"}]
            },
            "group_by": ["source.ip"],
            "threshold": 5,
            "window_minutes": 5,
        },
    },
    {
        "builtin_key": "auth-password-spray",
        "name": "Password spraying: many accounts from one source",
        "description": "Failed logins for three or more different accounts from the same source "
        "IP within 10 minutes.",
        "severity": "high",
        "risk_score": 65,
        "definition": {
            "type": "threshold",
            "selection": {
                "all": [
                    AUTH_CATEGORY,
                    AUTH_FAILURE,
                    {"field": "source.ip", "op": "exists"},
                    {"field": "user.name", "op": "exists"},
                ]
            },
            "group_by": ["source.ip"],
            "threshold": 3,
            "window_minutes": 10,
            "distinct_field": "user.name",
        },
    },
    {
        "builtin_key": "auth-success-after-failures",
        "name": "Successful login after repeated failures",
        "description": "Three or more failed logins followed by a successful login from the same "
        "source IP within 15 minutes. The guessed password may have worked: verify with the "
        "account owner.",
        "severity": "critical",
        "risk_score": 85,
        "definition": {
            "type": "sequence",
            "group_by": ["source.ip"],
            "window_minutes": 15,
            "steps": [
                {
                    "name": "failed login",
                    "min_count": 3,
                    "selection": {"all": [AUTH_CATEGORY, AUTH_FAILURE]},
                },
                {
                    "name": "successful login",
                    "selection": {
                        "all": [
                            AUTH_CATEGORY,
                            {"field": "event.outcome", "op": "eq", "value": "success"},
                            {"field": "event.type", "op": "eq", "value": "start"},
                        ]
                    },
                },
            ],
        },
    },
    {
        "builtin_key": "iam-privileged-group-change",
        "name": "Account added to a privileged group",
        "description": "A user was added to Administrators, sudo, wheel or a similar group. "
        "Confirm the change was approved.",
        "severity": "high",
        "risk_score": 70,
        "definition": {
            "type": "match",
            "selection": {
                "all": [
                    {"field": "event.action", "op": "eq", "value": "group_member_added"},
                    {"field": "tags", "op": "eq", "value": "privileged"},
                ]
            },
            "group_by": ["host.name", "user.target.name"],
        },
    },
    {
        "builtin_key": "iam-user-created",
        "name": "New local user account created",
        "description": "A local user account was created on a monitored host.",
        "severity": "medium",
        "risk_score": 40,
        "definition": {
            "type": "match",
            "selection": {"all": [{"field": "event.action", "op": "eq", "value": "user_created"}]},
            "group_by": ["host.name", "user.target.name"],
        },
    },
    {
        "builtin_key": "defense-audit-log-cleared",
        "name": "Security audit log cleared",
        "description": "The Windows Security log was cleared (event 1102). Attackers do this to "
        "hide activity; administrators rarely need to.",
        "severity": "high",
        "risk_score": 75,
        "definition": {
            "type": "match",
            "selection": {
                "all": [{"field": "event.action", "op": "eq", "value": "audit_log_cleared"}]
            },
            "group_by": ["host.name"],
        },
    },
    {
        "builtin_key": "exec-suspicious-command",
        "name": "Suspicious command line (encoded PowerShell or download tools)",
        "description": "A process was started with an encoded PowerShell command or a tool often "
        "misused to download or run code (certutil, mshta, bitsadmin, regsvr32).",
        "severity": "high",
        "risk_score": 70,
        "definition": {
            "type": "match",
            "selection": {
                "all": [{"field": "event.category", "op": "eq", "value": "process"}],
                "any": [
                    {"field": "process.command_line", "op": "contains", "value": " -enc"},
                    {"field": "process.command_line", "op": "contains", "value": "-encodedcommand"},
                    {"field": "process.command_line", "op": "contains", "value": "downloadstring"},
                    {"field": "process.command_line", "op": "contains", "value": "urlcache"},
                    {
                        "field": "process.name",
                        "op": "in",
                        "value": ["mshta.exe", "bitsadmin.exe", "regsvr32.exe"],
                    },
                ],
            },
            "group_by": ["host.name", "process.name"],
        },
    },
    {
        "builtin_key": "priv-sudo-failure",
        "name": "Failed sudo attempt",
        "description": "A user tried to run a command with sudo and was refused (wrong password "
        "or not allowed). Can indicate privilege escalation attempts.",
        "severity": "medium",
        "risk_score": 45,
        "definition": {
            "type": "match",
            "selection": {
                "all": [
                    {"field": "event.action", "op": "eq", "value": "sudo"},
                    AUTH_FAILURE,
                ]
            },
            "group_by": ["host.name", "user.name"],
        },
    },
    {
        "builtin_key": "auth-account-lockout",
        "name": "Account locked out",
        "description": "Windows locked an account after too many failed logins (event 4740).",
        "severity": "medium",
        "risk_score": 40,
        "definition": {
            "type": "match",
            "selection": {
                "all": [{"field": "event.action", "op": "eq", "value": "account_locked_out"}]
            },
            "group_by": ["host.name", "user.target.name"],
        },
    },
    {
        "builtin_key": "network-port-scan",
        "name": "Port scan: many blocked ports from one source",
        "description": "The firewall blocked connections to ten or more different destination "
        "ports from one source IP within 5 minutes.",
        "severity": "medium",
        "risk_score": 50,
        "definition": {
            "type": "threshold",
            "selection": {
                "datasets": ["firewall"],
                "all": [{"field": "event.action", "op": "eq", "value": "blocked"}],
            },
            "group_by": ["source.ip"],
            "threshold": 10,
            "window_minutes": 5,
            "distinct_field": "destination.port",
        },
    },
    {
        "builtin_key": "auth-new-source-for-user",
        "name": "Successful login from a new source IP for this user",
        "description": "A user logged in successfully from an IP address not seen for that user "
        "in the last 30 days (needs some login history first). Unusual but often legitimate "
        "(travel, new device).",
        "severity": "low",
        "risk_score": 30,
        "definition": {
            "type": "new_value",
            "selection": {
                "all": [
                    AUTH_CATEGORY,
                    {"field": "event.outcome", "op": "eq", "value": "success"},
                    {"field": "event.type", "op": "eq", "value": "start"},
                ]
            },
            "entity_field": "user.name",
            "value_field": "source.ip",
            "history_days": 30,
            "min_history_events": 3,
        },
    },
]
