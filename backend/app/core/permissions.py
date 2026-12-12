"""Permission catalogue and built-in role definitions.

Permissions are `resource:action` strings. Roles are stored in the database and linked to
permissions, so organizations can add custom roles later without code changes.
"""

PERMISSIONS: dict[str, str] = {
    "users:read": "View users, their roles and login history",
    "users:write": "Create, update, deactivate users and assign roles",
    "roles:read": "View roles and permissions",
    "sessions:revoke": "Revoke user sessions",
    "audit:read": "View the audit trail",
    "settings:read": "View organization settings",
    "settings:write": "Change organization settings",
    # Reserved for later phases; seeded now so roles are stable.
    "events:read": "Search security events and logs",
    "events:ingest": "Submit security events (collectors and agents)",
    "sources:read": "View log sources, ingestion status and ingestion failures",
    "sources:write": "Create log sources, rotate their keys and apply retention",
    "rules:read": "View detection rules",
    "rules:write": "Create and change detection rules",
    "alerts:read": "View alerts",
    "alerts:write": "Assign, acknowledge, resolve and suppress alerts",
    "incidents:read": "View incidents",
    "incidents:write": "Create and manage incidents, notes and evidence",
    "endpoints:read": "View endpoints and agents",
    "endpoints:write": "Enroll and manage endpoints",
    "network:read": "View network monitoring data",
    "intel:read": "View threat intelligence",
    "intel:write": "Manage threat indicators and feeds",
    "mitre:read": "View MITRE ATT&CK mappings and coverage",
    "mitre:write": "Manage MITRE ATT&CK mappings",
    "response:read": "View response playbooks and executions",
    "response:request": "Request a response action",
    "response:approve": "Approve or reject disruptive response actions",
    "reports:read": "View and download reports",
    "reports:write": "Generate and schedule reports",
}

_READ_ONLY = sorted(p for p in PERMISSIONS if p.endswith(":read") and p != "audit:read")

BUILTIN_ROLES: dict[str, tuple[str, list[str]]] = {
    "admin": ("Full administrative access to the organization", sorted(PERMISSIONS)),
    "analyst": (
        "Investigates events, triages alerts and manages incidents",
        sorted(
            set(_READ_ONLY) - {"users:read", "settings:read"}
            | {
                "alerts:write",
                "incidents:write",
                "rules:write",
                "intel:write",
                "mitre:write",
                "response:request",
                "reports:write",
            }
        ),
    ),
    "viewer": (
        "Read-only access to security data and reports",
        sorted(set(_READ_ONLY) - {"users:read", "roles:read", "settings:read"}),
    ),
}
