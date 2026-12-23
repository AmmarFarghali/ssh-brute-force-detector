"""Step 6: turn alerts into an incident report a person can act on."""

import re

SEVERITY_ORDER = ["CRITICAL", "HIGH", "LOW"]

ACTIONS = {
    "CRITICAL": [
        "Contact the account owner through a trusted channel to check if the login was theirs.",
        "If it was not: disable the account or reset its password, and end its open sessions.",
        "Block the source IP.",
        "Review what the account did after logging in, and escalate to the incident response team.",
    ],
    "HIGH": [
        "Block the source IP.",
        "Check other servers for logins from the same IP.",
        "Check that SSH uses keys instead of passwords where possible.",
    ],
    "LOW": [
        "Ask the machine's owner to check for an old saved password.",
        "Confirm the machine is behaving normally.",
    ],
}


def safe(text):
    """Attackers choose the usernames, so replace anything unusual."""
    return re.sub(r"[^\w.@-]", "?", text)


def build_report(alerts, log_name, login_count):
    """Return the incident report as Markdown text."""
    ordered = sorted(alerts.items(), key=lambda item: SEVERITY_ORDER.index(item[1]["severity"]))

    lines = [
        "# SSH brute-force incident report",
        "",
        f"- **Log file:** {log_name}",
        f"- **Logins checked:** {login_count}",
        f"- **Alerts:** {len(alerts)}",
        "",
    ]

    if not alerts:
        lines.append("No brute-force activity found.")

    for ip, alert in ordered:
        failures = alert["failures"]
        login = alert["break_in"]
        users = ", ".join(sorted({safe(f["user"]) for f in failures}))

        outcome = "No successful login seen from this IP after the attack."
        techniques = "T1110 (Brute Force)"
        if login:
            outcome = (f"**Logged in as {safe(login['user'])} at {login['time']}.** "
                       "The account may be compromised.")
            techniques += ", possibly T1078 (Valid Accounts)"

        lines += [
            f"## {alert['severity']}: {safe(ip)}",
            "",
            f"- **What happened:** {len(failures)} failed logins",
            f"- **When:** {failures[0]['time']} to {failures[-1]['time']}",
            f"- **Accounts targeted:** {users}",
            f"- **Outcome:** {outcome}",
            f"- **MITRE ATT&CK:** {techniques}",
            "",
            "**Recommended actions**",
            "",
        ]
        lines += [f"{number}. {action}" for number, action in enumerate(ACTIONS[alert["severity"]], 1)]
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"
