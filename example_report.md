# SSH brute-force incident report

- **Log file:** auth.log
- **Logins checked:** 15
- **Alerts:** 2

## CRITICAL: 198.51.100.23

- **What happened:** 5 failed logins
- **When:** 2026-12-23 09:30:01 to 2026-12-23 09:30:21
- **Accounts targeted:** mike
- **Outcome:** **Logged in as mike at 2026-12-23 09:30:26.** The account may be compromised.
- **MITRE ATT&CK:** T1110 (Brute Force), possibly T1078 (Valid Accounts)

**Recommended actions**

1. Contact the account owner through a trusted channel to check if the login was theirs.
2. If it was not: disable the account or reset its password, and end its open sessions.
3. Block the source IP.
4. Review what the account did after logging in, and escalate to the incident response team.

## HIGH: 203.0.113.5

- **What happened:** 6 failed logins
- **When:** 2026-12-23 09:15:02 to 2026-12-23 09:15:17
- **Accounts targeted:** admin, oracle, root, test
- **Outcome:** No successful login seen from this IP after the attack.
- **MITRE ATT&CK:** T1110 (Brute Force)

**Recommended actions**

1. Block the source IP.
2. Check other servers for logins from the same IP.
3. Check that SSH uses keys instead of passwords where possible.
