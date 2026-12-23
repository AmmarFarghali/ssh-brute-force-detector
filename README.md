# SSH Brute Force Detector

A Python tool that reads Linux SSH logs, finds password-guessing attacks, and writes an incident report. It raises a critical alert when an attacker fails many times and then gets in.

It uses only Python's standard library, so there is nothing to install.

## Example

```
> python detector.py

[HIGH] possible brute force from 203.0.113.5
  Failures:  6
  Usernames: admin, oracle, root, test
  From 2026-12-23 09:15:02 to 2026-12-23 09:15:17

[CRITICAL] possible brute force from 198.51.100.23
  Failures:  5
  Usernames: mike
  From 2026-12-23 09:30:01 to 2026-12-23 09:30:21
  LOGGED IN as mike at 2026-12-23 09:30:26

Logins checked: 15, alerts: 2
```

See [example_report.md](example_report.md) for the full incident report.

## How it works

```mermaid
flowchart LR
    A[SSH log] --> B[Parser]
    B --> C[Count failures per IP<br>in the last 10 minutes]
    C --> D{5 or more?}
    D -- No --> E[No alert]
    D -- Yes --> F{Did that IP<br>then log in?}
    F -- No --> G[HIGH<br>or LOW if trusted]
    F -- Yes --> H[CRITICAL]
```

| File | Job |
|---|---|
| `log_parser.py` | Pulls the time, result, username and IP out of each line |
| `detector.py` | Counts failures in a sliding time window and raises alerts |
| `report.py` | Writes the incident report |
| `test_detector.py` | Automated tests |

Alerts are mapped to MITRE ATT&CK: [T1110 Brute Force](https://attack.mitre.org/techniques/T1110/) and, after a successful login, possibly [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/).

## Usage

```
python detector.py                                 # check the sample log
python detector.py path/to/auth.log                # check another log
python detector.py --report incident_report.md     # also save a report
python detector.py --threshold 8 --minutes 5       # change the limits
python detector.py sample_logs/backup_server.log --trust 192.0.2.50
```

Run the tests with `python -m unittest -v`.

## Tested on a real server

I set up an Ubuntu 26.04 server in VirtualBox and attacked it myself over SSH: 6 wrong passwords, then a successful login. The first run found **0 logins**, because newer Ubuntu versions write dates as `2026-12-23T17:17:21` and the parser only knew `Dec 23 17:17:21`. After I added the new format, the tool raised a CRITICAL alert.

The log lines are in [sample_logs/real_attack.log](sample_logs/real_attack.log), and a test checks them:

```
python detector.py sample_logs/real_attack.log
```

## Design choices

- **The threshold is a trade-off.** The default is 5 failures in 10 minutes. Raising it to 6 made the tool miss the attacker in the sample log who actually got in.
- **Trusted IPs are lowered, not ignored.** A trusted machine can be hacked too, so a login after an attack is always critical.
- **It alerts but never blocks.** Blocking automatically could lock out real users.
- **It doesn't trust usernames.** Attackers choose them, so one could contain a fake `from <ip>` to blame another machine. The parser uses the IP that SSH writes at the end of the line, and a test covers this.

## Limitations

- The real-server test was one small attack that I ran by hand in a lab, not production traffic.
- The older log date format (`Dec 23 09:15:02`) has no year, so the current year is assumed.
- Attacks that are very slow, or spread across many IPs, stay under the threshold.

## Credits

The idea comes from the project brief in [CarterPerez-dev/Cybersecurity-Projects](https://github.com/CarterPerez-dev/Cybersecurity-Projects). I built this as a learning project with help from Claude, an AI assistant.
