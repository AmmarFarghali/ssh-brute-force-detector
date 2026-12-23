"""Find SSH brute-force attacks, and spot the ones that may have worked."""

import argparse
import ipaddress
from datetime import datetime, timedelta
from pathlib import Path

from log_parser import SAMPLE_LOG, parse_log
from report import build_report, safe

THRESHOLD = 5        # this many failures...
WINDOW_MINUTES = 10  # ...within this many minutes = alert


def find_brute_force(logins, threshold=THRESHOLD, minutes=WINDOW_MINUTES, trusted_ips=()):
    """Return {ip: alert} for every IP that reached the threshold."""
    window = timedelta(minutes=minutes)
    recent_failures = {}  # ip -> its failures inside the time window
    alerts = {}           # ip -> its alert

    for login in logins:
        ip = login["ip"]

        if login["success"]:
            # An IP we already flagged just got in. That's critical, even if
            # we trust it: a trusted machine can be hacked too.
            if ip in alerts and alerts[ip]["break_in"] is None:
                alerts[ip]["severity"] = "CRITICAL"
                alerts[ip]["break_in"] = login
            continue

        # 1. Add this failure to the IP's list.
        failures = recent_failures.get(ip, []) + [login]

        # 2. Forget failures that are too old.
        failures = [f for f in failures if login["time"] - f["time"] <= window]
        recent_failures[ip] = failures

        # 3. Too many left? Raise an alert, keeping the highest count seen.
        if len(failures) >= threshold:
            if ip not in alerts:
                severity = "LOW" if ip in trusted_ips else "HIGH"
                alerts[ip] = {"severity": severity, "failures": failures, "break_in": None}
            elif len(failures) > len(alerts[ip]["failures"]):
                alerts[ip]["failures"] = failures

    return alerts


def positive_int(text):
    number = int(text)
    if number < 1:
        raise ValueError
    return number


def ip_address(text):
    return str(ipaddress.ip_address(text))


def markdown_file(text):
    # Only accept .md files, so a typo can't overwrite a log.
    path = Path(text)
    if path.suffix.lower() != ".md":
        raise ValueError
    return path


def read_options():
    """Read the settings typed after 'python detector.py'."""
    options = argparse.ArgumentParser(description="Detect SSH brute-force attacks in a log file.")
    options.add_argument("log", nargs="?", default=SAMPLE_LOG, help="log file to check")
    options.add_argument("--threshold", type=positive_int, default=THRESHOLD,
                         help="failures needed for an alert (default: %(default)s)")
    options.add_argument("--minutes", type=positive_int, default=WINDOW_MINUTES,
                         help="time window in minutes (default: %(default)s)")
    options.add_argument("--trust", type=ip_address, action="append", default=[], metavar="IP",
                         help="an IP you trust; can be used more than once")
    options.add_argument("--report", type=markdown_file, metavar="FILE.md",
                         help="also save an incident report to this file")
    return options.parse_args()


if __name__ == "__main__":
    options = read_options()
    try:
        logins = parse_log(options.log, year=datetime.now().year)
    except OSError as error:
        raise SystemExit(f"Can't read the log file: {error}")
    alerts = find_brute_force(logins, options.threshold, options.minutes, options.trust)

    for ip, alert in alerts.items():
        failures = alert["failures"]
        users = sorted({safe(f["user"]) for f in failures})
        note = " (trusted IP)" if ip in options.trust else ""
        print(f"[{alert['severity']}] possible brute force from {ip}{note}")
        print(f"  Failures:  {len(failures)}")
        print(f"  Usernames: {', '.join(users)}")
        print(f"  From {failures[0]['time']} to {failures[-1]['time']}")
        if alert["break_in"]:
            login = alert["break_in"]
            print(f"  LOGGED IN as {safe(login['user'])} at {login['time']}")
        print()

    print(f"Logins checked: {len(logins)}, alerts: {len(alerts)}")

    if options.report:
        report = build_report(alerts, Path(options.log).name, len(logins))
        try:
            options.report.write_text(report, encoding="utf-8")
        except OSError as error:
            raise SystemExit(f"Can't save the report: {error}")
        print(f"Report saved to {options.report}")
