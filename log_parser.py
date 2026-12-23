"""Step 2: turn raw SSH log lines into data Python can work with."""

import re
from datetime import datetime
from pathlib import Path

SAMPLE_LOG = Path(__file__).parent / "sample_logs" / "auth.log"

# Each (?P<name>...) captures one part of the line and gives it a name.
# Attackers choose the username, so it may contain a fake "from <ip>".
# We match to the end of the line, so the IP we keep is the one SSH wrote last.
LOGIN_PATTERN = re.compile(
    r"^(?P<time>\w{3}\s+\d+ \d{2}:\d{2}:\d{2}"             # Dec 23 09:15:02, or
    r"|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\S*) "           # 2026-12-23T09:15:02.123456+00:00
    r"\S+ sshd(?:-session)?\[\d+\]: "                     # server sshd[1240]:
    r"(?P<result>Failed|Accepted) \S+ for (?:invalid user )?"  # Failed password for
    r"(?P<user>.*) "                                       # root
    r"from (?P<ip>\S+) port \d+ ssh2(?:: .*)?$"            # from 203.0.113.5 port 52144 ssh2
)


def parse_time(text, year):
    """Read either date format as the server's own clock time."""
    if text[0].isdigit():
        return datetime.fromisoformat(text).replace(microsecond=0, tzinfo=None)
    # The older format has no year, so we have to supply it.
    return datetime.strptime(f"{year} {text}", "%Y %b %d %H:%M:%S")


def parse_line(line, year):
    """Return the login details from one line, or None if it isn't a login."""
    match = LOGIN_PATTERN.search(line)
    if match is None:
        return None

    return {
        "time": parse_time(match["time"], year),
        "success": match["result"] == "Accepted",
        "user": match["user"],
        "ip": match["ip"],
    }


def parse_log(path, year):
    """Return every login found in a log file, in order."""
    logins = []
    with open(path, encoding="utf-8", errors="replace") as log_file:
        for line in log_file:
            login = parse_line(line, year)
            if login is not None:
                logins.append(login)
    return logins


if __name__ == "__main__":
    logins = parse_log(SAMPLE_LOG, year=datetime.now().year)
    for login in logins:
        result = "SUCCESS" if login["success"] else "FAILED"
        print(f"{login['time']}  {result:<8} {login['user']:<8} {login['ip']}")
    print(f"\nLogins found: {len(logins)}")
