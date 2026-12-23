"""Step 7: automatic checks. Run them with: python -m unittest -v"""

import unittest
from datetime import datetime, timedelta

from detector import find_brute_force
from log_parser import SAMPLE_LOG, parse_line, parse_log
from report import build_report

ATTACKER = "203.0.113.5"
START = datetime(2026, 1, 1, 9, 0)


def make_login(seconds, success=False, ip=ATTACKER, user="mike"):
    """Create a pretend login, some seconds after 09:00."""
    return {"time": START + timedelta(seconds=seconds), "success": success, "user": user, "ip": ip}


def ssh_line(message, program="sshd"):
    return f"Dec 23 09:15:02 server {program}[1240]: {message}"


class ParserTests(unittest.TestCase):
    def test_reads_a_failed_login(self):
        login = parse_line(ssh_line(f"Failed password for root from {ATTACKER} port 52144 ssh2"), 2026)
        self.assertEqual(login, {"time": datetime(2026, 12, 23, 9, 15, 2),
                                 "success": False, "user": "root", "ip": ATTACKER})

    def test_reads_a_username_that_does_not_exist(self):
        login = parse_line(ssh_line(f"Failed password for invalid user admin from {ATTACKER} port 1 ssh2"), 2026)
        self.assertEqual(login["user"], "admin")

    def test_skips_lines_that_are_not_logins(self):
        self.assertIsNone(parse_line("Dec 23 09:20:00 server CRON[1]: session opened for user root", 2026))

    def test_fake_ip_in_username_does_not_fool_us(self):
        trick = "x from 192.0.2.10 port 22 ssh2"
        login = parse_line(ssh_line(f"Failed password for invalid user {trick} from {ATTACKER} port 1 ssh2"), 2026)
        self.assertEqual(login["ip"], ATTACKER)

    def test_username_with_a_space_is_not_missed(self):
        login = parse_line(ssh_line(f"Failed password for invalid user a b from {ATTACKER} port 1 ssh2"), 2026)
        self.assertIsNotNone(login)

    def test_reads_key_logins_with_a_fingerprint(self):
        login = parse_line(ssh_line("Accepted publickey for deploy from 192.0.2.10 port 1 ssh2: ED25519 SHA256:abc"), 2026)
        self.assertEqual((login["user"], login["ip"]), ("deploy", "192.0.2.10"))

    def test_reads_logs_from_newer_ssh_versions(self):
        login = parse_line(ssh_line(f"Failed password for root from {ATTACKER} port 1 ssh2", "sshd-session"), 2026)
        self.assertIsNotNone(login)

    def test_reads_the_newer_date_format(self):
        line = f"2026-12-23T17:17:21.497682+00:00 server sshd-session[1]: Failed password for root from {ATTACKER} port 1 ssh2"
        self.assertEqual(parse_line(line, 1999)["time"], datetime(2026, 12, 23, 17, 17, 21))


class DetectorTests(unittest.TestCase):
    def test_real_attack_on_my_lab_server_is_critical(self):
        alerts = find_brute_force(parse_log(SAMPLE_LOG.with_name("real_attack.log"), 2026))
        self.assertEqual(alerts["10.0.2.2"]["severity"], "CRITICAL")
        self.assertEqual(len(alerts["10.0.2.2"]["failures"]), 6)

    def test_sample_log_finds_both_attackers_and_nobody_else(self):
        alerts = find_brute_force(parse_log(SAMPLE_LOG, 2026))
        severities = {ip: alert["severity"] for ip, alert in alerts.items()}
        self.assertEqual(severities, {ATTACKER: "HIGH", "198.51.100.23": "CRITICAL"})

    def test_one_typo_is_not_an_alert(self):
        self.assertEqual(find_brute_force([make_login(0), make_login(8, success=True)]), {})

    def test_five_slow_failures_are_not_an_alert(self):
        self.assertEqual(find_brute_force([make_login(minute * 12 * 60) for minute in range(5)]), {})

    def test_five_fast_failures_are_high(self):
        alerts = find_brute_force([make_login(second) for second in range(5)])
        self.assertEqual(alerts[ATTACKER]["severity"], "HIGH")

    def test_trusted_ip_is_low(self):
        alerts = find_brute_force([make_login(second) for second in range(5)], trusted_ips=[ATTACKER])
        self.assertEqual(alerts[ATTACKER]["severity"], "LOW")

    def test_trusted_ip_that_gets_in_is_still_critical(self):
        logins = [make_login(second) for second in range(5)] + [make_login(9, success=True)]
        alerts = find_brute_force(logins, trusted_ips=[ATTACKER])
        self.assertEqual(alerts[ATTACKER]["severity"], "CRITICAL")


class ReportTests(unittest.TestCase):
    def test_most_urgent_alert_comes_first(self):
        report = build_report(find_brute_force(parse_log(SAMPLE_LOG, 2026)), "auth.log", 15)
        self.assertLess(report.index("CRITICAL"), report.index("HIGH"))

    def test_strange_usernames_are_cleaned(self):
        alerts = find_brute_force([make_login(second, user="<b>|`") for second in range(5)])
        self.assertNotIn("<b>", build_report(alerts, "auth.log", 5))


if __name__ == "__main__":
    unittest.main()
