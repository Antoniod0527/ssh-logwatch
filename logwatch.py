#!/usr/bin/env python3
"""
logwatch.py

Reads a Linux auth.log and finds IPs that are hammering SSH with failed logins.
Also flags any IP that eventually got in after failing a bunch, since that's
the one you actually care about.

usage:
    python3 logwatch.py /var/log/auth.log
    python3 logwatch.py sample/auth.log --threshold 3 --csv report.csv
"""

import argparse
import csv
import re
import sys
from collections import defaultdict

FAILED = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\d{1,3}(?:\.\d{1,3}){3})")
INVALID = re.compile(r"Invalid user (\S+) from (\d{1,3}(?:\.\d{1,3}){3})")
ACCEPTED = re.compile(r"Accepted (?:password|publickey) for (\S+) from (\d{1,3}(?:\.\d{1,3}){3})")


def parse(lines):
    """Go through the log and build up stats per IP."""
    stats = defaultdict(lambda: {"fails": 0, "users": set(), "first": None, "last": None, "success": []})

    for line in lines:
        # syslog timestamp is the first 15 chars, e.g. "Dec  9 14:02:11"
        stamp = line[:15]

        m = FAILED.search(line)
        if m:
            user, ip = m.groups()
            s = stats[ip]
            s["fails"] += 1
            s["users"].add(user)
            s["first"] = s["first"] or stamp
            s["last"] = stamp
            continue

        # "Invalid user" lines show up next to the failed ones, so just track the username
        m = INVALID.search(line)
        if m:
            user, ip = m.groups()
            stats[ip]["users"].add(user)
            continue

        m = ACCEPTED.search(line)
        if m:
            user, ip = m.groups()
            # only matters if this IP had failures before it got in
            if stats[ip]["fails"] > 0:
                stats[ip]["success"].append((stamp, user))

    return stats


def flag(stats, threshold):
    """Return the IPs over the threshold, worst first."""
    hits = [(ip, s) for ip, s in stats.items() if s["fails"] >= threshold]
    return sorted(hits, key=lambda x: x[1]["fails"], reverse=True)


def print_report(hits, threshold):
    if not hits:
        print(f"no IPs with {threshold}+ failed logins")
        return

    print(f"{'IP':<16} {'FAILS':>5}  {'USERS':>5}  FIRST            LAST")
    for ip, s in hits:
        print(f"{ip:<16} {s['fails']:>5}  {len(s['users']):>5}  {s['first']}  {s['last']}")

    # the scary ones
    for ip, s in hits:
        for stamp, user in s["success"]:
            print(f"\n!! {ip} logged in as '{user}' at {stamp} after {s['fails']} failed attempts")


def write_csv(hits, path):
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["ip", "failed_attempts", "unique_users", "users_tried", "first_seen", "last_seen", "got_in"])
        for ip, s in hits:
            w.writerow([ip, s["fails"], len(s["users"]), " ".join(sorted(s["users"])),
                        s["first"], s["last"], "yes" if s["success"] else "no"])


def main():
    ap = argparse.ArgumentParser(description="find SSH brute force attempts in auth.log")
    ap.add_argument("logfile")
    ap.add_argument("--threshold", type=int, default=5, help="failed logins before an IP gets flagged (default 5)")
    ap.add_argument("--csv", help="also save results to this csv file")
    args = ap.parse_args()

    try:
        with open(args.logfile, errors="ignore") as f:
            stats = parse(f)
    except FileNotFoundError:
        sys.exit(f"can't find {args.logfile}")
    except PermissionError:
        sys.exit(f"no permission to read {args.logfile} (try sudo)")

    hits = flag(stats, args.threshold)
    print_report(hits, args.threshold)

    if args.csv:
        write_csv(hits, args.csv)
        print(f"\nsaved {args.csv}")


if __name__ == "__main__":
    main()
