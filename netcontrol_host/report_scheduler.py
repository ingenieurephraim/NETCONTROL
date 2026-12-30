"""Dispatch due scheduled NETCONTROL report emails; invoke from cron/systemd."""
from __future__ import annotations
import argparse
import os


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=20)
    args = parser.parse_args()
    # Importing the app initializes its stores and attaches the report scheduler.
    from netcontrol_host.main import app
    result = app.state.run_due_report_schedules(args.limit)
    for item in result["results"]:
        print(f"schedule={item['id']} status={item['status']}")
    print(f"checked={result['checked']}")


if __name__ == "__main__":
    main()
