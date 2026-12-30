"""Route new in-app events, then dispatch one bounded batch of notifications."""
import argparse
import os
from pathlib import Path
from netcontrol_host.notification_delivery import DeliveryOutbox


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=20, help="Maximum due deliveries to send")
    parser.add_argument("--automation-limit", type=int, default=100, help="Maximum source events per rule per run")
    parser.add_argument("--no-automation", action="store_true", help="Only dispatch already queued deliveries")
    args = parser.parse_args()
    data = Path(os.getenv("NETCONTROL_DATA_DIR", "/var/lib/netcontrol"))
    auth_db, network_db = data / "auth.sqlite3", data / "network.sqlite3"
    outbox = DeliveryOutbox(str(auth_db))
    if not args.no_automation:
        routed = outbox.automate_events(str(auth_db), str(network_db), args.automation_limit)
        print(f"automation_queued={routed['queued']} rules_checked={routed['rules_checked']}")
    result = outbox.dispatch_due(args.limit)
    print(f"processed={result['processed']}")


if __name__ == "__main__":
    main()
