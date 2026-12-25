"""Privileged entry point, installed root-owned on the VPS."""
import json
from pathlib import Path
import sys
from .engine import Controller
from .protocol import decode, Rejected, MAX_REQUEST


def main():
    if len(sys.argv) != 3:
        print("Expected fixed application and environment", file=sys.stderr)
        return 2
    try:
        payload = decode(sys.stdin.buffer.read(MAX_REQUEST + 1))
        result = Controller(sys.argv[1], sys.argv[2], Path("/etc/infra-deploy/apps"),
                            Path("/var/lib/infra-deploy")).handle(payload)
        print(json.dumps(result, separators=(",", ":")))
        return 0
    except Rejected as exc:
        print(f"infra-deploy: {exc}", file=sys.stderr)
        return 1
    except (OSError, TypeError, ValueError):
        print("infra-deploy: operator configuration or state failure", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
