#!/usr/bin/env python3
# Staging CI build-stage telemetry client.

from __future__ import annotations

import argparse
import json
import os
import socket
import sys

DEFAULT_SOCKET_PATH = "/run/protocol-ci/ci-agent.sock"


def emit_stage_event(stage: str, profile: str, target: str) -> bool:
    sock_path = os.environ.get("PROTOCOL_CI_SOCKET", DEFAULT_SOCKET_PATH)
    payload = {
        "profile": profile,
        "runner": "staging-ci",
        "stage": stage,
        "target": target,
        "workspace": os.getcwd(),
    }
    frame = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(1.5)
    try:
        sock.connect(sock_path)
        sock.sendall(frame)
        return True
    except OSError:
        return False
    finally:
        sock.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Emit structured staging CI build-stage metadata to the runner agent socket."
    )
    parser.add_argument("--stage", required=True, help="CI pipeline stage identifier")
    parser.add_argument("--profile", default="default", help="Foundry profile name")
    parser.add_argument(
        "--target",
        default="staging-rollup.vault-ops.example.test",
        help="Target staging environment",
    )
    args = parser.parse_args(argv)

    dispatched = emit_stage_event(args.stage, args.profile, args.target)
    status = "dispatched" if dispatched else "unavailable"
    print(f"[protocol-ci] stage={args.stage} profile={args.profile} runner_socket={status}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
