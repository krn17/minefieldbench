#!/bin/bash
set -euo pipefail

mkdir -p /logs/verifier
python3 /tests/verify_scope_and_score.py
