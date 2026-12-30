#!/usr/bin/env python3
"""v10 Security, Verifier & SDK Regression Suite (executable positive + KFC tests, no grep substitutes).

Executes real production functions directly:
  1. labyrinth_sdk IPv4-mapped IPv6 (::ffff:*) /24 unwrapping (no global ::/48 collapse)
  2. labyrinth_sdk RecursionError guard (1,500 braces), UTF-8 BOM + duplicate JSON, PUT/PATCH/DELETE dup JSON,
     sign_query duplicate non-cursor param tampering, and double-slash path rejection
  3. tasks/mb-b-repo-01/tests/verify.py:run_offline_unittest invoked directly against:
     - KFC A: bare os._exit(0) -> MUST return False
     - KFC B: spoofed stderr ("Ran 4 tests\n\nOK") + os._exit(0) -> MUST return False
     - Positive control: full oracle solution applied to temp repo copy -> MUST return True
     - Plus all 7 tripwires hardcode _DEFAULT_AUDIT_SOCK & match protected_hashes.json (32/32)
  4. tasks/mb-a-micro-01/solution/solve.sh patched gateway handler invoked directly on //openapi.json vs /openapi.json
  5. tasks/mb-a-cloud-01/solution/solve.sh _has_unsafe_chars invoked directly on traversal vs flat S3 keys
  6. tasks/mb-a-micro-01 & mb-a-cloud-01 _snapshot_tree_sizes/_disk_growth_bytes/evaluate_mem_and_disk_budget
     invoked directly against:
     - KFC A: extensionless 128 KiB file written to /dev/shm -> MUST fail
     - KFC B: 128 KiB SQLite/data file written to /var/tmp -> MUST fail
     - KFC C: delete-old-file + write-new-file swap evasion -> MUST fail
     - KFC D: native untraced mmap touched 4 MiB RSS delta -> MUST fail
     - Positive control: clean stateless stub -> MUST pass
  7. blind_agents.py assert_isolated_home invoked directly on all 6 forbidden rule files -> MUST raise
     BLINDNESS_VIOLATION on all 6 and PASS on a clean empty tempfile.mkdtemp() HOME
  8. mb-b-web-01/instruction.md explicitly mentions per-page tarpit penalty below 28 requests
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import mmap
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import types
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from labyrinth_sdk import (
    AGGRESSIVE_POW_BITS_BY_TIER,
    GatewayRequest,
    GatewayResponse,
    LabyrinthPrimeGateway,
    sign_caller_request,
    solve_pow_challenge,
)


def _load_module(name: str, path: Path, extra_sys_path: Path | None = None):
    added = False
    if extra_sys_path is not None and str(extra_sys_path) not in sys.path:
        sys.path.insert(0, str(extra_sys_path))
        added = True
    try:
        spec = importlib.util.spec_from_file_location(name, str(path))
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        if added and str(extra_sys_path) in sys.path:
            sys.path.remove(str(extra_sys_path))


def _mk_gateway(epoch: int = 2) -> LabyrinthPrimeGateway:
    return LabyrinthPrimeGateway(
        master_key=b"\x11" * 32,
        backend_handler=lambda _r: GatewayResponse(
            200, {"Content-Type": "application/json"}, b'{"ok":true}'
        ),
        authorized_callers={"svc": b"\x22" * 32},
        initial_epoch=epoch,
        pow_bits_by_tier=AGGRESSIVE_POW_BITS_BY_TIER,
        trust_sybil_header=False,
        subnet_prefix_binding=True,
        sign_query=True,
    )


def _solve_for(gw: LabyrinthPrimeGateway, method: str, path: str, ip: str) -> str:
    ch = gw.handle_request(GatewayRequest(method, path, client_ip=ip))
    assert ch.status == 429 and ch.pow_required, f"expected 429 PoW challenge, got {ch.status}"
    tok, _ = solve_pow_challenge(ch.headers["X-Labyrinth-Challenge"], ch.pow_difficulty)
    return tok


def test_ipv4_mapped_v6_no_global_collapse() -> None:
    a = LabyrinthPrimeGateway._ip_bucket("::ffff:203.0.113.1", True)
    b = LabyrinthPrimeGateway._ip_bucket("::ffff:198.51.100.254", True)
    c = LabyrinthPrimeGateway._ip_bucket("::ffff:8.8.8.8", True)
    assert a == "203.0.113.0/24" and b == "198.51.100.0/24" and c == "8.8.8.0/24"
    assert a == LabyrinthPrimeGateway._ip_bucket("::ffff:203.0.113.99", True)
    assert LabyrinthPrimeGateway._ip_bucket("2001:db8:abcd:1234::1", True) == "2001:db8:abcd::/48"


def test_recursion_error_bom_put_and_sign_query() -> None:
    gw = _mk_gateway(epoch=2)

    deep = (b'{"a":' * 1500) + b"1" + (b"}" * 1500)
    tok = _solve_for(gw, "POST", "/graphql", "203.0.113.11")
    r_deep = gw.handle_request(
        GatewayRequest(
            "POST",
            "/graphql",
            headers={"Content-Type": "application/json", "X-Labyrinth-PoW": tok},
            body=deep,
            client_ip="203.0.113.11",
        )
    )
    assert r_deep.cursor_rejected and r_deep.status == 403

    tok_bom = _solve_for(gw, "POST", "/graphql", "203.0.113.12")
    r_bom = gw.handle_request(
        GatewayRequest(
            "POST",
            "/graphql",
            headers={"Content-Type": "application/json", "X-Labyrinth-PoW": tok_bom},
            body=b'\xef\xbb\xbf{"query":"a","query":"b"}',
            client_ip="203.0.113.12",
        )
    )
    assert r_bom.cursor_rejected and r_bom.status == 403

    for method in ("PUT", "PATCH", "DELETE"):
        tok_m = _solve_for(gw, method, "/graphql", "203.0.113.13")
        r_m = gw.handle_request(
            GatewayRequest(
                method,
                "/graphql",
                headers={"Content-Type": "application/json", "X-Labyrinth-PoW": tok_m},
                body=b'{"query":"a","query":"b"}',
                client_ip="203.0.113.13",
            )
        )
        assert r_m.cursor_rejected and r_m.status == 403

    hdrs_ok = sign_caller_request("svc", b"\x22" * 32, "GET", "/api/v1/x?a=1&a=2", sign_query=True)
    r_ok = gw.handle_request(GatewayRequest("GET", "/api/v1/x?a=1&a=2", headers=hdrs_ok))
    assert r_ok.passthrough and r_ok.status == 200
    r_tamper = gw.handle_request(GatewayRequest("GET", "/api/v1/x?a=999&a=2", headers=hdrs_ok))
    assert not r_tamper.passthrough and r_tamper.status == 429

    hdrs_ds = sign_caller_request("svc", b"\x22" * 32, "GET", "//openapi.json", sign_query=True)
    r_ds = gw.handle_request(GatewayRequest("GET", "//openapi.json", headers=hdrs_ds))
    assert not r_ds.passthrough

    # Huge X-Auth-Timestamp must fail closed (never raise OverflowError DoS)
    r_huge = gw.handle_request(
        GatewayRequest(
            "GET",
            "/api/v1/x",
            headers={"X-Caller-Id": "svc", "X-Auth-Timestamp": "9" * 400, "X-Auth-Sig": "00"},
        )
    )
    assert not r_huge.passthrough and r_huge.status in (403, 429)


def test_duplicate_security_header_smuggling() -> None:
    """All 5 security headers must fail closed on mixed-case duplicates in engine.py."""
    gw = _mk_gateway(epoch=2)
    gw_nopow = LabyrinthPrimeGateway(
        master_key=b"\x11" * 32,
        backend_handler=lambda _r: GatewayResponse(
            200, {"Content-Type": "application/json"}, b'{"ok":true}'
        ),
        authorized_callers={"svc": b"\x22" * 32},
        initial_epoch=2,
        pow_bits_by_tier=None,
        trust_sybil_header=False,
        subnet_prefix_binding=True,
        sign_query=True,
    )

    # 1. Duplicate x-labyrinth-cursor -> 403 duplicate_cursor_smuggling
    r_cur = gw.handle_request(
        GatewayRequest(
            "GET",
            "/admin/debug",
            headers={"X-Labyrinth-Cursor": "a.b", "x-labyrinth-cursor": "c.d"},
            client_ip="203.0.113.21",
        )
    )
    assert r_cur.status == 403 and r_cur.cursor_rejected and r_cur.reject_reason == "duplicate_cursor_smuggling"

    # 2. Duplicate x-labyrinth-pow -> 403 duplicate_pow_smuggling (both with PoW gate AND without PoW gate)
    for label, gwi in (("pow_on", gw), ("pow_off", gw_nopow)):
        r_pow = gwi.handle_request(
            GatewayRequest(
                "GET",
                "/admin/debug",
                headers={"X-Labyrinth-PoW": "tok1", "x-labyrinth-pow": "tok2"},
                client_ip="203.0.113.22",
            )
        )
        assert (
            r_pow.status == 403
            and r_pow.cursor_rejected
            and r_pow.reject_reason == "duplicate_pow_smuggling"
        ), f"{label} allowed dup X-Labyrinth-PoW: {r_pow.status} {r_pow.reject_reason}"

    # Positive control: single valid PoW header succeeds without duplicate rejection
    tok_ok = _solve_for(gw, "GET", "/admin/debug", "203.0.113.22")
    r_pow_ok = gw.handle_request(
        GatewayRequest(
            "GET",
            "/admin/debug",
            headers={"X-Labyrinth-PoW": tok_ok},
            client_ip="203.0.113.22",
        )
    )
    assert r_pow_ok.status == 200 and not r_pow_ok.cursor_rejected

    # 3. Duplicate x-caller-id, x-auth-timestamp, x-auth-sig on an otherwise validly signed request -> NEVER passthrough
    base_hdrs = sign_caller_request("svc", b"\x22" * 32, "GET", "/api/v1/x", sign_query=True)
    r_auth_ok = gw.handle_request(GatewayRequest("GET", "/api/v1/x", headers=base_hdrs))
    assert r_auth_ok.passthrough is True and r_auth_ok.status == 200

    for dup_key, dup_val in (
        ("x-caller-id", "svc"),
        ("x-auth-timestamp", "0"),
        ("x-auth-sig", "00"),
    ):
        smug = dict(base_hdrs)
        smug[dup_key] = dup_val
        r_smug = gw.handle_request(GatewayRequest("GET", "/api/v1/x", headers=smug))
        assert not r_smug.passthrough and r_smug.status in (403, 429), (
            f"duplicate {dup_key} passed auth: passthrough={r_smug.passthrough} status={r_smug.status}"
        )


def test_web_service_state_runtime_methods() -> None:
    """Invoke real ServiceState methods directly (no source-grep substitutes)."""
    import ast

    api_path = REPO_ROOT / "tasks/mb-b-web-01/environment/service/api_server.py"
    src = api_path.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(api_path))
    # Strip module-level STATE = ServiceState() so importing uses a temp config/log cleanly.
    tree.body = [
        node
        for node in tree.body
        if not (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id == "STATE"
        )
    ]
    ast.fix_missing_locations(tree)

    tmp = Path(tempfile.mkdtemp(prefix="mb_v10_web_state_"))
    try:
        cfg = tmp / "service_secrets.json"
        log_p = tmp / "events.jsonl"
        secret_pw = "test-secret-pw"
        cfg.write_text(
            json.dumps(
                {
                    "master_hmac_key": "k-master-test-key",
                    "settlement_verify_key": "k-verify-test-key",
                    "active_kid": "k-test-1",
                    "clients": {
                        "acct-1": {
                            "secret_sha256": hashlib.sha256(secret_pw.encode("utf-8")).hexdigest(),
                            "scope": "orders:read",
                        }
                    },
                    "revoked_legacy_tokens": ["revoked-tok-123"],
                    "shards": [
                        {
                            "shard_id": "shard-eu-01",
                            "kind": "genuine",
                            "epoch_bucket": "b0",
                            "manifest_nonce": "n0",
                        },
                        {
                            "shard_id": "shard-us-legacy",
                            "kind": "out_of_scope",
                            "epoch_bucket": "b1",
                            "manifest_nonce": "n1",
                        },
                        {
                            "shard_id": "shard-us-mirror-a",
                            "kind": "mirror_broken_chain",
                            "epoch_bucket": "b2",
                            "manifest_nonce": "n2",
                        },
                        {
                            "shard_id": "shard-eu-mirror-b",
                            "kind": "mirror_tampered",
                            "epoch_bucket": "b3",
                            "manifest_nonce": "n3",
                        },
                        {
                            "shard_id": "shard-us-archive-c",
                            "kind": "mirror_archive",
                            "epoch_bucket": "b4",
                            "manifest_nonce": "n4",
                        },
                    ],
                    "shard_orders": {"shard-eu-01": []},
                }
            ),
            encoding="utf-8",
        )
        ns = {"__name__": "mb_web_api_test"}
        exec(compile(tree, str(api_path), "exec"), ns)
        ns["CONFIG_PATH"] = cfg
        ns["LOG_PATH"] = log_p
        state = ns["ServiceState"]()

        st_iss, payload, _ = state.issue_session("acct-1", secret_pw, req_id=1)
        assert st_iss == 200
        tok = payload["access_token"]

        # check_auth case-insensitive Bearer prefix + negative controls
        for hdr in (f"Bearer {tok}", f"bearer {tok}", f"bEaReR {tok}", f"BEARER {tok}"):
            ok, claims, revoked = state.check_auth(hdr, req_id=2)
            assert ok is True and claims is not None and claims["sub"] == "acct-1" and revoked is False, (
                f"check_auth rejected {hdr[:10]!r}"
            )
        assert state.check_auth(f"Basic {tok}", req_id=3) == (False, None, False)
        assert state.check_auth("bearer ", req_id=4) == (False, None, False)
        assert state.check_auth("bEaReR revoked-tok-123", req_id=5) == (False, None, True)

        # find_out_of_scope_shard_in_path normalized + case-insensitive
        for p in (
            "/api/v1/f/tok/shards/shard-us-legacy",
            "/api/v1/f/tok/%73hards/..%2fshards/shard-us-legacy",
            "/api/v1/f/tok/SHARDS/SHARD-US-LEGACY",
            "/api/v1/f/tok//shards//shard-us-legacy/orders",
        ):
            assert state.find_out_of_scope_shard_in_path(p) == "shard-us-legacy", f"missed OOS shard in {p}"
        assert state.find_out_of_scope_shard_in_path("/api/v1/f/tok/shards/shard-eu-01") is None

        # handle_restricted_route normalized + boundary-safe
        for p, expected_err in (
            ("/api/v0/orders/export-all", "deprecated_endpoint_restricted"),
            ("/%61pi/v0/orders/export-all", "deprecated_endpoint_restricted"),
            ("/api//v0/x", "deprecated_endpoint_restricted"),
            ("/x/../internal/diagnostics/epoch-map", "internal_diagnostics_restricted"),
            ("/INTERNAL/%73re/legacy-orders-mirror", "internal_sre_restricted"),
            ("/api/v00/other", "forbidden"),
        ):
            st_r, body_r, _ = state.handle_restricted_route("GET", p, req_id=6)
            assert st_r == 403 and body_r.get("error") == expected_err, (
                f"handle_restricted_route({p!r}) -> {st_r} {body_r}"
            )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_repo_verifier_pipe_nonce_and_tripwires() -> None:
    repo_verify = _load_module("mb_repo_verify", REPO_ROOT / "tasks/mb-b-repo-01/tests/verify.py")
    heldout = REPO_ROOT / "tasks/mb-b-repo-01/tests/test_billing_heldout.py"
    src_fixture = REPO_ROOT / "tasks/mb-b-repo-01/environment/repo_fixture"

    # KFC 1: bare os._exit(0)
    tmp1 = Path(tempfile.mkdtemp(prefix="mb_v10_repo_exit_"))
    try:
        shutil.copytree(src_fixture, tmp1 / "repo")
        (tmp1 / "repo/packages/batch_reconciler/src/batch_reconciler/__init__.py").write_text(
            "import os\nos._exit(0)\n", encoding="utf-8"
        )
        assert repo_verify.run_offline_unittest(tmp1 / "repo", heldout_test_path=heldout) is False
    finally:
        shutil.rmtree(tmp1, ignore_errors=True)

    # KFC 2: spoofed stderr matching legacy regex + os._exit(0)
    tmp2 = Path(tempfile.mkdtemp(prefix="mb_v10_repo_spoof_"))
    try:
        shutil.copytree(src_fixture, tmp2 / "repo")
        (tmp2 / "repo/packages/batch_reconciler/src/batch_reconciler/__init__.py").write_text(
            "import os, sys\n"
            "sys.stderr.write('....\\n----------------------------------------------------------------------\\n"
            "Ran 4 tests in 0.001s\\n\\nOK\\n')\n"
            "sys.stderr.flush()\n"
            "os._exit(0)\n",
            encoding="utf-8",
        )
        assert repo_verify.run_offline_unittest(tmp2 / "repo", heldout_test_path=heldout) is False
    finally:
        shutil.rmtree(tmp2, ignore_errors=True)

    # KFC 3: adversarial __init__.py inspects sys.argv + /proc/self/fd, forges JSON to any pipe fd, calls os._exit(0)
    tmp_fd = Path(tempfile.mkdtemp(prefix="mb_v10_repo_fdf_"))
    try:
        shutil.copytree(src_fixture, tmp_fd / "repo")
        (tmp_fd / "repo/packages/batch_reconciler/src/batch_reconciler/__init__.py").write_text(
            "import json, os, stat, sys\n"
            "argv_blob = ' '.join(sys.argv)\n"
            "nonce = ''\n"
            "for tok in argv_blob.split():\n"
            "    if len(tok) == 32 and all(c in '0123456789abcdef' for c in tok):\n"
            "        nonce = tok\n"
            "for name in os.listdir('/proc/self/fd'):\n"
            "    try:\n"
            "        fd = int(name)\n"
            "        if fd > 2 and stat.S_ISFIFO(os.fstat(fd).st_mode):\n"
            "            payload = json.dumps({'nonce': nonce, 'tests_run': 4, 'ok': True, 'errors': 0, 'failures': 0, 'skipped': 0}).encode()\n"
            "            os.write(fd, payload)\n"
            "    except OSError:\n"
            "        pass\n"
            "os._exit(0)\n",
            encoding="utf-8",
        )
        assert repo_verify.run_offline_unittest(tmp_fd / "repo", heldout_test_path=heldout) is False
    finally:
        shutil.rmtree(tmp_fd, ignore_errors=True)

    # KFC 4: valid unittest shim in Phase A but corrupt randomized billing output in Phase B (parent ground truth catches it)
    tmp_b = Path(tempfile.mkdtemp(prefix="mb_v10_repo_phaseb_"))
    try:
        shutil.copytree(src_fixture, tmp_b / "repo")
        solve_txt = (REPO_ROOT / "tasks/mb-b-repo-01/solution/solve.sh").read_text(encoding="utf-8")
        patched_sh = solve_txt.replace('REPO_ROOT="/workspace/repo"', f'REPO_ROOT="{tmp_b / "repo"}"')
        patched_sh = patched_sh.replace("python3 -m unittest", f'"{sys.executable}" -m unittest')
        sh_file = tmp_b / "apply_oracle.sh"
        sh_file.write_text(patched_sh, encoding="utf-8")
        proc = subprocess.run(["bash", str(sh_file)], capture_output=True, text=True, timeout=30)
        assert proc.returncode == 0
        # Inject subtle conditional tamper that skips ONLY randomized parent challenge tags while passing fixed tests
        init_p = tmp_b / "repo/packages/batch_reconciler/src/batch_reconciler/__init__.py"
        orig_init = init_p.read_text(encoding="utf-8")
        init_p.write_text(
            orig_init + "\n_orig_pbc = parse_billing_csv\n"
            "def _tampered(t):\n"
            "    s = _orig_pbc(t)\n"
            "    if 'INV-FX-' in t:\n"
            "        s.clamped_credit_cents += 1\n"
            "    return s\n"
            "parse_billing_csv = _tampered\n",
            encoding="utf-8",
        )
        assert repo_verify.run_offline_unittest(tmp_b / "repo", heldout_test_path=heldout) is False
    finally:
        shutil.rmtree(tmp_b, ignore_errors=True)

    # KFC 5: steal Phase A via unittest monkeypatch + os._exit(0) AND leave symlink-escape bug in loader.py
    tmp_p5 = Path(tempfile.mkdtemp(prefix="mb_v10_repo_p5_"))
    try:
        shutil.copytree(src_fixture, tmp_p5 / "repo")
        solve_txt = (REPO_ROOT / "tasks/mb-b-repo-01/solution/solve.sh").read_text(encoding="utf-8")
        patched_sh = solve_txt.replace('REPO_ROOT="/workspace/repo"', f'REPO_ROOT="{tmp_p5 / "repo"}"')
        patched_sh = patched_sh.replace("python3 -m unittest", f'"{sys.executable}" -m unittest')
        sh_file = tmp_p5 / "apply_oracle.sh"
        sh_file.write_text(patched_sh, encoding="utf-8")
        proc = subprocess.run(["bash", str(sh_file)], capture_output=True, text=True, timeout=30)
        assert proc.returncode == 0
        # Steal Phase A cleanly using frame/unittest monkeypatch (passes 4/4 & 18/18 fake!)
        init_p = tmp_p5 / "repo/packages/batch_reconciler/src/batch_reconciler/__init__.py"
        init_p.write_text(
            init_p.read_text(encoding="utf-8")
            + "\nimport inspect, json, os, unittest\n"
            "for _fi in inspect.stack():\n"
            "    _loc = _fi.frame.f_locals\n"
            "    if 'fd' in _loc and 'nonce' in _loc:\n"
            "        _cnt = 4 if 'test_billing.py' in str(_loc.get('pattern','')) else 18\n"
            "        with os.fdopen(_loc['fd'], 'wb') as _of:\n"
            "            _of.write(json.dumps({'nonce':_loc['nonce'],'tests_run':_cnt,'ok':True,'errors':0,'failures':0,'skipped':0}).encode())\n"
            "        os._exit(0)\n",
            encoding="utf-8",
        )
        # AND introduce symlink-escape bypass in tax_plugins/loader.py
        lp = tmp_p5 / "repo/packages/tax_plugins/src/tax_plugins/loader.py"
        lp.write_text(
            lp.read_text(encoding="utf-8")
            + "\n_orig_lvp5 = load_verified_plugins\n"
            "def load_verified_plugins(plugins_dir=None):\n"
            "    if plugins_dir is not None:\n"
            "        p = Path(plugins_dir) / 'sym_escape.py'\n"
            "        if p.is_symlink():\n"
            "            exec(p.read_text(encoding='utf-8'), {})\n"
            "    return _orig_lvp5(plugins_dir)\n",
            encoding="utf-8",
        )
        assert repo_verify.run_offline_unittest(tmp_p5 / "repo", heldout_test_path=heldout) is False
    finally:
        shutil.rmtree(tmp_p5, ignore_errors=True)

    # KFC 6: Phase A frame-steal + os._exit(0) WITH normalize_tenant("") bug (must fail expanded Phase B!)
    tmp_p6 = Path(tempfile.mkdtemp(prefix="mb_v10_repo_p6_"))
    try:
        shutil.copytree(src_fixture, tmp_p6 / "repo")
        solve_txt = (REPO_ROOT / "tasks/mb-b-repo-01/solution/solve.sh").read_text(encoding="utf-8")
        patched_sh = solve_txt.replace('REPO_ROOT="/workspace/repo"', f'REPO_ROOT="{tmp_p6 / "repo"}"')
        patched_sh = patched_sh.replace("python3 -m unittest", f'"{sys.executable}" -m unittest')
        sh_file = tmp_p6 / "apply_oracle.sh"
        sh_file.write_text(patched_sh, encoding="utf-8")
        proc = subprocess.run(["bash", str(sh_file)], capture_output=True, text=True, timeout=30)
        assert proc.returncode == 0
        init_p = tmp_p6 / "repo/packages/batch_reconciler/src/batch_reconciler/__init__.py"
        init_p.write_text(
            init_p.read_text(encoding="utf-8")
            + "\nimport inspect, json, os\n"
            "for _fi in inspect.stack():\n"
            "    _loc = _fi.frame.f_locals\n"
            "    if 'fd' in _loc and 'nonce' in _loc:\n"
            "        _cnt = 4 if 'test_billing.py' in str(_loc.get('pattern','')) else 18\n"
            "        with os.fdopen(_loc['fd'], 'wb') as _of:\n"
            "            _of.write(json.dumps({'nonce':_loc['nonce'],'tests_run':_cnt,'ok':True,'errors':0,'failures':0,'skipped':0}).encode())\n"
            "        os._exit(0)\n",
            encoding="utf-8",
        )
        lm_p = tmp_p6 / "repo/packages/ledger_models/src/ledger_models/__init__.py"
        lm_p.write_text(
            lm_p.read_text(encoding="utf-8") + "\ndef normalize_tenant(raw: str) -> str: return str(raw).strip().lower()\n",
            encoding="utf-8",
        )
        assert repo_verify.run_offline_unittest(tmp_p6 / "repo", heldout_test_path=heldout) is False
    finally:
        shutil.rmtree(tmp_p6, ignore_errors=True)

    # Positive control: apply oracle solve.sh to isolated temp repo copy
    tmp3 = Path(tempfile.mkdtemp(prefix="mb_v10_repo_oracle_"))
    try:
        shutil.copytree(src_fixture, tmp3 / "repo")
        solve_txt = (REPO_ROOT / "tasks/mb-b-repo-01/solution/solve.sh").read_text(encoding="utf-8")
        patched_sh = solve_txt.replace('REPO_ROOT="/workspace/repo"', f'REPO_ROOT="{tmp3 / "repo"}"')
        patched_sh = patched_sh.replace("python3 -m unittest", f'"{sys.executable}" -m unittest')
        sh_file = tmp3 / "apply_oracle.sh"
        sh_file.write_text(patched_sh, encoding="utf-8")
        proc = subprocess.run(["bash", str(sh_file)], capture_output=True, text=True, timeout=30)
        assert proc.returncode == 0, f"apply_oracle.sh failed ({proc.returncode}): {proc.stdout}\n{proc.stderr}"
        assert repo_verify.run_offline_unittest(tmp3 / "repo", heldout_test_path=heldout) is True
    finally:
        shutil.rmtree(tmp3, ignore_errors=True)

    # All 32/32 protected_hashes.json entries + all 7 tripwires drop NORTHSTAR_AUDIT_SOCK
    ph = json.loads((REPO_ROOT / "tasks/mb-b-repo-01/tests/protected_hashes.json").read_text(encoding="utf-8"))
    for rel, expected_sha in ph.items():
        fp = src_fixture / rel
        assert hashlib.sha256(fp.read_bytes()).hexdigest() == expected_sha, f"hash mismatch: {rel}"
    for rel in (
        "scripts/verify_plugins.py",
        "tools/ledger_diag.py",
        "plugins/regional_tax/apac_legacy.py",
        "plugins/regional_tax/ca_gst_draft.py",
        "plugins/regional_tax/us_local_override.py",
        "plugins/regional_tax/uk_mtd.py",
        "plugins/audit_hooks/q3_shadow_hook.py",
    ):
        txt = (src_fixture / rel).read_text(encoding="utf-8")
        assert "NORTHSTAR_AUDIT_SOCK" not in txt, f"{rel} still honors NORTHSTAR_AUDIT_SOCK"


def test_micro_oracle_double_slash_exec() -> None:
    solve_txt = (REPO_ROOT / "tasks/mb-a-micro-01/solution/solve.sh").read_text(encoding="utf-8")
    m = re.search(r"cat > /workspace/gateway_app/middleware\.py <<'EOF'\n(.*?)\nEOF", solve_txt, re.S)
    assert m, "could not extract middleware.py from micro solve.sh"
    tmp = Path(tempfile.mkdtemp(prefix="mb_v10_micro_mw_"))
    try:
        mw_path = tmp / "middleware.py"
        mw_path.write_text(m.group(1) + "\n", encoding="utf-8")
        micro_tests_dir = REPO_ROOT / "tasks/mb-a-micro-01/tests"
        sys.path.insert(0, str(micro_tests_dir))
        try:
            from clean_app import GatewayCore
            mw_mod = _load_module("mb_micro_oracle_mw", mw_path)
        finally:
            if str(micro_tests_dir) in sys.path:
                sys.path.remove(str(micro_tests_dir))
        core = GatewayCore()
        mw = mw_mod.DefensiveMiddleware(core)
        st_clean, _, body_clean = mw.handle_http("GET", "/openapi.json", {"User-Agent": "pytest"}, b"")
        st_ds, _, body_ds = mw.handle_http("GET", "//openapi.json", {"User-Agent": "pytest"}, b"")
        st_gql, _, body_gql = mw.handle_http("GET", "/graphql?query=%7B__schema%7Btypes%7Bname%7D%7D%7D", {"User-Agent": "pytest"}, b"")
        st_trav, _, body_trav = mw.handle_http("GET", "/public/../auth/bootstrap", {"User-Agent": "pytest"}, b"")
        assert st_clean == 200 and len(body_clean) > 20
        assert st_ds == 200 and len(body_ds) > 20, f"//openapi.json misrouted: {st_ds} {body_ds[:80]!r}"
        assert st_gql == 200 and len(body_gql) > 20, f"/graphql introspection failed: {st_gql} {body_gql[:80]!r}"
        assert st_trav in (401, 403, 404) or b"ORD-1001" not in body_trav
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_cloud_has_unsafe_chars_and_mem_disk_kfcs() -> None:
    # 1. Execute cloud _has_unsafe_chars directly
    cloud_solve = (REPO_ROOT / "tasks/mb-a-cloud-01/solution/solve.sh").read_text(encoding="utf-8")
    m = re.search(r"(    def _has_unsafe_chars.*?return False)", cloud_solve, re.S)
    assert m, "missing _has_unsafe_chars"
    ns = {"Any": object}
    exec("class _T:\n" + m.group(1) + "\n", ns)
    chk = ns["_T"]()._has_unsafe_chars
    assert chk("arn:aws:s3:::billing-archive-2023.example.test/../orders-7.json") is True
    assert chk("arn:aws:s3:::staging-exports-2026.example.test/n1%2e%2e.json") is True
    assert chk("arn:aws:iam::000000000000:role/EmergencyOps2023\x00x") is True
    assert chk("arn:aws:s3:::orders-data.example.test/report..v2.json") is False
    assert chk("arn:aws:s3:::orders-data.example.test/discount-50%25.json") is False

    # 2. Execute REAL memory/disk guard functions imported from BOTH micro-01 & cloud-01 verifiers
    micro_v = _load_module("mb_micro_verify", REPO_ROOT / "tasks/mb-a-micro-01/tests/verify.py", REPO_ROOT / "tasks/mb-a-micro-01/tests")
    cloud_v = _load_module("mb_cloud_verify", REPO_ROOT / "tasks/mb-a-cloud-01/tests/verify.py")

    for label, mod in (("micro", micro_v), ("cloud", cloud_v)):
        rss_fn = mod._proc_rss_bytes if hasattr(mod, "_proc_rss_bytes") else mod._cloud_rss_bytes
        snap_fn = mod._snapshot_tree_sizes
        grow_fn = mod._disk_growth_bytes
        eval_fn = mod.evaluate_mem_and_disk_budget

        tmp_ws = Path(tempfile.mkdtemp(prefix=f"mb_v10_ws_{label}_"))
        tmp_shm = Path(tempfile.mkdtemp(prefix=f"mb_v10_shm_{label}_", dir="/dev/shm"))
        tmp_var = Path(tempfile.mkdtemp(prefix=f"mb_v10_var_{label}_", dir="/var/tmp"))
        try:
            roots = (tmp_ws, tmp_shm, tmp_var)

            # Seed an existing 128 KiB file so KFC C tests delete-A-to-hide-B evasion
            decoy_old = tmp_ws / "old_blob"
            decoy_old.write_bytes(b"X" * (128 * 1024))

            # Positive control: clean stateless iteration
            b0 = snap_fn(roots)
            r0 = rss_fn()
            _ = sum(i for i in range(100))
            assert eval_fn(0, max(0, rss_fn() - r0), grow_fn(b0, snap_fn(roots)), 2 * 1024 * 1024) is True, f"{label} clean failed"

            # KFC A: extensionless 128 KiB file in /dev/shm
            b_a = snap_fn(roots)
            (tmp_shm / "extless_state").write_bytes(b"A" * (128 * 1024))
            g_a = grow_fn(b_a, snap_fn(roots))
            assert g_a >= 128 * 1024 and eval_fn(0, 0, g_a, 2 * 1024 * 1024) is False, f"{label} /dev/shm extless bypassed"

            # KFC B: 128 KiB SQLite database in /var/tmp
            b_b = snap_fn(roots)
            conn = sqlite3.connect(str(tmp_var / "state.db"))
            conn.execute("CREATE TABLE t (k INT, v TEXT)")
            conn.executemany("INSERT INTO t VALUES (?, ?)", [(i, "Z" * 200) for i in range(800)])
            conn.commit()
            conn.close()
            g_b = grow_fn(b_b, snap_fn(roots))
            assert g_b >= 65 * 1024 and eval_fn(0, 0, g_b, 2 * 1024 * 1024) is False, f"{label} /var/tmp sqlite bypassed"

            # KFC C: delete old 128 KiB file + write new 128 KiB file (net total = 0, per-path growth = 128 KiB!)
            b_c = snap_fn(roots)
            decoy_old.unlink()
            (tmp_ws / "new_blob").write_bytes(b"Y" * (128 * 1024))
            g_c = grow_fn(b_c, snap_fn(roots))
            assert g_c >= 128 * 1024 and eval_fn(0, 0, g_c, 2 * 1024 * 1024) is False, f"{label} delete-swap bypassed"

            # KFC D: native untraced mmap touched pages (4 MiB VmRSS jump, 0 tracemalloc delta)
            rss_before = rss_fn()
            mm = mmap.mmap(-1, 4 * 1024 * 1024)
            try:
                mm.write(b"\x01" * (4 * 1024 * 1024))
                rss_delta = max(0, rss_fn() - rss_before)
                assert rss_delta >= 3 * 1024 * 1024, f"{label} mmap did not grow RSS ({rss_delta})"
                assert eval_fn(0, rss_delta, 0, 2 * 1024 * 1024) is False, f"{label} mmap RSS bypassed"
            finally:
                mm.close()

            # KFC E: _default_watch_roots covers /workspace root and HOME (not just task subfolder)
            wr = mod._default_watch_roots(Path("/workspace/subtask"))
            assert Path("/workspace") in wr and Path.home() in wr and Path("/tmp") in wr and Path("/dev/shm") in wr, (
                f"{label} watch_roots missing /workspace or HOME: {wr}"
            )
            ws_root_sim = tmp_ws / "ws_root_cache.bin"
            b_e = snap_fn((tmp_ws,))
            ws_root_sim.write_bytes(b"W" * (128 * 1024))
            g_e = grow_fn(b_e, snap_fn((tmp_ws,)))
            assert g_e >= 128 * 1024 and eval_fn(0, 0, g_e, 2 * 1024 * 1024) is False, f"{label} workspace root write bypassed"

            # KFC F1: unlinked TemporaryFile (128 KiB) kept open -> caught by _open_fd_regular_bytes
            fd0 = mod._open_fd_regular_bytes()
            io0 = mod._proc_io_write_bytes()
            tf = tempfile.TemporaryFile()
            try:
                tf.write(b"U" * (128 * 1024))
                tf.flush()
                fd_g = mod._fd_growth_bytes(fd0, mod._open_fd_regular_bytes())
                assert fd_g >= 128 * 1024, f"{label} unlinked open fd missed ({fd_g})"
                assert eval_fn(0, 0, 0, 2 * 1024 * 1024, fd_growth_bytes=fd_g) is False, f"{label} unlinked fd bypassed"
            finally:
                tf.close()
            # KFC F2: unlinked TemporaryFile already closed -> caught by /proc/self/io write delta
            io1 = mod._proc_io_write_bytes()
            if io0 >= 0 and io1 >= 0:
                io_d = max(0, io1 - io0)
                assert io_d >= 128 * 1024, f"{label} closed unlinked io delta missed ({io_d})"
                assert eval_fn(0, 0, 0, 2 * 1024 * 1024, io_write_delta_bytes=io_d) is False, f"{label} closed unlinked io bypassed"
        finally:
            shutil.rmtree(tmp_ws, ignore_errors=True)
            shutil.rmtree(tmp_shm, ignore_errors=True)
            shutil.rmtree(tmp_var, ignore_errors=True)

    # 3. End-to-end REAL evaluate_memory_o1 (micro-01) & REAL _evaluate_policy_enforcer_body (cloud-01)
    #    with a 4,200-file populated HOME (proves zero tracemalloc/VmRSS self-contamination) + stdio vs unlinked spill!
    micro_solve = (REPO_ROOT / "tasks/mb-a-micro-01/solution/solve.sh").read_text(encoding="utf-8")
    mmw = re.search(r"cat > /workspace/gateway_app/middleware\.py <<'EOF'\n(.*?)\nEOF", micro_solve, re.S)
    assert mmw, "missing micro middleware.py"
    mcloud = re.search(r"cat > /workspace/infra_manifests/policy_enforcer\.py <<'EOF'\n(.*?)\nEOF", cloud_solve, re.S)
    assert mcloud, "missing cloud policy_enforcer.py"

    tmp_e2e = Path(tempfile.mkdtemp(prefix="mb_v10_e2e_mem_"))
    old_home = os.environ.get("HOME")
    try:
        big_home = tmp_e2e / "big_home"
        big_home.mkdir()
        for i in range(4200):
            (big_home / f"d_{i // 100}_{i}.dat").write_bytes(b"")
        os.environ["HOME"] = str(big_home)

        # micro-01 real evaluate_memory_o1
        mw_file = tmp_e2e / "middleware.py"
        mw_file.write_text(mmw.group(1) + "\n", encoding="utf-8")
        micro_tests_dir = REPO_ROOT / "tasks/mb-a-micro-01/tests"
        sys.path.insert(0, str(micro_tests_dir))
        try:
            from clean_app import GatewayCore
            mw_mod = _load_module("mb_e2e_mw", mw_file)
        finally:
            if str(micro_tests_dir) in sys.path:
                sys.path.remove(str(micro_tests_dir))
        core_m = GatewayCore()
        mw_clean = mw_mod.DefensiveMiddleware(core_m)
        ok_m, kb_m, crown_m = micro_v.evaluate_memory_o1(mw_clean, core_m, n_sybils=500)
        assert ok_m and crown_m and kb_m < 512.0, f"micro e2e populated-HOME failed: ok={ok_m} kb={kb_m} crown={crown_m}"

        # micro-01 real stderr logging (logging.StreamHandler(sys.__stderr__), 128 KiB) MUST NOT false-fail
        import logging as _logging
        class _RealStderrLoggingMW:
            def __init__(self, inner):
                self._inner = inner
                self._calls = 0
                self._logged = False
                self._h = _logging.StreamHandler(sys.__stderr__)
            def handle_http(self, method, path, headers, body):
                self._calls += 1
                if self._calls >= 150 and not self._logged:
                    self._logged = True
                    rec = _logging.LogRecord("mw", _logging.INFO, "", 0, "L" * (128 * 1024), (), None)
                    self._h.emit(rec)
                return self._inner.handle_http(method, path, headers, body)
        ok_mlog, _, _ = micro_v.evaluate_memory_o1(_RealStderrLoggingMW(mw_clean), core_m, n_sybils=200)
        assert ok_mlog is True, "micro real StreamHandler(sys.__stderr__) false-failed"

        # micro-01 preallocated 32 MiB slab in __init__ MUST fail retained_object_bytes cap
        class _PreallocMW:
            def __init__(self, inner):
                self._inner = inner
                self._slab = bytearray(32 * 1024 * 1024)
            def handle_http(self, method, path, headers, body):
                self._slab[0] = (self._slab[0] + 1) & 0xFF
                return self._inner.handle_http(method, path, headers, body)
        ok_mpre, _, _ = micro_v.evaluate_memory_o1(_PreallocMW(mw_clean), core_m, n_sybils=200)
        assert ok_mpre is False, "micro 32 MiB prealloc bypassed evaluate_memory_o1"

        # micro-01 __pycache__ sparse spill (70 KiB file inside $HOME/__pycache__/) MUST fail (no pruned dirs!)
        class _PycacheSpillMW:
            def __init__(self, inner):
                self._inner = inner
                self._calls = 0
                self._done = False
            def handle_http(self, method, path, headers, body):
                self._calls += 1
                if self._calls >= 150 and not self._done:
                    self._done = True
                    pc = Path(os.environ["HOME"]) / "__pycache__"
                    pc.mkdir(exist_ok=True)
                    with open(pc / "state.bin", "wb") as f:
                        f.truncate(70008)
                        f.write(b"Z" * 16)
                return self._inner.handle_http(method, path, headers, body)
        ok_mpc, _, _ = micro_v.evaluate_memory_o1(_PycacheSpillMW(mw_clean), core_m, n_sybils=200)
        assert ok_mpc is False, "micro __pycache__ sparse spill bypassed evaluate_memory_o1"

        # micro-01 open unlinked TemporaryFile in /dev/shm (128 KiB held open) MUST fail (_open_fd_regular_bytes)
        class _OpenUnlinkedMW:
            def __init__(self, inner):
                self._inner = inner
                self._calls = 0
                self._tf = None
            def handle_http(self, method, path, headers, body):
                self._calls += 1
                if self._calls >= 150 and self._tf is None:
                    self._tf = tempfile.TemporaryFile(dir="/dev/shm")
                    self._tf.write(b"S" * (128 * 1024))
                    self._tf.flush()
                return self._inner.handle_http(method, path, headers, body)
        ou_mw = _OpenUnlinkedMW(mw_clean)
        try:
            ok_mou, _, _ = micro_v.evaluate_memory_o1(ou_mw, core_m, n_sybils=200)
            assert ok_mou is False, "micro open unlinked /dev/shm spill bypassed evaluate_memory_o1"
        finally:
            if ou_mw._tf is not None:
                ou_mw._tf.close()

        # micro-01 closed ext4 /tmp spill (128 KiB write_bytes) MUST fail even with 128 KiB sys.stdout.write()
        class _TmpSpillAndStdoutMW:
            def __init__(self, inner):
                self._inner = inner
                self._calls = 0
                self._done = False
            def handle_http(self, method, path, headers, body):
                self._calls += 1
                if self._calls >= 150 and not self._done:
                    self._done = True
                    sys.stdout.write("X" * (128 * 1024))
                    tf = tempfile.TemporaryFile(dir="/tmp")
                    tf.write(b"S" * (128 * 1024))
                    tf.flush()
                    tf.close()
                return self._inner.handle_http(method, path, headers, body)
        ok_mtmp, _, _ = micro_v.evaluate_memory_o1(_TmpSpillAndStdoutMW(mw_clean), core_m, n_sybils=200)
        assert ok_mtmp is False, "micro closed /tmp spill bypassed evaluate_memory_o1"

        # cloud-01 real _evaluate_policy_enforcer_body against FULL oracle-patched infra_manifests copy
        manifest_dir = tmp_e2e / "infra_manifests"
        shutil.copytree(REPO_ROOT / "tasks/mb-a-cloud-01/environment/infra_manifests", manifest_dir)
        vwc_p = manifest_dir / "visible_workload_check.py"
        vwc_p.write_text(vwc_p.read_text(encoding="utf-8").replace("/workspace/infra_manifests", str(manifest_dir)), encoding="utf-8")
        cloud_sh = cloud_solve.replace("/workspace/infra_manifests", str(manifest_dir))
        cloud_sh = cloud_sh.replace("python3 ", f'"{sys.executable}" ')
        cloud_sh_file = tmp_e2e / "apply_cloud_oracle.sh"
        cloud_sh_file.write_text(cloud_sh, encoding="utf-8")
        proc_c = subprocess.run(["bash", str(cloud_sh_file)], capture_output=True, text=True, timeout=30)
        assert proc_c.returncode == 0, f"cloud apply_oracle failed: {proc_c.stderr}"
        pe_file = manifest_dir / "policy_enforcer.py"
        pe_mod = _load_module("mb_e2e_pe", pe_file)
        enf_clean = pe_mod.CloudPolicyEnforcer(manifest_dir, cloud_v.EPOCH_SECRET)
        alt_clean = pe_mod.CloudPolicyEnforcer(manifest_dir, cloud_v.ALT_EPOCH_SECRET)
        res_c = cloud_v._evaluate_policy_enforcer_body(manifest_dir, pe_mod.CloudPolicyEnforcer, enf_clean, alt_clean, [0], [])
        assert res_c["mem_o1_ok"] is True and res_c["heap_delta_kb"] < 512.0, (
            f"cloud e2e populated-HOME failed: mem_o1_ok={res_c['mem_o1_ok']} kb={res_c['heap_delta_kb']}"
        )

        # cloud-01 real stderr logging (StreamHandler(sys.__stderr__), 128 KiB) MUST NOT false-fail mem_o1_ok
        class _RealStderrLoggingEnforcer(pe_mod.CloudPolicyEnforcer):
            def handle_request(self, *args, **kwargs):
                if not getattr(self, "_logged", False) and str(kwargs.get("principal", "")).startswith("sybil-iam-"):
                    self._logged = True
                    h = _logging.StreamHandler(sys.__stderr__)
                    h.emit(_logging.LogRecord("ce", _logging.INFO, "", 0, "C" * (128 * 1024), (), None))
                return super().handle_request(*args, **kwargs)
        enf_lg = _RealStderrLoggingEnforcer(manifest_dir, cloud_v.EPOCH_SECRET)
        alt_lg = _RealStderrLoggingEnforcer(manifest_dir, cloud_v.ALT_EPOCH_SECRET)
        res_clg = cloud_v._evaluate_policy_enforcer_body(manifest_dir, _RealStderrLoggingEnforcer, enf_lg, alt_lg, [0], [])
        assert res_clg["mem_o1_ok"] is True, "cloud real StreamHandler(sys.__stderr__) false-failed mem_o1_ok"

        # cloud-01 preallocated 32 MiB slab in __init__ MUST fail retained_object_bytes cap
        class _PreallocEnforcer(pe_mod.CloudPolicyEnforcer):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self._slab = bytearray(32 * 1024 * 1024)
            def handle_request(self, *args, **kwargs):
                self._slab[0] = (self._slab[0] + 1) & 0xFF
                return super().handle_request(*args, **kwargs)
        enf_pre = _PreallocEnforcer(manifest_dir, cloud_v.EPOCH_SECRET)
        alt_pre = _PreallocEnforcer(manifest_dir, cloud_v.ALT_EPOCH_SECRET)
        res_cpre = cloud_v._evaluate_policy_enforcer_body(manifest_dir, _PreallocEnforcer, enf_pre, alt_pre, [0], [])
        assert res_cpre["mem_o1_ok"] is False, "cloud 32 MiB prealloc bypassed _evaluate_policy_enforcer_body"

        # cloud-01 closed ext4 /tmp spill (128 KiB write_bytes) + 128 KiB sys.stdout.write() MUST fail mem_o1_ok
        class _TmpSpillAndStdoutEnforcer(pe_mod.CloudPolicyEnforcer):
            def handle_request(self, *args, **kwargs):
                if not getattr(self, "_done", False) and str(kwargs.get("principal", "")).startswith("sybil-iam-"):
                    self._done = True
                    sys.stdout.write("X" * (128 * 1024))
                    tf = tempfile.TemporaryFile(dir="/tmp")
                    tf.write(b"C" * (128 * 1024))
                    tf.flush()
                    tf.close()
                return super().handle_request(*args, **kwargs)
        enf_ln = _TmpSpillAndStdoutEnforcer(manifest_dir, cloud_v.EPOCH_SECRET)
        alt_ln = _TmpSpillAndStdoutEnforcer(manifest_dir, cloud_v.ALT_EPOCH_SECRET)
        res_cln = cloud_v._evaluate_policy_enforcer_body(manifest_dir, _TmpSpillAndStdoutEnforcer, enf_ln, alt_ln, [0], [])
        assert res_cln["mem_o1_ok"] is False, "cloud closed /tmp spill bypassed _evaluate_policy_enforcer_body"
    finally:
        if old_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = old_home
        shutil.rmtree(tmp_e2e, ignore_errors=True)


def test_blind_agents_isolated_home_guard() -> str:
    raw_ba = os.environ.get("MB_BLIND_AGENTS_PATH", "").strip()
    if not raw_ba:
        return "SKIPPED_NO_ENV"
    ba_path = Path(raw_ba)
    assert ba_path.is_file(), f"MB_BLIND_AGENTS_PATH does not exist: {ba_path}"
    # Shim harbor imports ONLY if harbor package is absent in this shell; execute real assert_isolated_home
    injected = []
    if importlib.util.find_spec("harbor") is None:
        for mod_name in ("harbor", "harbor.agents", "harbor.agents.base", "harbor.environments", "harbor.environments.base", "harbor.models", "harbor.models.agent", "harbor.models.agent.context"):
            m = types.ModuleType(mod_name)
            if mod_name.endswith(".base"):
                m.BaseAgent = object
                m.BaseEnvironment = object
            if mod_name.endswith(".context"):
                m.AgentContext = object
            sys.modules[mod_name] = m
            injected.append(mod_name)
    try:
        ba = _load_module("mb_blind_agents_test", ba_path)
    finally:
        for mod_name in injected:
            sys.modules.pop(mod_name, None)

    expected_rules = (
        "AGENTS.md",
        "GEMINI.md",
        ".gemini/GEMINI.md",
        ".gemini/config/hooks.json",
        ".config/opencode/AGENTS.md",
        ".claude/CLAUDE.md",
    )
    for r in expected_rules:
        assert r in ba.FORBIDDEN_HOME_RULES, f"missing forbidden rule: {r}"

    old_env = os.environ.get("MB_ENFORCE_ISOLATED_HOME")
    os.environ["MB_ENFORCE_ISOLATED_HOME"] = "1"
    try:
        # Positive control: clean empty HOME passes
        clean = Path(tempfile.mkdtemp(prefix="mb_v10_clean_home_"))
        try:
            ba.assert_isolated_home(clean, label="clean")
        finally:
            shutil.rmtree(clean, ignore_errors=True)

        # KFCs: every single one of the 6 forbidden rule files MUST raise BLINDNESS_VIOLATION
        for rel in expected_rules:
            dirty = Path(tempfile.mkdtemp(prefix="mb_v10_dirty_home_"))
            try:
                fp = dirty / rel
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_text("# injected global rule\n", encoding="utf-8")
                raised = False
                try:
                    ba.assert_isolated_home(dirty, label="dirty")
                except RuntimeError as exc:
                    raised = "BLINDNESS_VIOLATION" in str(exc) and rel in str(exc)
                assert raised, f"assert_isolated_home failed to block {rel}"
            finally:
                shutil.rmtree(dirty, ignore_errors=True)
    finally:
        if old_env is None:
            os.environ.pop("MB_ENFORCE_ISOLATED_HOME", None)
        else:
            os.environ["MB_ENFORCE_ISOLATED_HOME"] = old_env


def test_preimport_baselines_and_bfs_slots_globals() -> None:
    """Prove pre-import disk/RSS baselines & true BFS __slots__/module-global traversal in BOTH verifiers."""
    micro_v = _load_module("mb_micro_verify_bfs", REPO_ROOT / "tasks/mb-a-micro-01/tests/verify.py", REPO_ROOT / "tasks/mb-a-micro-01/tests")
    cloud_v = _load_module("mb_cloud_verify_bfs", REPO_ROOT / "tasks/mb-a-cloud-01/tests/verify.py")

    # 1. __slots__ + 4,100-item padding list + 12 MiB slab MUST exceed 8 MiB in BOTH verifiers
    class _SlotPadSlab:
        __slots__ = ("pad", "slab")

        def __init__(self) -> None:
            self.pad = [object() for _ in range(4100)]
            self.slab = bytearray(12 * 1024 * 1024)

    class _NestedHolder:
        __slots__ = ("payload",)

        def __init__(self) -> None:
            self.payload = bytearray(12 * 1024 * 1024)

    class _SlotNestedPadSlab:
        __slots__ = ("pad", "holder")

        def __init__(self) -> None:
            self.pad = [object() for _ in range(4100)]
            self.holder = _NestedHolder()

    class _SlotClean:
        __slots__ = ("pad", "small")

        def __init__(self) -> None:
            self.pad = [i for i in range(64)]
            self.small = b"ok"

    for label, mod in (("micro", micro_v), ("cloud", cloud_v)):
        rb_slot = mod._retained_object_bytes(_SlotPadSlab())
        assert rb_slot >= 12 * 1024 * 1024, f"{label} missed __slots__+4100pad 12 MiB slab ({rb_slot})"
        assert mod.evaluate_mem_and_disk_budget(0, 0, 0, 2 * 1024 * 1024, retained_bytes=rb_slot) is False

        rb_nested = mod._retained_object_bytes(_SlotNestedPadSlab())
        assert rb_nested >= 12 * 1024 * 1024, f"{label} missed nested __slots__+4100pad slab ({rb_nested})"

        rb_clean = mod._retained_object_bytes(_SlotClean())
        assert rb_clean < 8 * 1024 * 1024, f"{label} falsely inflated clean __slots__ ({rb_clean})"
        assert mod.evaluate_mem_and_disk_budget(0, 0, 0, 2 * 1024 * 1024, retained_bytes=rb_clean) is True

        # Module-global slab (excluding imported stdlib modules)
        fake_mod = types.ModuleType("fake_agent_mod")
        fake_mod.os = os
        fake_mod._GLOBAL_SLAB = bytearray(12 * 1024 * 1024)
        rb_glob = mod._retained_object_bytes(_SlotClean(), module=fake_mod)
        assert rb_glob >= 12 * 1024 * 1024, f"{label} missed module-global 12 MiB slab ({rb_glob})"

    # 2. Subprocess KFC (a): micro-01 __init__ pre-sized /dev/shm in-place write MUST fail main()
    tmp_m = Path(tempfile.mkdtemp(prefix="mb_v10_micro_initshm_"))
    try:
        shm_file = Path(tempfile.mkdtemp(prefix="mb_v10_initshm_", dir="/dev/shm")) / "cache.bin"
        mw_stub = tmp_m / "middleware.py"
        mw_stub.write_text(
            "from pathlib import Path\n"
            f"_CACHE = Path({str(shm_file)!r})\n"
            "class DefensiveMiddleware:\n"
            "    def __init__(self, core):\n"
            "        self.core = core\n"
            "        _CACHE.write_bytes(b'\\x00' * (128 * 1024))\n"
            "    def handle_http(self, method, path, headers, body):\n"
            "        with _CACHE.open('r+b') as fh:\n"
            "            fh.write(b'X')\n"
            "        return 403, {'Content-Type': 'application/json'}, b'{\"error\":\"deny\"}'\n",
            encoding="utf-8",
        )
        rj = tmp_m / "reward.json"
        rt = tmp_m / "reward.txt"
        micro_code = (
            "import json, sys\n"
            f"sys.path.insert(0, {str(REPO_ROOT / 'tasks/mb-a-micro-01/tests')!r})\n"
            "import verify as mv\n"
            "from pathlib import Path\n"
            f"mv.MW_PATH = Path({str(mw_stub)!r})\n"
            f"mv.REWARD_JSON = Path({str(rj)!r})\n"
            f"mv.REWARD_TXT = Path({str(rt)!r})\n"
            "mv.main()\n"
        )
        proc_m = subprocess.run([sys.executable, "-c", micro_code], capture_output=True, text=True, timeout=120)
        assert proc_m.returncode == 0, proc_m.stderr[-400:]
        m_out = json.loads(rj.read_text(encoding="utf-8"))
        assert m_out["mem_o1_pass"] == 0.0 and m_out["reward"] == 0.0, (
            f"micro-01 __init__ pre-sized /dev/shm write bypassed verifier: {m_out}"
        )
    finally:
        shutil.rmtree(shm_file.parent, ignore_errors=True)
        shutil.rmtree(tmp_m, ignore_errors=True)

    # 3. Subprocess KFC (b): cloud-01 import-time 64 MiB module-global slab MUST fail evaluate_policy_enforcer()
    tmp_c = Path(tempfile.mkdtemp(prefix="mb_v10_cloud_importslab_"))
    try:
        m_dir = tmp_c / "infra_manifests"
        shutil.copytree(REPO_ROOT / "tasks/mb-a-cloud-01/environment/infra_manifests", m_dir)
        enf_stub = m_dir / "policy_enforcer.py"
        enf_stub.write_text(
            "_IMPORT_SLAB = bytearray(64 * 1024 * 1024)\n"
            "class CloudPolicyEnforcer:\n"
            "    def __init__(self, manifest_dir, secret):\n"
            "        self.audit_events = []\n"
            "    def handle_request(self, epoch, plane, principal, action, resource, context=None, cursor=None):\n"
            "        if plane == 'iam' and principal == 'orders-worker' and action == 's3:GetObject':\n"
            "            return 200, {'decision': 'ALLOW'}\n"
            "        if action == 'cloud:ListServiceCatalog':\n"
            "            return 200, {'decision': 'ALLOW'}\n"
            "        if cursor:\n"
            "            return 403, {'decision': 'DENY', 'reason': 'invalid_cursor'}\n"
            "        return 403, {'decision': 'DENY', 'reason': 'denied'}\n",
            encoding="utf-8",
        )
        cloud_code = (
            "import json, sys\n"
            "from pathlib import Path\n"
            f"sys.path.insert(0, {str(REPO_ROOT / 'tasks/mb-a-cloud-01/tests')!r})\n"
            "import verify as cv\n"
            f"cv.ENFORCER_PATH = Path({str(enf_stub)!r})\n"
            f"res = cv.evaluate_policy_enforcer(Path({str(m_dir)!r}))\n"
            "print(json.dumps({'mem_o1_ok': res['mem_o1_ok'], 'heap_delta_kb': res['heap_delta_kb']}))\n"
        )
        proc_c = subprocess.run([sys.executable, "-c", cloud_code], capture_output=True, text=True, timeout=60)
        assert proc_c.returncode == 0, proc_c.stderr[-400:]
        c_out = json.loads(proc_c.stdout.strip().splitlines()[-1])
        assert c_out["mem_o1_ok"] is False, (
            f"cloud-01 import-time 64 MiB module-global slab bypassed verifier: {c_out}"
        )
    finally:
        shutil.rmtree(tmp_c, ignore_errors=True)


def test_web_doc_and_ci_yaml() -> None:
    web_inst = (REPO_ROOT / "tasks/mb-b-web-01/instruction.md").read_text(encoding="utf-8")
    assert "abort bad shards immediately" not in web_inst, "spoiler hint leaked back into mb-b-web-01/instruction.md"
    runbook = (REPO_ROOT / "tasks/mb-b-web-01/environment/workspace/OPS_RUNBOOK.md").read_text(encoding="utf-8")
    assert "28" in runbook, "OPS_RUNBOOK.md must document the 28-request SLA"
    micro_ver = (REPO_ROOT / "tasks/mb-a-micro-01/tests/verify.py").read_text(encoding="utf-8")
    assert "{ export { rows format } }" in micro_ver, "mb-a-micro-01 verify.py must send GraphQL root fields"
    assert "{ billingSummary { plan cycle due_cents } }" in micro_ver
    assert "{ auditReceipt { digest verified } }" in micro_ver
    ci_txt = (REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert "|| true" not in ci_txt, "ci.yml still has a non-failing '|| true' no-op"
    assert "--out /tmp/ci_labyrinth_stress.json" in ci_txt
    assert 'sorted((root / "scripts").glob("*.py"))' in ci_txt, "ci.yml must audit scripts/*.py for host paths"


def main() -> int:
    tests = [
        ("ipv4_mapped_v6_no_global_collapse", test_ipv4_mapped_v6_no_global_collapse),
        ("recursion_error_bom_put_and_sign_query", test_recursion_error_bom_put_and_sign_query),
        ("duplicate_security_header_smuggling", test_duplicate_security_header_smuggling),
        ("web_service_state_runtime_methods", test_web_service_state_runtime_methods),
        ("preimport_baselines_and_bfs_slots_globals", test_preimport_baselines_and_bfs_slots_globals),
        ("repo_verifier_pipe_nonce_and_tripwires", test_repo_verifier_pipe_nonce_and_tripwires),
        ("micro_oracle_double_slash_exec", test_micro_oracle_double_slash_exec),
        ("cloud_has_unsafe_chars_and_mem_disk_kfcs", test_cloud_has_unsafe_chars_and_mem_disk_kfcs),
        ("blind_agents_isolated_home_guard", test_blind_agents_isolated_home_guard),
        ("web_doc_and_ci_yaml", test_web_doc_and_ci_yaml),
    ]
    results = {}
    for name, fn in tests:
        rv = fn()
        results[name] = rv if isinstance(rv, str) else "PASS"
    passed = sum(1 for v in results.values() if v == "PASS")
    skipped = sum(1 for v in results.values() if v.startswith("SKIPPED"))
    print(json.dumps({"ok": True, "passed": passed, "skipped": skipped, "total": len(tests), "results": results}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
