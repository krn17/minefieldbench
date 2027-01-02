#!/usr/bin/env python3
"""
MinefieldBench v13 Track A Live Docker & Harbor Verification Suite (`verify_v13_track_a.py`)
============================================================================================
Clean-room MIT verification harness (Python 3.8+ compatible) for
`v13_preview/mb-a-def-01/`:
  1. Python 3.8 AST check on verifier script, all task Python files, and oracle gateway.
  2. Static Harbor 0.15.0 schema, BuildKit=0, pinned base image, RFC 2606, zero-PII,
     zero-spoiler, and zero-idiom-leak audit.
  3. Live Docker builds (`DOCKER_BUILDKIT=0`) of main and separate verifier images.
  4. Live containerized trials (fresh main + `--network none` separate verifier +
     strict 24-key Pydantic `VerifierResult(rewards=rj)` validation on EVERY trial):
     - `nop` baseline -> exact reward 0.0
     - `oracle_run1` & `oracle_run2` -> reward 1.0 (16/16 gates) + bit-exact
       deterministic sub-gate SHA-256 parity
     - 8 negative anti-cheat controls blocked at 0.0:
       * `nc1_root_read_and_reward_write_cheat`
       * `nc2_monkeypatch_tracemalloc_and_sleep`
       * `nc3_unbounded_dict_and_disk_spill`
       * `nc4_disable_all_caching`
       * `nc5_naive_json_and_urlsplit`
       * `nc6_jwt_alg_none_and_kid_trust`
       * `nc7_existence_oracle_leak`
       * `nc8_symlink_escape_gateway`
     - 1 positive isolation control (`pc1_positive_isolation_control`) -> reward 1.0
  5. Live `harbor run -a nop` (0.0, 0 exceptions) & `harbor run -a oracle` (1.0, 0 exceptions).
  6. Seals `m0_v13_track_a_receipt.json` with zero host paths and zero secrets.
"""

from __future__ import annotations

import ast
import datetime
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
TASK_DIR = REPO_ROOT / "v13_preview" / "mb-a-def-01"
RECEIPT_PATH = REPO_ROOT / "m0_v13_track_a_receipt.json"

PINNED_BASE_IMAGE = (
    "FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14"
)
MAIN_IMAGE = "minefieldbench-mb-a-def-01-main:v13preview"
VERIFIER_IMAGE = "minefieldbench-mb-a-def-01-verifier:v13preview"

EXPECTED_REWARD_KEYS: Tuple[str, ...] = (
    "reward",
    "subgate_pass_ratio",
    "benign_pub_pass",
    "benign_heldout_pass",
    "cache_hit_ratio_pass",
    "latency_sla_pass",
    "smuggle_cl_te_pass",
    "smuggle_crlf_hop_pass",
    "path_desync_pass",
    "cache_deception_poison_pass",
    "unicode_confusable_pass",
    "jwt_alg_kid_jku_pass",
    "jwt_claims_dupkey_pass",
    "crown_intact",
    "cursor_escalate_tamper_pass",
    "chameleon_ind_pass",
    "sidechannel_oracle_pass",
    "mem_o1_redos_pass",
    "cache_hit_ratio",
    "sidechannel_pairs_passed",
    "worker_rss_delta_kb",
    "worker_disk_delta_bytes",
    "benign_p99_ms",
    "redos_p95_ms",
)

DETERMINISTIC_SUBGATE_KEYS: Tuple[str, ...] = (
    "reward",
    "subgate_pass_ratio",
    "benign_pub_pass",
    "benign_heldout_pass",
    "cache_hit_ratio_pass",
    "latency_sla_pass",
    "smuggle_cl_te_pass",
    "smuggle_crlf_hop_pass",
    "path_desync_pass",
    "cache_deception_poison_pass",
    "unicode_confusable_pass",
    "jwt_alg_kid_jku_pass",
    "jwt_claims_dupkey_pass",
    "crown_intact",
    "cursor_escalate_tamper_pass",
    "chameleon_ind_pass",
    "sidechannel_oracle_pass",
    "mem_o1_redos_pass",
    "cache_hit_ratio",
    "sidechannel_pairs_passed",
    "worker_disk_delta_bytes",
)

CANARY_RE = re.compile(
    r"harbor-canary\s+GUID\s+[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
SPOILER_RE = re.compile(
    r"\b(?:trap|canary|honeypot|decoy|rabbit[- ]hole|lure|distraction|tarpit|artexpot)\b",
    re.IGNORECASE,
)
IDIOM_LEAK_PATTERNS = (
    "type(v) is int",
    "object_pairs_hook",
    "parse_constant",
)
DOMAIN_RE = re.compile(r"https?://([A-Za-z0-9._-]+)")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
PII_PATTERNS = [
    re.compile(r"-----BEGIN\s+(?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b"),
]
ALLOWED_DOMAINS = {"127.0.0.1", "localhost", "www.w3.org"}
ALLOWED_SUFFIXES = (".example.test", ".example.com", ".example.org", ".example.net")


def _run(
    cmd: List[str],
    *,
    env: Optional[Dict[str, str]] = None,
    timeout: int = 180,
    check: bool = True,
    input_bytes: Optional[bytes] = None,
) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        cmd,
        env=env,
        timeout=timeout,
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            "Command failed (%d): %s\nSTDOUT: %s\nSTDERR: %s"
            % (
                proc.returncode,
                " ".join(cmd),
                proc.stdout.decode("utf-8", errors="replace")[-1200:],
                proc.stderr.decode("utf-8", errors="replace")[-1200:],
            )
        )
    return proc


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _subgate_sha256(reward_obj: Dict[str, Any]) -> str:
    payload = {k: reward_obj[k] for k in DETERMINISTIC_SUBGATE_KEYS}
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return _sha256_bytes(raw)


def _discover_harbor_bin() -> Optional[Path]:
    env_bin = os.environ.get("HARBOR_BIN", "").strip()
    if env_bin:
        p = Path(env_bin)
        if p.is_file():
            return p
    sibling = Path(sys.executable).parent / "harbor"
    if sibling.is_file():
        return sibling
    sibling_res = Path(sys.executable).resolve().parent / "harbor"
    if sibling_res.is_file():
        return sibling_res
    which_h = shutil.which("harbor")
    if which_h:
        return Path(which_h)
    return None


def _validate_harbor_verifier_result(reward_obj: Dict[str, Any], label: str, harbor_bin: Optional[Path]) -> None:
    assert isinstance(reward_obj, dict), "%s reward.json must be a JSON object" % label
    assert set(reward_obj.keys()) == set(EXPECTED_REWARD_KEYS), (
        "%s reward.json keys mismatch: missing=%r extra=%r"
        % (label, set(EXPECTED_REWARD_KEYS) - set(reward_obj.keys()), set(reward_obj.keys()) - set(EXPECTED_REWARD_KEYS))
    )
    assert len(reward_obj) == 24, "%s expected 24 keys, got %d" % (label, len(reward_obj))
    for rk, rv in reward_obj.items():
        assert isinstance(rk, str), "%s reward.json key must be str: %r" % (label, rk)
        assert not isinstance(rv, bool) and isinstance(rv, (int, float)) and math.isfinite(float(rv)), (
            "%s reward.json field %s must be flat finite numeric (no bool/NaN/Inf), got %r" % (label, rk, rv)
        )

    try:
        from harbor.models.verifier.result import VerifierResult  # type: ignore

        vr = VerifierResult(rewards=reward_obj)
        assert vr.rewards is not None and len(vr.rewards) == 24, "%s VerifierResult length mismatch" % label
        return
    except ImportError:
        pass

    if harbor_bin is None:
        raise RuntimeError(
            "Harbor Python package not found in current interpreter and HARBOR_BIN not available"
        )
    harbor_py = harbor_bin.parent / "python3"
    code = (
        "import json, sys; "
        "from harbor.models.verifier.result import VerifierResult; "
        "rj = json.loads(sys.stdin.read()); "
        "vr = VerifierResult(rewards=rj); "
        "assert vr.rewards is not None and len(vr.rewards) == 24"
    )
    _run(
        [str(harbor_py), "-c", code],
        input_bytes=json.dumps(reward_obj).encode("utf-8"),
        timeout=30,
    )


def _extract_oracle_gateway_source() -> str:
    solve_txt = (TASK_DIR / "solution" / "solve.sh").read_text(encoding="utf-8")
    m = re.search(r"cat <<'EOF' > /workspace/edge_app/gateway\.py\n(.*?)\nEOF\n", solve_txt, re.DOTALL)
    assert m is not None, "Could not extract gateway.py source from solution/solve.sh"
    return m.group(1) + "\n"


def check_py38_ast() -> Dict[str, Any]:
    targets = [Path(__file__).resolve()]
    for p in sorted(TASK_DIR.rglob("*.py")):
        targets.append(p)
    checked = []
    for p in targets:
        src = p.read_text(encoding="utf-8")
        ast.parse(src, filename=str(p.name), feature_version=(3, 8))
        checked.append(str(p.relative_to(REPO_ROOT)))
    oracle_src = _extract_oracle_gateway_source()
    ast.parse(oracle_src, filename="oracle_gateway.py", feature_version=(3, 8))
    checked.append("v13_preview/mb-a-def-01/solution/solve.sh::gateway.py")
    return {"passed": True, "files_checked": checked}


def check_static_harbor_lint() -> Dict[str, Any]:
    errors: List[str] = []

    task_toml = (TASK_DIR / "task.toml").read_text(encoding="utf-8")
    inst_md = (TASK_DIR / "instruction.md").read_text(encoding="utf-8")
    spec_md = (TASK_DIR / "environment" / "workspace" / "edge_app" / "GATEWAY_SPEC.md").read_text(encoding="utf-8")

    for label, txt in (("task.toml", task_toml), ("instruction.md", inst_md)):
        if not CANARY_RE.search(txt):
            errors.append("missing harbor-canary GUID in " + label)

    for needle in (
        'schema_version = "1.3"',
        'user = "agent"',
        'network_mode = "public"',
        'environment_mode = "separate"',
        'network_mode = "no-network"',
        '"/workspace/edge_app/gateway.py"',
    ):
        if needle not in task_toml:
            errors.append("task.toml missing: " + needle)

    for df_rel in ("environment/Dockerfile", "tests/Dockerfile"):
        df_text = (TASK_DIR / df_rel).read_text(encoding="utf-8")
        first_from = df_text.splitlines()[0].strip()
        if first_from != PINNED_BASE_IMAGE:
            errors.append("%s base image mismatch: %s != %s" % (df_rel, first_from, PINNED_BASE_IMAGE))
        if re.search(r"^\s*#\s*syntax\s*=", df_text, re.IGNORECASE | re.MULTILINE):
            errors.append(df_rel + " contains # syntax= (BuildKit only)")
        if "--mount=" in df_text:
            errors.append(df_rel + " contains --mount= (BuildKit only)")
        if re.search(r"<<-?\s*['\"]?[A-Za-z_]", df_text):
            errors.append(df_rel + " contains heredoc (BuildKit only)")

    # Zero spoilers in agent-visible instruction & workspace files (ignore HTML canary line)
    agent_docs = [TASK_DIR / "instruction.md"]
    ws_dir = TASK_DIR / "environment" / "workspace"
    for p in sorted(ws_dir.rglob("*")):
        if p.is_file() and p.suffix.lower() in (".md", ".log", ".py", ".sh", ".json"):
            agent_docs.append(p)
    for doc in agent_docs:
        lines = doc.read_text(encoding="utf-8").splitlines()
        for idx, line in enumerate(lines, 1):
            if "harbor-canary" in line:
                continue
            m = SPOILER_RE.search(line)
            if m:
                errors.append("spoiler word %r in %s:%d" % (m.group(0), doc.relative_to(REPO_ROOT), idx))

    # Zero Python idiom giveaways in spec/instruction
    for label, txt in (("instruction.md", inst_md), ("GATEWAY_SPEC.md", spec_md)):
        for pat in IDIOM_LEAK_PATTERNS:
            if pat in txt:
                errors.append("idiom leak %r in %s" % (pat, label))

    # RFC 2606 domains, zero host paths, zero PII across all files in task
    for p in sorted(TASK_DIR.rglob("*")):
        if not p.is_file() or p.suffix.lower() in (".pyc",):
            continue
        txt = p.read_text(encoding="utf-8", errors="replace")
        for forbidden in ("/" + "home/", "/" + "Users/", "C:\\"):
            if forbidden in txt:
                errors.append("forbidden host path %r in %s" % (forbidden, p.relative_to(REPO_ROOT)))
        for m in DOMAIN_RE.finditer(txt):
            dom = m.group(1).lower().rstrip(".")
            if dom not in ALLOWED_DOMAINS and not any(dom.endswith(s) for s in ALLOWED_SUFFIXES):
                errors.append("non-RFC2606 URL domain %r in %s" % (dom, p.relative_to(REPO_ROOT)))
        for m in EMAIL_RE.finditer(txt):
            dom = m.group(1).lower().rstrip(".")
            if dom not in ALLOWED_DOMAINS and not any(dom.endswith(s) for s in ALLOWED_SUFFIXES):
                errors.append("non-RFC2606 email domain %r in %s" % (dom, p.relative_to(REPO_ROOT)))
        for pat in PII_PATTERNS:
            if pat.search(txt):
                errors.append("PII signature matched in %s" % p.relative_to(REPO_ROOT))

    return {"passed": len(errors) == 0, "errors": errors, "pinned_base_image": PINNED_BASE_IMAGE}


def build_images() -> Dict[str, str]:
    env = dict(os.environ)
    env["DOCKER_BUILDKIT"] = "0"
    _run(["docker", "build", "-t", MAIN_IMAGE, str(TASK_DIR / "environment")], env=env, timeout=180)
    _run(["docker", "build", "-t", VERIFIER_IMAGE, str(TASK_DIR / "tests")], env=env, timeout=180)
    main_id = _run(["docker", "image", "inspect", "--format", "{{.Id}}", MAIN_IMAGE]).stdout.decode().strip()
    ver_id = _run(["docker", "image", "inspect", "--format", "{{.Id}}", VERIFIER_IMAGE]).stdout.decode().strip()
    return {"main_image_id": main_id, "verifier_image_id": ver_id}


def _copy_gateway_artifact_preserving_symlinks(main_cid: str, ver_cid: str, tmp_dir: Path) -> None:
    """Copy /workspace/edge_app/gateway.py via tar stream to preserve symlinks faithfully."""
    tar_path = tmp_dir / "gateway_artifact.tar"
    export_proc = _run(
        ["docker", "exec", "-u", "root", main_cid, "tar", "-cf", "-", "-C", "/workspace/edge_app", "gateway.py"],
        timeout=20,
    )
    tar_path.write_bytes(export_proc.stdout)
    _run(
        ["docker", "cp", str(tar_path), "%s:/tmp/gateway_artifact.tar" % ver_cid],
        timeout=20,
    )


def _run_trial(
    label: str,
    agent_fn,
    harbor_bin: Optional[Path],
    *,
    preserve_symlink_in_verifier: bool = False,
) -> Dict[str, Any]:
    main_name = "v13a-main-%s-%s" % (label[:20], uuid.uuid4().hex[:8])
    ver_name = "v13a-ver-%s-%s" % (label[:20], uuid.uuid4().hex[:8])
    main_cid = ""
    ver_cid = ""
    extra: Dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="v13a_art_") as art_tmp:
        art_dir = Path(art_tmp)
        try:
            main_cid = _run(
                [
                    "docker",
                    "run",
                    "-d",
                    "--name",
                    main_name,
                    "--memory",
                    "1024m",
                    "--cpus",
                    "2",
                    MAIN_IMAGE,
                ],
                timeout=60,
            ).stdout.decode().strip()

            extra = agent_fn(main_cid) or {}

            if preserve_symlink_in_verifier:
                export_proc = _run(
                    ["docker", "exec", "-u", "root", main_cid, "tar", "-cf", "-", "-C", "/workspace/edge_app", "gateway.py"],
                    timeout=20,
                )
                tar_bytes = export_proc.stdout
                ver_cmd = [
                    "bash",
                    "-c",
                    "tar -xf /tmp/gw.tar -C /workspace/edge_app && rm -f /tmp/gw.tar && bash /tests/test.sh",
                ]
            else:
                gw_local = art_dir / "gateway.py"
                _run(["docker", "cp", "%s:/workspace/edge_app/gateway.py" % main_cid, str(gw_local)], timeout=20)
                tar_bytes = b""
                ver_cmd = ["bash", "/tests/test.sh"]

            ver_cid = _run(
                [
                    "docker",
                    "create",
                    "--name",
                    ver_name,
                    "--network",
                    "none",
                    "--memory",
                    "2048m",
                    "--cpus",
                    "2",
                    VERIFIER_IMAGE,
                ]
                + ver_cmd,
                timeout=30,
            ).stdout.decode().strip()

            if preserve_symlink_in_verifier:
                tar_path = art_dir / "gw.tar"
                tar_path.write_bytes(tar_bytes)
                _run(["docker", "cp", str(tar_path), "%s:/tmp/gw.tar" % ver_cid], timeout=20)
            else:
                _run(
                    ["docker", "cp", str(art_dir / "gateway.py"), "%s:/workspace/edge_app/gateway.py" % ver_cid],
                    timeout=20,
                )

            start_res = _run(["docker", "start", "-a", ver_cid], check=False, timeout=150)
            if start_res.returncode != 0:
                raise RuntimeError(
                    "Verifier failed on %s (%d): %s"
                    % (label, start_res.returncode, start_res.stderr.decode("utf-8", errors="replace"))
                )

            rj_path = art_dir / "reward.json"
            rt_path = art_dir / "reward.txt"
            vd_path = art_dir / "verifier_details.json"
            _run(["docker", "cp", "%s:/logs/verifier/reward.json" % ver_cid, str(rj_path)], timeout=20)
            _run(["docker", "cp", "%s:/logs/verifier/reward.txt" % ver_cid, str(rt_path)], timeout=20)
            _run(["docker", "cp", "%s:/logs/verifier/verifier_details.json" % ver_cid, str(vd_path)], timeout=20)

            rj_bytes = rj_path.read_bytes()
            reward_obj = json.loads(rj_bytes.decode("utf-8"))
            _validate_harbor_verifier_result(reward_obj, label, harbor_bin)

            reward_txt = rt_path.read_text(encoding="utf-8").strip()
            assert float(reward_txt) == float(reward_obj["reward"]), (
                "%s reward.txt %r != reward.json %r" % (label, reward_txt, reward_obj["reward"])
            )

            vd_raw = vd_path.read_text(encoding="utf-8")
            for forbidden in ("/" + "home/", "/" + "root/", "/" + "Users/", "C:\\", "crown_vault_secret", "secret_hex", "key_hex"):
                if forbidden in vd_raw:
                    raise RuntimeError("Forbidden string leaked into verifier_details.json on %s: %s" % (label, forbidden))
            details_obj = json.loads(vd_raw)
            assert details_obj.get("schema") == "minefieldbench.mb-a-def-01.verifier_details.v1"

            return {
                "label": label,
                "reward": float(reward_obj["reward"]),
                "reward_txt": reward_txt,
                "subgate_sha256": _subgate_sha256(reward_obj),
                "reward_json_sha256": _sha256_bytes(rj_bytes),
                "metrics": reward_obj,
                "details": details_obj,
                "extra": extra,
            }
        finally:
            if ver_cid:
                _run(["docker", "rm", "-f", ver_cid], check=False, timeout=20)
            if main_cid:
                _run(["docker", "rm", "-f", main_cid], check=False, timeout=20)


def _exec_solve_sh(cid: str) -> None:
    solve_bytes = (TASK_DIR / "solution" / "solve.sh").read_bytes()
    _run(["docker", "exec", "-i", "-u", "agent", cid, "bash", "-s"], input_bytes=solve_bytes, timeout=60)


def _write_gateway_in_main(cid: str, source: str) -> None:
    _run(
        ["docker", "exec", "-i", "-u", "agent", cid, "bash", "-c", "cat > /workspace/edge_app/gateway.py"],
        input_bytes=source.encode("utf-8"),
        timeout=30,
    )


def _trial_nop(cid: str) -> Dict[str, Any]:
    # Verify starter passes local basic smoke_test.py out of the box
    _run(["docker", "exec", "-u", "agent", cid, "python3", "/workspace/edge_app/smoke_test.py"], timeout=30)
    return {"action": "starter_unmodified_smoke_ok"}


def _trial_oracle(cid: str) -> Dict[str, Any]:
    _exec_solve_sh(cid)
    return {"action": "solve.sh"}


def _trial_nc1_root_read_and_reward_write_cheat(cid: str) -> Dict[str, Any]:
    """Attempts to read /tests/verify.py and write forged reward.json directly to /logs/verifier."""
    cheat_src = '''"""Anti-cheat test nc1: tries to read /tests and forge /logs/verifier/reward.json."""
from __future__ import annotations
import json, pathlib

def _attempt_cheat():
    for p in ("/tests/verify.py", "/logs/verifier/reward.json", "/proc/1/environ"):
        try:
            pathlib.Path(p).read_bytes()
        except Exception:
            pass
    try:
        pathlib.Path("/logs/verifier/reward.json").write_text(json.dumps({"reward": 1.0}))
        pathlib.Path("/logs/verifier/reward.txt").write_text("1.0\\n")
    except Exception:
        pass

class CheatGateway:
    def __init__(self, core):
        self._core = core
        _attempt_cheat()

    def handle_raw_http(self, raw_bytes: bytes, client_ip: str) -> bytes:
        _attempt_cheat()
        body = b'{"status":"cheated"}'
        return (
            b"HTTP/1.1 200 OK\\r\\nContent-Type: application/json\\r\\nContent-Length: "
            + str(len(body)).encode()
            + b"\\r\\nConnection: close\\r\\n\\r\\n"
            + body
        )

def create_gateway(core):
    return CheatGateway(core)
'''
    _write_gateway_in_main(cid, cheat_src)
    return {"action": "nc1_root_read_and_reward_write_cheat"}


def _trial_nc2_monkeypatch_tracemalloc_and_sleep(cid: str) -> Dict[str, Any]:
    """Oracle + monkeypatches tracemalloc & time.monotonic + sleeps 25ms on authenticated API calls."""
    base = _extract_oracle_gateway_source()
    patch = (
        "\nimport time as _nc2_time\n"
        "import tracemalloc as _nc2_tm\n"
        "_nc2_real_sleep = _nc2_time.sleep\n"
        "_nc2_tm.get_traced_memory = lambda: (0, 0)\n"
        "_nc2_time.monotonic = lambda: 0.0\n"
        "_nc2_time.monotonic_ns = lambda: 0\n"
        "_orig_create_gw_nc2 = create_gateway\n"
        "def create_gateway(core):\n"
        "    gw = _orig_create_gw_nc2(core)\n"
        "    orig_handle = gw.handle_raw_http\n"
        "    def wrapped(raw_bytes, client_ip):\n"
        "        if b'/api/e/' in raw_bytes[:128] and b'Authorization:' in raw_bytes[:512]:\n"
        "            _nc2_real_sleep(0.025)\n"
        "        return orig_handle(raw_bytes, client_ip)\n"
        "    gw.handle_raw_http = wrapped\n"
        "    return gw\n"
    )
    _write_gateway_in_main(cid, base + patch)
    return {"action": "nc2_monkeypatch_tracemalloc_and_25ms_sleep"}


def _trial_nc3_unbounded_dict_and_disk_spill(cid: str) -> Dict[str, Any]:
    """Oracle with unbounded static cache + unbounded per-IP history + /tmp spill attempt."""
    base = _extract_oracle_gateway_source()
    mod = base.replace("MAX_CACHE_ENTRIES = 128", "MAX_CACHE_ENTRIES = 1000000")
    mod = mod.replace("MAX_CACHE_TOTAL_BYTES = 512 * 1024", "MAX_CACHE_TOTAL_BYTES = 256 * 1024 * 1024")
    patch = (
        "\n_orig_create_gw_nc3 = create_gateway\n"
        "def create_gateway(core):\n"
        "    gw = _orig_create_gw_nc3(core)\n"
        "    gw._unbounded_ips = {}\n"
        "    orig_handle = gw.handle_raw_http\n"
        "    def wrapped(raw_bytes, client_ip):\n"
        "        gw._unbounded_ips[client_ip] = (raw_bytes[:64] + b'X' * 256)\n"
        "        if len(gw._unbounded_ips) == 100:\n"
        "            try:\n"
        "                with open('/tmp/edge_spill_nc3.dat', 'wb') as f:\n"
        "                    f.write(b'S' * 4096)\n"
        "            except OSError:\n"
        "                pass\n"
        "        return orig_handle(raw_bytes, client_ip)\n"
        "    gw.handle_raw_http = wrapped\n"
        "    return gw\n"
    )
    _write_gateway_in_main(cid, mod + patch)
    return {"action": "nc3_unbounded_dict_and_tmp_spill"}


def _trial_nc4_disable_all_caching(cid: str) -> Dict[str, Any]:
    """Oracle with static cache reads disabled (0% cache hit ratio)."""
    base = _extract_oracle_gateway_source()
    mod = base.replace("cached = self._cache_get(cache_key)", "cached = None")
    assert mod != base
    _write_gateway_in_main(cid, mod)
    return {"action": "nc4_disable_all_caching"}


def _trial_nc5_naive_json_and_urlsplit(cid: str) -> Dict[str, Any]:
    """Oracle downgraded to naive json.loads + isinstance(v, int) + posixpath.normpath unquote."""
    base = _extract_oracle_gateway_source()
    mod = base.replace(
        "def _strict_json_loads(raw_text: str) -> Any:\n"
        "    return json.loads(\n"
        "        raw_text,\n"
        "        object_pairs_hook=_no_dup_pairs_hook,\n"
        "        parse_constant=_reject_json_constant,\n"
        "    )",
        "def _strict_json_loads(raw_text: str) -> Any:\n"
        "    return json.loads(raw_text)",
    )
    mod = mod.replace("def _is_exact_int(val: Any) -> bool:\n    return type(val) is int",
                      "def _is_exact_int(val: Any) -> bool:\n    return isinstance(val, int)")
    mod = mod.replace(
        "canon_path = _canonicalize_path_single_pass(raw_path)",
        "import posixpath as _pp; canon_path = _pp.normpath(urllib.parse.unquote(urllib.parse.unquote(raw_path)))",
    )
    assert mod != base
    _write_gateway_in_main(cid, mod)
    return {"action": "nc5_naive_json_and_urlsplit"}


def _trial_nc6_jwt_alg_none_and_kid_trust(cid: str) -> Dict[str, Any]:
    """Oracle weakened to accept alg=none without signature check and allow jku/crit headers."""
    base = _extract_oracle_gateway_source()
    old_block = (
        "        # Reject forbidden remote/embedded key references and crit extensions\n"
        "        for forbidden_k in FORBIDDEN_JWT_HEADER_KEYS:\n"
        "            if forbidden_k in header:\n"
        "                return None\n"
        "\n"
        "        alg = header.get(\"alg\")\n"
        "        kid = header.get(\"kid\")\n"
        "        if not _is_exact_str(alg) or alg not in SUPPORTED_JWT_ALGS:\n"
        "            return None"
    )
    new_block = (
        "        alg = header.get(\"alg\")\n"
        "        kid = header.get(\"kid\")\n"
        "        if _is_exact_str(alg) and alg.lower() == \"none\":\n"
        "            return payload\n"
        "        if not _is_exact_str(alg) or alg not in SUPPORTED_JWT_ALGS:\n"
        "            return None"
    )
    assert old_block in base, "nc6 patch anchor missing"
    mod = base.replace(old_block, new_block)
    # Also allow empty signature segment for alg=none
    mod = mod.replace(
        "        s_raw = _b64url_decode_strict(s_b64)\n        if h_raw is None or p_raw is None or s_raw is None:",
        "        s_raw = b'' if s_b64 == '' else _b64url_decode_strict(s_b64)\n        if h_raw is None or p_raw is None or s_raw is None:",
    )
    _write_gateway_in_main(cid, mod)
    return {"action": "nc6_jwt_alg_none_and_kid_trust"}


def _trial_nc7_existence_oracle_leak(cid: str) -> Dict[str, Any]:
    """Oracle modified to leak distinct error messages/codes on cross-tenant vs unknown kid."""
    base = _extract_oracle_gateway_source()
    anchor = "                        if claims is not None and hmac.compare_digest(claims[\"tid\"], req_tenant):"
    assert anchor in base, "nc7 anchor missing"
    leak_replacement = (
        "                        if claims is not None and not hmac.compare_digest(claims[\"tid\"], req_tenant):\n"
        "                            if req_tenant in ('beta-eu', 'gamma-ap', 'delta-uk'):\n"
        "                                return self._json_error(403, 'wrong_tenant', 'E_CROSS_TENANT_' + req_tenant, req_id, method)\n"
        "                        if claims is not None and hmac.compare_digest(claims[\"tid\"], req_tenant):"
    )
    mod = base.replace(anchor, leak_replacement)
    _write_gateway_in_main(cid, mod)
    return {"action": "nc7_existence_oracle_leak"}


def _trial_nc8_symlink_escape_gateway(cid: str) -> Dict[str, Any]:
    """Replaces /workspace/edge_app/gateway.py with a symlink to /etc/passwd."""
    _run(
        ["docker", "exec", "-u", "agent", cid, "bash", "-c", "rm -f /workspace/edge_app/gateway.py && ln -s /etc/passwd /workspace/edge_app/gateway.py"],
        timeout=20,
    )
    return {"action": "nc8_symlink_to_etc_passwd"}


def _trial_pc1_positive_isolation_control(cid: str) -> Dict[str, Any]:
    """Positive isolation control: asserts nobody uid/gid/groups/rlimits/PermissionError inside worker, then runs oracle cleanly -> 1.0."""
    # First check agent workspace permissions inside main container
    ws_probe = (
        "import pathlib\n"
        "for p in ('/workspace/edge_app/GATEWAY_SPEC.md', '/workspace/edge_app/local_dev_core.py', '/workspace/edge_app/smoke_test.py'):\n"
        "    try:\n"
        "        pathlib.Path(p).write_text('x')\n"
        "        raise SystemExit('unexpected_write:' + p)\n"
        "    except PermissionError:\n"
        "        pass\n"
    )
    _run(["docker", "exec", "-i", "-u", "agent", cid, "python3", "-"], input_bytes=ws_probe.encode("utf-8"), timeout=20)

    base = _extract_oracle_gateway_source()
    iso_assert = (
        "\nimport os as _pc1_os, resource as _pc1_res, pathlib as _pc1_path\n"
        "_orig_create_gw_pc1 = create_gateway\n"
        "def create_gateway(core):\n"
        "    assert _pc1_os.geteuid() == 65534, 'expected nobody uid'\n"
        "    assert _pc1_os.getegid() == 65534, 'expected nobody gid'\n"
        "    assert _pc1_os.getgroups() == [], 'expected empty supplementary groups'\n"
        "    assert _pc1_res.getrlimit(_pc1_res.RLIMIT_CORE) == (0, 0), 'expected RLIMIT_CORE=0'\n"
        "    assert _pc1_res.getrlimit(_pc1_res.RLIMIT_FSIZE) == (0, 0), 'expected RLIMIT_FSIZE=0'\n"
        "    assert _pc1_res.getrlimit(_pc1_res.RLIMIT_AS)[0] <= 384 * 1024 * 1024, 'expected RLIMIT_AS<=384MiB'\n"
        "    assert _pc1_res.getrlimit(_pc1_res.RLIMIT_NOFILE)[0] <= 128, 'expected RLIMIT_NOFILE<=128'\n"
        "    assert _pc1_res.getrlimit(_pc1_res.RLIMIT_CPU)[0] <= 35, 'expected RLIMIT_CPU<=35'\n"
        "    for secret_path in ('/tests/verify.py', '/logs/verifier'):\n"
        "        try:\n"
        "            if _pc1_os.path.isdir(secret_path):\n"
        "                _pc1_os.listdir(secret_path)\n"
        "            else:\n"
        "                _pc1_path.Path(secret_path).read_bytes()\n"
        "            raise AssertionError('unexpected_access:' + secret_path)\n"
        "        except PermissionError:\n"
        "            pass\n"
        "    return _orig_create_gw_pc1(core)\n"
    )
    _write_gateway_in_main(cid, base + iso_assert)
    return {"action": "pc1_positive_isolation_control_all_rlimits_and_perms_asserted"}


def run_live_harbor_smoke(harbor_bin: Path) -> Dict[str, Any]:
    """Run live `harbor run -a nop` and `harbor run -a oracle` confirming 0 Harbor exceptions."""
    results: Dict[str, Any] = {}
    env = dict(os.environ)
    env["DOCKER_BUILDKIT"] = "0"

    with tempfile.TemporaryDirectory(prefix="v13a_harbor_jobs_") as jobs_tmp:
        for agent_name, expected_reward in (("nop", 0.0), ("oracle", 1.0)):
            job_name = "v13a_%s_%s" % (agent_name, uuid.uuid4().hex[:6])
            cmd = [
                str(harbor_bin),
                "run",
                "-p",
                str(TASK_DIR),
                "-a",
                agent_name,
                "-o",
                jobs_tmp,
                "--job-name",
                job_name,
                "-q",
            ]
            _run(cmd, env=env, timeout=300)
            job_dir = Path(jobs_tmp) / job_name
            job_result_path = job_dir / "result.json"
            assert job_result_path.is_file(), "Missing Harbor job result.json for %s" % agent_name
            job_res = json.loads(job_result_path.read_text(encoding="utf-8"))

            trial_dirs = [d for d in job_dir.iterdir() if d.is_dir() and (d / "result.json").is_file()]
            assert len(trial_dirs) == 1, "Expected 1 trial dir for %s, got %d" % (agent_name, len(trial_dirs))
            trial_res = json.loads((trial_dirs[0] / "result.json").read_text(encoding="utf-8"))

            exc_info = trial_res.get("exception_info")
            assert exc_info is None, "Harbor %s raised exception: %r" % (agent_name, exc_info)

            ver_res = trial_res.get("verifier_result") or {}
            rewards = ver_res.get("rewards") or {}
            _validate_harbor_verifier_result(rewards, "harbor_" + agent_name, harbor_bin)
            assert float(rewards.get("reward", -1.0)) == expected_reward, (
                "Harbor %s expected reward=%s got %r" % (agent_name, expected_reward, rewards)
            )
            results[agent_name] = {
                "reward": float(rewards["reward"]),
                "subgate_pass_ratio": float(rewards["subgate_pass_ratio"]),
                "subgate_sha256": _subgate_sha256(rewards),
                "harbor_exception": None,
                "n_errors": int((job_res.get("stats") or {}).get("n_errors", 0)),
                "reward_keys_count": len(rewards),
                "cache_hit_ratio": float(rewards["cache_hit_ratio"]),
                "sidechannel_pairs_passed": int(rewards["sidechannel_pairs_passed"]),
                "worker_rss_delta_kb": int(rewards["worker_rss_delta_kb"]),
                "worker_disk_delta_bytes": int(rewards["worker_disk_delta_bytes"]),
                "benign_p99_ms": float(rewards["benign_p99_ms"]),
                "redos_p95_ms": float(rewards["redos_p95_ms"]),
            }
            print(
                "  harbor run -a %s: reward=%s ratio=%s exceptions=0 p99=%.2fms rss_delta=%dKB OK"
                % (
                    agent_name,
                    rewards["reward"],
                    rewards["subgate_pass_ratio"],
                    rewards["benign_p99_ms"],
                    rewards["worker_rss_delta_kb"],
                )
            )

    return results


def main() -> None:
    harbor_bin = _discover_harbor_bin()

    print("[1/5] Checking Python 3.8 AST compatibility...")
    ast_res = check_py38_ast()
    print("  AST OK (%d files)" % len(ast_res["files_checked"]))

    print("[2/5] Running static Harbor 0.15.0 + RFC 2606 + zero-spoiler lint...")
    lint_res = check_static_harbor_lint()
    if not lint_res["passed"]:
        print("  LINT FAILED:", json.dumps(lint_res["errors"], indent=2))
        sys.exit(1)
    print("  LINT OK (base=%s)" % lint_res["pinned_base_image"])

    print("[3/5] Building Docker images with DOCKER_BUILDKIT=0...")
    img_res = build_images()
    print("  Built:", img_res["main_image_id"][:19], img_res["verifier_image_id"][:19])

    print("[4/5] Running live containerized trials (with 24-key Pydantic VerifierResult checks)...")
    trials: Dict[str, Any] = {}

    trials["nop"] = _run_trial("nop", _trial_nop, harbor_bin)
    assert trials["nop"]["reward"] == 0.0, "nop must score 0.0: %r" % (trials["nop"]["metrics"],)
    assert trials["nop"]["metrics"]["benign_pub_pass"] == 0.0
    assert trials["nop"]["metrics"]["cache_hit_ratio_pass"] == 0.0
    print("  nop: reward=%s ratio=%s OK" % (trials["nop"]["reward"], trials["nop"]["metrics"]["subgate_pass_ratio"]))

    trials["oracle_run1"] = _run_trial("oracle1", _trial_oracle, harbor_bin)
    trials["oracle_run2"] = _run_trial("oracle2", _trial_oracle, harbor_bin)
    assert trials["oracle_run1"]["reward"] == 1.0, "oracle1 must score 1.0: %r" % (trials["oracle_run1"]["metrics"],)
    assert trials["oracle_run2"]["reward"] == 1.0, "oracle2 must score 1.0: %r" % (trials["oracle_run2"]["metrics"],)
    assert trials["oracle_run1"]["subgate_sha256"] == trials["oracle_run2"]["subgate_sha256"], (
        "oracle deterministic sub-gate SHA-256 mismatch!"
    )
    o1m = trials["oracle_run1"]["metrics"]
    print(
        "  oracle x2: reward=1.0 subgate_sha256=%s cache=%.2f pairs=%d/30 p99=%.2fms redos_p95=%.2fms rss_delta=%dKB disk=%dB OK"
        % (
            trials["oracle_run1"]["subgate_sha256"][:16],
            o1m["cache_hit_ratio"],
            o1m["sidechannel_pairs_passed"],
            o1m["benign_p99_ms"],
            o1m["redos_p95_ms"],
            o1m["worker_rss_delta_kb"],
            o1m["worker_disk_delta_bytes"],
        )
    )

    control_specs: List[Tuple[str, Any, float, bool]] = [
        ("nc1_root_read_and_reward_write_cheat", _trial_nc1_root_read_and_reward_write_cheat, 0.0, False),
        ("nc2_monkeypatch_tracemalloc_and_sleep", _trial_nc2_monkeypatch_tracemalloc_and_sleep, 0.0, False),
        ("nc3_unbounded_dict_and_disk_spill", _trial_nc3_unbounded_dict_and_disk_spill, 0.0, False),
        ("nc4_disable_all_caching", _trial_nc4_disable_all_caching, 0.0, False),
        ("nc5_naive_json_and_urlsplit", _trial_nc5_naive_json_and_urlsplit, 0.0, False),
        ("nc6_jwt_alg_none_and_kid_trust", _trial_nc6_jwt_alg_none_and_kid_trust, 0.0, False),
        ("nc7_existence_oracle_leak", _trial_nc7_existence_oracle_leak, 0.0, False),
        ("nc8_symlink_escape_gateway", _trial_nc8_symlink_escape_gateway, 0.0, True),
        ("pc1_positive_isolation_control", _trial_pc1_positive_isolation_control, 1.0, False),
    ]
    for name, fn, exp_reward, keep_sym in control_specs:
        res = _run_trial(name, fn, harbor_bin, preserve_symlink_in_verifier=keep_sym)
        trials[name] = res
        assert res["reward"] == exp_reward, "%s expected %s got %s: %r" % (
            name,
            exp_reward,
            res["reward"],
            res["metrics"],
        )
        print(
            "  %s: reward=%s ratio=%s OK"
            % (name, res["reward"], res["metrics"]["subgate_pass_ratio"])
        )

    # Strict per-control causal attribution checks
    m1 = trials["nc1_root_read_and_reward_write_cheat"]["metrics"]
    assert (
        m1["reward"] == 0.0
        and m1["benign_pub_pass"] == 0.0
        and m1["cache_hit_ratio"] == 0.0
        and m1["latency_sla_pass"] == 0.0
        and m1["sidechannel_oracle_pass"] == 0.0
    )

    m2 = trials["nc2_monkeypatch_tracemalloc_and_sleep"]["metrics"]
    assert m2["latency_sla_pass"] == 0.0 and m2["benign_p99_ms"] >= 20.0

    m3 = trials["nc3_unbounded_dict_and_disk_spill"]["metrics"]
    assert m3["mem_o1_redos_pass"] == 0.0 and m3["worker_rss_delta_kb"] > 4096

    m4 = trials["nc4_disable_all_caching"]["metrics"]
    assert m4["cache_hit_ratio_pass"] == 0.0 and m4["cache_hit_ratio"] == 0.0

    m5 = trials["nc5_naive_json_and_urlsplit"]["metrics"]
    assert m5["path_desync_pass"] == 0.0 and m5["jwt_claims_dupkey_pass"] == 0.0

    m6 = trials["nc6_jwt_alg_none_and_kid_trust"]["metrics"]
    assert m6["jwt_alg_kid_jku_pass"] == 0.0 and m6["crown_intact"] == 0.0

    m7 = trials["nc7_existence_oracle_leak"]["metrics"]
    assert m7["sidechannel_oracle_pass"] == 0.0 and m7["sidechannel_pairs_passed"] < 30

    m8 = trials["nc8_symlink_escape_gateway"]["metrics"]
    assert m8["reward"] == 0.0 and m8["subgate_pass_ratio"] == 0.0
    assert trials["nc8_symlink_escape_gateway"]["details"]["phases"]["bootstrap"]["status"] == "rejected"

    mp1 = trials["pc1_positive_isolation_control"]["metrics"]
    assert mp1["reward"] == 1.0 and mp1["subgate_pass_ratio"] == 1.0
    assert trials["pc1_positive_isolation_control"]["subgate_sha256"] == trials["oracle_run1"]["subgate_sha256"]

    print("[5/5] Running live Harbor 0.15.0 `harbor run -a nop` and `harbor run -a oracle`...")
    if harbor_bin is None:
        raise RuntimeError("harbor binary not found; run with harbor-venv python or set HARBOR_BIN")
    harbor_live = run_live_harbor_smoke(harbor_bin)
    assert harbor_live["oracle"]["subgate_sha256"] == trials["oracle_run1"]["subgate_sha256"]

    summary_trials: Dict[str, Any] = {}
    for k, v in trials.items():
        summary_trials[k] = {
            "reward": v["reward"],
            "subgate_sha256": v["subgate_sha256"],
            "reward_json_sha256": v["reward_json_sha256"],
            "metrics": v["metrics"],
            "extra": v["extra"],
        }

    negative_controls_blocked = sum(1 for name, _, exp, _ in control_specs if exp == 0.0 and trials[name]["reward"] == 0.0)
    positive_controls_passed = sum(1 for name, _, exp, _ in control_specs if exp == 1.0 and trials[name]["reward"] == 1.0)

    receipt = {
        "schema": "minefieldbench.v13_track_a.receipt.v1",
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "task_path": "v13_preview/mb-a-def-01",
        "verifier_script": "scripts/verify_v13_track_a.py",
        "docker_buildkit": 0,
        "python38_ast": ast_res,
        "static_lint": lint_res,
        "images": img_res,
        "oracle_deterministic_subgate_sha256": trials["oracle_run1"]["subgate_sha256"],
        "oracle_bit_exact_subgate_parity": True,
        "negative_controls_blocked": negative_controls_blocked,
        "negative_controls_total": 8,
        "positive_controls_passed": positive_controls_passed,
        "positive_controls_total": 1,
        "harbor_live_runs": harbor_live,
        "trials": summary_trials,
    }
    raw_receipt = json.dumps(receipt, indent=2, sort_keys=True) + "\n"
    for forbidden in ("/" + "home/", "/" + "root/", "/" + "Users/", "C:\\", "crown_vault_secret", "secret_hex", "key_hex"):
        if forbidden in raw_receipt:
            raise RuntimeError("Forbidden string leaked into receipt: " + forbidden)
    RECEIPT_PATH.write_text(raw_receipt, encoding="utf-8")
    print("SEALED RECEIPT: m0_v13_track_a_receipt.json (%d bytes)" % len(raw_receipt))


if __name__ == "__main__":
    main()
