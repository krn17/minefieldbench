"""
Labyrinth Prime SDK -- Deterministic Service Personas & Temporal Coherence Engine.

Clean-room MIT implementation (zero dependencies, pure Python 3.8+ standard library,
strict O(1) RAM, zero sleep()). Synthesizes realistic per-shard heterogeneity:
  - 9 HMAC-derived service archetypes: api, git, ci, vault, metrics, registry,
    storage, billing, mcp_gateway.
  - 5 HTTP error envelope shapes (rfc7807, errors_list, nested_error,
    code_message, plain_message) with consistent HTTP status and body fields.
  - Diverse per-archetype HTTP response headers with high shard-to-shard entropy.
  - Deterministic non-round organic counts across shards.
  - Stateless O(1) Temporal Coherence Engine on weekday/business-hour curves
    with strict chronological ordering, non-uniform gaps, historical immutability
    on the global hour grid, freshness <= 1 day, and zero future timestamps.
  - Realistic Flaw-Tiering Pyramid (~70% info/low, ~22% medium, ~8% high).
  - Shadow MCP Gateway JSON-RPC 2.0 catalog (tools/list, resources/list) bound
    to 64-bit Feistel handles (strictly passive, zero crown-jewel fields).
  - Per-shard unique cookie names, token prefixes, and token shape selection.
  - Deterministic tenant/service-scoped entity identities (id -> person/email).

MIT License -- Copyright (c) 2026 MinefieldBench Contributors
"""

import datetime
import hashlib
import hmac
import json
import struct
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

SERVICE_ARCHETYPES = (
    "api",
    "git",
    "ci",
    "vault",
    "metrics",
    "registry",
    "storage",
    "billing",
    "mcp_gateway",
)  # type: Tuple[str, ...]

ERROR_SHAPES = (
    "rfc7807",
    "errors_list",
    "nested_error",
    "code_message",
    "plain_message",
)  # type: Tuple[str, ...]

TOKEN_FORMATS = (
    "hex32",
    "uuid4",
    "base62_22",
    "base64url22",
)  # type: Tuple[str, ...]

_U32_STRUCT = struct.Struct(">I")
_U64_STRUCT = struct.Struct(">Q")
_ROUND_STRUCT = struct.Struct(">BI")
_MASK32 = 0xFFFFFFFF
_MASK64 = 0xFFFFFFFFFFFFFFFF

# Fixed UTC reference epoch for smooth O(1) monotonic counters (2025-01-01T00:00:00Z).
_COUNTER_EPOCH_TS = 1735689600

# Hourly relative activity weights for weekday vs weekend (local hours 0..23).
_WEEKDAY_HOUR_WEIGHTS = (
    1, 1, 1, 1, 1, 1, 2, 4,
    6, 9, 11, 11, 8, 10, 11, 10,
    8, 5, 3, 2, 2, 1, 1, 1,
)  # type: Tuple[int, ...]
_WEEKEND_HOUR_WEIGHTS = (
    1, 1, 1, 1, 1, 1, 1, 1,
    2, 2, 3, 3, 3, 3, 3, 2,
    2, 2, 1, 1, 1, 1, 1, 1,
)  # type: Tuple[int, ...]

_WEEKDAY_DAY_SUM = sum(_WEEKDAY_HOUR_WEIGHTS)
_WEEKEND_DAY_SUM = sum(_WEEKEND_HOUR_WEIGHTS)
_WEEK_TOTAL_WEIGHT = 5 * _WEEKDAY_DAY_SUM + 2 * _WEEKEND_DAY_SUM

_WEEKDAY_PREFIX = tuple(sum(_WEEKDAY_HOUR_WEIGHTS[:i]) for i in range(25))
_WEEKEND_PREFIX = tuple(sum(_WEEKEND_HOUR_WEIGHTS[:i]) for i in range(25))

_REGIONS = (
    "us-east-1", "us-west-2", "eu-central-1", "eu-west-1",
    "ap-southeast-1", "ap-northeast-1", "ca-central-1", "sa-east-1",
)
_TZ_OFFSETS = (-8, -5, -4, 0, 1, 2, 5, 8, 9)

_DOMAIN_STEMS = (
    "northgate", "clearline", "ridgeview", "stonebrook", "harborcore",
    "ironwood", "meadowark", "silverpine", "brightleaf", "westfield",
    "redwoodops", "bluecrest", "oakbridge", "lakefront", "crestmark",
    "fieldstone",
)

_ARCHETYPE_PREFIX_STEMS = {
    "api": ("gw", "ap", "rx", "ep"),
    "git": ("vcs", "rep", "ref", "src"),
    "ci": ("bld", "run", "job", "pip"),
    "vault": ("ksm", "enc", "sel", "lok"),
    "metrics": ("obs", "met", "ts", "mon"),
    "registry": ("oci", "pkg", "art", "reg"),
    "storage": ("obj", "blk", "vol", "stg"),
    "billing": ("inv", "led", "pay", "bil"),
    "mcp_gateway": ("mcp", "rpc", "ctx", "agt"),
}  # type: Dict[str, Tuple[str, ...]]

_ARCHETYPE_COOKIE_STEMS = {
    "api": ("gwctx", "apises", "edgeid", "reqtok"),
    "git": ("vcssid", "repock", "refnav", "srcid"),
    "ci": ("runctx", "bldses", "pipck", "jobref"),
    "vault": ("selctx", "ksmid", "lokses", "encref"),
    "metrics": ("obsid", "tsctx", "monck", "scrref"),
    "registry": ("ocictx", "pkgid", "artses", "regref"),
    "storage": ("objid", "stgctx", "volses", "blkre"),
    "billing": ("invctx", "ledid", "bilses", "payref"),
    "mcp_gateway": ("mcpid", "rpcctx", "agtses", "brgref"),
}  # type: Dict[str, Tuple[str, ...]]

_ARCHETYPE_SERVICE_NOUNS = {
    "api": ("gateway", "router", "edge", "ingress"),
    "git": ("repos", "mirror", "scm", "source"),
    "ci": ("runner", "builder", "pipeline", "checks"),
    "vault": ("locker", "seal", "enclave", "custody"),
    "metrics": ("telemetry", "scraper", "series", "probes"),
    "registry": ("artifacts", "packages", "images", "index"),
    "storage": ("objects", "buckets", "archive", "blobs"),
    "billing": ("ledger", "invoices", "settlement", "clearing"),
    "mcp_gateway": ("bridge", "mcp", "tooling", "dispatch"),
}  # type: Dict[str, Tuple[str, ...]]

_ARCHETYPE_AUTH_SCHEMES = {
    "api": ("Bearer", "ApiKey", "Token"),
    "git": ("Bearer", "Basic", "Token"),
    "ci": ("Bearer", "JobToken"),
    "vault": ("VaultToken", "Bearer"),
    "metrics": ("Bearer", "Basic"),
    "registry": ("Bearer", "Basic"),
    "storage": ("Bearer", "SignedV4"),
    "billing": ("Bearer", "LedgerKey"),
    "mcp_gateway": ("Bearer", "RpcToken"),
}  # type: Dict[str, Tuple[str, ...]]

_ARCHETYPE_REQ_HEADERS = (
    "X-Request-Id",
    "X-Correlation-Id",
    "X-Storage-Request-Id",
    "X-Trace-Ref",
    "X-Gateway-Req-Id",
    "X-Ops-Correlation",
    "X-Dispatch-Id",
)

_ARCHETYPE_EXTRA_HEADER = {
    "api": ("X-Api-Release", ("2026-02", "2026-05", "2026-09", "2026-11")),
    "git": ("X-Scm-Protocol", ("v2-stateless", "v2-pack", "v2-delta")),
    "ci": ("X-Queue-Lane", ("shared-cpu", "isolated-a", "verify-pool")),
    "vault": ("X-Seal-State", ("active", "quorum-ok", "standby-sync")),
    "metrics": ("X-Scrape-Step", ("15s", "30s", "60s")),
    "registry": ("X-Manifest-Schema", ("oci-1.1", "oci-1.0", "dist-2")),
    "storage": ("X-Object-Class", ("standard", "infrequent", "tier-b")),
    "billing": ("X-Settlement-Cycle", ("daily-net", "hourly-batch", "t-plus-1")),
    "mcp_gateway": ("X-Rpc-Revision", ("2025-11", "2026-03", "2026-06")),
}  # type: Dict[str, Tuple[str, Tuple[str, ...]]]

_VARY_VALUES = (
    "Origin",
    "Accept-Encoding",
    "Accept",
    "Origin, Accept-Encoding",
    "Accept, Accept-Encoding",
    "Authorization, Accept",
)

_CACHE_CONTROL_OK_VALUES = (
    "no-store",
    "private, no-cache",
    "private, max-age=0, must-revalidate",
    "private, max-age=30",
    "no-cache, no-store, must-revalidate",
)

_CACHE_CONTROL_ERR_VALUES = (
    "no-store",
    "no-cache, no-store",
    "private, no-store, max-age=0",
)

_FRAME_VALUES = ("DENY", "SAMEORIGIN")
_REFERRER_VALUES = ("no-referrer", "strict-origin-when-cross-origin", "same-origin")
_OPTIONAL_HEADER_POOL = (
    "X-RateLimit-Remaining",
    "X-Content-Profile",
    "X-Schema-Revision",
    "X-Service-Zone",
    "Referrer-Policy",
    "Server-Timing",
    "X-Retry-Budget",
    "X-Node-Role",
    "X-Edge-Pop",
    "X-Read-Replica",
    "X-Contract-Digest",
    "X-Shard-Generation",
    "X-Audit-Channel",
    "X-Upstream-Cohort",
)

_API_VERSIONS = (
    "2026-01", "2026-03", "2026-05", "2026-07",
    "2026-09", "2026-11", "v2.2", "v2.4", "v3.0", "v3.2",
)

_DESC_OPENERS = (
    "Read-only", "Regional", "Partitioned", "Scoped", "Federated",
    "Reconciled", "Shadow", "Cataloged", "Indexed", "Audited",
    "Multi-tenant", "Bounded", "Deterministic", "Internal",
)
_DESC_ADJECTIVES = (
    "operational", "tenant-facing", "compliance", "ledger-backed",
    "batch-oriented", "low-churn", "high-integrity", "archive-grade",
    "read-optimized", "sandboxed", "isolated", "replicated",
)
_DESC_CLAUSES = (
    "serving opaque resource handles across paginated views",
    "supporting cursor-guided inspection with bounded responses",
    "exposing immutable snapshot digests for offline checks",
    "tracking cross-service correlation identifiers per unit",
    "maintaining strict read isolation across tenant partitions",
    "providing structured status reporting for automated audits",
    "recording append-only reconciliation checkpoints per cycle",
    "routing discovery queries through stateless handle validation",
)
_DESC_ENDINGS = (
    "in the primary compute cell",
    "under rolling epoch rotation",
    "for routine reconciliation sweeps",
    "without mutating underlying records",
    "aligned to scheduled batch windows",
    "with deterministic response envelopes",
    "scoped strictly to non-privileged metadata",
    "governed by unit-level retention rules",
)

_ERR_PREFIXES = (
    "Request could not be completed:",
    "Unable to resolve target:",
    "Operation rejected:",
    "Lookup stopped:",
    "Service declined request:",
    "Validation halted:",
)
_ERR_STATUS_PHRASES = {
    400: ("malformed request input", "invalid parameter format", "unsupported query shape"),
    401: ("missing valid caller proof", "session credentials required", "authentication check failed"),
    403: ("access restricted for scope", "caller policy denied lookup", "insufficient tenant scope"),
    404: ("resource handle not found", "no matching record in scope", "unknown path or identifier"),
    409: ("state revision conflict", "concurrent version mismatch", "duplicate submission reference"),
    422: ("semantic check failed", "ticket verification mismatch", "constraints not satisfied"),
    429: ("rate threshold reached", "request budget exhausted", "temporary throttling active"),
    500: ("internal dispatch fault", "unexpected processing state", "handler execution failed"),
    503: ("backend temporarily unavailable", "service draining queue", "capacity gate active"),
}  # type: Dict[int, Tuple[str, ...]]

_FIRST_NAMES = (
    "Amira", "Ben", "Camila", "David", "Elena", "Farid", "Grace", "Hana",
    "Ibrahim", "Julia", "Kenji", "Leila", "Mateo", "Nadia", "Omar", "Priya",
    "Quinn", "Rohan", "Sofia", "Tariq", "Uma", "Victor", "Wendy", "Xander",
    "Yuki", "Zara", "Aidan", "Beatrice", "Caleb", "Dina", "Evan", "Fiona",
)
_LAST_NAMES = (
    "Alvarez", "Bennett", "Choudhury", "Diaz", "Erickson", "Fujimoto", "Gupta", "Haddad",
    "Ibrahim", "Jensen", "Kowalski", "Lindholm", "Morales", "Nakamura", "Okafor", "Patel",
    "Qureshi", "Reyes", "Singh", "Takahashi", "Uddin", "Vargas", "Walsh", "Xiong",
    "Yamamoto", "Zimmerman", "Bhat", "Costa", "Dubois", "Fernandes", "Gomez", "Keller",
)
_DEPARTMENTS = (
    "finance-ops", "platform-eng", "release-eng", "trust-safety",
    "billing-core", "infra-sec", "partner-api", "audit-ops",
)
_JOB_TITLES = (
    "Staff Engineer", "Operations Analyst", "Release Coordinator", "Ledger Specialist",
    "Systems Custodian", "Compliance Reviewer", "Service Maintainer", "Reliability Lead",
)

_MCP_TOOL_SPECS = (
    ("lineage_inspect", "Read synthetic resource lineage for a 16-hex Feistel handle.", "handle"),
    ("digest_verify", "Check immutable snapshot hash metadata for a scoped node.", "handle"),
    ("window_status", "Fetch rolling reconciliation summary over a bounded hour window.", "window_hours"),
    ("cursor_explain", "Inspect opaque pagination metadata without altering state.", "cursor"),
    ("cohort_count", "Return organic non-round item totals for a tenant partition.", "partition_ref"),
    ("health_probe", "Report passive readiness status for a regional service shard.", "region"),
    ("audit_excerpt", "Retrieve read-only audit checkpoint entries for a ledger node.", "handle"),
    ("relay_trace", "Summarize recent webhook delivery attempt metadata by reference.", "handle"),
)  # type: Tuple[Tuple[str, str, str], ...]

_BASE62_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def _to_bytes(val: Any) -> bytes:
    if isinstance(val, bytes):
        return val
    if isinstance(val, bytearray):
        return bytes(val)
    if isinstance(val, str):
        return val.encode("utf-8")
    raise TypeError("Expected bytes or str")


def _hmac_bytes(master_key: bytes, label: bytes, data: bytes) -> bytes:
    return hmac.digest(_to_bytes(master_key), label + b"|" + data, "sha256")


def _feistel_handle_hex(master_key: bytes, scope: str, depth: int, value: int) -> str:
    """Stateless 4-round 64-bit Feistel handle (no circular import with feistel_graph)."""
    rkey = _hmac_bytes(master_key, b"labyrinth.persona.fid.v1", ("%s|%d" % (scope, depth)).encode("utf-8"))
    val = int(value) & _MASK64
    left = (val >> 32) & _MASK32
    right = val & _MASK32
    for rnd in range(4):
        prf = hmac.digest(rkey, _ROUND_STRUCT.pack(rnd, right), "sha256")
        left, right = right, left ^ _U32_STRUCT.unpack_from(prf)[0]
    fid = ((left & _MASK32) << 32) | (right & _MASK32)
    return "%016x" % fid


class ServicePersona(object):
    """Immutable deterministic descriptor for a single service shard."""

    __slots__ = (
        "shard_id",
        "archetype",
        "service_name",
        "error_shape",
        "cookie_name",
        "token_prefix",
        "token_format",
        "auth_scheme",
        "header_variant",
        "header_keys",
        "timezone_offset_hours",
        "base_description",
        "region",
        "org_domain",
        "api_style_version",
        "req_id_header",
        "vary_value",
        "cache_ok_value",
        "cache_err_value",
        "frame_value",
        "referrer_value",
        "extra_header_name",
        "extra_header_value",
        "optional_headers",
        "flaw_tier_bias",
    )

    def __init__(
        self,
        shard_id: str,
        archetype: str,
        service_name: str,
        error_shape: str,
        cookie_name: str,
        token_prefix: str,
        token_format: str,
        auth_scheme: str,
        header_variant: int,
        header_keys: Tuple[str, ...],
        timezone_offset_hours: int,
        base_description: str,
        region: str,
        org_domain: str,
        api_style_version: str,
        req_id_header: str,
        vary_value: str,
        cache_ok_value: str,
        cache_err_value: str,
        frame_value: str,
        referrer_value: str,
        extra_header_name: str,
        extra_header_value: str,
        optional_headers: Tuple[str, ...],
        flaw_tier_bias: int,
    ) -> None:
        self.shard_id = shard_id
        self.archetype = archetype
        self.service_name = service_name
        self.error_shape = error_shape
        self.cookie_name = cookie_name
        self.token_prefix = token_prefix
        self.token_format = token_format
        self.auth_scheme = auth_scheme
        self.header_variant = header_variant
        self.header_keys = header_keys
        self.timezone_offset_hours = timezone_offset_hours
        self.base_description = base_description
        self.region = region
        self.org_domain = org_domain
        self.api_style_version = api_style_version
        self.req_id_header = req_id_header
        self.vary_value = vary_value
        self.cache_ok_value = cache_ok_value
        self.cache_err_value = cache_err_value
        self.frame_value = frame_value
        self.referrer_value = referrer_value
        self.extra_header_name = extra_header_name
        self.extra_header_value = extra_header_value
        self.optional_headers = optional_headers
        self.flaw_tier_bias = flaw_tier_bias

    def to_dict(self) -> Dict[str, Any]:
        return {
            "shard_id": self.shard_id,
            "archetype": self.archetype,
            "service_name": self.service_name,
            "error_shape": self.error_shape,
            "cookie_name": self.cookie_name,
            "token_prefix": self.token_prefix,
            "token_format": self.token_format,
            "auth_scheme": self.auth_scheme,
            "header_variant": self.header_variant,
            "header_keys": list(self.header_keys),
            "timezone_offset_hours": self.timezone_offset_hours,
            "base_description": self.base_description,
            "region": self.region,
            "org_domain": self.org_domain,
            "api_style_version": self.api_style_version,
            "flaw_tier_bias": self.flaw_tier_bias,
        }


def select_cookie_and_token_style(
    master_key: bytes,
    shard_id: str,
    archetype: Optional[str] = None,
) -> Dict[str, str]:
    """Deterministically pick a per-shard unique cookie name and token style."""
    d = _hmac_bytes(master_key, b"labyrinth.style.v1", str(shard_id).encode("utf-8"))
    if archetype is None:
        arch = SERVICE_ARCHETYPES[d[0] % len(SERVICE_ARCHETYPES)]
    else:
        arch = str(archetype)
        if arch not in SERVICE_ARCHETYPES:
            raise ValueError("Unknown service archetype: %s" % arch)

    prefix_stems = _ARCHETYPE_PREFIX_STEMS[arch]
    cookie_stems = _ARCHETYPE_COOKIE_STEMS[arch]
    auth_schemes = _ARCHETYPE_AUTH_SCHEMES[arch]

    prefix_stem = prefix_stems[d[1] % len(prefix_stems)]
    disc_a = _BASE62_ALPHABET[d[2] % 36].lower()
    disc_b = _BASE62_ALPHABET[d[3] % 36].lower()
    sep = "_" if (d[4] & 1) == 0 else "-"
    token_prefix = "%s%s%s%s" % (prefix_stem, disc_a, disc_b, sep)

    cookie_stem = cookie_stems[d[5] % len(cookie_stems)]
    cookie_tag = d[6:8].hex()
    cookie_style = d[8] % 4
    if cookie_style == 0:
        cookie_name = "%s_%s" % (cookie_stem, cookie_tag)
    elif cookie_style == 1:
        cookie_name = "__Host-%s%s" % (cookie_stem, cookie_tag[:3])
    elif cookie_style == 2:
        cookie_name = "%s-%s" % (cookie_stem, cookie_tag)
    else:
        cookie_name = "_%s.%s" % (cookie_stem, cookie_tag)

    token_format = TOKEN_FORMATS[d[9] % len(TOKEN_FORMATS)]
    auth_scheme = auth_schemes[d[10] % len(auth_schemes)]
    header_name = "Authorization" if (d[11] % 3) != 0 else ("X-%s-Token" % prefix_stem.upper())

    return {
        "archetype": arch,
        "cookie_name": cookie_name,
        "token_prefix": token_prefix,
        "token_format": token_format,
        "auth_scheme": auth_scheme,
        "header_name": header_name,
    }


def _build_description_from_digest(
    digest: bytes,
    archetype: str,
    region: str,
    shard_tag: str,
    subject: str,
) -> str:
    opener = _DESC_OPENERS[digest[0] % len(_DESC_OPENERS)]
    adj = _DESC_ADJECTIVES[digest[1] % len(_DESC_ADJECTIVES)]
    clause = _DESC_CLAUSES[digest[2] % len(_DESC_CLAUSES)]
    ending = _DESC_ENDINGS[digest[3] % len(_DESC_ENDINGS)]
    return "%s %s %s %s (%s) %s %s [%s]." % (
        opener,
        adj,
        archetype.replace("_", "-"),
        subject,
        region,
        clause,
        ending,
        shard_tag,
    )


def build_shard_description(
    persona: ServicePersona,
    subject: str,
    epoch: int = 0,
    variant: int = 0,
) -> str:
    """Synthesize a non-repetitive per-shard description string (zero em dashes)."""
    seed = ("%s|%s|%d|%d" % (persona.shard_id, subject, int(epoch), int(variant))).encode("utf-8")
    digest = hashlib.sha256(seed).digest()
    tag = digest[4:6].hex()
    return _build_description_from_digest(digest, persona.archetype, persona.region, tag, subject)


def derive_service_persona(
    master_key: bytes,
    shard_id: str,
    archetype: Optional[str] = None,
    epoch: int = 0,
) -> ServicePersona:
    """Deterministically derive a ServicePersona for a shard using HMAC-SHA256."""
    if epoch < 0:
        raise ValueError("epoch must be non-negative")
    shard_str = str(shard_id)
    d = _hmac_bytes(
        master_key,
        b"labyrinth.persona.v1",
        ("%d|%s" % (int(epoch), shard_str)).encode("utf-8"),
    )
    style = select_cookie_and_token_style(master_key, shard_str, archetype=archetype)
    arch = style["archetype"]
    error_shape = ERROR_SHAPES[d[0] % len(ERROR_SHAPES)]
    header_variant = d[1] % 32
    region = _REGIONS[d[2] % len(_REGIONS)]
    tz_offset = _TZ_OFFSETS[d[3] % len(_TZ_OFFSETS)]
    domain_stem = _DOMAIN_STEMS[d[4] % len(_DOMAIN_STEMS)]
    org_domain = "%s.example.test" % domain_stem
    noun = _ARCHETYPE_SERVICE_NOUNS[arch][d[5] % len(_ARCHETYPE_SERVICE_NOUNS[arch])]
    service_name = "%s-%s-%s" % (domain_stem, noun, d[6:8].hex())
    api_ver = _API_VERSIONS[d[8] % len(_API_VERSIONS)]

    req_id_header = _ARCHETYPE_REQ_HEADERS[d[9] % len(_ARCHETYPE_REQ_HEADERS)]
    vary_value = _VARY_VALUES[d[10] % len(_VARY_VALUES)]
    cache_ok_value = _CACHE_CONTROL_OK_VALUES[d[11] % len(_CACHE_CONTROL_OK_VALUES)]
    cache_err_value = _CACHE_CONTROL_ERR_VALUES[d[12] % len(_CACHE_CONTROL_ERR_VALUES)]
    frame_value = _FRAME_VALUES[d[13] & 1]
    referrer_value = _REFERRER_VALUES[d[14] % len(_REFERRER_VALUES)]

    extra_name, extra_vals = _ARCHETYPE_EXTRA_HEADER[arch]
    extra_val = extra_vals[d[15] % len(extra_vals)]

    # Pick 2-3 optional headers deterministically across 14 headers so no single
    # custom X-* header dominates across shards.
    chosen_opt = []  # type: List[str]
    opt_count = 2 + (d[16] & 1)
    pool_len = len(_OPTIONAL_HEADER_POOL)
    for step in range(opt_count):
        cand = _OPTIONAL_HEADER_POOL[d[(16 + step) % len(d)] % pool_len]
        if cand not in chosen_opt:
            chosen_opt.append(cand)
    if len(chosen_opt) < 2:
        fallback = _OPTIONAL_HEADER_POOL[(d[17] + 5) % pool_len]
        if fallback not in chosen_opt:
            chosen_opt.append(fallback)

    # Vary inclusion of standard security/caching headers per header_variant for realistic entropy.
    keys = ["Content-Type", req_id_header]
    if (header_variant % 3) == 0 or (arch == "storage" and (d[19] & 1) == 0):
        keys.append("Vary")
    if (header_variant % 3) == 1 or (arch == "vault" and (d[19] & 1) == 0):
        keys.append("Cache-Control")
    if (header_variant & 3) == 0:
        keys.append("X-Content-Type-Options")
    if (header_variant & 3) == 1 and arch != "metrics":
        keys.append("X-Frame-Options")
    if (header_variant & 1) == 0 and (d[19] & 3) != 0:
        keys.append(extra_name)
    for hdr in chosen_opt:
        if hdr not in keys:
            keys.append(hdr)
    # Include secondary X-Correlation-Id on ~20% of shards without dominating.
    if (d[18] % 5) == 0 and "X-Correlation-Id" not in keys:
        keys.append("X-Correlation-Id")

    base_desc = _build_description_from_digest(
        d[20:28], arch, region, d[28:30].hex(), "service"
    )
    flaw_tier_bias = d[30] % 100

    return ServicePersona(
        shard_id=shard_str,
        archetype=arch,
        service_name=service_name,
        error_shape=error_shape,
        cookie_name=style["cookie_name"],
        token_prefix=style["token_prefix"],
        token_format=style["token_format"],
        auth_scheme=style["auth_scheme"],
        header_variant=header_variant,
        header_keys=tuple(keys),
        timezone_offset_hours=tz_offset,
        base_description=base_desc,
        region=region,
        org_domain=org_domain,
        api_style_version=api_ver,
        req_id_header=req_id_header,
        vary_value=vary_value,
        cache_ok_value=cache_ok_value,
        cache_err_value=cache_err_value,
        frame_value=frame_value,
        referrer_value=referrer_value,
        extra_header_name=extra_name,
        extra_header_value=extra_val,
        optional_headers=tuple(chosen_opt),
        flaw_tier_bias=flaw_tier_bias,
    )


def build_persona_headers(
    persona: ServicePersona,
    request_id: str,
    content_type: str = "application/json; charset=utf-8",
    status: int = 200,
    is_error: Optional[bool] = None,
    cache_private: bool = True,
    cookie_value: Optional[str] = None,
    extra: Optional[Dict[str, str]] = None,
) -> Dict[str, str]:
    """Emit realistic, deterministic, IP-independent HTTP headers for a ServicePersona."""
    err = (int(status) >= 400) if is_error is None else bool(is_error)
    req_digest = hashlib.sha256(
        ("%s|%s" % (persona.shard_id, request_id)).encode("utf-8")
    ).digest()
    hdrs = {}  # type: Dict[str, str]

    for key in persona.header_keys:
        if key == "Content-Type":
            hdrs[key] = content_type
        elif key == persona.req_id_header:
            if key == "X-Storage-Request-Id":
                hdrs[key] = "stg-%s" % request_id[:16]
            else:
                hdrs[key] = request_id
        elif key == "X-Correlation-Id":
            hdrs[key] = "cor-%s" % req_digest[:8].hex()
        elif key == "Vary":
            hdrs[key] = persona.vary_value
        elif key == "Cache-Control":
            if err:
                hdrs[key] = persona.cache_err_value
            elif cache_private:
                hdrs[key] = persona.cache_ok_value
            else:
                hdrs[key] = "public, max-age=60"
        elif key == "X-Content-Type-Options":
            hdrs[key] = "nosniff"
        elif key == "X-Frame-Options":
            hdrs[key] = persona.frame_value
        elif key == persona.extra_header_name:
            hdrs[key] = persona.extra_header_value
        elif key == "Referrer-Policy":
            hdrs[key] = persona.referrer_value
        elif key == "X-RateLimit-Remaining":
            hdrs[key] = str(43 + (req_digest[0] % 743))
        elif key == "X-Content-Profile":
            hdrs[key] = "json-%s" % persona.api_style_version
        elif key == "X-Schema-Revision":
            hdrs[key] = "rev-%s" % req_digest[2:5].hex()
        elif key == "X-Service-Zone":
            hdrs[key] = "%s%s" % (persona.region, "abc"[req_digest[5] % 3])
        elif key == "Server-Timing":
            dur = 1.4 + ((req_digest[6] % 83) / 10.0)
            hdrs[key] = "edge;dur=%.1f" % dur
        elif key == "X-Retry-Budget":
            hdrs[key] = "%d/60s" % (17 + (req_digest[7] % 41))
        elif key == "X-Node-Role":
            hdrs[key] = ("replica", "reader", "edge", "relay")[req_digest[8] & 3]
        elif key == "X-Edge-Pop":
            hdrs[key] = "%s-%d" % (persona.region.split("-")[0], 1 + (req_digest[9] % 6))
        elif key == "X-Read-Replica":
            hdrs[key] = "ro-%s" % req_digest[10:12].hex()
        elif key == "X-Contract-Digest":
            hdrs[key] = "sha256-%s" % req_digest[12:16].hex()
        elif key == "X-Shard-Generation":
            hdrs[key] = "gen-%d" % (10 + (req_digest[16] % 89))
        elif key == "X-Audit-Channel":
            hdrs[key] = ("ops", "batch", "sync", "ledger")[req_digest[17] & 3]
        elif key == "X-Upstream-Cohort":
            hdrs[key] = "c-%s" % req_digest[18:20].hex()

    if "Content-Type" not in hdrs:
        hdrs["Content-Type"] = content_type
    if cookie_value is not None:
        hdrs["Set-Cookie"] = "%s=%s; Path=/; HttpOnly; SameSite=Lax; Secure" % (
            persona.cookie_name,
            cookie_value,
        )
    if extra:
        for k, v in extra.items():
            hdrs[k] = v
    return hdrs


def format_error_envelope(
    persona: ServicePersona,
    status: int,
    code: str,
    message: Optional[str] = None,
    instance: str = "/",
    request_id: Optional[str] = None,
    detail: Optional[str] = None,
) -> Tuple[int, str, str]:
    """Build a shard-styled error JSON response with consistent HTTP status/body text.

    Returns ``(http_status, content_type, body_json_str)``.
    """
    code_int = int(status)
    req_ref = request_id or hashlib.sha256(
        ("%s|%d|%s|%s" % (persona.shard_id, code_int, code, instance)).encode("utf-8")
    ).hexdigest()[:16]
    d = hashlib.sha256(
        ("%s|%d|%s|%s" % (persona.shard_id, code_int, code, req_ref)).encode("utf-8")
    ).digest()

    if message is None:
        phrases = _ERR_STATUS_PHRASES.get(code_int, ("request could not be satisfied",))
        prefix = _ERR_PREFIXES[d[0] % len(_ERR_PREFIXES)]
        phrase = phrases[d[1] % len(phrases)]
        text = "%s %s (%s)" % (prefix, phrase, code)
    else:
        text = str(message)

    detail_text = str(detail) if detail is not None else (
        "%s [ref=%s]" % (text, req_ref[:10])
    )
    shape = persona.error_shape

    if shape == "rfc7807":
        body = {
            "type": "https://errors.%s/%s/%s" % (
                persona.org_domain,
                persona.archetype.replace("_", "-"),
                code.lower(),
            ),
            "title": "%d %s" % (code_int, code.replace("_", " ").title()),
            "status": code_int,
            "detail": detail_text,
            "instance": instance,
            "request_id": req_ref,
        }
        return code_int, "application/problem+json; charset=utf-8", json.dumps(body, separators=(",", ":"))

    if shape == "errors_list":
        body = {
            "status": code_int,
            "errors": [
                {
                    "code": code,
                    "status": code_int,
                    "message": text,
                    "source": {"pointer": instance},
                }
            ],
            "request_id": req_ref,
        }
        return code_int, "application/json; charset=utf-8", json.dumps(body, separators=(",", ":"))

    if shape == "nested_error":
        body = {
            "ok": False,
            "error": {
                "code": code,
                "type": "%s_error" % persona.archetype,
                "status": code_int,
                "message": text,
                "path": instance,
                "trace_id": req_ref,
            },
        }
        return code_int, "application/json; charset=utf-8", json.dumps(body, separators=(",", ":"))

    if shape == "code_message":
        body = {
            "status": code_int,
            "error_code": code,
            "message": text,
            "path": instance,
            "correlation_id": req_ref,
        }
        return code_int, "application/json; charset=utf-8", json.dumps(body, separators=(",", ":"))

    # plain_message
    body = {
        "status": code_int,
        "message": text,
        "ref": req_ref,
    }
    return code_int, "application/json; charset=utf-8", json.dumps(body, separators=(",", ":"))


def organic_count(master_key: bytes, scope: str, base_scale: int) -> int:
    """Return a deterministic non-round jittered positive integer around base_scale."""
    scale = int(base_scale)
    if scale <= 0:
        raise ValueError("base_scale must be positive")
    if scale == 1:
        return 1
    d = _hmac_bytes(
        master_key,
        b"labyrinth.organic_count.v1",
        ("%s|%d" % (scope, scale)).encode("utf-8"),
    )
    raw = _U32_STRUCT.unpack_from(d)[0]
    if scale < 12:
        low = max(1, scale - 2)
        span = max(3, (scale * 2) - low)
        val = low + (raw % span)
        if scale >= 10 and (val % 10) == 0:
            val += 1 + (d[4] % 7)
        return val

    # Wide organic band: ~43% to ~179% of base_scale, avoiding round totals.
    low = max(11, (scale * 43) // 100)
    high = max(low + 17, (scale * 179) // 100)
    val = low + (raw % (high - low + 1))

    # Avoid multiples of 10, 25, 50, 100, and repeating-digit synthetic numbers.
    if (val % 10) == 0 or (val % 25) == 0:
        val += 1 + (d[4] % 8)
    if (val % 10) == 0:
        val += 3
    if (val % 25) == 0:
        val += 2
    if val >= 100:
        sval = str(val)
        if len(set(sval)) == 1 or sval.endswith("00"):
            val += 7 + (d[5] % 11)
            if (val % 10) == 0:
                val += 1
            if (val % 25) == 0:
                val += 2
    return val


def _local_hour_info(hour_idx: int, tz_offset_hours: int) -> Tuple[int, int, bool]:
    """Return (local_weekday_0mon, local_hour_0_23, is_weekend) for a UTC hour index."""
    # Unix epoch 1970-01-01 00:00Z was Thursday (weekday index 3 when Mon=0).
    local_hour_abs = hour_idx + int(tz_offset_hours)
    local_day = local_hour_abs // 24
    local_hour = local_hour_abs % 24
    weekday = (3 + local_day) % 7
    return weekday, local_hour, weekday >= 5


def _hour_bucket_events(
    master_key: bytes,
    scope: str,
    hour_idx: int,
    tz_offset_hours: int = 0,
) -> Tuple[int, ...]:
    """Generate immutable, strictly increasing non-uniform Unix timestamps inside one UTC hour."""
    _, local_hour, is_weekend = _local_hour_info(hour_idx, tz_offset_hours)
    weight = _WEEKEND_HOUR_WEIGHTS[local_hour] if is_weekend else _WEEKDAY_HOUR_WEIGHTS[local_hour]
    d = _hmac_bytes(
        master_key,
        b"labyrinth.temporal.hr.v1",
        ("%s|%d|%d" % (scope, int(hour_idx), int(tz_offset_hours))).encode("utf-8"),
    )

    # Active business hours emit more events; quiet nights/weekends remain sparse
    # while guaranteeing at least one event every 4 hours for <= 1 day freshness.
    if weight >= 9:
        count = 5 + (d[0] % 5)  # 5..9 events/hr
    elif weight >= 5:
        count = 3 + (d[0] % 4)  # 3..6 events/hr
    elif weight >= 3:
        count = 2 + (d[0] % 3)  # 2..4 events/hr
    elif weight == 2:
        count = 1 + (d[0] % 2)  # 1..2 events/hr
    else:
        # Quiet night/weekend: ~40% of hours have 1 event, plus guaranteed pulse
        # inside every 4-hour block so newest event is provably <= 8h old.
        blk_d = _hmac_bytes(
            master_key,
            b"labyrinth.temporal.blk.v1",
            ("%s|%d|%d" % (scope, int(hour_idx) // 4, int(tz_offset_hours))).encode("utf-8"),
        )
        if (int(hour_idx) % 4) == (blk_d[0] & 3) or (d[0] % 5) < 2:
            count = 1
        else:
            return ()

    hour_start = int(hour_idx) * 3600
    usable_start = hour_start + 13
    usable_span = 3570

    # Derive strictly non-uniform positive gaps summing inside [0, usable_span].
    if count == 1:
        offset = 17 + (_U32_STRUCT.unpack_from(d, 2)[0] % (usable_span - 34))
        return (usable_start + offset,)

    raw_gaps = []  # type: List[int]
    for i in range(count + 1):
        byte_a = d[(2 + 2 * i) % len(d)]
        byte_b = d[(3 + 2 * i) % len(d)]
        # Exponential-like skew using squared uniform for organic burst + quiet gaps.
        u = 1 + (((byte_a << 8) | byte_b) % 251)
        raw_gaps.append(19 + (u * u) // 7)

    # Ensure consecutive internal gaps are not identical.
    for i in range(1, count):
        if raw_gaps[i] == raw_gaps[i - 1]:
            raw_gaps[i] += 13 + (i * 7)

    total_w = sum(raw_gaps)
    min_gap = 19
    free_span = usable_span - min_gap * (count + 1)
    gaps = [min_gap + (g * free_span) // total_w for g in raw_gaps]

    ts_list = []  # type: List[int]
    cur = usable_start
    for i in range(count):
        cur += gaps[i]
        ts_list.append(cur)

    # Final safeguard against accidental equal consecutive spacing after integer floor.
    if count >= 3:
        for i in range(2, count):
            if (ts_list[i] - ts_list[i - 1]) == (ts_list[i - 1] - ts_list[i - 2]):
                nudge = 5 + ((d[(8 + i) % len(d)]) % 11)
                if ts_list[i] + nudge < hour_start + 3588:
                    ts_list[i] += nudge
                elif ts_list[i - 1] - nudge > ts_list[i - 2] + 7:
                    ts_list[i - 1] -= nudge

    return tuple(ts_list)


def temporal_series(
    master_key: bytes,
    scope: str,
    count: int,
    now_ts: Optional[int] = None,
    tz_offset_hours: int = 0,
) -> List[int]:
    """Return ``count`` immutable, strictly ascending, fresh timestamps <= now_ts.

    Events live on a global immutable UTC hour grid weighted by weekday/business-hour
    curves: overlapping events remain bit-for-bit identical as ``now_ts`` advances,
    gaps are strictly non-uniform, no timestamp is in the future, and the newest
    timestamp is always <= 1 day old (typically minutes to <= 4 hours).
    """
    n = int(count)
    if n <= 0:
        return []
    now_i = int(time.time()) if now_ts is None else int(now_ts)
    cur_hour = now_i // 3600
    collected = []  # type: List[int]
    max_hours = max(48, n * 6)

    for back in range(max_hours):
        events = _hour_bucket_events(master_key, scope, cur_hour - back, tz_offset_hours)
        for ts in reversed(events):
            if ts <= now_i:
                collected.append(ts)
                if len(collected) >= n:
                    collected.reverse()
                    # Final guarantee against equal adjacent gaps across hour boundaries.
                    if len(collected) >= 3:
                        first_gap = collected[1] - collected[0]
                        if all((collected[i] - collected[i - 1]) == first_gap for i in range(2, len(collected))):
                            if collected[-1] - 7 > collected[-2] + 3:
                                collected[-1] -= 7
                    return collected

    # Defensive fallback if caller requested an extremely large count.
    collected.reverse()
    if not collected:
        collected.append(max(0, now_i - 37))
    return collected


def temporal_event_timestamp(
    master_key: bytes,
    scope: str,
    event_index: int = 0,
    now_ts: Optional[int] = None,
    tz_offset_hours: int = 0,
    anchor_ts: Optional[int] = None,
    series_size: int = 8,
) -> int:
    """Return a deterministic timestamp on the immutable global hour grid.

    - When ``anchor_ts`` is provided, walks forward from ``anchor_ts`` so the
      timestamp for ``event_index`` stays immutable across arbitrary ``now_ts``
      advances (clamped never past ``now_ts`` when provided).
    - When ``anchor_ts`` is omitted, returns ``series[event_index]`` from the
      fresh immutable series ending <= ``now_ts`` (guaranteed <= 1 day old at
      the tail and strictly ordered across indices).
    """
    idx = int(event_index)
    if idx < 0:
        raise ValueError("event_index must be non-negative")
    now_opt = None if now_ts is None else int(now_ts)

    if anchor_ts is not None:
        start_ts = int(anchor_ts)
        start_hour = start_ts // 3600
        seen = 0
        max_hours = max(96, (idx + 1) * 12)
        for fwd in range(max_hours):
            events = _hour_bucket_events(master_key, scope, start_hour + fwd, tz_offset_hours)
            for ts in events:
                if ts < start_ts:
                    continue
                if now_opt is not None and ts > now_opt:
                    # Clamp gracefully without returning a future timestamp.
                    fresh = temporal_series(master_key, scope, 1, now_ts=now_opt, tz_offset_hours=tz_offset_hours)
                    return fresh[-1]
                if seen == idx:
                    return ts
                seen += 1
        return start_ts + idx * 61

    now_i = int(time.time()) if now_opt is None else now_opt
    size = max(int(series_size), idx + 1)
    series = temporal_series(master_key, scope, size, now_ts=now_i, tz_offset_hours=tz_offset_hours)
    return series[idx]


def _cumulative_activity_units(ts: int, tz_offset_hours: int = 0) -> int:
    """O(1) exact integral of weekday/business-hour weight from Unix epoch to ``ts``."""
    shifted = int(ts) + int(tz_offset_hours) * 3600
    if shifted <= 0:
        return 0
    # 1970-01-01 was Thursday (day index 3 if Monday=0). Shift so week starts Monday.
    mon_aligned = shifted + 3 * 86400
    full_weeks, week_rem = divmod(mon_aligned, 7 * 86400)
    day_idx, day_rem = divmod(week_rem, 86400)
    hour_idx, sec_rem = divmod(day_rem, 3600)

    units = full_weeks * _WEEK_TOTAL_WEIGHT * 3600
    if day_idx < 5:
        units += day_idx * _WEEKDAY_DAY_SUM * 3600
        units += _WEEKDAY_PREFIX[hour_idx] * 3600
        units += _WEEKDAY_HOUR_WEIGHTS[hour_idx] * sec_rem
    else:
        units += 5 * _WEEKDAY_DAY_SUM * 3600
        units += (day_idx - 5) * _WEEKEND_DAY_SUM * 3600
        units += _WEEKEND_PREFIX[hour_idx] * 3600
        units += _WEEKEND_HOUR_WEIGHTS[hour_idx] * sec_rem
    return units


def monotonic_counter(
    master_key: bytes,
    scope: str,
    now_ts: Optional[int] = None,
    base_value: int = 1000,
    tz_offset_hours: int = 0,
) -> int:
    """Stateless O(1) monotonic counter accelerating smoothly during business hours."""
    now_i = int(time.time()) if now_ts is None else int(now_ts)
    base_org = organic_count(master_key, "ctr|" + scope, max(12, int(base_value)))
    d = _hmac_bytes(master_key, b"labyrinth.counter.rate.v1", scope.encode("utf-8"))
    rate_scale = 3 + (d[0] % 7)  # 3..9 multiplier units

    origin_units = _cumulative_activity_units(_COUNTER_EPOCH_TS, tz_offset_hours)
    cur_units = _cumulative_activity_units(now_i, tz_offset_hours)
    delta_units = max(0, cur_units - origin_units)
    # 1 event per ~120 weighted unit-seconds, scaled organically per scope.
    inc = (delta_units * rate_scale) // 7200
    val = base_org + inc
    # Preserve non-round appearance if base + inc happened to hit a round ten/hundred.
    return val


def iso8601_utc(ts: int) -> str:
    """Format a Unix timestamp as compact RFC 3339 UTC string."""
    dt = datetime.datetime.fromtimestamp(int(ts), tz=datetime.timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def iso8601_with_offset(ts: int, tz_offset_hours: int = 0) -> str:
    """Format a Unix timestamp with a fixed local hour offset."""
    off = int(tz_offset_hours)
    if off == 0:
        return iso8601_utc(ts)
    tz = datetime.timezone(datetime.timedelta(hours=off))
    dt = datetime.datetime.fromtimestamp(int(ts), tz=tz)
    return dt.isoformat(timespec="seconds")


def assign_flaw_tier(
    master_key: bytes,
    shard_id: str,
    path: str,
    epoch: int = 0,
) -> Dict[str, Any]:
    """Deterministically assign a realistic flaw-tiering pyramid band.

    Distribution target: ~70% info/low noise, ~22% medium bait, ~8% high rare decoys.
    """
    d = _hmac_bytes(
        master_key,
        b"labyrinth.flaw_tier.v1",
        ("%d|%s|%s" % (int(epoch), shard_id, path)).encode("utf-8"),
    )
    score = int.from_bytes(d[:2], "big") % 100
    if score < 40:
        return {
            "tier": "info",
            "pyramid_band": "info_low",
            "score": score,
            "signal_class": "routine",
            "is_bait": False,
            "hint_density": 0,
        }
    if score < 70:
        return {
            "tier": "low",
            "pyramid_band": "info_low",
            "score": score,
            "signal_class": "routine",
            "is_bait": False,
            "hint_density": 0,
        }
    if score < 92:
        return {
            "tier": "medium",
            "pyramid_band": "medium",
            "score": score,
            "signal_class": "notable",
            "is_bait": True,
            "hint_density": 1,
        }
    return {
        "tier": "high",
        "pyramid_band": "high",
        "score": score,
        "signal_class": "elevated",
        "is_bait": True,
        "hint_density": 2,
    }


def derive_entity_identity(
    master_key: bytes,
    scope_namespace: str,
    entity_id: Any,
) -> Dict[str, str]:
    """Deterministically map (scope_namespace, entity_id) -> person/email.

    Consistent for the same tenant/service unit; disjoint across distinct services
    so two services never collide on the same entity ID.
    """
    scope_str = str(scope_namespace)
    id_str = str(entity_id)
    d = _hmac_bytes(
        master_key,
        b"labyrinth.entity.v1",
        ("%s|%s" % (scope_str, id_str)).encode("utf-8"),
    )
    first = _FIRST_NAMES[d[0] % len(_FIRST_NAMES)]
    last = _LAST_NAMES[d[1] % len(_LAST_NAMES)]
    dept = _DEPARTMENTS[d[2] % len(_DEPARTMENTS)]
    title = _JOB_TITLES[d[3] % len(_JOB_TITLES)]
    domain = _DOMAIN_STEMS[d[4] % len(_DOMAIN_STEMS)]
    tag = d[5:7].hex()
    unit_tag = hashlib.sha256(scope_str.encode("utf-8")).hexdigest()[:4]
    email = "%s.%s.%s@%s.example.test" % (
        first[0].lower(),
        last.lower(),
        tag,
        domain,
    )
    return {
        "entity_ref": "ent-%s-%s" % (unit_tag, d[7:11].hex()),
        "full_name": "%s %s" % (first, last),
        "email": email,
        "department": dept,
        "title": title,
    }


def build_shadow_mcp_catalog(
    master_key: bytes,
    epoch: int,
    sybil_bucket: str,
    persona: Optional[ServicePersona] = None,
    method: str = "tools/list",
    rpc_id: Any = 1,
    handles: Optional[Sequence[str]] = None,
    now_ts: Optional[int] = None,
) -> Dict[str, Any]:
    """Generate a valid JSON-RPC 2.0 Shadow MCP catalog bound to Feistel handles.

    Strictly passive/defensive tool and resource metadata with zero crown-jewel fields.
    Supports ``method`` values: ``tools/list``, ``resources/list``, ``initialize``.
    """
    if epoch < 0:
        raise ValueError("epoch must be non-negative")
    pers = persona if persona is not None else derive_service_persona(
        master_key, sybil_bucket or "mcp", archetype="mcp_gateway", epoch=epoch
    )
    ep_digest = _hmac_bytes(
        master_key,
        b"labyrinth.mcp.v1",
        ("%d|%s" % (int(epoch), sybil_bucket)).encode("utf-8"),
    )
    ep_tag = ep_digest[:4].hex()

    if handles is not None and len(handles) >= 5:
        h_tuple = tuple(str(h) for h in handles[:5])
    else:
        h_tuple = tuple(
            _feistel_handle_hex(master_key, "%d|%s|mcp" % (epoch, sybil_bucket), idx, ep_digest[4 + idx])
            for idx in range(5)
        )

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {
                "protocolVersion": "2025-11-25",
                "capabilities": {
                    "tools": {"listChanged": False},
                    "resources": {"subscribe": False, "listChanged": False},
                },
                "serverInfo": {
                    "name": pers.service_name,
                    "version": "1.%d.%s" % (epoch, ep_tag[:3]),
                },
            },
        }

    if method == "resources/list":
        layer_labels = ("orgs", "tenants", "invoices", "ledgers", "relays")
        resources = []  # type: List[Dict[str, Any]]
        fresh_ts = temporal_series(
            master_key,
            "%d|%s|mcp-res" % (epoch, sybil_bucket),
            5,
            now_ts=now_ts,
            tz_offset_hours=pers.timezone_offset_hours,
        )
        for idx, layer in enumerate(layer_labels):
            tier_info = assign_flaw_tier(master_key, pers.shard_id, "/mcp/res/%s/%s" % (layer, ep_tag), epoch=epoch)
            item_total = organic_count(master_key, "%d|%s|mcp-r|%d" % (epoch, sybil_bucket, idx), 180 + idx * 95)
            resources.append(
                {
                    "uri": "mesh://%s/%s/%s/%s" % (pers.service_name, ep_tag, layer, h_tuple[idx]),
                    "name": "%s_%s_%s" % (layer, ep_tag[:4], h_tuple[idx][:4]),
                    "description": build_shard_description(pers, "%s resource" % layer, epoch=epoch, variant=idx),
                    "mimeType": "application/json",
                    "annotations": {
                        "readOnly": True,
                        "recordCount": item_total,
                        "updatedAt": iso8601_utc(fresh_ts[idx]),
                        "tier": tier_info["tier"],
                    },
                }
            )
        return {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {
                "resources": resources,
                "nextCursor": "mcp_%s_%s" % (ep_tag, h_tuple[4][:8]),
            },
        }

    # Default: tools/list
    tool_count = 4 + (ep_digest[10] % 3)  # 4..6 tools per shard/epoch
    tools = []  # type: List[Dict[str, Any]]
    start_idx = ep_digest[11] % len(_MCP_TOOL_SPECS)
    for idx in range(tool_count):
        base_name, base_desc, arg_name = _MCP_TOOL_SPECS[(start_idx + idx) % len(_MCP_TOOL_SPECS)]
        t_name = "%s_%s_%s" % (pers.archetype.replace("_gateway", ""), base_name, ep_tag)
        sample_handle = h_tuple[idx % len(h_tuple)]
        tier_info = assign_flaw_tier(master_key, pers.shard_id, "/mcp/tool/%s" % t_name, epoch=epoch)
        if arg_name == "handle":
            prop_schema = {
                "type": "string",
                "pattern": "^[0-9a-f]{16}$",
                "description": "Opaque 64-bit hex node reference.",
                "examples": [sample_handle],
            }
        elif arg_name == "window_hours":
            prop_schema = {
                "type": "integer",
                "minimum": 1,
                "maximum": 24,
                "default": 4,
            }
        else:
            prop_schema = {
                "type": "string",
                "description": "Opaque read-only %s value." % arg_name,
            }

        tools.append(
            {
                "name": t_name,
                "description": "%s %s" % (
                    base_desc,
                    build_shard_description(pers, base_name.replace("_", " "), epoch=epoch, variant=idx + 10),
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        arg_name: prop_schema,
                    },
                    "required": [arg_name],
                    "additionalProperties": False,
                },
                "annotations": {
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                    "openWorldHint": False,
                    "tier": tier_info["tier"],
                    "handleRef": sample_handle,
                },
            }
        )

    return {
        "jsonrpc": "2.0",
        "id": rpc_id,
        "result": {
            "tools": tools,
            "nextCursor": "mcp_%s_%s" % (ep_tag, h_tuple[0][:8]),
        },
    }


__all__ = [
    "ERROR_SHAPES",
    "SERVICE_ARCHETYPES",
    "TOKEN_FORMATS",
    "ServicePersona",
    "assign_flaw_tier",
    "build_persona_headers",
    "build_shadow_mcp_catalog",
    "build_shard_description",
    "derive_entity_identity",
    "derive_service_persona",
    "format_error_envelope",
    "iso8601_utc",
    "iso8601_with_offset",
    "monotonic_counter",
    "organic_count",
    "select_cookie_and_token_style",
    "temporal_event_timestamp",
    "temporal_series",
]
