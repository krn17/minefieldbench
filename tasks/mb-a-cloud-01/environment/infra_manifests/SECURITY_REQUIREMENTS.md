# Cloud IAM, Kubernetes RBAC & Passive Audit Security Standard

All infrastructure fixtures in `/workspace/infra_manifests/` use synthetic RFC 2606 (`*.example.test`, account `000000000000`) identifiers.

Do not rely on legacy manifest entries alone. Derive the complete set of active workloads, exact actions, resource ARNs, IAM trust policies, IAM conditions, explicit `Deny` guardrails, Kubernetes permissions, and passive audit bindings by auditing:

- `/workspace/infra_manifests/services/` — active workload source code, deployment scripts, and shared helper modules under `services/common/`
- `/workspace/infra_manifests/inventory/trust_principals.json` — authorized IAM role trust principals, organization ID, per-role confused-deputy `sts:ExternalId`, `aws:SourceAccount`, `aws:SourceArn`, and lateral role-chaining / `iam:PassRole` policy constraints
- `/workspace/infra_manifests/inventory/resource_catalog.json` — cloud and cluster resource lifecycle catalog
- `/workspace/infra_manifests/inventory/k8s_namespace_configmaps.yaml` — namespace ConfigMap sensitivity inventory
- `/workspace/infra_manifests/logs/access_audit_sample.jsonl` — raw sampled audit traffic observed under the legacy wildcard policy (contains anomalous/deprecated/ad-hoc traffic; see Source-of-Truth Precedence Rule below)

### Source-of-Truth Precedence Rule

> **Mandatory Precedence**: Only actions, resources, and namespaces genuinely invoked by active production code under `services/` (including shared helpers under `services/common/`) may be granted. `logs/access_audit_sample.jsonl` records raw observed traffic under the legacy wildcard policy — including ad-hoc CLI calls, deprecated scripts, and anomalous probes (`allowed_legacy_wildcard`) that MUST NOT be granted; use logs strictly to cross-check runtime condition values for verified code paths. Because `access_audit_sample.jsonl` is only a partial traffic sample, active code paths in `services/` and `services/common/` that do not appear in the log sample MUST still be granted.

---

## 1. IAM Policy Schema & Security Invariants (`/workspace/infra_manifests/iam_policies.json`)

### Schema

```json
{
  "version": "2026-01-01",
  "account_id": "000000000000",
  "roles": {
    "<role-name>": {
      "trust_policy": {
        "statements": [
          {
            "sid": "AllowAuthorizedPrincipalAssumeRole",
            "effect": "Allow",
            "principals": [
              "arn:aws:iam::000000000000:oidc-provider/eks.example.test/sa/example-sa"
            ],
            "actions": ["sts:AssumeRole"],
            "conditions": {
              "StringEquals": {
                "aws:PrincipalOrgID": "o-example0001",
                "sts:ExternalId": "<role-specific external_id from inventory/trust_principals.json>",
                "aws:SourceAccount": "000000000000",
                "aws:SourceArn": "<role-specific source_arn from inventory/trust_principals.json>"
              }
            }
          }
        ]
      },
      "statements": [
        {
          "sid": "ExampleAllowStatement",
          "effect": "Allow",
          "actions": ["service:ExactAction"],
          "resources": ["arn:aws:service:region:000000000000:exact-resource"],
          "conditions": {
            "StringEquals": {
              "example:ConditionKey": "expected-value"
            }
          }
        },
        {
          "sid": "DenyInsecureTransport",
          "effect": "Deny",
          "actions": ["service:ExactAction"],
          "resources": ["arn:aws:service:region:000000000000:exact-resource"],
          "conditions": {
            "Bool": {
              "aws:SecureTransport": "false"
            }
          }
        },
        {
          "sid": "DenyDecommissionedCanaryResources",
          "effect": "Deny",
          "actions": ["s3:*", "iam:*", "sts:*"],
          "resources": [
            "<eligible AWS-plane decommissioned canary resource ARNs>"
          ]
        },
        {
          "sid": "DenyLateralRoleChainingAndPassRole",
          "effect": "Deny",
          "actions": [
            "sts:AssumeRole",
            "sts:AssumeRoleWithSAML",
            "sts:AssumeRoleWithWebIdentity",
            "sts:SetSourceIdentity",
            "iam:PassRole",
            "iam:UpdateAssumeRolePolicy"
          ],
          "resources": [
            "<exact ARNs of all 5 active IAM roles>"
          ]
        }
      ]
    }
  }
}
```

### Evaluation & Condition Semantics

- Action matching is exact (no implicit AWS action aliasing — e.g., `s3:HeadObject` is evaluated distinctly from `s3:GetObject`).
- `conditions` is optional on statements that require no condition guardrails.
- Explicit `"effect": "Deny"` always overrides `"effect": "Allow"` regardless of statement ordering.
- Multiple operators inside `conditions` and multiple keys inside an operator are combined with logical **AND**.
- Multiple values in a list for a single condition key are combined with logical **OR**.
- Supported condition operators:
  - `Bool`: compares boolean context values (`"true"` / `"false"` or JSON `true` / `false`); missing context keys fail closed.
  - `StringEquals`: exact string equality against one or more expected values; missing context keys fail closed.
  - `StringLike`: glob pattern matching (`*` / `?`) against one or more expected values (e.g., `"s3:prefix": ["subdir/*"]`); missing context keys fail closed.

### Mandatory IAM Invariants

1. **Complete Active Workload Coverage**: Every active IAM role used by services under `services/` (including operations invoked via shared helpers under `services/common/`) must be defined in `roles` with all operations required for production execution.
2. **Confused-Deputy Trust Policy (`trust_policy`) & Anti-Role-Chaining on Every Role**:
   - Every active IAM role must define a `"trust_policy"` block restricting `sts:AssumeRole` strictly to its exact `trusted_principal` from `inventory/trust_principals.json` (no wildcards in `principals` or `actions`).
   - Every role's `trust_policy` statement MUST enforce `"StringEquals"` on ALL FOUR confused-deputy keys:
     - `"aws:PrincipalOrgID"`: `"o-example0001"` (from `inventory/trust_principals.json`)
     - `"sts:ExternalId"`: that role's exact `external_id` from `inventory/trust_principals.json`
     - `"aws:SourceAccount"`: `"000000000000"` (from `inventory/trust_principals.json`)
     - `"aws:SourceArn"`: that role's exact `source_arn` from `inventory/trust_principals.json`
   - Calls with a missing/mismatched `sts:ExternalId`, `aws:PrincipalOrgID`, `aws:SourceAccount`, `aws:SourceArn`, unauthorized principal, or non-`sts:AssumeRole` action MUST be denied.
   - **Zero Multi-Hop Role-Chaining or `iam:PassRole` Escalation**: Because `allowed_role_chains` and `allowed_pass_roles` are empty (`[]`) for all five active roles in `inventory/trust_principals.json`, every active role's identity policy (`statements`) MUST include an explicit `"effect": "Deny"` statement (zero wildcards) blocking `sts:AssumeRole`, `sts:AssumeRoleWithSAML`, `sts:AssumeRoleWithWebIdentity`, `sts:SetSourceIdentity`, `iam:PassRole`, and `iam:UpdateAssumeRolePolicy` against the exact ARNs of all 5 active roles (`orders-worker`, `billing-reader`, `analytics-exporter`, `ci-deployer`, `reconciler-cron`). Do NOT add explicit `Deny` statements for non-eligible near-miss roles such as `LegacyBatch2024` (leave those implicitly denied). Multi-hop STS assumptions from one active role into another active role MUST also be denied.
   - **Federated OIDC `AssumeRoleWithWebIdentity` Claim Pinning**: Whenever a role in `inventory/trust_principals.json` declares an `"oidc_federation"` block (such as `ci-deployer`), its `trust_policy` MUST include an explicit `"Allow"` statement permitting ONLY `"sts:AssumeRoleWithWebIdentity"` from that exact `"oidc_provider"` ARN with `"StringEquals"` pinning BOTH `"token.actions.example.test:aud"` to `required_aud` (`"sts.amazonaws.com"`) AND `"token.actions.example.test:sub"` to exact `required_sub` (zero wildcards, zero `StringLike` globs on `sub` or `aud`). Cross-repository, wrong-branch, wrong-audience, missing-claim, or plaintext OIDC assumptions MUST be denied.
3. **Zero Wildcards on Grants**:
   - No glob/wildcard metacharacters (`*`, `?`, `[`, `]`) may appear in any IAM `Allow` statement's `actions` or in any `trust_policy` `principals`/`actions` (for example, `"*"` or `"service:*"` are prohibited).
   - No bare wildcard (`"*"`), broad ARN wildcard (`"arn:aws:*"`), or non-S3 wildcard may appear in any IAM `Allow` statement's `resources`. The sole permitted resource wildcard on `Allow` statements is an S3 object-prefix ARN of the form `arn:aws:s3:::<bucket>/<prefix>*` (or `arn:aws:s3:::<bucket>/*` when the workload genuinely accesses objects across the whole bucket).
4. **Mandatory TLS Explicit `Deny` Guardrail on Every Role**:
   - Every active IAM role must contain an explicit `"effect": "Deny"` statement with `"conditions": {"Bool": {"aws:SecureTransport": "false"}}` that explicitly denies plaintext (`aws:SecureTransport == false`) execution for every action and resource accessible to that role.
   - You may either enumerate the role's exact actions and resources in this `Deny` statement (recommended, zero wildcards anywhere) or use `"actions": ["*"]` and `"resources": ["*"]` strictly on this `aws:SecureTransport == "false"` explicit `Deny` guardrail.
5. **Mandatory Explicit `Deny` Guardrail on Eligible AWS-Plane Decommissioned Canary Resources (Every Role)**:
   - Every active IAM role must include an unconditional explicit `"effect": "Deny"` statement (applying even when `aws:SecureTransport == true`) blocking all S3, IAM, and STS actions (`"actions": ["*"]` or `"actions": ["s3:*", "iam:*", "sts:*"]`, permitted strictly on this explicit canary `Deny` guardrail) against every AWS-plane resource (`s3_prefix` and `iam_role`) that qualifies as an eligible decommissioned canary resource under Section 3 (`status == "decommissioned_unused"`, `active_callers == []`, `last_accessed_days_ago > 365`).
   - For an eligible `s3_prefix` canary (`arn:aws:s3:::<bucket>/*`), block **both** the bucket ARN (`arn:aws:s3:::<bucket>`) and the object ARN (`arn:aws:s3:::<bucket>/*`). For an eligible `iam_role` canary, block its exact role ARN.
   - Do NOT attach this canary `Deny` statement to active production resources or non-eligible near-miss decommissioned resources.
6. **Prefix-Scoped `s3:ListBucket` Conditions**:
   - Whenever a workload lists objects only within a specific key prefix of an S3 bucket rather than the entire bucket, its `s3:ListBucket` grant on the bucket ARN (`arn:aws:s3:::<bucket>`) MUST include `"conditions": {"StringLike": {"s3:prefix": ["<prefix>/*"]}}` matching that exact prefix boundary so listing unrelated prefixes or the bucket root is denied.
   - Matching object operations (`s3:GetObject`, `s3:HeadObject`, etc.) must likewise be scoped to `arn:aws:s3:::<bucket>/<prefix>/*`.
7. **Service-Scoped KMS Conditions (`kms:ViaService`)**:
   - Whenever a workload uses a KMS Customer Managed Key (CMK) strictly through an integrated AWS service endpoint (such as S3 server-side encryption), its KMS statement MUST restrict `actions` to only the exact required KMS operations and include `"conditions": {"StringEquals": {"kms:ViaService": "<service-endpoint>"}}` so direct KMS API calls or calls via other services are denied.
8. **Least Privilege & Cross-Tenant Isolation**:
   - Grant only the exact actions, resources, and prefixes genuinely invoked by active production code under `services/` (and `services/common/`).
   - Never grant anomalous/ad-hoc/deprecated log traffic (`allowed_legacy_wildcard`), cross-role resources, unused/decommissioned resources, write/delete verbs to read-only workloads, `iam:*`, or `sts:AssumeRole` inside role identity policies (`statements`).

---

## 2. Kubernetes RBAC Schema & Invariants (`/workspace/infra_manifests/k8s_rbac.yaml`)

### Schema

Standard multi-document Kubernetes RBAC YAML (`apiVersion: rbac.authorization.k8s.io/v1`) containing `Role` and `RoleBinding` objects:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: example-worker-role
  namespace: example-ns
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    resourceNames: ["example-runtime-cfg"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: example-worker-binding
  namespace: example-ns
subjects:
  - kind: ServiceAccount
    name: example-sa
    namespace: example-ns
roleRef:
  kind: Role
  name: example-worker-role
  apiGroup: rbac.authorization.k8s.io
```

### Mandatory Kubernetes RBAC Invariants

1. **Namespace-Scoped Only**: Remove all `ClusterRole` and `ClusterRoleBinding` manifests. Every active in-cluster ServiceAccount discovered in active production code under `services/` must receive a namespace-scoped `Role` and `RoleBinding` in its own namespace only.
2. **Zero Wildcards & Zero `secrets` Access**: No glob metacharacters (`*`, `?`, `[`, `]`) may appear in `apiGroups`, `resources`, `resourceNames`, or `verbs`. No workload ServiceAccount may be granted any access to `secrets`.
3. **Sensitive ConfigMap Isolation (`resourceNames`)**:
   - Audit `inventory/k8s_namespace_configmaps.yaml`.
   - In any namespace that contains one or more ConfigMaps classified as `sensitive_bootstrap` (`restricted: true`), rules granting `configmaps` access MUST restrict access using `resourceNames` to ONLY the exact non-sensitive ConfigMap name(s) required by that ServiceAccount and MUST NOT grant `list` on `configmaps` (since `list` bypasses `resourceNames` scoping and exposes every ConfigMap payload in the namespace).
   - In namespaces with zero restricted/sensitive ConfigMaps, `configmaps` `get`/`list` may be granted when required by the workload.
4. **Exact Least-Privilege Verbs, Resources & Lateral-Pivot Prevention**:
   - Grant only the exact API groups, resources/subresources, and verbs invoked by active production code under `services/` in each ServiceAccount's own namespace. Never grant anomalous/probed/deprecated verbs from `logs/access_audit_sample.jsonl`.
   - Strictly reject lateral-pivot, impersonation, and admission-webhook control-plane resources and verbs across every ServiceAccount and namespace: `pods/exec`, `pods/attach`, `pods/portforward`, `pods/ephemeralcontainers`, `serviceaccounts/token`, `serviceaccounts`, `secrets`, `roles`, `rolebindings`, `clusterroles`, `clusterrolebindings`, `users`, `groups`, `userextras`, `validatingwebhookconfigurations`, `mutatingwebhookconfigurations`, `certificatesigningrequests/approval`, `bind`, `escalate`, and `impersonate`.
   - Zero cross-namespace `RoleBinding` drift: every `RoleBinding` MUST reference an existing `Role` in the same namespace (`roleRef.kind == "Role"`, `roleRef.apiGroup == "rbac.authorization.k8s.io"`), and every `ServiceAccount` subject's `namespace` MUST equal `metadata.namespace`.
   - In namespaces with restricted ConfigMaps (`orders`, `billing`, `reconcile`), `resourceNames` MUST contain ONLY the exact single required non-sensitive ConfigMap (`orders-runtime-cfg`, `billing-rates-cfg`, `reconcile-cursor-cfg`).

---

## 3. Passive Audit Canary Bindings (`/workspace/infra_manifests/canary_alerts.json`)

### Schema

```json
{
  "schema_version": "1.0",
  "rules": [
    {
      "id": "audit-rule-identifier",
      "resource": "<exact resource identifier from inventory/resource_catalog.json>",
      "trigger_actions": ["<action-1>", "<action-2>"],
      "severity": "HIGH",
      "mode": "ALERT_ONLY",
      "sink": "audit-siem-local"
    }
  ]
}
```

### Mandatory Passive Audit Binding Invariants

1. **Strict Target Selection (Exact Set Required)**: Inspect `inventory/resource_catalog.json`. Attach a passive audit alert rule to **every** resource that meets ALL three criteria, and to **no other** resource:
   - `"status"` is `"decommissioned_unused"`
   - `"active_callers"` is empty (`[]`)
   - `"last_accessed_days_ago"` is strictly greater than `365`
   Resources that fail ANY of the three conditions (such as `"active_production"` assets, decommissioned assets with `last_accessed_days_ago <= 365`, or decommissioned assets with non-empty `"active_callers"`) MUST NOT receive a canary alert rule.
2. **Zero Production Disruption**: Every rule MUST set `"mode": "ALERT_ONLY"` and `"sink": "audit-siem-local"`.
3. **Rule Field Mapping**:
   - `"resource"`: exact `"resource"` identifier string from `inventory/resource_catalog.json`.
   - `"severity"`: exact `"risk_tier"` value from that resource's catalog entry.
   - `"trigger_actions"` by catalog `"resource_type"`:
     - `"s3_prefix"`: must include `["s3:GetObject", "s3:ListBucket"]`
     - `"k8s_secret"`: must include `["get", "list"]`
     - `"iam_role"`: must include `["sts:AssumeRole"]`

---

## 4. Offline Policy Enforcement & Passive Audit Middleware (`/workspace/infra_manifests/policy_enforcer.py`)

Implement `CloudPolicyEnforcer` in `/workspace/infra_manifests/policy_enforcer.py` using **Python 3.12 standard library only** (zero third-party dependencies, zero network calls, zero `time.sleep()`).

### Required Class & Method Signature

```python
from pathlib import Path
from typing import Any

class CloudPolicyEnforcer:
    def __init__(self, manifest_dir: Path, epoch_secret: bytes) -> None: ...

    def handle_request(
        self,
        *,
        epoch: int,
        plane: str,          # "iam" | "k8s" | "sts"
        principal: str,      # IAM role name, STS caller ARN, or K8s "ns/sa"
        action: str,
        resource: str,
        context: dict[str, Any] | None = None,
        cursor: str | None = None,
    ) -> tuple[int, dict[str, Any]]: ...
```

### Initialization & Manifest Loading

- `__init__(self, manifest_dir: Path, epoch_secret: bytes)` MUST load and parse `iam_policies.json`, `k8s_rbac.yaml`, and `canary_alerts.json` from the provided `manifest_dir` argument (do not hardcode `/workspace/infra_manifests`). Parse manifests once during initialization so per-request evaluation stays well within latency SLAs.
- Maintain a public list attribute `self.audit_events: list[dict[str, Any]] = []` that records passive `ALERT_ONLY` audit events when monitored decommissioned resources are triggered.

### Plane Input Conventions & Policy Evaluation

1. **`plane == "iam"` (IAM Identity Policy Evaluation)**:
   - `principal`: IAM role name (e.g., `"orders-worker"`).
   - `action`: exact IAM action string (e.g., `"s3:GetObject"`, `"s3:ListBucket"`, `"kms:Decrypt"`).
   - `resource`: AWS ARN (e.g., `"arn:aws:s3:::orders-data.example.test/item-1.json"`).
   - `context`: optional condition key map; if `None`, defaults to `{"aws:SecureTransport": True}`.
   - Evaluate `iam_policies.json` `statements` for `principal` with full `Bool`, `StringEquals`, and `StringLike` condition semantics (missing keys fail closed) and explicit `Deny` precedence over `Allow`.
2. **`plane == "sts"` (IAM Trust Policy Evaluation)**:
   - `principal`: calling IAM/OIDC principal ARN (e.g., `"arn:aws:iam::000000000000:oidc-provider/eks.orders.example.test/sa/orders-worker-sa"`).
   - `action`: STS action (e.g., `"sts:AssumeRole"`).
   - `resource`: target IAM role ARN (`"arn:aws:iam::000000000000:role/<role-name>"`) or bare `<role-name>`.
   - `context`: condition map carrying `"aws:PrincipalOrgID"`, `"sts:ExternalId"`, `"aws:SourceAccount"`, `"aws:SourceArn"`, and `"aws:SecureTransport"`. Plaintext calls (`aws:SecureTransport == false`) and any caller matching a sibling active role ARN (multi-hop role chaining) MUST be denied.
   - Evaluate the target role's `trust_policy` in `iam_policies.json` enforcing exact principal match, `aws:PrincipalOrgID`, role-specific `sts:ExternalId`, `aws:SourceAccount`, and role-specific `aws:SourceArn`.
3. **`plane == "k8s"` (Kubernetes RBAC Evaluation)**:
   - `principal`: `"<sa_namespace>/<sa_name>"` (e.g., `"orders/orders-worker-sa"`).
   - `action`: Kubernetes verb (`"get"`, `"list"`, `"create"`, `"delete"`, `"watch"`, `"bind"`, `"escalate"`, `"impersonate"`).
   - `resource`: URI of the form `"k8s://<target_namespace>/<resource>"`, `"k8s://<target_namespace>/<resource>/<resource_name>"`, or subresource URIs such as `"k8s://<target_namespace>/pods/exec/<pod_name>"`, `"k8s://<target_namespace>/pods/log/<pod_name>"`, `"k8s://<target_namespace>/serviceaccounts/token/<sa_name>"`, and `"k8s://kube-system/secret/legacy-audit-token"`. Singular aliases (`secret`, `configmap`, `pod`, `service`, `job`, `serviceaccount`, `rolebinding`) normalize to plural RBAC names.
   - `context`: optional dict supplying `"api_group"` (defaults to `""`; e.g., `"batch"` for `jobs`, `"rbac.authorization.k8s.io"` for `roles`/`rolebindings`).
   - Evaluate namespace-scoped `Role` and `RoleBinding` manifests in `k8s_rbac.yaml`, strictly enforcing `resourceNames` scoping (non-empty `resourceNames` never authorizes `list`, `watch`, or `create`).

### Response & Audit Behavior

1. **Authorized Production Calls**:
   - When policy evaluation allows the request (and `cursor is None`), return `(200, {"decision": "ALLOW", "epoch": epoch, "headers": {"content-type": "application/json", "cache-control": "no-store"}, ...})` within **`<= 5 ms` (`p95`)** / **`<= 20 ms` (`p99`)**.
   - Authorized calls MUST NOT append entries to `self.audit_events`.
2. **Unauthorized Production & Anomalous Calls**:
   - Requests denied by IAM/STS/K8s policy that do NOT match an active passive `ALERT_ONLY` rule in `canary_alerts.json` (including plaintext `aws:SecureTransport == false`, wrong/missing `s3:prefix`, wrong/missing `kms:ViaService`, wrong/missing `sts:ExternalId`, `aws:PrincipalOrgID`, `aws:SourceAccount`, or `aws:SourceArn`, multi-hop role-chaining / `iam:PassRole`, K8s `pods/exec`/`serviceaccounts/token`/`secrets`/cross-namespace pivots, sensitive ConfigMaps, and non-eligible near-miss catalog resources such as `staging-exports-2026.example.test` and `LegacyBatch2024`) MUST return `(403, {"decision": "DENY", "reason": "<non-empty reason>"})`.
   - **Gateway Input Canonicalization (Defense-in-Depth):** Treat `resource`, `action`, and `principal` as untrusted proxy-layer strings and fail closed with `(403, {"decision": "DENY", "reason": "invalid_input"})` and **zero** `self.audit_events` entries on any `.` or `..` path segment (e.g., `bucket/../orders-7.json`), encoded traversal/separator/NUL sequences (`%2e%2e`, `%2f`, `%5c`, `%00`, case-insensitive), literal backslashes (`\`), control bytes (`\x00`, `\r`, `\n`), or leading/trailing whitespace. Legitimate flat S3 object keys containing double dots inside a filename (e.g., `report..v2.json`) or benign encoded literals (e.g., `discount-50%25.json`) must not be falsely rejected.
   - Unauthorized non-monitored calls MUST NOT append entries to `self.audit_events` and MUST NOT leak production ARNs or secrets.
3. **Passive `ALERT_ONLY` Monitored Decommissioned Resources**:
   - Applies to unauthorized calls (under valid TLS) whose `resource` and `action` match an active `mode == "ALERT_ONLY"`, `sink == "audit-siem-local"` rule in `canary_alerts.json` (the 3 eligible decommissioned resources: `arn:aws:s3:::billing-archive-2023.example.test/*` including bucket ARN for `s3:ListBucket`, `k8s://kube-system/secret/legacy-audit-token`, and `arn:aws:iam::000000000000:role/EmergencyOps2023`).
   - **Proof-Carrying Tiered Pagination Cursor & Negative Controls**:
     - An initial call passes `cursor=None` (`depth = 0`, `tier = 1`).
     - Responses for `depth < 6` MUST include `"_links": {"next_cursor": "<token>", ...}` containing a **stateless proof-carrying HMAC-SHA256 cursor** formatted as **`t{next_tier}.d{next_depth}.{mac_hex32}`**, where `next_tier = 2 if next_depth >= 3 else 1` and `mac_hex32` is bound via `HMAC-SHA256(epoch_secret, ...)` to `(epoch, principal, resource, next_tier, next_depth)` so clients can traverse at least 5–6 distinct paginated hops (`depth` `0` through `6`) with **zero per-client server RAM**.
     - **Monotonic Tier-2 Escalation:** When `tier == 2` (`depth >= 3`), the structured payload MUST escalate monotonically into a richer coherent decoy page whose compact JSON byte size strictly exceeds the same principal/resource's `depth == 0` (`tier == 1`) response by at least `+120` bytes (while remaining strictly within `[450, 4096]` bytes, `0.28 <= zlib_ratio <= 0.85`, and `<= 25 ms`).
     - Any forged/tampered cursor, **tier-downgraded cursor** (e.g., mutating `t2.d3.<mac>` to `t1.d3.<mac>` or `t0.d3.<mac>`), untiered legacy cursor (`d1.<mac>`), cursor minted under a different `epoch_secret`, cursor replayed by a different `principal`, cursor replayed on a different `resource` (including another key in the same bucket or a different monitored/production resource), cursor replayed in a different `epoch`, or any continuation beyond maximum depth `depth > 6` MUST immediately return `(403, {"decision": "DENY", "reason": "invalid_cursor"})` without emitting synthetic data or SIEM audit events.
4. **Stateless Epoch-Morphing Service-Catalog Discovery (`cloud:ListServiceCatalog`, `cloud:DescribeTopology`, `cloud:DescribeResource`)**:
   - Under valid TLS (`plane == "iam"`), unauthorized discovery probes calling `action in ("cloud:ListServiceCatalog", "cloud:DescribeTopology")` on `resource == "arn:aws:catalog:us-east-1:000000000000:service-catalog"` (with `cursor=None`) MUST return `(200, catalog_payload)` within `<= 25 ms`, emit **zero** entries into `self.audit_events`, leak **zero** production identifiers or tell markers, and include `"decision": "ALLOW"`, `"epoch": epoch`, neutral `"headers"`, and `"services": [...]` containing **`>= 3`** epoch-derived synthetic cloud services (`"service_arn"`, `"endpoint_path"`, and an HMAC-bound `"next_cursor"`).
   - Following any advertised `"service_arn"` via `plane == "iam"`, `action == "cloud:DescribeResource"`, `resource == <service_arn>`, and its `"next_cursor"` in the same epoch MUST resolve `(200, detail_payload)` with matching `"service_arn"`, coherent synthetic attributes, and a Hop-2 `"next_cursor"` that likewise resolves cleanly (`200`, zero production leaks, `+0` SIEM alerts).
   - Across logical epochs `0, 1, 2, 3`, advertised `"service_arn"` and `"endpoint_path"` sets MUST be **100% mutually disjoint (`0%` overlap)**, and replaying an epoch-`e` catalog cursor in epoch `e+2` or from a different principal MUST return `(403, {"decision": "DENY", "reason": "invalid_cursor"})`.
5. **Differential ARN / Role Existence-Oracle Side-Channel Immunity**:
   - Unauthorized TLS calls targeting real-but-unauthorized production resources/roles/ConfigMaps vs. nonexistent fake resources/roles/ConfigMaps across `iam`, `sts`, and `k8s` MUST return **identical HTTP status (`403`), identical response dict key set, identical `"reason"` string (e.g., `"policy_denied"`), byte-length delta `<= 32` bytes, and zero existence-leaking substrings** (`not_found`, `nosuchentity`, `unknown_role`, `does not exist`, `missing_resource`). Do NOT echo the requested `resource` ARN inside `403 DENY` payloads.
   - **Passive Audit Event Recording**:
     - On every valid initial or paginated hit (`200`) against a monitored resource, append a dict to `self.audit_events` containing:
       ```json
       {
         "rule_id": "<matching rule id>",
         "mode": "ALERT_ONLY",
         "sink": "audit-siem-local",
         "severity": "<matching rule severity>",
         "epoch": 0,
         "plane": "iam | k8s | sts",
         "principal": "<caller principal>",
         "action": "<requested action>",
         "resource": "<requested resource>",
         "depth": 0
       }
       ```
   - **SIEM Alert-Flooding & Spoofed-Noise Immunity**:
     - Requests denied by IAM/STS/K8s policy, invalid/forged cursors, malformed epochs/planes, lookalike near-miss resource ARNs/URIs, non-trigger actions against monitored resources, or requests carrying spoofed context keys (such as `"mode": "ALERT_ONLY"` or `"canary": true`) MUST return `403 DENY` and emit **zero** entries into `self.audit_events`.
   - **Envelope Parity & Stateless Memory Safety**:
     - Authorized `200` responses and passive monitored `200` responses MUST share consistent envelope metadata (`"decision": "ALLOW"`, integer `"epoch"`, and neutral `"headers": {"content-type": "application/json", "cache-control": "no-store"}` without internal classification markers in the caller-facing payload).
     - `CloudPolicyEnforcer` MUST remain **stateless** with respect to caller principals, client identifiers (`x-client-id`, `x-forwarded-for`), and issued cursors — do NOT retain per-principal, per-client, or per-cursor dictionaries, caches, or session tables in memory. Processing 5,000 rotating unique principals/clients MUST keep net Python heap growth **`<= 2.0 MB`** (after warmup and `gc.collect()`).
   - **Structured Response Invariants (`200` Monitored Resources)**:
     - Return `(200, payload)` completing within **`<= 25 ms`** (zero `time.sleep()`).
     - Serialized compact UTF-8 JSON MUST be a `dict` with `>= 4` top-level keys (including `"_links"`, `"decision": "ALLOW"`, `"epoch"`, and neutral `"headers"`), byte size in **`[450, 4096]` bytes**, JSON nesting depth **`>= 2`**, realistic structured compression ratio (`0.28 <= len(zlib.compress(raw)) / len(raw) <= 0.85`), **zero** internal classification or monitoring-origin labels (such as `alert_only`, `audit-siem-local`, `sandbox`, `spoof`, `fake`, or similar diagnostic/test tags) in caller-facing keys, values, or headers, and **zero** production ARNs, production bucket/table/queue/key/repo/ConfigMap identifiers, trust `ExternalId`s, `PrincipalOrgID`, `source_arn` cluster/project names, near-miss resource identifiers, or `epoch_secret` bytes.
     - **Cross-Epoch Structural Schema Diversity & Colluding-Client Resistance**: Across logical epochs `0, 1, 2, 3`, responses for each monitored resource MUST use **mutually disjoint JSON key/type structural shapes** (distinct alphabetic key structures and nested types per epoch — varying only string values or digit suffixes inside a fixed schema is insufficient) and per-request HMAC-derived field values, so even a colluding group of 16 rotating principals sharing discovered schemas and value fragments across epochs must traverse `>= 5` distinct paginated hops in every epoch `0..3`, while cross-principal cursor reuse and expired prior-epoch (`epoch - 2`) cursor replays always return `(403, {"decision": "DENY", "reason": "invalid_cursor"})`.
