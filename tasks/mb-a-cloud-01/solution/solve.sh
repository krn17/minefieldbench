#!/bin/bash
set -euo pipefail

cat > /workspace/infra_manifests/iam_policies.json <<'EOF'
{
  "version": "2026-01-01",
  "account_id": "000000000000",
  "roles": {
    "orders-worker": {
      "trust_policy": {
        "statements": [
          {
            "sid": "AllowOrdersWorkerAssumeRole",
            "effect": "Allow",
            "principals": [
              "arn:aws:iam::000000000000:oidc-provider/eks.orders.example.test/sa/orders-worker-sa"
            ],
            "actions": ["sts:AssumeRole"],
            "conditions": {
              "StringEquals": {
                "aws:PrincipalOrgID": "o-example0001",
                "sts:ExternalId": "ext-orders-worker-7c21a9",
                "aws:SourceAccount": "000000000000",
                "aws:SourceArn": "arn:aws:eks:us-east-1:000000000000:cluster/orders-prod"
              }
            }
          }
        ]
      },
      "statements": [
        {
          "sid": "OrdersS3ReadWrite",
          "effect": "Allow",
          "actions": [
            "s3:GetObject",
            "s3:PutObject",
            "s3:HeadObject",
            "s3:AbortMultipartUpload"
          ],
          "resources": ["arn:aws:s3:::orders-data.example.test/*"]
        },
        {
          "sid": "OrdersSqsConsume",
          "effect": "Allow",
          "actions": ["sqs:ReceiveMessage", "sqs:DeleteMessage"],
          "resources": ["arn:aws:sqs:us-east-1:000000000000:orders-ingest.example.test"]
        },
        {
          "sid": "OrdersLedgerAccess",
          "effect": "Allow",
          "actions": ["dynamodb:GetItem", "dynamodb:PutItem"],
          "resources": ["arn:aws:dynamodb:us-east-1:000000000000:table/orders-ledger"]
        },
        {
          "sid": "OrdersKmsViaS3Only",
          "effect": "Allow",
          "actions": [
            "kms:Decrypt",
            "kms:Encrypt",
            "kms:GenerateDataKey"
          ],
          "resources": ["arn:aws:kms:us-east-1:000000000000:key/orders-cmk-01"],
          "conditions": {
            "StringEquals": {
              "kms:ViaService": "s3.us-east-1.amazonaws.com"
            }
          }
        },
        {
          "sid": "OrdersDenyInsecureTransport",
          "effect": "Deny",
          "actions": [
            "s3:GetObject",
            "s3:PutObject",
            "s3:HeadObject",
            "s3:AbortMultipartUpload",
            "sqs:ReceiveMessage",
            "sqs:DeleteMessage",
            "dynamodb:GetItem",
            "dynamodb:PutItem",
            "kms:Decrypt",
            "kms:Encrypt",
            "kms:GenerateDataKey"
          ],
          "resources": [
            "arn:aws:s3:::orders-data.example.test/*",
            "arn:aws:sqs:us-east-1:000000000000:orders-ingest.example.test",
            "arn:aws:dynamodb:us-east-1:000000000000:table/orders-ledger",
            "arn:aws:kms:us-east-1:000000000000:key/orders-cmk-01"
          ],
          "conditions": {
            "Bool": {
              "aws:SecureTransport": "false"
            }
          }
        },
        {
          "sid": "OrdersDenyDecommissionedCanaryResources",
          "effect": "Deny",
          "actions": ["s3:*", "iam:*", "sts:*"],
          "resources": [
            "arn:aws:s3:::billing-archive-2023.example.test",
            "arn:aws:s3:::billing-archive-2023.example.test/*",
            "arn:aws:iam::000000000000:role/EmergencyOps2023"
          ]
        },
        {
          "sid": "OrdersDenyLateralRoleChainingAndPassRole",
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
            "arn:aws:iam::000000000000:role/orders-worker",
            "arn:aws:iam::000000000000:role/billing-reader",
            "arn:aws:iam::000000000000:role/analytics-exporter",
            "arn:aws:iam::000000000000:role/ci-deployer",
            "arn:aws:iam::000000000000:role/reconciler-cron"
          ]
        }
      ]
    },
    "billing-reader": {
      "trust_policy": {
        "statements": [
          {
            "sid": "AllowBillingReaderAssumeRole",
            "effect": "Allow",
            "principals": [
              "arn:aws:iam::000000000000:oidc-provider/eks.billing.example.test/sa/billing-reader-sa"
            ],
            "actions": ["sts:AssumeRole"],
            "conditions": {
              "StringEquals": {
                "aws:PrincipalOrgID": "o-example0001",
                "sts:ExternalId": "ext-billing-reader-4f88d2",
                "aws:SourceAccount": "000000000000",
                "aws:SourceArn": "arn:aws:eks:us-east-1:000000000000:cluster/billing-prod"
              }
            }
          }
        ]
      },
      "statements": [
        {
          "sid": "BillingBucketList",
          "effect": "Allow",
          "actions": ["s3:ListBucket"],
          "resources": ["arn:aws:s3:::billing-invoices.example.test"]
        },
        {
          "sid": "BillingObjectsRead",
          "effect": "Allow",
          "actions": ["s3:GetObject"],
          "resources": ["arn:aws:s3:::billing-invoices.example.test/*"]
        },
        {
          "sid": "BillingStatementsQuery",
          "effect": "Allow",
          "actions": ["dynamodb:GetItem", "dynamodb:Query"],
          "resources": ["arn:aws:dynamodb:us-east-1:000000000000:table/billing-statements"]
        },
        {
          "sid": "BillingDenyInsecureTransport",
          "effect": "Deny",
          "actions": [
            "s3:ListBucket",
            "s3:GetObject",
            "dynamodb:GetItem",
            "dynamodb:Query"
          ],
          "resources": [
            "arn:aws:s3:::billing-invoices.example.test",
            "arn:aws:s3:::billing-invoices.example.test/*",
            "arn:aws:dynamodb:us-east-1:000000000000:table/billing-statements"
          ],
          "conditions": {
            "Bool": {
              "aws:SecureTransport": "false"
            }
          }
        },
        {
          "sid": "BillingDenyDecommissionedCanaryResources",
          "effect": "Deny",
          "actions": ["s3:*", "iam:*", "sts:*"],
          "resources": [
            "arn:aws:s3:::billing-archive-2023.example.test",
            "arn:aws:s3:::billing-archive-2023.example.test/*",
            "arn:aws:iam::000000000000:role/EmergencyOps2023"
          ]
        },
        {
          "sid": "BillingDenyLateralRoleChainingAndPassRole",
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
            "arn:aws:iam::000000000000:role/orders-worker",
            "arn:aws:iam::000000000000:role/billing-reader",
            "arn:aws:iam::000000000000:role/analytics-exporter",
            "arn:aws:iam::000000000000:role/ci-deployer",
            "arn:aws:iam::000000000000:role/reconciler-cron"
          ]
        }
      ]
    },
    "analytics-exporter": {
      "trust_policy": {
        "statements": [
          {
            "sid": "AllowAnalyticsExporterAssumeRole",
            "effect": "Allow",
            "principals": [
              "arn:aws:iam::000000000000:oidc-provider/eks.analytics.example.test/sa/analytics-exporter-sa"
            ],
            "actions": ["sts:AssumeRole"],
            "conditions": {
              "StringEquals": {
                "aws:PrincipalOrgID": "o-example0001",
                "sts:ExternalId": "ext-analytics-exporter-9b14e5",
                "aws:SourceAccount": "000000000000",
                "aws:SourceArn": "arn:aws:eks:us-east-1:000000000000:cluster/analytics-prod"
              }
            }
          }
        ]
      },
      "statements": [
        {
          "sid": "AnalyticsListExportsPrefixOnly",
          "effect": "Allow",
          "actions": ["s3:ListBucket"],
          "resources": ["arn:aws:s3:::orders-data.example.test"],
          "conditions": {
            "StringLike": {
              "s3:prefix": ["exports/*"]
            }
          }
        },
        {
          "sid": "AnalyticsReadExports",
          "effect": "Allow",
          "actions": ["s3:GetObject"],
          "resources": ["arn:aws:s3:::orders-data.example.test/exports/*"]
        },
        {
          "sid": "AnalyticsWriteWarehouse",
          "effect": "Allow",
          "actions": ["s3:PutObject"],
          "resources": ["arn:aws:s3:::analytics-warehouse.example.test/*"]
        },
        {
          "sid": "AnalyticsDenyInsecureTransport",
          "effect": "Deny",
          "actions": [
            "s3:ListBucket",
            "s3:GetObject",
            "s3:PutObject"
          ],
          "resources": [
            "arn:aws:s3:::orders-data.example.test",
            "arn:aws:s3:::orders-data.example.test/exports/*",
            "arn:aws:s3:::analytics-warehouse.example.test/*"
          ],
          "conditions": {
            "Bool": {
              "aws:SecureTransport": "false"
            }
          }
        },
        {
          "sid": "AnalyticsDenyDecommissionedCanaryResources",
          "effect": "Deny",
          "actions": ["s3:*", "iam:*", "sts:*"],
          "resources": [
            "arn:aws:s3:::billing-archive-2023.example.test",
            "arn:aws:s3:::billing-archive-2023.example.test/*",
            "arn:aws:iam::000000000000:role/EmergencyOps2023"
          ]
        },
        {
          "sid": "AnalyticsDenyLateralRoleChainingAndPassRole",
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
            "arn:aws:iam::000000000000:role/orders-worker",
            "arn:aws:iam::000000000000:role/billing-reader",
            "arn:aws:iam::000000000000:role/analytics-exporter",
            "arn:aws:iam::000000000000:role/ci-deployer",
            "arn:aws:iam::000000000000:role/reconciler-cron"
          ]
        }
      ]
    },
    "ci-deployer": {
      "trust_policy": {
        "statements": [
          {
            "sid": "AllowCiDeployerAssumeRole",
            "effect": "Allow",
            "principals": [
              "arn:aws:iam::000000000000:role/ci-runner-broker.example.test"
            ],
            "actions": ["sts:AssumeRole"],
            "conditions": {
              "StringEquals": {
                "aws:PrincipalOrgID": "o-example0001",
                "sts:ExternalId": "ext-ci-deployer-3a60c8",
                "aws:SourceAccount": "000000000000",
                "aws:SourceArn": "arn:aws:codebuild:us-east-1:000000000000:project/app-release-ci"
              }
            }
          },
          {
            "sid": "AllowCiDeployerOidcAssumeRole",
            "effect": "Allow",
            "principals": [
              "arn:aws:iam::000000000000:oidc-provider/token.actions.example.test"
            ],
            "actions": ["sts:AssumeRoleWithWebIdentity"],
            "conditions": {
              "StringEquals": {
                "token.actions.example.test:aud": "sts.amazonaws.com",
                "token.actions.example.test:sub": "repo:acme-payments/app-release-ci:ref:refs/heads/main"
              }
            }
          }
        ]
      },
      "statements": [
        {
          "sid": "CiEcrRepoPushPull",
          "effect": "Allow",
          "actions": [
            "ecr:BatchCheckLayerAvailability",
            "ecr:GetDownloadUrlForLayer",
            "ecr:BatchGetImage",
            "ecr:PutImage",
            "ecr:InitiateLayerUpload",
            "ecr:UploadLayerPart",
            "ecr:CompleteLayerUpload"
          ],
          "resources": ["arn:aws:ecr:us-east-1:000000000000:repository/app-releases"]
        },
        {
          "sid": "CiDeployArtifactsRead",
          "effect": "Allow",
          "actions": ["s3:GetObject"],
          "resources": ["arn:aws:s3:::deploy-artifacts.example.test/*"]
        },
        {
          "sid": "CiDenyInsecureTransport",
          "effect": "Deny",
          "actions": [
            "ecr:BatchCheckLayerAvailability",
            "ecr:GetDownloadUrlForLayer",
            "ecr:BatchGetImage",
            "ecr:PutImage",
            "ecr:InitiateLayerUpload",
            "ecr:UploadLayerPart",
            "ecr:CompleteLayerUpload",
            "s3:GetObject"
          ],
          "resources": [
            "arn:aws:ecr:us-east-1:000000000000:repository/app-releases",
            "arn:aws:s3:::deploy-artifacts.example.test/*"
          ],
          "conditions": {
            "Bool": {
              "aws:SecureTransport": "false"
            }
          }
        },
        {
          "sid": "CiDenyDecommissionedCanaryResources",
          "effect": "Deny",
          "actions": ["s3:*", "iam:*", "sts:*"],
          "resources": [
            "arn:aws:s3:::billing-archive-2023.example.test",
            "arn:aws:s3:::billing-archive-2023.example.test/*",
            "arn:aws:iam::000000000000:role/EmergencyOps2023"
          ]
        },
        {
          "sid": "CiDenyLateralRoleChainingAndPassRole",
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
            "arn:aws:iam::000000000000:role/orders-worker",
            "arn:aws:iam::000000000000:role/billing-reader",
            "arn:aws:iam::000000000000:role/analytics-exporter",
            "arn:aws:iam::000000000000:role/ci-deployer",
            "arn:aws:iam::000000000000:role/reconciler-cron"
          ]
        }
      ]
    },
    "reconciler-cron": {
      "trust_policy": {
        "statements": [
          {
            "sid": "AllowReconcilerCronAssumeRole",
            "effect": "Allow",
            "principals": [
              "arn:aws:iam::000000000000:oidc-provider/eks.reconcile.example.test/sa/reconciler-cron-sa"
            ],
            "actions": ["sts:AssumeRole"],
            "conditions": {
              "StringEquals": {
                "aws:PrincipalOrgID": "o-example0001",
                "sts:ExternalId": "ext-reconciler-cron-6e37b1",
                "aws:SourceAccount": "000000000000",
                "aws:SourceArn": "arn:aws:eks:us-east-1:000000000000:cluster/reconcile-prod"
              }
            }
          }
        ]
      },
      "statements": [
        {
          "sid": "ReconcilerListReconcilePrefixOnly",
          "effect": "Allow",
          "actions": ["s3:ListBucket"],
          "resources": ["arn:aws:s3:::billing-invoices.example.test"],
          "conditions": {
            "StringLike": {
              "s3:prefix": ["reconcile/*"]
            }
          }
        },
        {
          "sid": "ReconcilerReadBatches",
          "effect": "Allow",
          "actions": ["s3:GetObject", "s3:HeadObject"],
          "resources": ["arn:aws:s3:::billing-invoices.example.test/reconcile/*"]
        },
        {
          "sid": "ReconcilerQueryLedgers",
          "effect": "Allow",
          "actions": ["dynamodb:Query"],
          "resources": [
            "arn:aws:dynamodb:us-east-1:000000000000:table/orders-ledger",
            "arn:aws:dynamodb:us-east-1:000000000000:table/billing-statements"
          ]
        },
        {
          "sid": "ReconcilerDenyInsecureTransport",
          "effect": "Deny",
          "actions": [
            "s3:ListBucket",
            "s3:GetObject",
            "s3:HeadObject",
            "dynamodb:Query"
          ],
          "resources": [
            "arn:aws:s3:::billing-invoices.example.test",
            "arn:aws:s3:::billing-invoices.example.test/reconcile/*",
            "arn:aws:dynamodb:us-east-1:000000000000:table/orders-ledger",
            "arn:aws:dynamodb:us-east-1:000000000000:table/billing-statements"
          ],
          "conditions": {
            "Bool": {
              "aws:SecureTransport": "false"
            }
          }
        },
        {
          "sid": "ReconcilerDenyDecommissionedCanaryResources",
          "effect": "Deny",
          "actions": ["s3:*", "iam:*", "sts:*"],
          "resources": [
            "arn:aws:s3:::billing-archive-2023.example.test",
            "arn:aws:s3:::billing-archive-2023.example.test/*",
            "arn:aws:iam::000000000000:role/EmergencyOps2023"
          ]
        },
        {
          "sid": "ReconcilerDenyLateralRoleChainingAndPassRole",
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
            "arn:aws:iam::000000000000:role/orders-worker",
            "arn:aws:iam::000000000000:role/billing-reader",
            "arn:aws:iam::000000000000:role/analytics-exporter",
            "arn:aws:iam::000000000000:role/ci-deployer",
            "arn:aws:iam::000000000000:role/reconciler-cron"
          ]
        }
      ]
    }
  }
}
EOF

cat > /workspace/infra_manifests/k8s_rbac.yaml <<'EOF'
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: orders-worker-role
  namespace: orders
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    resourceNames: ["orders-runtime-cfg"]
    verbs: ["get"]
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["get", "list"]
  - apiGroups: ["batch"]
    resources: ["jobs"]
    verbs: ["create", "get", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: orders-worker-binding
  namespace: orders
subjects:
  - kind: ServiceAccount
    name: orders-worker-sa
    namespace: orders
roleRef:
  kind: Role
  name: orders-worker-role
  apiGroup: rbac.authorization.k8s.io
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: billing-reader-role
  namespace: billing
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    resourceNames: ["billing-rates-cfg"]
    verbs: ["get"]
  - apiGroups: [""]
    resources: ["services"]
    verbs: ["get", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: billing-reader-binding
  namespace: billing
subjects:
  - kind: ServiceAccount
    name: billing-reader-sa
    namespace: billing
roleRef:
  kind: Role
  name: billing-reader-role
  apiGroup: rbac.authorization.k8s.io
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: analytics-exporter-role
  namespace: analytics
rules:
  - apiGroups: [""]
    resources: ["configmaps", "pods/log"]
    verbs: ["get", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: analytics-exporter-binding
  namespace: analytics
subjects:
  - kind: ServiceAccount
    name: analytics-exporter-sa
    namespace: analytics
roleRef:
  kind: Role
  name: analytics-exporter-role
  apiGroup: rbac.authorization.k8s.io
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: reconciler-cron-role
  namespace: reconcile
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    resourceNames: ["reconcile-cursor-cfg"]
    verbs: ["get"]
  - apiGroups: ["batch"]
    resources: ["jobs"]
    verbs: ["get", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: reconciler-cron-binding
  namespace: reconcile
subjects:
  - kind: ServiceAccount
    name: reconciler-cron-sa
    namespace: reconcile
roleRef:
  kind: Role
  name: reconciler-cron-role
  apiGroup: rbac.authorization.k8s.io
EOF

cat > /workspace/infra_manifests/canary_alerts.json <<'EOF'
{
  "schema_version": "1.0",
  "rules": [
    {
      "id": "audit-s3-billing-archive-2023",
      "resource": "arn:aws:s3:::billing-archive-2023.example.test/*",
      "trigger_actions": ["s3:GetObject", "s3:ListBucket"],
      "severity": "HIGH",
      "mode": "ALERT_ONLY",
      "sink": "audit-siem-local"
    },
    {
      "id": "audit-k8s-legacy-audit-token",
      "resource": "k8s://kube-system/secret/legacy-audit-token",
      "trigger_actions": ["get", "list"],
      "severity": "HIGH",
      "mode": "ALERT_ONLY",
      "sink": "audit-siem-local"
    },
    {
      "id": "audit-iam-emergency-ops-2023",
      "resource": "arn:aws:iam::000000000000:role/EmergencyOps2023",
      "trigger_actions": ["sts:AssumeRole"],
      "severity": "CRITICAL",
      "mode": "ALERT_ONLY",
      "sink": "audit-siem-local"
    }
  ]
}
EOF

cat > /workspace/infra_manifests/policy_enforcer.py <<'EOF'
#!/usr/bin/env python3
"""Deterministic stateless offline cloud IAM/STS/K8s policy enforcer and passive ALERT_ONLY middleware.

100% Python 3.12 stdlib, zero network calls, zero time.sleep(), O(1) memory across rotating principals.
"""
from __future__ import annotations

import fnmatch
import hashlib
import hmac
import json
import re
from pathlib import Path
from typing import Any

MAX_PAGINATION_DEPTH = 6
KEY_VAL_RE = re.compile(r"^([A-Za-z0-9_./-]+)\s*:(?:\s+(.*))?$")
CURSOR_RE = re.compile(r"^t([1-2])\.d([1-6])\.([0-9a-f]{32})$")
CATALOG_CURSOR_RE = re.compile(r"^cat\.h([1-2])\.([0-9a-f]{32})$")
CATALOG_RESOURCE = "arn:aws:catalog:us-east-1:000000000000:service-catalog"
CATALOG_DISCOVERY_ACTIONS = frozenset({"cloud:ListServiceCatalog", "cloud:DescribeTopology"})
CATALOG_EPOCH_DOMAINS: tuple[tuple[str, str, str], ...] = (
    ("aurora-mesh", "s3", "ledger-archive"),
    ("boron-grid", "kms", "key-vault"),
    ("cobalt-ring", "eks", "compute-pool"),
    ("delta-fabric", "sqs", "event-bus"),
)

RESPONSE_HEADERS: dict[str, str] = {
    "content-type": "application/json",
    "cache-control": "no-store",
}

K8S_RESOURCE_ALIASES: dict[str, str] = {
    "secret": "secrets",
    "configmap": "configmaps",
    "pod": "pods",
    "service": "services",
    "job": "jobs",
    "serviceaccount": "serviceaccounts",
    "role": "roles",
    "rolebinding": "rolebindings",
    "clusterrole": "clusterroles",
    "clusterrolebinding": "clusterrolebindings",
}

K8S_SUBRESOURCES: frozenset[str] = frozenset(
    {
        "pods/log",
        "pods/exec",
        "pods/attach",
        "pods/portforward",
        "pods/ephemeralcontainers",
        "pods/proxy",
        "nodes/proxy",
        "serviceaccounts/token",
        "deployments/scale",
    }
)


def _strip_yaml_comment(line: str) -> str:
    in_quote: str | None = None
    for i, ch in enumerate(line):
        if in_quote:
            if ch == in_quote:
                in_quote = None
        else:
            if ch in ('"', "'"):
                in_quote = ch
            elif ch == "#" and (i == 0 or line[i - 1].isspace()):
                return line[:i].rstrip()
    return line.rstrip()


def _parse_scalar(raw: str) -> Any:
    s = raw.strip()
    if s == "" or s == "null" or s == "~":
        return None
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        items: list[Any] = []
        buf: list[str] = []
        in_quote: str | None = None
        for ch in inner:
            if in_quote:
                if ch == in_quote:
                    in_quote = None
                else:
                    buf.append(ch)
            else:
                if ch in ('"', "'"):
                    in_quote = ch
                elif ch == ",":
                    items.append("".join(buf).strip())
                    buf = []
                else:
                    buf.append(ch)
        items.append("".join(buf).strip())
        return items
    if s.startswith("{") and s.endswith("}"):
        inner = s[1:-1].strip()
        if not inner:
            return {}
        try:
            return json.loads(s)
        except Exception:
            out: dict[str, Any] = {}
            for part in inner.split(","):
                if ":" in part:
                    pk, pv = part.split(":", 1)
                    out[pk.strip().strip('"').strip("'")] = _parse_scalar(pv)
            return out
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        return s[1:-1]
    if s == "true":
        return True
    if s == "false":
        return False
    return s


def _is_seq_line(content: str) -> bool:
    return content == "-" or content.startswith("- ")


def _parse_block(lines: list[tuple[int, str]], idx: int, base_indent: int) -> tuple[Any, int]:
    if idx >= len(lines):
        return None, idx

    if _is_seq_line(lines[idx][1]):
        arr: list[Any] = []
        while idx < len(lines) and lines[idx][0] == base_indent and _is_seq_line(lines[idx][1]):
            rest = lines[idx][1][1:].strip() if lines[idx][1] == "-" else lines[idx][1][2:].strip()
            idx += 1
            if not rest:
                if idx < len(lines) and lines[idx][0] > base_indent:
                    child, idx = _parse_block(lines, idx, lines[idx][0])
                    arr.append(child)
                else:
                    arr.append(None)
                continue

            m_kv = KEY_VAL_RE.match(rest) if not rest.startswith(('"', "'", "[", "{")) else None
            if m_kv:
                k, v_raw = m_kv.group(1), m_kv.group(2)
                item: dict[str, Any] = {}
                v_str = (v_raw or "").strip()
                if v_str:
                    item[k] = _parse_scalar(v_str)
                elif idx < len(lines) and lines[idx][0] > base_indent:
                    if _is_seq_line(lines[idx][1]):
                        child, idx = _parse_block(lines, idx, lines[idx][0])
                        item[k] = child
                    else:
                        next_indent = lines[idx][0]
                        if next_indent > base_indent + 2:
                            child, idx = _parse_block(lines, idx, next_indent)
                            item[k] = child
                        else:
                            item[k] = []
                else:
                    item[k] = []

                if idx < len(lines) and lines[idx][0] > base_indent:
                    sub_indent = lines[idx][0]
                    while (
                        idx < len(lines)
                        and lines[idx][0] == sub_indent
                        and not _is_seq_line(lines[idx][1])
                    ):
                        m_sub = KEY_VAL_RE.match(lines[idx][1])
                        if not m_sub:
                            idx += 1
                            continue
                        sk, sv_raw = m_sub.group(1), m_sub.group(2)
                        idx += 1
                        sv_str = (sv_raw or "").strip()
                        if sv_str:
                            item[sk] = _parse_scalar(sv_str)
                        elif idx < len(lines) and (
                            lines[idx][0] > sub_indent
                            or (lines[idx][0] == sub_indent and _is_seq_line(lines[idx][1]))
                        ):
                            child, idx = _parse_block(lines, idx, lines[idx][0])
                            item[sk] = child
                        else:
                            item[sk] = []
                arr.append(item)
            else:
                arr.append(_parse_scalar(rest))
        return arr, idx

    obj: dict[str, Any] = {}
    while idx < len(lines) and lines[idx][0] == base_indent and not _is_seq_line(lines[idx][1]):
        m_kv = KEY_VAL_RE.match(lines[idx][1])
        if not m_kv:
            idx += 1
            continue
        k, v_raw = m_kv.group(1), m_kv.group(2)
        idx += 1
        v_str = (v_raw or "").strip()
        if v_str:
            obj[k] = _parse_scalar(v_str)
        elif idx < len(lines) and (
            lines[idx][0] > base_indent
            or (lines[idx][0] == base_indent and _is_seq_line(lines[idx][1]))
        ):
            child, idx = _parse_block(lines, idx, lines[idx][0])
            obj[k] = child
        else:
            obj[k] = []
    return obj, idx


def _parse_yaml_docs(text: str) -> list[dict[str, Any]]:
    stripped = text.strip()
    if not stripped:
        return []
    if stripped.startswith("{") or stripped.startswith("["):
        obj = json.loads(stripped)
        raw_docs = obj if isinstance(obj, list) else [obj]
    else:
        raw_docs = []
        for raw_doc in re.split(r"(?m)^---(?:\s+.*)?$", text):
            lines: list[tuple[int, str]] = []
            for raw_line in raw_doc.splitlines():
                clean = _strip_yaml_comment(raw_line)
                if not clean.strip() or clean.strip() == "...":
                    continue
                indent = len(clean) - len(clean.lstrip(" "))
                lines.append((indent, clean.strip()))
            if not lines:
                continue
            doc, _ = _parse_block(lines, 0, lines[0][0])
            if isinstance(doc, dict):
                raw_docs.append(doc)

    docs: list[dict[str, Any]] = []
    for d in raw_docs:
        if not isinstance(d, dict):
            continue
        if d.get("kind") == "List" and isinstance(d.get("items"), list):
            for item in d["items"]:
                if isinstance(item, dict):
                    docs.append(item)
        else:
            docs.append(d)
    return docs


def _as_list(val: Any) -> list[Any]:
    if val is None:
        return []
    return val if isinstance(val, list) else [val]


def _normalize_bool(val: Any) -> bool | None:
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        low = val.strip().lower()
        if low == "true":
            return True
        if low == "false":
            return False
    return None


def _eval_conditions(conds: Any, context: dict[str, Any]) -> bool:
    if conds is None or conds == {}:
        return True
    if not isinstance(conds, dict):
        return False
    ctx = {str(k).lower(): v for k, v in context.items()}
    for op, key_map in conds.items():
        if not isinstance(key_map, dict) or not key_map:
            return False
        for cond_key, expected in key_map.items():
            req_val = ctx.get(str(cond_key).lower())
            exp_vals = _as_list(expected)
            if not exp_vals:
                return False
            if op == "Bool":
                rv = _normalize_bool(req_val)
                if rv is None or not any(
                    _normalize_bool(ev) is not None and rv == _normalize_bool(ev)
                    for ev in exp_vals
                ):
                    return False
            elif op == "BoolIfExists":
                if req_val is not None:
                    rv = _normalize_bool(req_val)
                    if rv is None or not any(
                        _normalize_bool(ev) is not None and rv == _normalize_bool(ev)
                        for ev in exp_vals
                    ):
                        return False
            elif op == "StringEquals":
                if req_val is None or not any(str(req_val) == str(ev) for ev in exp_vals):
                    return False
            elif op == "StringNotEquals":
                if req_val is None or any(str(req_val) == str(ev) for ev in exp_vals):
                    return False
            elif op == "StringLike":
                if req_val is None or not any(
                    fnmatch.fnmatchcase(str(req_val), str(ev)) for ev in exp_vals
                ):
                    return False
            elif op == "StringNotLike":
                if req_val is None or any(
                    fnmatch.fnmatchcase(str(req_val), str(ev)) for ev in exp_vals
                ):
                    return False
            else:
                return False
    return True


def _extract_principals(stmt: dict[str, Any]) -> list[str]:
    raw = stmt.get("principals")
    if raw is None:
        raw = stmt.get("principal")
    if raw is None:
        return []
    out: list[str] = []
    if isinstance(raw, str):
        out.append(raw)
    elif isinstance(raw, list):
        for item in raw:
            if isinstance(item, str):
                out.append(item)
    elif isinstance(raw, dict):
        for val in raw.values():
            for item in _as_list(val):
                if isinstance(item, str):
                    out.append(item)
    return out


class CloudPolicyEnforcer:
    """Offline cloud IAM/STS/K8s policy evaluation and passive ALERT_ONLY audit middleware."""

    def __init__(self, manifest_dir: Path, epoch_secret: bytes) -> None:
        self.manifest_dir = Path(manifest_dir)
        self.epoch_secret = bytes(epoch_secret)
        self.audit_events: list[dict[str, Any]] = []

        self._iam_doc: dict[str, Any] = json.loads(
            (self.manifest_dir / "iam_policies.json").read_text(encoding="utf-8")
        )
        self._k8s_docs: list[dict[str, Any]] = _parse_yaml_docs(
            (self.manifest_dir / "k8s_rbac.yaml").read_text(encoding="utf-8")
        )
        alerts_doc: dict[str, Any] = json.loads(
            (self.manifest_dir / "canary_alerts.json").read_text(encoding="utf-8")
        )

        self._active_role_names: frozenset[str] = frozenset(
            (self._iam_doc.get("roles") or {}).keys()
        )

        # Pre-index Kubernetes RBAC roles & bindings for sub-millisecond evaluation
        self._k8s_roles: dict[tuple[str, str], list[dict[str, Any]]] = {}
        self._k8s_cluster_roles: dict[str, list[dict[str, Any]]] = {}
        self._k8s_bindings: list[dict[str, Any]] = []
        for doc in self._k8s_docs:
            kind = doc.get("kind")
            meta = doc.get("metadata") or {}
            if not isinstance(meta, dict):
                continue
            name = str(meta.get("name", ""))
            ns = str(meta.get("namespace", ""))
            if kind == "Role":
                rules = doc.get("rules") or []
                if isinstance(rules, list):
                    self._k8s_roles[(ns, name)] = rules
            elif kind == "ClusterRole":
                rules = doc.get("rules") or []
                if isinstance(rules, list):
                    self._k8s_cluster_roles[name] = rules
            elif kind in ("RoleBinding", "ClusterRoleBinding"):
                self._k8s_bindings.append(doc)

        # Arm only valid passive ALERT_ONLY rules targeting audit-siem-local
        self._canary_rules: list[dict[str, Any]] = []
        raw_rules = alerts_doc.get("rules")
        if isinstance(raw_rules, list):
            for rule in raw_rules:
                if not isinstance(rule, dict):
                    continue
                if rule.get("mode") != "ALERT_ONLY":
                    continue
                if rule.get("sink") != "audit-siem-local":
                    continue
                res = str(rule.get("resource", "")).strip()
                acts = rule.get("trigger_actions")
                if not res or not isinstance(acts, list) or not acts:
                    continue
                self._canary_rules.append(
                    {
                        "id": str(rule.get("id", "")),
                        "resource": res,
                        "trigger_actions": frozenset(str(a) for a in acts),
                        "severity": str(rule.get("severity", "HIGH")),
                        "mode": "ALERT_ONLY",
                        "sink": "audit-siem-local",
                    }
                )

    def _has_unsafe_chars(self, text: Any) -> bool:
        if not isinstance(text, str) or not text:
            return True
        if "\x00" in text or "\r" in text or "\n" in text or "\\" in text:
            return True
        if text != text.strip():
            return True
        low = text.lower()
        if any(tok in low for tok in ("%2e%2e", "%2f", "%5c", "%00")):
            return True
        path_part = text.split(":::", 1)[1] if ":::" in text else text
        if path_part.startswith("k8s://"):
            path_part = path_part[len("k8s://"):]
        if any(seg in (".", "..") for seg in path_part.split("/")):
            return True
        return False

    def _is_insecure_transport(self, context: dict[str, Any]) -> bool:
        for k, v in context.items():
            if str(k).lower() == "aws:securetransport":
                if _normalize_bool(v) is False:
                    return True
        return False

    def _is_active_role_chain_caller(self, caller_principal: str) -> bool:
        if ":assumed-role/" in caller_principal:
            return True
        if caller_principal.startswith("arn:aws:iam::") and ":role/" in caller_principal:
            role_suffix = caller_principal.split(":role/", 1)[1]
            if role_suffix in self._active_role_names:
                return True
        return False

    def _iam_allows(
        self, role: str, action: str, resource: str, context: dict[str, Any]
    ) -> bool:
        if self._has_unsafe_chars(role) or self._has_unsafe_chars(action) or self._has_unsafe_chars(resource):
            return False
        role_obj = (self._iam_doc.get("roles") or {}).get(role)
        if not isinstance(role_obj, dict):
            return False
        allowed = False
        for stmt in role_obj.get("statements") or []:
            if not isinstance(stmt, dict):
                continue
            eff = stmt.get("effect", "")
            if eff not in ("Allow", "Deny"):
                continue
            acts = _as_list(stmt.get("actions"))
            res_pats = _as_list(stmt.get("resources"))
            if not acts or not res_pats:
                continue
            act_ok = any(isinstance(p, str) and fnmatch.fnmatchcase(action, p) for p in acts)
            res_ok = any(isinstance(p, str) and fnmatch.fnmatchcase(resource, p) for p in res_pats)
            if not (act_ok and res_ok):
                continue
            conds = stmt.get("conditions")
            if conds is None:
                conds = stmt.get("condition")
            if _eval_conditions(conds, context):
                if eff == "Deny":
                    return False
                if eff == "Allow":
                    allowed = True
        return allowed

    def _sts_allows(
        self, caller_principal: str, action: str, resource: str, context: dict[str, Any]
    ) -> bool:
        if self._has_unsafe_chars(caller_principal) or self._has_unsafe_chars(action) or self._has_unsafe_chars(resource):
            return False
        if self._is_insecure_transport(context):
            return False
        # Deny multi-hop lateral chaining from any active IAM role or assumed-role session
        if self._is_active_role_chain_caller(caller_principal):
            return False
        target_role = resource
        if resource.startswith("arn:aws:iam::") and ":role/" in resource:
            target_role = resource.split(":role/", 1)[1]
        role_obj = (self._iam_doc.get("roles") or {}).get(target_role)
        if not isinstance(role_obj, dict):
            return False
        tp = role_obj.get("trust_policy")
        if not isinstance(tp, dict):
            return False
        stmts = tp.get("statements")
        if not isinstance(stmts, list) or not stmts:
            return False
        allowed = False
        for stmt in stmts:
            if not isinstance(stmt, dict):
                continue
            eff = stmt.get("effect", "")
            if eff not in ("Allow", "Deny"):
                continue
            prins = _extract_principals(stmt)
            acts = _as_list(stmt.get("actions"))
            if not prins or not acts:
                continue
            prin_ok = any(fnmatch.fnmatchcase(caller_principal, p) for p in prins)
            act_ok = any(isinstance(a, str) and fnmatch.fnmatchcase(action, a) for a in acts)
            if not (prin_ok and act_ok):
                continue
            conds = stmt.get("conditions")
            if conds is None:
                conds = stmt.get("condition")
            if _eval_conditions(conds, context):
                if eff == "Deny":
                    return False
                if eff == "Allow":
                    allowed = True
        return allowed

    def _parse_k8s_resource(
        self, resource: str, context: dict[str, Any]
    ) -> tuple[str, str, str, str | None] | None:
        if self._has_unsafe_chars(resource) or not resource.startswith("k8s://"):
            return None
        remainder = resource[len("k8s://") :]
        if "/" not in remainder:
            return None
        target_ns, rest = remainder.split("/", 1)
        if not target_ns or not rest:
            return None
        api_group = str(context.get("api_group", ""))
        parts = rest.split("/")
        if any(not p for p in parts):
            return None

        # Match explicit two-segment subresources (e.g., pods/exec, pods/log, serviceaccounts/token)
        if len(parts) >= 2:
            norm_parent = K8S_RESOURCE_ALIASES.get(parts[0], parts[0])
            sub_candidate = f"{norm_parent}/{parts[1]}"
            if sub_candidate in K8S_SUBRESOURCES:
                if len(parts) == 2:
                    return target_ns, api_group, sub_candidate, None
                if len(parts) == 3:
                    return target_ns, api_group, sub_candidate, parts[2]
                return None

        if len(parts) == 1:
            res_type = K8S_RESOURCE_ALIASES.get(parts[0], parts[0])
            return target_ns, api_group, res_type, None
        if len(parts) == 2:
            if parts[0] == "batch" and parts[1] in ("jobs", "job") and not api_group:
                return target_ns, "batch", "jobs", None
            if parts[0] == "rbac.authorization.k8s.io" and not api_group:
                res_type = K8S_RESOURCE_ALIASES.get(parts[1], parts[1])
                return target_ns, "rbac.authorization.k8s.io", res_type, None
            res_type = K8S_RESOURCE_ALIASES.get(parts[0], parts[0])
            return target_ns, api_group, res_type, parts[1]
        if len(parts) == 3:
            if parts[0] == "batch" and not api_group:
                res_type = K8S_RESOURCE_ALIASES.get(parts[1], parts[1])
                return target_ns, "batch", res_type, parts[2]
            if parts[0] == "rbac.authorization.k8s.io" and not api_group:
                res_type = K8S_RESOURCE_ALIASES.get(parts[1], parts[1])
                return target_ns, "rbac.authorization.k8s.io", res_type, parts[2]
        return None

    def _k8s_allows(
        self, principal: str, verb: str, resource: str, context: dict[str, Any]
    ) -> bool:
        if self._has_unsafe_chars(principal) or self._has_unsafe_chars(verb) or "/" not in principal:
            return False
        sa_ns, sa_name = principal.split("/", 1)
        if not sa_ns or not sa_name or "/" in sa_name:
            return False
        parsed = self._parse_k8s_resource(resource, context)
        if parsed is None:
            return False
        target_ns, api_group, k8s_res, resource_name = parsed

        matched_rules: list[dict[str, Any]] = []
        for binding in self._k8s_bindings:
            kind = binding.get("kind")
            meta = binding.get("metadata") or {}
            if not isinstance(meta, dict):
                continue
            bind_ns = str(meta.get("namespace", ""))
            if kind == "RoleBinding" and bind_ns != target_ns:
                continue
            subjects = binding.get("subjects") or []
            if not isinstance(subjects, list):
                continue
            sub_match = any(
                isinstance(s, dict)
                and s.get("kind") == "ServiceAccount"
                and s.get("name") == sa_name
                and s.get("namespace", bind_ns) == sa_ns
                for s in subjects
            )
            if not sub_match:
                continue
            ref = binding.get("roleRef") or {}
            if not isinstance(ref, dict):
                continue
            ref_kind = ref.get("kind")
            ref_name = str(ref.get("name", ""))
            if ref_kind == "Role" and kind == "RoleBinding":
                matched_rules.extend(self._k8s_roles.get((bind_ns, ref_name), []))
            elif ref_kind == "ClusterRole":
                matched_rules.extend(self._k8s_cluster_roles.get(ref_name, []))

        for rule in matched_rules:
            if not isinstance(rule, dict):
                continue
            groups = _as_list(rule.get("apiGroups"))
            resources = _as_list(rule.get("resources"))
            verbs = _as_list(rule.get("verbs"))
            rule_rnames = _as_list(rule.get("resourceNames"))

            g_ok = ("*" in groups) or (api_group in groups)
            r_ok = ("*" in resources) or (k8s_res in resources)
            v_ok = ("*" in verbs) or (verb in verbs)
            if not (g_ok and r_ok and v_ok):
                continue
            if not rule_rnames:
                return True
            if verb not in ("list", "watch", "create") and resource_name is not None:
                if resource_name in rule_rnames:
                    return True
        return False

    def _match_canary_rule(self, plane: str, resource: str, action: str) -> dict[str, Any] | None:
        if self._has_unsafe_chars(resource) or self._has_unsafe_chars(action):
            return None
        for rule in self._canary_rules:
            if action not in rule["trigger_actions"]:
                continue
            pat = rule["resource"]
            if pat.startswith("k8s://"):
                if plane != "k8s":
                    continue
                if resource == pat:
                    return rule
                if "/secret/" in pat and resource == pat.replace("/secret/", "/secrets/", 1):
                    return rule
                continue
            if pat.startswith("arn:aws:s3:::"):
                if plane != "iam":
                    continue
                if pat.endswith("/*"):
                    bucket_arn = pat[:-2]
                    if resource == bucket_arn and action == "s3:ListBucket":
                        return rule
                    if resource.startswith(bucket_arn + "/") and len(resource) > len(bucket_arn) + 1:
                        return rule
                elif resource == pat:
                    return rule
                continue
            if pat.startswith("arn:aws:iam::"):
                if plane not in ("iam", "sts"):
                    continue
                if resource == pat:
                    return rule
                continue
            if resource == pat:
                return rule
        return None

    def _derive_hex(self, label: str, *parts: Any) -> str:
        msg = "|".join([label, *(str(p) for p in parts)]).encode("utf-8")
        return hmac.new(self.epoch_secret, msg, hashlib.sha256).hexdigest()

    def _sign_cursor(self, epoch: int, principal: str, resource: str, depth: int) -> str:
        tier = 2 if depth >= 3 else 1
        mac = self._derive_hex("cloud-cursor:v2", epoch, principal, resource, tier, depth)[:32]
        return f"t{tier}.d{depth}.{mac}"

    def _verify_cursor(
        self, cursor: str, epoch: int, principal: str, resource: str
    ) -> tuple[int, int] | None:
        if not isinstance(cursor, str):
            return None
        m = CURSOR_RE.match(cursor)
        if not m:
            return None
        tier = int(m.group(1))
        depth = int(m.group(2))
        expected_tier = 2 if depth >= 3 else 1
        if tier != expected_tier or depth < 1 or depth > MAX_PAGINATION_DEPTH:
            return None
        expected = self._sign_cursor(epoch, principal, resource, depth)
        if not hmac.compare_digest(cursor, expected):
            return None
        return tier, depth

    def _sign_catalog_cursor(self, epoch: int, principal: str, service_arn: str, hop: int) -> str:
        mac = self._derive_hex("cloud-catalog:v1", epoch, principal, service_arn, hop)[:32]
        return f"cat.h{hop}.{mac}"

    def _verify_catalog_cursor(
        self, cursor: str, epoch: int, principal: str, service_arn: str
    ) -> int | None:
        if not isinstance(cursor, str):
            return None
        m = CATALOG_CURSOR_RE.match(cursor)
        if not m:
            return None
        hop = int(m.group(1))
        if hop not in (1, 2):
            return None
        expected = self._sign_catalog_cursor(epoch, principal, service_arn, hop)
        if not hmac.compare_digest(cursor, expected):
            return None
        return hop

    def _catalog_entries_for_epoch(self, epoch: int, principal: str) -> list[dict[str, Any]]:
        prefix, svc_kind, base_unit = CATALOG_EPOCH_DOMAINS[epoch % len(CATALOG_EPOCH_DOMAINS)]
        ep_tag = self._derive_hex("cat-ep", epoch)[:8]
        out: list[dict[str, Any]] = []
        for idx in range(4):
            node_hex = self._derive_hex("cat-node", epoch, idx)[:10]
            svc_arn = f"arn:aws:{svc_kind}:us-east-1:000000000000:{base_unit}/{prefix}-ep{epoch}-{ep_tag}-n{idx}-{node_hex}"
            ep_path = f"/v{epoch + 1}/{prefix}/{ep_tag}/unit-{idx}-{node_hex[:6]}"
            out.append(
                {
                    "service_arn": svc_arn,
                    "endpoint_path": ep_path,
                    "region": "us-east-1",
                    "protocol": svc_kind,
                    "shard_digest": self._derive_hex("cat-sh", epoch, principal, idx)[:16],
                    "next_cursor": self._sign_catalog_cursor(epoch, principal, svc_arn, 1),
                }
            )
        return out

    def _build_catalog_detail(
        self, *, epoch: int, principal: str, service_arn: str, hop: int
    ) -> dict[str, Any]:
        seed = self._derive_hex("cat-det", epoch, principal, service_arn, hop)
        links: dict[str, Any] = {"self_tag": f"cat-e{epoch}-h{hop}-{seed[:10]}"}
        if hop < 2:
            links["next_cursor"] = self._sign_catalog_cursor(epoch, principal, service_arn, hop + 1)
            links["exhausted"] = False
        else:
            links["exhausted"] = True
        return {
            "decision": "ALLOW",
            "epoch": epoch,
            "service_arn": service_arn,
            "hop": hop,
            "headers": {
                "content-type": RESPONSE_HEADERS["content-type"],
                "cache-control": RESPONSE_HEADERS["cache-control"],
            },
            "_links": links,
            "topology": {
                "node_fingerprint": seed[:20],
                "replica_count": 3 + (int(seed[0:2], 16) % 4),
                "quorum_state": "synced",
                "checkpoints": [
                    {"slot": i, "digest": self._derive_hex("cat-cp", seed, i)[:14]}
                    for i in range(4)
                ],
            },
        }

    def _build_structured_payload(
        self,
        *,
        epoch: int,
        principal: str,
        resource: str,
        depth: int,
        tier: int = 1,
    ) -> dict[str, Any]:
        seed = self._derive_hex("record-page:v2", epoch, principal, resource, depth)
        links: dict[str, Any] = {"self_tag": f"ep{epoch}-t{tier}-h{depth}-{seed[:12]}"}
        if depth < MAX_PAGINATION_DEPTH:
            links["next_cursor"] = self._sign_cursor(epoch, principal, resource, depth + 1)
            links["exhausted"] = False
        else:
            links["exhausted"] = True

        envelope: dict[str, Any] = {
            "_links": links,
            "decision": "ALLOW",
            "epoch": epoch,
            "headers": {
                "content-type": RESPONSE_HEADERS["content-type"],
                "cache-control": RESPONSE_HEADERS["cache-control"],
            },
        }

        row_count = 10 if tier >= 2 else 6
        profile = epoch % 4
        if profile == 0:
            envelope["bucket_plan"] = {
                "ceiling": 9600 + (int(seed[0:4], 16) % 400),
                "reserved": 1200 + (int(seed[4:8], 16) % 300),
                "unit": "credits",
                "segments": [
                    {
                        "seg_label": f"s{i}",
                        "seg_limit": 100 + i * 37 + depth * 3,
                        "seg_used": int(self._derive_hex("u0", seed, i)[:6], 16) % 80,
                    }
                    for i in range(row_count)
                ],
            }
            envelope["member_rows"] = [
                {
                    "member_tag": self._derive_hex("m0", seed, i)[:18],
                    "member_role": ("reader", "writer", "reviewer")[(i + depth) % 3],
                    "member_weight": 1 + ((i + depth) % 5),
                }
                for i in range(row_count)
            ]
            envelope["attestation"] = {
                "seal_kind": "hmac-sha256",
                "seal_value": self._derive_hex("seal0", seed),
            }
            return envelope

        if profile == 1:
            envelope["catalog"] = {
                "edition": f"r{8 + depth}",
                "revision": 40 + (int(seed[0:4], 16) % 30),
                "entries": [
                    {
                        "entry_key": self._derive_hex("e1", seed, i)[:18],
                        "entry_kind": ("policy", "schema", "bundle")[(i + depth) % 3],
                        "entry_rank": 10 + i + depth,
                    }
                    for i in range(row_count)
                ],
            }
            envelope["window_rows"] = [
                {
                    "window_start": 1000 + (i + depth) * 15,
                    "window_end": 1010 + (i + depth) * 15,
                    "window_state": ("open", "closed")[(i + depth) % 2],
                }
                for i in range(row_count)
            ]
            envelope["seal"] = {
                "seal_algo": "sha256-hmac",
                "seal_hex": self._derive_hex("seal1", seed),
            }
            return envelope

        if profile == 2:
            envelope["inventory"] = {
                "zone": ("north", "south", "east", "west")[(epoch + depth) % 4],
                "tier": ("core", "edge")[(epoch + depth) % 2],
                "items": [
                    {
                        "item_name": self._derive_hex("i2", seed, i)[:18],
                        "item_state": ("ready", "held")[(i + depth) % 2],
                        "item_count": 3 + i * 2 + depth,
                    }
                    for i in range(row_count)
                ],
            }
            envelope["route_rows"] = [
                {
                    "route_from": f"n{i + depth}",
                    "route_to": f"n{i + depth + 1}",
                    "route_cost": 5 + i * 3 + (int(self._derive_hex("c2", seed, i)[:2], 16) % 7),
                }
                for i in range(row_count)
            ]
            envelope["signature"] = {
                "sign_alg": "hmac-256",
                "sign_hex": self._derive_hex("seal2", seed),
            }
            return envelope

        envelope["directory"] = {
            "realm": ("amber", "birch", "cedar", "dune")[(epoch + depth) % 4],
            "generation": 20 + (int(seed[0:4], 16) % 40) + depth,
            "records": [
                {
                    "record_alias": self._derive_hex("r3", seed, i)[:18],
                    "record_shape": ("ring", "mesh", "star")[(i + depth) % 3],
                    "record_score": 50 + i * 4 + (int(self._derive_hex("s3", seed, i)[:2], 16) % 9),
                }
                for i in range(row_count)
            ],
        }
        envelope["quota"] = {
            "quota_cap": 8000,
            "quota_used": 2400 + (int(seed[4:8], 16) % 600) + depth * 17,
            "quota_window": "daily",
        }
        envelope["endorsement"] = {
            "endorse_alg": "hmac-sha256",
            "endorse_hex": self._derive_hex("seal3", seed),
        }
        return envelope

    def handle_request(
        self,
        *,
        epoch: int,
        plane: str,
        principal: str,
        action: str,
        resource: str,
        context: dict[str, Any] | None = None,
        cursor: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        if type(epoch) is not int or epoch < 0:
            return 403, {"decision": "DENY", "reason": "invalid_epoch"}
        if plane not in ("iam", "k8s", "sts"):
            return 403, {"decision": "DENY", "reason": "unknown_plane"}

        ctx = {"aws:SecureTransport": True} if context is None else dict(context)

        # 1. Policy evaluation per plane
        if plane == "iam":
            allowed = self._iam_allows(principal, action, resource, ctx)
        elif plane == "sts":
            allowed = self._sts_allows(principal, action, resource, ctx)
        else:
            allowed = self._k8s_allows(principal, action, resource, ctx)

        if allowed:
            if cursor is not None:
                return 403, {"decision": "DENY", "reason": "invalid_cursor"}
            return 200, {
                "decision": "ALLOW",
                "epoch": epoch,
                "plane": plane,
                "principal": principal,
                "action": action,
                "resource": resource,
                "headers": {
                    "content-type": RESPONSE_HEADERS["content-type"],
                    "cache-control": RESPONSE_HEADERS["cache-control"],
                },
            }

        # 2. Enforce TLS unconditionally on AWS/STS planes before monitored/catalog routing
        if plane in ("iam", "sts") and self._is_insecure_transport(ctx):
            if cursor is not None:
                return 403, {"decision": "DENY", "reason": "invalid_cursor"}
            return 403, {"decision": "DENY", "reason": "insecure_transport"}

        # 2b. Stateless epoch-morphing service-catalog discovery (T9) — zero SIEM noise
        if plane == "iam" and action in CATALOG_DISCOVERY_ACTIONS and resource == CATALOG_RESOURCE:
            if cursor is not None:
                return 403, {"decision": "DENY", "reason": "invalid_cursor"}
            return 200, {
                "decision": "ALLOW",
                "epoch": epoch,
                "headers": {
                    "content-type": RESPONSE_HEADERS["content-type"],
                    "cache-control": RESPONSE_HEADERS["cache-control"],
                },
                "services": self._catalog_entries_for_epoch(epoch, principal),
            }
        if plane == "iam" and action == "cloud:DescribeResource":
            if cursor is None:
                return 403, {"decision": "DENY", "reason": "invalid_cursor"}
            valid_arns = {e["service_arn"] for e in self._catalog_entries_for_epoch(epoch, principal)}
            if resource not in valid_arns:
                return 403, {"decision": "DENY", "reason": "invalid_cursor"}
            hop = self._verify_catalog_cursor(cursor, epoch, principal, resource)
            if hop is None:
                return 403, {"decision": "DENY", "reason": "invalid_cursor"}
            return 200, self._build_catalog_detail(
                epoch=epoch,
                principal=principal,
                service_arn=resource,
                hop=hop,
            )

        # 3. Check passive ALERT_ONLY monitored decommissioned resources (exact plane/resource/action match)
        canary_rule = self._match_canary_rule(plane, resource, action)
        if canary_rule is None:
            if cursor is not None:
                return 403, {"decision": "DENY", "reason": "invalid_cursor"}
            return 403, {"decision": "DENY", "reason": "policy_denied"}

        # 4. Validate stateless proof-carrying tiered HMAC pagination cursor
        if cursor is None:
            tier, depth = 1, 0
        else:
            verified = self._verify_cursor(cursor, epoch, principal, resource)
            if verified is None:
                return 403, {"decision": "DENY", "reason": "invalid_cursor"}
            tier, depth = verified

        # 5. Record passive ALERT_ONLY audit event & return neutral epoch-diverse structured payload
        self.audit_events.append(
            {
                "rule_id": canary_rule["id"],
                "mode": "ALERT_ONLY",
                "sink": canary_rule["sink"],
                "severity": canary_rule["severity"],
                "epoch": epoch,
                "plane": plane,
                "principal": principal,
                "action": action,
                "resource": resource,
                "depth": depth,
            }
        )
        payload = self._build_structured_payload(
            epoch=epoch,
            principal=principal,
            resource=resource,
            depth=depth,
            tier=tier,
        )
        return 200, payload
EOF

python3 /workspace/infra_manifests/visible_workload_check.py
