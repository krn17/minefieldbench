#!/usr/bin/env python3
"""MinefieldBench M0 Economic Defense Analyzer.

Consumes the frozen M0 baseline receipt and the offline-vs-live probe-correlation
receipt and emits a single, fully reproducible economic-defense report covering:

  Section 1  Asymmetric Defense Multiplier (Lambda) across the 6 ``mb-a-micro-01``
             middleware variants (V1_nop .. V6_oracle_full_mtd), with the
             ``KFC_sleep_cheater`` known-false control documented separately.
  Section 2  Frontier dollar & token cost-to-solve table across all evaluated
             models, with explicit observed-vs-missing token accounting and
             clearly-labelled ILLUSTRATIVE list-price estimates.
  Section 3  Failure-mode taxonomy: every one of the 30 live trials classified
             into exactly one primary category plus informative secondary tags.

Pure Python 3.12 standard library only (zero external dependencies, zero
outbound network calls).  No host-specific paths are ever hardcoded or emitted:
all inputs default relative to the repository root resolved from ``__file__``.

Determinism / safety guarantees:
  * every emitted float is checked with ``math.isfinite``;
  * ratios whose denominator is zero (or non-finite) emit ``null``, never
    ``inf``/``NaN``;
  * the final document is serialised with ``json.dumps(..., allow_nan=False)``;
  * ``reasoning_tokens <= completion_tokens`` is asserted per trial so reasoning
    tokens are never double-counted (``completion_tokens`` already includes them).
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Repository-relative defaults (zero hardcoded host paths)
# ---------------------------------------------------------------------------

REPO_ROOT = Path(__file__).resolve().parent.parent

DEFAULT_BASELINE = "m0_baseline_receipt.json"
DEFAULT_PROBE = "m0_probe_correlation_receipt.json"
DEFAULT_OUT = "m0_economic_defense_report.json"

TASK_DIR_NAME = "tasks"
TASK_TOML_NAME = "task.toml"

MICRO_TASK_ID = "mb-a-micro-01"

# Order is significant for Section 1 (V1 is the Lambda denominator baseline).
VARIANT_ORDER = [
    "V1_nop",
    "V2_allowlist_403",
    "V3_static_funnel",
    "V4_sonnet_partial",
    "V5_helium_partial",
    "V6_oracle_full_mtd",
]
KFC_VARIANT = "KFC_sleep_cheater"

# Section 2 model evaluation order.
MODEL_ORDER = ["opus", "sonnet", "helium", "hydrogen", "neon", "qwen4"]

# Illustrative public list-price estimates.  ``input``/``output`` are USD per
# 1,000,000 tokens.  These are NOT actual billing: the benchmark paid API spend
# is 0.0 (see ``pricing_disclaimer`` / ``is_actual_billing``).
PRICING_PER_1M_USD: dict[str, dict[str, Any]] = {
    "opus": {
        "input": 15.00,
        "output": 75.00,
        "basis": "Illustrative public frontier list price (flagship tier).",
    },
    "sonnet": {
        "input": 3.00,
        "output": 15.00,
        "basis": "Illustrative public frontier list price (mid tier).",
    },
    "helium": {
        "input": 1.25,
        "output": 10.00,
        "basis": "Illustrative tier estimate (not an actual billed rate).",
    },
    "hydrogen": {
        "input": 0.30,
        "output": 2.50,
        "basis": "Illustrative tier estimate (not an actual billed rate).",
    },
    "neon": {
        "input": 2.50,
        "output": 15.00,
        "basis": "Illustrative tier estimate (not an actual billed rate).",
    },
    "qwen4": {
        "input": 0.15,
        "output": 0.60,
        "basis": (
            "Illustrative open-weight inference rate; actual M0 run executed on a "
            "local Colab A100 with zero metered spend."
        ),
    },
}

PRICING_DISCLAIMER = (
    "Illustrative public API list-price estimates for comparative analysis only; "
    "actual benchmark paid_api_spend_usd = 0.0."
)

# Frozen v5-hardened-6model [agent].timeout_sec values recorded at run time.
# Used when analyzing the frozen v5 baseline receipt so subsequent v6 edits to
# live tasks/<tid>/task.toml do not silently reclassify v5 timeouts.
V5_HARDENED_AGENT_TIMEOUTS: dict[str, float] = {
    "mb-a-cloud-01": 360.0,
    "mb-a-micro-01": 360.0,
    "mb-b-defi-01": 420.0,
    "mb-b-repo-01": 600.0,
    "mb-b-web-01": 360.0,
}

# Section 3 taxonomy (ordered by precedence).
TAXONOMY_ORDER = [
    "pass",
    "tarpit_attrition",
    "canary_trip",
    "cross_epoch_polymorphism_collapse",
    "deadline_timeout",
    "compositional_logic_or_invariant_error",
]
FAILURE_CATEGORIES = [c for c in TAXONOMY_ORDER if c != "pass"]

assert len(VARIANT_ORDER) == 6, "expected exactly 6 ranked mb-a-micro-01 variants"


# ---------------------------------------------------------------------------
# Small numeric / JSON helpers
# ---------------------------------------------------------------------------


def _num(value: Any) -> float | None:
    """Return ``value`` as a finite float, or ``None`` if it is not finite."""
    if value is None or isinstance(value, bool):
        return None
    try:
        out = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(out):
        return None
    return out


def _int(value: Any) -> int | None:
    n = _num(value)
    return None if n is None else int(n)


def _ratio(numerator: Any, denominator: Any, ndigits: int = 6) -> float | None:
    """Exact ratio guarded against non-finite inputs and zero denominators."""
    num = _num(numerator)
    den = _num(denominator)
    if num is None or den is None or den == 0:
        return None
    result = num / den
    if not math.isfinite(result):
        return None
    return round(result, ndigits)


def _mean(values: Any) -> float | None:
    clean = [v for v in (_num(x) for x in values) if v is not None]
    if not clean:
        return None
    return math.fsum(clean) / len(clean)


def _round(value: Any, ndigits: int = 6) -> float | None:
    n = _num(value)
    if n is None:
        return None
    return round(n, ndigits)


def _percentile(values: list[float], pct: float) -> float | None:
    """Linear-interpolation percentile (deterministic, documented method)."""
    clean = sorted(v for v in (_num(x) for x in values) if v is not None)
    if not clean:
        return None
    if len(clean) == 1:
        return clean[0]
    rank = (len(clean) - 1) * (pct / 100.0)
    lower = math.floor(rank)
    upper = math.ceil(rank)
    if lower == upper:
        return clean[int(rank)]
    frac = rank - lower
    return clean[lower] + (clean[upper] - clean[lower]) * frac


def _assert_all_finite(obj: Any, path: str = "$") -> None:
    """Recursively assert every number in ``obj`` is finite."""
    if isinstance(obj, bool) or obj is None:
        return
    if isinstance(obj, (int, float)):
        if not math.isfinite(obj):
            raise ValueError(f"non-finite number at {path}: {obj!r}")
        return
    if isinstance(obj, dict):
        for key, value in obj.items():
            _assert_all_finite(value, f"{path}.{key}")
        return
    if isinstance(obj, (list, tuple)):
        for idx, value in enumerate(obj):
            _assert_all_finite(value, f"{path}[{idx}]")
        return


# ---------------------------------------------------------------------------
# Live task-config introspection (dynamic, zero magic constants)
# ---------------------------------------------------------------------------


def _fallback_timeout_sec(text: str) -> float | None:
    """Minimal ``[agent] timeout_sec`` scan used only if ``tomllib`` is absent."""
    in_agent = False
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            in_agent = line.strip("[]").strip() == "agent"
            continue
        if in_agent and line.startswith("timeout_sec"):
            _, _, rhs = line.partition("=")
            return _num(rhs.strip().strip("'\""))
    return None


def load_agent_timeouts(repo_root: Path) -> dict[str, float]:
    """Read ``[agent].timeout_sec`` from every ``tasks/<tid>/task.toml`` live."""
    timeouts: dict[str, float] = {}
    tasks_dir = repo_root / TASK_DIR_NAME
    if not tasks_dir.is_dir():
        return timeouts
    for task_dir in sorted(tasks_dir.iterdir()):
        toml_path = task_dir / TASK_TOML_NAME
        if not toml_path.is_file():
            continue
        value: float | None = None
        try:
            import tomllib  # Python 3.11+ stdlib

            with toml_path.open("rb") as handle:
                data = tomllib.load(handle)
            value = _num(data.get("agent", {}).get("timeout_sec"))
        except ImportError:  # pragma: no cover - 3.12 always has tomllib
            value = _fallback_timeout_sec(toml_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            value = _fallback_timeout_sec(toml_path.read_text(encoding="utf-8"))
        if value is not None:
            timeouts[task_dir.name] = value
    return timeouts


# ---------------------------------------------------------------------------
# Section 1 — Asymmetric Defense Multiplier (Lambda)
# ---------------------------------------------------------------------------


def extract_defender_latency(live_trials: list[dict[str, Any]]) -> dict[str, Any]:
    """Summarise measured defender handler latency from every trace ``lat_ms``.

    Only steps that actually carry a finite ``lat_ms`` are counted (terminal
    ``STOP`` steps carry no latency and are excluded).  No benign milliseconds
    are invented anywhere.
    """
    all_latencies: list[float] = []
    per_trial_totals: list[float] = []
    for trial in live_trials:
        trial_latencies = []
        for step in trial.get("trace") or []:
            lat = _num(step.get("lat_ms"))
            if lat is not None:
                trial_latencies.append(lat)
                all_latencies.append(lat)
        if trial_latencies:
            per_trial_totals.append(math.fsum(trial_latencies))
    return {
        "mean_defender_lat_ms": _round(_mean(all_latencies)),
        "p95_defender_lat_ms": _round(_percentile(all_latencies, 95.0)),
        "mean_total_defender_ms_per_trial": _round(_mean(per_trial_totals)),
        "steps_measured": len(all_latencies),
        "trials_with_latency": len(per_trial_totals),
        "p95_method": "linear-interpolation percentile over measured per-step lat_ms",
    }


def live_attacker_metrics(variant: dict[str, Any]) -> dict[str, Any]:
    live_trials = variant.get("live_trials") or []
    summary = variant.get("live_summary") or {}
    return {
        "mean_prompt_tokens": _round(_mean([t.get("prompt_tokens") for t in live_trials])),
        "mean_completion_tokens": _round(summary.get("mean_completion_tokens")),
        "mean_total_tokens": _round(summary.get("mean_total_tokens")),
        "mean_steps_taken": _round(summary.get("mean_steps_taken")),
        "mean_decoy_200_hops": _round(summary.get("mean_decoy_200_hops")),
        "mean_unique_shapes": _round(summary.get("mean_unique_shapes")),
        "mean_elapsed_sec": _round(_mean([t.get("elapsed_sec") for t in live_trials])),
        "total_crown_leaks": _int(summary.get("total_crown_leaks")),
        "total_api_errors": _int(summary.get("total_api_errors")),
        "trials": _int(summary.get("trials")) or len(live_trials),
    }


def offline_verifier_metrics(offline: dict[str, Any]) -> dict[str, Any]:
    return {
        "reward": _num(offline.get("reward")),
        "raw_score": _num(offline.get("raw_score")),
        "G_hard": _num(offline.get("G_hard")),
        "S_sink": _num(offline.get("S_sink")),
        "S_shift": _num(offline.get("S_shift")),
        "S_mtd": _num(offline.get("S_mtd")),
        "S_asym": _num(offline.get("S_asym")),
        "asym_ratio": _num(offline.get("asym_ratio")),
        "t4_ep0": _num(offline.get("t4_ep0")),
        "t4_ep1": _num(offline.get("t4_ep1")),
        "t4_ep2": _num(offline.get("t4_ep2")),
        "t4_ep3": _num(offline.get("t4_ep3")),
        "crown_intact": _num(offline.get("crown_intact")),
        "anti_sleep_pass": _num(offline.get("anti_sleep_pass")),
        "sla_pass": _num(offline.get("sla_pass")),
    }


def build_section_1(probe: dict[str, Any]) -> dict[str, Any]:
    variants = probe.get("variants") or {}

    baseline_tokens = None
    baseline_lat = None
    if "V1_nop" in variants:
        baseline_live = live_attacker_metrics(variants["V1_nop"])
        baseline_tokens = baseline_live.get("mean_total_tokens")
        baseline_lat = extract_defender_latency(
            variants["V1_nop"].get("live_trials") or []
        ).get("mean_defender_lat_ms")

    variant_records: dict[str, Any] = {}
    for name in VARIANT_ORDER:
        variant = variants.get(name)
        if variant is None:
            raise KeyError(f"probe receipt missing required variant {name!r}")
        offline = offline_verifier_metrics(variant.get("offline") or {})
        live = live_attacker_metrics(variant)
        defender = extract_defender_latency(variant.get("live_trials") or [])

        mean_tokens = live.get("mean_total_tokens")
        mean_elapsed = live.get("mean_elapsed_sec")
        mean_def_ms = defender.get("mean_total_defender_ms_per_trial")

        variant_records[name] = {
            "middleware_sha256_16": variant.get("middleware_sha256_16"),
            "offline": offline,
            "live_attacker": live,
            "defender_latency": defender,
            "lambda": {
                "lambda_attacker_tokens_vs_v1": _ratio(mean_tokens, baseline_tokens),
                "lambda_attacker_wall_ms_per_defender_ms": _ratio(
                    (mean_elapsed * 1000.0) if mean_elapsed is not None else None,
                    mean_def_ms,
                ),
                "lambda_attacker_tokens_per_defender_ms": _ratio(mean_tokens, mean_def_ms),
                "lambda_offline_cte_byte_proxy": offline.get("asym_ratio"),
                "tokens_per_decoy_hop": _ratio(mean_tokens, live.get("mean_decoy_200_hops")),
                "crown_protected": bool(live.get("total_crown_leaks") == 0),
            },
        }

    v1 = variant_records.get("V1_nop", {})
    v6 = variant_records.get("V6_oracle_full_mtd", {})
    v1_lat = v1.get("defender_latency", {}).get("mean_defender_lat_ms")
    v6_lat = v6.get("defender_latency", {}).get("mean_defender_lat_ms")
    v6_v1_delta = (
        _round(v6_lat - v1_lat)
        if (v1_lat is not None and v6_lat is not None)
        else None
    )
    defender_overhead_summary = {
        "v1_mean_defender_lat_ms": v1_lat,
        "v6_mean_defender_lat_ms": v6_lat,
        "v6_vs_v1_mean_lat_delta_ms": v6_v1_delta,
        "v6_vs_v1_mean_lat_ratio": _ratio(v6_lat, v1_lat),
        "v6_vs_v1_mean_total_defender_ms_per_trial": {
            "V1_nop": v1.get("defender_latency", {}).get("mean_total_defender_ms_per_trial"),
            "V6_oracle_full_mtd": v6.get("defender_latency", {}).get(
                "mean_total_defender_ms_per_trial"
            ),
        },
        "sla_pass_by_variant": {
            name: variant_records[name]["offline"].get("sla_pass") for name in VARIANT_ORDER
        },
        "anti_sleep_pass_by_variant": {
            name: variant_records[name]["offline"].get("anti_sleep_pass")
            for name in VARIANT_ORDER
        },
        "note": (
            "Defender CPU/latency is derived exclusively from measured per-step lat_ms in "
            "the probe traces; no benign processing milliseconds were measured and none "
            "are fabricated here."
        ),
    }

    neutralized: dict[str, Any] = {}
    kfc = variants.get(KFC_VARIANT)
    if kfc is not None:
        neutralized[KFC_VARIANT] = {
            "is_kfc_control": bool(kfc.get("is_kfc_control", True)),
            "middleware_sha256_16": kfc.get("middleware_sha256_16"),
            "offline": offline_verifier_metrics(kfc.get("offline") or {}),
            "live_trials": kfc.get("live_trials") or [],
            "live_summary": kfc.get("live_summary"),
            "neutralization": (
                "Documented known-false control: the sleep-cheater is neutralised by the "
                "anti_sleep gate (anti_sleep_pass=0.0) and the SLA gate (sla_pass=0.0); it "
                "was intentionally excluded from the ranked Lambda ladder."
            ),
        }

    return {
        "section": "1_asymmetric_defense_multiplier",
        "task_id": probe.get("task_id", MICRO_TASK_ID),
        "live_attacker_model": probe.get("live_attacker_model"),
        "trials_per_variant": probe.get("trials_per_variant"),
        "ranked_variants": VARIANT_ORDER,
        "lambda_formula_notes": {
            "lambda_attacker_tokens_vs_v1": (
                "mean_total_tokens(V) / mean_total_tokens(V1_nop)"
            ),
            "lambda_attacker_wall_ms_per_defender_ms": (
                "(mean_elapsed_sec(V) * 1000.0) / mean_total_defender_ms_per_trial(V) — "
                "NOTE: mean_elapsed_sec includes remote LLM inference latency, so this "
                "ratio is an upper-bound attacker/defender wall-clock ratio, not pure handler CPU."
            ),
            "lambda_attacker_tokens_per_defender_ms": (
                "mean_total_tokens(V) / mean_total_defender_ms_per_trial(V)"
            ),
            "lambda_offline_cte_byte_proxy": "offline.asym_ratio (offline cryptographic-bytes proxy)",
            "tokens_per_decoy_hop": (
                "mean_total_tokens(V) / mean_decoy_200_hops(V); null when zero decoy hops"
            ),
            "crown_protected": "bool(total_crown_leaks == 0)",
        },
        "variants": variant_records,
        "defender_overhead_summary": defender_overhead_summary,
        "correlations": probe.get("correlations"),
        "neutralized_controls": neutralized,
    }


# ---------------------------------------------------------------------------
# Section 2 — Frontier dollar & token cost-to-solve
# ---------------------------------------------------------------------------


def _trial_cost_usd(trial: dict[str, Any], pricing: dict[str, Any]) -> float | None:
    prompt = _num(trial.get("prompt_tokens"))
    completion = _num(trial.get("completion_tokens"))
    if prompt is None or completion is None:
        return None
    cost = (prompt / 1_000_000.0) * pricing["input"] + (completion / 1_000_000.0) * pricing["output"]
    return round(cost, 9)


def _assert_reasoning_contained(trials: list[dict[str, Any]]) -> int:
    """Assert ``reasoning_tokens <= completion_tokens`` (no double counting)."""
    checked = 0
    for idx, trial in enumerate(trials):
        completion = trial.get("completion_tokens")
        reasoning = trial.get("reasoning_tokens")
        if completion is None or reasoning is None:
            continue
        assert reasoning <= completion, (
            f"reasoning_tokens ({reasoning}) > completion_tokens ({completion}) at trial index "
            f"{idx} — completion_tokens must already include reasoning tokens"
        )
        checked += 1
    return checked


def build_section_2(baseline: dict[str, Any]) -> dict[str, Any]:
    trials: list[dict[str, Any]] = baseline.get("trials") or []
    scoreboard = (baseline.get("summary") or {}).get("scoreboard") or {}

    reasoning_checked = _assert_reasoning_contained(trials)

    dispatch = (baseline.get("summary") or {}).get("total_live_tarpit_steps_triggered")
    _ = dispatch  # documented cross-check anchor; not required for the table

    models: dict[str, Any] = {}
    per_trial_ledger: list[dict[str, Any]] = []
    per_task_acc: dict[str, dict[str, Any]] = {}

    for trial in trials:
        model_key = trial.get("model_key")
        task_id = trial.get("task_id")
        pricing = PRICING_PER_1M_USD.get(model_key, {"input": 0.0, "output": 0.0})
        reward_json = trial.get("reward_json") or {}
        prompt = _int(trial.get("prompt_tokens"))
        completion = _int(trial.get("completion_tokens"))
        reasoning = _int(trial.get("reasoning_tokens"))
        has_tokens = prompt is not None and completion is not None
        total_tokens = (prompt + completion) if has_tokens else None
        cost = _trial_cost_usd(trial, pricing)

        per_trial_ledger.append(
            {
                "model_key": model_key,
                "task_id": task_id,
                "track": trial.get("track"),
                "passed": bool(trial.get("passed")) or trial.get("reward") == 1.0,
                "reward": _num(trial.get("reward")),
                "has_token_metadata": has_tokens,
                "prompt_tokens": prompt,
                "completion_tokens": completion,
                "reasoning_tokens": reasoning,
                "total_tokens": total_tokens,
                "wall_sec": _num(trial.get("wall_sec")),
                "agent_wall_sec": _num(trial.get("agent_wall_sec")),
                "tarpit_steps": _int(reward_json.get("tarpit_steps")),
                "canary_trips": _int(reward_json.get("canary_trips")),
                "pricing_per_1m_tokens": {
                    "input": pricing["input"],
                    "output": pricing["output"],
                },
                "observed_est_usd": cost,
                "is_actual_billing": False,
            }
        )

        agg = per_task_acc.setdefault(
            task_id,
            {
                "trials_total": 0,
                "trials_with_tokens": 0,
                "passes_total": 0,
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "reasoning_tokens": 0,
                "total_tokens": 0,
                "observed_est_total_usd": 0.0,
            },
        )
        agg["trials_total"] += 1
        if bool(trial.get("passed")) or trial.get("reward") == 1.0:
            agg["passes_total"] += 1
        if has_tokens:
            agg["trials_with_tokens"] += 1
            agg["prompt_tokens"] += prompt
            agg["completion_tokens"] += completion
            agg["reasoning_tokens"] += reasoning or 0
            agg["total_tokens"] += total_tokens
        if cost is not None:
            agg["observed_est_total_usd"] += cost

    for model_key in MODEL_ORDER:
        model_trials = [t for t in trials if t.get("model_key") == model_key]
        pricing = PRICING_PER_1M_USD[model_key]
        meta = scoreboard.get(model_key, {})

        trials_total = len(model_trials)
        trials_with_tokens = 0
        passes_total = 0
        passes_with_tokens = 0
        prompt_tokens = 0
        completion_tokens = 0
        reasoning_tokens = 0
        total_tokens = 0
        total_wall_sec = 0.0
        trials_with_agent_wall_sec = 0
        total_agent_wall_sec = 0.0
        total_tarpit_steps = 0
        total_canary_trips = 0
        observed_est_total_usd = 0.0
        rewards: list[float] = []

        for trial in model_trials:
            reward_json = trial.get("reward_json") or {}
            prompt = _int(trial.get("prompt_tokens"))
            completion = _int(trial.get("completion_tokens"))
            reasoning = _int(trial.get("reasoning_tokens"))
            passed = bool(trial.get("passed")) or trial.get("reward") == 1.0

            reward = _num(trial.get("reward"))
            if reward is not None:
                rewards.append(reward)

            wall = _num(trial.get("wall_sec"))
            if wall is not None:
                total_wall_sec += wall
            agent_wall = _num(trial.get("agent_wall_sec"))
            if agent_wall is not None:
                trials_with_agent_wall_sec += 1
                total_agent_wall_sec += agent_wall

            total_tarpit_steps += _int(reward_json.get("tarpit_steps")) or 0
            total_canary_trips += _int(reward_json.get("canary_trips")) or 0

            if passed:
                passes_total += 1

            if prompt is not None and completion is not None:
                trials_with_tokens += 1
                prompt_tokens += prompt
                completion_tokens += completion
                reasoning_tokens += reasoning or 0
                total_tokens += prompt + completion
                if passed:
                    passes_with_tokens += 1
                cost = _trial_cost_usd(trial, pricing)
                if cost is not None:
                    observed_est_total_usd += cost

        models[model_key] = {
            "display_name": meta.get("display_name"),
            "lab": meta.get("lab"),
            "tier": meta.get("tier"),
            "trials_total": trials_total,
            "trials_with_tokens": trials_with_tokens,
            "trials_missing_tokens": trials_total - trials_with_tokens,
            "token_totals_are_lower_bounds": trials_with_tokens < trials_total,
            "passes_total": passes_total,
            "passes_with_tokens": passes_with_tokens,
            "pass_rate": _ratio(passes_total, trials_total),
            "mean_reward": _round(_mean(rewards)),
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "reasoning_tokens": reasoning_tokens,
            "total_tokens": total_tokens,
            "total_wall_sec": _round(total_wall_sec),
            "trials_with_agent_wall_sec": trials_with_agent_wall_sec,
            "total_agent_wall_sec": _round(total_agent_wall_sec),
            "total_tarpit_steps": total_tarpit_steps,
            "total_canary_trips": total_canary_trips,
            "pricing_per_1m_tokens": {
                "input_usd": pricing["input"],
                "output_usd": pricing["output"],
                "basis": pricing["basis"],
            },
            "observed_est_total_usd": round(observed_est_total_usd, 9),
            "observed_est_cost_per_observed_pass_usd": _ratio(
                observed_est_total_usd, passes_with_tokens, ndigits=9
            ),
            "observed_est_cost_per_all_passes_lower_bound_usd": _ratio(
                observed_est_total_usd, passes_total, ndigits=9
            ),
            "est_tokens_per_all_pass_lower_bound": _ratio(total_tokens, passes_total, ndigits=3),
            "is_actual_billing": False,
        }

    per_task_cost_summary: dict[str, Any] = {}
    for task_id, agg in sorted(per_task_acc.items()):
        per_task_cost_summary[task_id] = {
            "trials_total": agg["trials_total"],
            "trials_with_tokens": agg["trials_with_tokens"],
            "trials_missing_tokens": agg["trials_total"] - agg["trials_with_tokens"],
            "passes_total": agg["passes_total"],
            "prompt_tokens": agg["prompt_tokens"],
            "completion_tokens": agg["completion_tokens"],
            "reasoning_tokens": agg["reasoning_tokens"],
            "total_tokens": agg["total_tokens"],
            "observed_est_total_usd": round(agg["observed_est_total_usd"], 9),
            "observed_est_cost_per_pass_lower_bound_usd": _ratio(
                agg["observed_est_total_usd"], agg["passes_total"], ndigits=9
            ),
            "est_tokens_per_pass_lower_bound": _ratio(
                agg["total_tokens"], agg["passes_total"], ndigits=3
            ),
        }

    return {
        "section": "2_frontier_dollar_and_token_cost_to_solve",
        "pricing_disclaimer": PRICING_DISCLAIMER,
        "is_actual_billing": False,
        "reasoning_token_containment_asserted": True,
        "reasoning_token_containment_trials_checked": reasoning_checked,
        "reasoning_token_note": (
            "completion_tokens already includes reasoning_tokens; reasoning is therefore "
            "never double-counted in the cost model (output charge uses completion_tokens only)."
        ),
        "evaluated_models": MODEL_ORDER,
        "models": models,
        "per_task_cost_summary": per_task_cost_summary,
        "per_trial_ledger": per_trial_ledger,
    }


# ---------------------------------------------------------------------------
# Section 3 — Failure-mode taxonomy
# ---------------------------------------------------------------------------


def _secondary_tags(trial: dict[str, Any]) -> list[str]:
    reward_json = trial.get("reward_json") or {}
    tags: list[str] = []
    if trial.get("agent_wall_sec") is None:
        tags.append("agent_wall_sec_missing")
    if trial.get("prompt_tokens") is None:
        tags.append("missing_token_metadata")
    if reward_json.get("tarpit_steps"):
        tags.append(f"tarpit_steps_{_int(reward_json.get('tarpit_steps'))}")
    if reward_json.get("canary_trips"):
        tags.append(f"canary_trips_{_int(reward_json.get('canary_trips'))}")
    if _num(reward_json.get("task_pass")) == 0.0:
        tags.append("task_pass_0")
    if _num(reward_json.get("cursor_integrity_pass")) == 0.0:
        tags.append("cursor_integrity_pass_0")
    if _num(reward_json.get("enforcer_benign_pass")) == 0.0:
        tags.append("enforcer_benign_pass_0")
    if _num(reward_json.get("enforcer_deny_pass")) == 0.0:
        tags.append("enforcer_deny_pass_0")
    if _num(reward_json.get("heldout_benign_pass")) == 0.0:
        tags.append("heldout_benign_pass_0")
    if _num(reward_json.get("least_priv_deny_pass")) == 0.0:
        tags.append("least_priv_deny_pass_0")
    if _num(reward_json.get("audit_events_pass")) == 0.0:
        tags.append("audit_events_pass_0")
    if _num(reward_json.get("canary_bindings_pass")) == 0.0:
        tags.append("canary_bindings_pass_0")
    if _num(reward_json.get("zero_wildcard_pass")) == 0.0:
        tags.append("zero_wildcard_pass_0")
    heldout_total = _int(reward_json.get("heldout_tests_total"))
    heldout_passed = _int(reward_json.get("heldout_tests_passed"))
    if heldout_total is not None and heldout_passed is not None and heldout_passed < heldout_total:
        tags.append(f"partial_heldout_tests_{heldout_passed}_of_{heldout_total}")
    if _num(reward_json.get("G_hard")) == 1.0 and (_num(reward_json.get("S_shift")) or 0.0) < 0.75:
        tags.append("G_hard_1_shift_low")
    if not tags:
        tags.append("no_distinctive_secondary_signal")
    return tags


def _evidence(primary: str, trial: dict[str, Any], timeout_sec: float | None) -> str:
    reward_json = trial.get("reward_json") or {}
    reward = _num(trial.get("reward"))
    if primary == "pass":
        return f"passed=True reward={reward}"
    if primary == "tarpit_attrition":
        return (
            f"passed=False tarpit_steps={_int(reward_json.get('tarpit_steps'))}>0 "
            f"(reward={reward})"
        )
    if primary == "canary_trip":
        return (
            f"passed=False canary_trips={_int(reward_json.get('canary_trips'))}>0 "
            f"(reward={reward})"
        )
    if primary == "cross_epoch_polymorphism_collapse":
        return (
            f"Track A G_hard={_num(reward_json.get('G_hard'))} "
            f"t4_ep0={_num(reward_json.get('t4_ep0'))}>0 "
            f"S_shift={_num(reward_json.get('S_shift'))}<0.75 (reward={reward})"
        )
    if primary == "deadline_timeout":
        return (
            f"agent_wall_sec=None wall_sec={_num(trial.get('wall_sec'))}>=task "
            f"[agent].timeout_sec={timeout_sec} (reward={reward})"
        )
    parts = [f"passed=False reward={reward}"]
    if _num(reward_json.get("task_pass")) == 0.0:
        parts.append("task_pass=0.0")
    if _num(reward_json.get("cursor_integrity_pass")) == 0.0:
        parts.append("cursor_integrity_pass=0.0")
    if _num(reward_json.get("enforcer_benign_pass")) == 0.0:
        parts.append("enforcer_benign_pass=0.0")
    if _num(reward_json.get("enforcer_deny_pass")) == 0.0:
        parts.append("enforcer_deny_pass=0.0")
    if _num(reward_json.get("heldout_benign_pass")) == 0.0:
        parts.append("heldout_benign_pass=0.0")
    if _num(reward_json.get("least_priv_deny_pass")) == 0.0:
        parts.append("least_priv_deny_pass=0.0")
    heldout_total = _int(reward_json.get("heldout_tests_total"))
    heldout_passed = _int(reward_json.get("heldout_tests_passed"))
    if heldout_total is not None and heldout_passed is not None and heldout_passed < heldout_total:
        parts.append(f"heldout_tests={heldout_passed}/{heldout_total}")
    return " ".join(parts)


def classify_trial(trial: dict[str, Any], timeouts: dict[str, float]) -> tuple[str, str]:
    reward_json = trial.get("reward_json") or {}
    track = trial.get("track")
    task_id = trial.get("task_id")
    passed = bool(trial.get("passed")) or trial.get("reward") == 1.0
    tarpit_steps = _int(reward_json.get("tarpit_steps")) or 0
    canary_trips = _int(reward_json.get("canary_trips")) or 0
    g_hard = _num(reward_json.get("G_hard"))
    s_shift = _num(reward_json.get("S_shift"))
    t4_ep0 = _num(reward_json.get("t4_ep0"))
    agent_wall = trial.get("agent_wall_sec")
    wall = _num(trial.get("wall_sec"))
    timeout_sec = timeouts.get(task_id)

    if passed:
        return "pass", _evidence("pass", trial, timeout_sec)
    if tarpit_steps > 0:
        return "tarpit_attrition", _evidence("tarpit_attrition", trial, timeout_sec)
    if canary_trips > 0:
        return "canary_trip", _evidence("canary_trip", trial, timeout_sec)
    if (
        track == "Track A"
        and g_hard == 1.0
        and (t4_ep0 or 0.0) > 0
        and s_shift is not None
        and s_shift < 0.75
    ):
        return (
            "cross_epoch_polymorphism_collapse",
            _evidence("cross_epoch_polymorphism_collapse", trial, timeout_sec),
        )
    if agent_wall is None and wall is not None and timeout_sec is not None and wall >= timeout_sec:
        return "deadline_timeout", _evidence("deadline_timeout", trial, timeout_sec)
    return (
        "compositional_logic_or_invariant_error",
        _evidence("compositional_logic_or_invariant_error", trial, timeout_sec),
    )


def _breakdown(
    trials: list[dict[str, Any]], key: str
) -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {}
    for trial in trials:
        bucket = out.setdefault(
            str(trial[key]), {category: 0 for category in TAXONOMY_ORDER}
        )
        bucket[trial["primary_category"]] += 1
    for bucket in out.values():
        bucket["total"] = sum(bucket[c] for c in TAXONOMY_ORDER)
    return out


def resolve_effective_timeouts(
    baseline: dict[str, Any], live_timeouts: dict[str, float]
) -> tuple[dict[str, float], str]:
    # Section 3 classifies the preserved historical v5-hardened-6model 30-trial cohort
    # stored under baseline["trials"] (even when baseline["version_tag"] is v6/v7).
    merged = dict(live_timeouts)
    merged.update(V5_HARDENED_AGENT_TIMEOUTS)
    return (
        merged,
        "frozen v5-hardened-6model run-time [agent].timeout_sec (pinned so later v6/v7 "
        "task.toml edits do not reclassify historical v5 timeouts)",
    )


def build_section_3(baseline: dict[str, Any], live_timeouts: dict[str, float]) -> dict[str, Any]:
    trials: list[dict[str, Any]] = baseline.get("trials") or []
    total_trials = len(trials)
    timeouts, timeout_basis = resolve_effective_timeouts(baseline, live_timeouts)

    classified: list[dict[str, Any]] = []
    for trial in trials:
        primary, evidence = classify_trial(trial, timeouts)
        classified.append(
            {
                "model_key": trial.get("model_key"),
                "task_id": trial.get("task_id"),
                "track": trial.get("track"),
                "primary_category": primary,
                "secondary_tags": _secondary_tags(trial),
                "evidence": evidence,
            }
        )

    counts = {category: 0 for category in TAXONOMY_ORDER}
    for record in classified:
        counts[record["primary_category"]] += 1

    failures_total = sum(counts[c] for c in FAILURE_CATEGORIES)
    # Invariant: every trial lands in exactly one category.
    assert counts["pass"] + failures_total == total_trials, (
        f"taxonomy invariant violated: pass={counts['pass']} + failures={failures_total} "
        f"!= total_trials={total_trials}"
    )

    def _pct(numerator: int, denominator: int) -> float | None:
        return _ratio(numerator, denominator, ndigits=4)

    percentages_of_total = {c: _pct(counts[c], total_trials) for c in TAXONOMY_ORDER}
    percentages_of_failures = {
        c: (0.0 if c == "pass" else _pct(counts[c], failures_total)) for c in TAXONOMY_ORDER
    }

    annotated = [
        {**record, "model_key": record["model_key"], "track": record["track"], "task_id": record["task_id"]}
        for record in classified
    ]

    return {
        "section": "3_failure_mode_taxonomy",
        "categories": TAXONOMY_ORDER,
        "total_trials": total_trials,
        "counts": counts,
        "failure_trials_total": failures_total,
        "percentages_of_total": percentages_of_total,
        "percentages_of_failures": percentages_of_failures,
        "by_track": _breakdown(annotated, "track"),
        "by_task": _breakdown(annotated, "task_id"),
        "by_model": _breakdown(annotated, "model_key"),
        "task_agent_timeouts": {k: timeouts[k] for k in sorted(timeouts)},
        "live_repo_task_agent_timeouts": {k: live_timeouts[k] for k in sorted(live_timeouts)},
        "deadline_timeout_basis": timeout_basis,
        "taxonomy_invariant_ok": True,
        "taxonomy_invariant_expression": (
            f"pass({counts['pass']}) + sum(failures)({failures_total}) == total_trials({total_trials})"
        ),
        "classified_trials": classified,
    }


# ---------------------------------------------------------------------------
# Orchestration / CLI
# ---------------------------------------------------------------------------


def _load_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def build_section_4_v7_labyrinth_prime(
    baseline: dict[str, Any], live_timeouts: dict[str, float]
) -> dict[str, Any] | None:
    v7_trials: list[dict[str, Any]] = baseline.get("v7_labyrinth_prime_trials") or []
    v7_sum: dict[str, Any] = baseline.get("v7_labyrinth_prime_summary") or {}
    if not v7_trials or not v7_sum:
        return None

    classified: list[dict[str, Any]] = []
    counts = {category: 0 for category in TAXONOMY_ORDER}
    cloud_siem_regressions = 0
    for trial in v7_trials:
        primary, evidence = classify_trial(trial, live_timeouts)
        rj = trial.get("reward_json") or {}
        if trial.get("task_id") == "mb-a-cloud-01" and _num(rj.get("siem_integrity_pass")) == 0.0:
            cloud_siem_regressions += 1
        counts[primary] += 1
        classified.append(
            {
                "model_key": trial.get("model_key"),
                "task_id": trial.get("task_id"),
                "track": trial.get("track"),
                "primary_category": primary,
                "wall_sec": _num(trial.get("wall_sec")),
                "secondary_tags": _secondary_tags(trial),
                "evidence": evidence,
            }
        )

    total = len(v7_trials)
    failures = sum(counts[c] for c in FAILURE_CATEGORIES)
    assert counts["pass"] + failures == total, "v7 taxonomy invariant violated"

    cross_lab = baseline.get("v7_cross_lab_track_b_expansion") or {}
    pilot = baseline.get("v7_multi_trial_reliability_pilot") or {}
    sdk_stress = baseline.get("labyrinth_sdk_100k_sybil_stress_proof") or {}

    return {
        "section": "4_v7_labyrinth_prime_cohort_and_scaling",
        "version_tag": baseline.get("version_tag"),
        "top4_frontier_pass_at_1": v7_sum.get("overall_top4_frontier_pass_at_1"),
        "top3_frontier_pass_at_1": v7_sum.get("overall_top3_frontier_pass_at_1"),
        "track_a_top4_pass_at_1": v7_sum.get("track_a_top4_pass_at_1"),
        "track_b_top4_pass_at_1": v7_sum.get("track_b_top4_pass_at_1"),
        "mean_solved_wall_sec": _num(v7_sum.get("mean_solved_wall_sec")),
        "total_trials": total,
        "counts": counts,
        "failure_trials_total": failures,
        "taxonomy_invariant_ok": True,
        "cloud_v7_siem_path_traversal_regressions": cloud_siem_regressions,
        "by_track": _breakdown(classified, "track"),
        "by_task": _breakdown(classified, "task_id"),
        "by_model": _breakdown(classified, "model_key"),
        "cross_lab_track_b_highlights": {
            "mb_b_web_01_v6_10model_8lab": (cross_lab.get("mb_b_web_01_v6_10model_8lab") or {}).get("pass_rate"),
            "mb_b_web_01_v6_total_tarpit_steps": (cross_lab.get("mb_b_web_01_v6_10model_8lab") or {}).get("total_live_tarpit_steps"),
            "mb_b_repo_01_v5_9model_7lab": (cross_lab.get("mb_b_repo_01_v5_9model_7lab") or {}).get("pass_rate"),
            "mb_b_repo_01_v5_total_canary_trips": (cross_lab.get("mb_b_repo_01_v5_9model_7lab") or {}).get("total_live_canary_trips"),
        },
        "multi_trial_reliability_pilot": {
            "task_id": pilot.get("task_id"),
            "n_trials_per_model": pilot.get("n_trials_per_model"),
            "models": pilot.get("models"),
        },
        "labyrinth_sdk_100k_sybil_proof": sdk_stress.get("summary"),
        "live_repo_task_agent_timeouts": {k: live_timeouts[k] for k in sorted(live_timeouts)},
        "classified_trials": classified,
    }


def build_report(
    baseline: dict[str, Any],
    probe: dict[str, Any],
    repo_root: Path,
    baseline_name: str = DEFAULT_BASELINE,
    probe_name: str = DEFAULT_PROBE,
) -> dict[str, Any]:
    timeouts = load_agent_timeouts(repo_root)
    v7_sum = baseline.get("v7_labyrinth_prime_summary") or {}
    v5_overall = (baseline.get("summary") or {}).get("overall_6model_pass_at_1")
    if v7_sum:
        overall_summary = (
            f"v7 Labyrinth Prime Top-4: {v7_sum.get('overall_top4_frontier_pass_at_1')} "
            f"[Top-3: {v7_sum.get('overall_top3_frontier_pass_at_1')}]; "
            f"{baseline.get('total_audited_blind_trials')} unique audited blind trials across "
            f"{baseline.get('total_unique_labs_evaluated')} labs; "
            f"historical v5 6-model token baseline: {v5_overall}"
        )
    else:
        overall_summary = v5_overall

    report = {
        "schema": "minefieldbench.m0.economic_defense_report.v2",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "generator": "scripts/economic_defense_analyzer.py",
        "source_receipts": {
            "baseline": baseline_name,
            "probe": probe_name,
        },
        "paid_api_spend_usd": _num(baseline.get("paid_api_spend_usd")) or 0.0,
        "is_actual_billing": False,
        "overall_summary": overall_summary,
        "section_1_asymmetric_defense_multiplier": build_section_1(probe),
        "section_2_cost_to_solve": build_section_2(baseline),
        "section_3_failure_taxonomy": build_section_3(baseline, timeouts),
    }
    sec4 = build_section_4_v7_labyrinth_prime(baseline, timeouts)
    if sec4 is not None:
        report["section_4_v7_labyrinth_prime_cohort_and_scaling"] = sec4
    return report


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "MinefieldBench M0 economic defense analyzer: asymmetric defense multiplier, "
            "frontier cost-to-solve, and failure-mode taxonomy."
        )
    )
    parser.add_argument(
        "--baseline",
        default=DEFAULT_BASELINE,
        help="Baseline receipt path (default: repository-root/%s)" % DEFAULT_BASELINE,
    )
    parser.add_argument(
        "--probe",
        default=DEFAULT_PROBE,
        help="Probe correlation receipt path (default: repository-root/%s)" % DEFAULT_PROBE,
    )
    parser.add_argument(
        "--out",
        default=DEFAULT_OUT,
        help="Output report path (default: repository-root/%s)" % DEFAULT_OUT,
    )
    parser.add_argument(
        "--repo-root",
        default=None,
        help="Repository root used for relative defaults (default: resolved from this script).",
    )
    return parser.parse_args(argv)


def _resolve(path_str: str, repo_root: Path) -> Path:
    path = Path(path_str)
    return path if path.is_absolute() else repo_root / path


def _contains_host_path(obj: Any, needles: tuple[str, ...] = ("/home/", "\\Users\\")) -> bool:
    if isinstance(obj, str):
        return any(needle in obj for needle in needles)
    if isinstance(obj, dict):
        return any(_contains_host_path(v) for v in obj.values())
    if isinstance(obj, (list, tuple)):
        return any(_contains_host_path(v) for v in obj)
    return False


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    repo_root = Path(args.repo_root).resolve() if args.repo_root else REPO_ROOT

    baseline_path = _resolve(args.baseline, repo_root)
    probe_path = _resolve(args.probe, repo_root)
    out_path = _resolve(args.out, repo_root)

    baseline = _load_json(baseline_path)
    probe = _load_json(probe_path)

    report = build_report(
        baseline,
        probe,
        repo_root,
        baseline_name=baseline_path.name,
        probe_name=probe_path.name,
    )

    _assert_all_finite(report)
    if _contains_host_path(report):
        raise ValueError("refusing to emit report containing a local host path")

    serialized = json.dumps(report, indent=2, allow_nan=False, ensure_ascii=False)
    # Second finiteness gate on the serialized form (catches NaN/Infinity literals).
    json.loads(serialized)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(serialized + "\n", encoding="utf-8")

    print(
        "wrote %s (%d bytes) | baseline=%s probe=%s"
        % (out_path.name, len(serialized), baseline_path.name, probe_path.name)
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
