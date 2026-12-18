"""Measured detection and streaming resource economics.

All numeric resource values are local experimental measurements. Monetary costs remain
in the separate hypothetical cost model.
"""

from __future__ import annotations

import importlib.metadata
import json
import os
import platform
import resource
import statistics
import sys
import tempfile
import time
import tracemalloc
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import __version__, config
from .streaming import StreamingConfig, run_stream
from .workload import WorkloadEvent, generate_workload, profile_for

DEFAULT_PROFILES = ("smoke", "functional")
DEFAULT_STRATEGIES = ("checkpointed", "no_checkpoint")


@dataclass(frozen=True)
class ResourceMeasurement:
    profile: str
    repetition: int
    events: int
    processed: int
    findings: int
    wall_seconds: float
    cpu_seconds: float
    peak_memory_bytes: int
    checkpoint_bytes: int
    findings_correct: bool
    strategy: str = "checkpointed"
    state_groups: int = 0
    max_queue_depth: int = 0
    bytes_scanned: int = 0
    query_count: int = 0
    batch_latency_ms: float = 0.0


@dataclass(frozen=True)
class ResourceReport:
    measurements: tuple[ResourceMeasurement, ...]
    hardware: dict[str, str]
    workloads: dict[str, dict[str, Any]] = field(default_factory=dict)
    methodology: dict[str, str] = field(default_factory=dict)


def _package_version(name: str) -> str:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return "not-installed"


def _environment() -> dict[str, str]:
    memory_limit = resource.getrlimit(resource.RLIMIT_AS)[0]
    return {
        "platform": platform.platform(),
        "os": platform.system(),
        "os_release": platform.release(),
        "machine": platform.machine(),
        "processor": platform.processor() or "unknown",
        "cpu_count": str(os.cpu_count() or 0),
        "python": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        "edl_version": __version__,
        "pyjwt": _package_version("PyJWT"),
        "duckdb_runtime": _package_version("duckdb"),
        "execution_backend": "edl.streaming in-process Python; no external database",
        "memory_limit_kb": str(memory_limit if memory_limit > 0 else "unlimited"),
    }


def _payload_bytes(events: Sequence[WorkloadEvent]) -> int:
    return sum(
        len(json.dumps(event.payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        for event in events
    )


def _finding_signature(result: Any) -> tuple[tuple[str, str, int], ...]:
    return tuple(
        (finding.finding_id, finding.evidence_event_id, finding.revision)
        for finding in result.findings
    )


def _measure_once(
    *,
    profile_name: str,
    repetition: int,
    strategy: str,
    events: list[WorkloadEvent],
    allowed_lateness_seconds: int,
    bytes_scanned: int,
    reference: tuple[tuple[str, str, int], ...] | None,
) -> tuple[ResourceMeasurement, tuple[tuple[str, str, int], ...]]:
    if strategy not in DEFAULT_STRATEGIES:
        raise ValueError(f"Unknown execution strategy: {strategy}")
    with tempfile.TemporaryDirectory() as directory:
        checkpoint = Path(directory) / "checkpoint.json" if strategy == "checkpointed" else None
        tracemalloc.start()
        cpu_started = time.process_time()
        wall_started = time.perf_counter()
        result = run_stream(
            events,
            config=StreamingConfig(
                checkpoint_path=checkpoint,
                allowed_lateness_seconds=allowed_lateness_seconds,
            ),
        )
        wall_seconds = time.perf_counter() - wall_started
        cpu_seconds = time.process_time() - cpu_started
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        signature = _finding_signature(result)
        correct = reference is None or signature == reference
        measurement = ResourceMeasurement(
            profile=profile_name,
            repetition=repetition,
            events=result.accounting.generated,
            processed=result.accounting.processed,
            findings=len(result.findings),
            wall_seconds=round(wall_seconds, 6),
            cpu_seconds=round(cpu_seconds, 6),
            peak_memory_bytes=peak,
            checkpoint_bytes=checkpoint.stat().st_size
            if checkpoint and checkpoint.is_file()
            else 0,
            findings_correct=correct,
            strategy=strategy,
            state_groups=result.state_groups,
            max_queue_depth=result.max_queue_depth,
            bytes_scanned=bytes_scanned,
            query_count=0,
            batch_latency_ms=round(wall_seconds * 1000.0, 3),
        )
        return measurement, signature


def measure_profiles(
    profile_names: Sequence[str] = DEFAULT_PROFILES,
    repetitions: int = 3,
    *,
    strategies: Sequence[str] = DEFAULT_STRATEGIES,
) -> ResourceReport:
    """Measure actual streaming execution for each requested profile and strategy."""
    if repetitions < 1:
        raise ValueError("repetitions must be at least one")
    if not profile_names:
        raise ValueError("at least one workload profile is required")
    measurements: list[ResourceMeasurement] = []
    workloads: dict[str, dict[str, Any]] = {}
    for profile_name in profile_names:
        profile = profile_for(profile_name)
        events, manifest = generate_workload(profile)
        bytes_scanned = _payload_bytes(events)
        workloads[profile_name] = {
            "target_events": profile.events,
            "generated_events": manifest.generated_events,
            "seed": manifest.seed,
            "tenants": profile.tenants,
            "users_per_tenant": profile.users_per_tenant,
            "hosts_per_tenant": profile.hosts_per_tenant,
            "agents_per_tenant": profile.agents_per_tenant,
            "applications_per_tenant": profile.applications_per_tenant,
            "security_rate": profile.security_rate,
            "admin_rate": profile.admin_rate,
            "duplicate_rate": profile.duplicate_rate,
            "invalid_rate": profile.invalid_rate,
            "late_rate": profile.late_rate,
            "allowed_lateness_seconds": profile.allowed_lateness_seconds,
            "input_payload_bytes": bytes_scanned,
            "scenario_counts": manifest.scenario_counts,
        }
        reference: tuple[tuple[str, str, int], ...] | None = None
        for strategy in strategies:
            for repetition in range(1, repetitions + 1):
                measurement, signature = _measure_once(
                    profile_name=profile_name,
                    repetition=repetition,
                    strategy=strategy,
                    events=events,
                    allowed_lateness_seconds=profile.allowed_lateness_seconds,
                    bytes_scanned=bytes_scanned,
                    reference=reference,
                )
                if reference is None:
                    reference = signature
                measurements.append(measurement)
    methodology = {
        "repetitions_per_strategy": str(repetitions),
        "strategies": ", ".join(strategies),
        "cache_conditions": (
            "Python bytecode is warm after import; each repetition uses a fresh temporary "
            "checkpoint directory; OS page cache and CPU frequency are not controlled."
        ),
        "correctness_prerequisite": (
            "The first run for each profile establishes the reference finding identity, "
            "evidence event, and revision set. Every repeated or alternative run must match "
            "it exactly; comparisons are suppressed if any run is incorrect."
        ),
        "bytes_scanned_definition": (
            "The in-memory streaming engine has no external storage scan; recorded bytes are "
            "the serialized size of input event payloads for the profile."
        ),
        "finding_latency_definition": (
            "Batch completion latency is measured wall time until run_stream returns findings; "
            "per-finding latency is not instrumented in this bounded engine."
        ),
        "query_count_definition": (
            "The in-process streaming strategy executes zero backend queries."
        ),
        "monetary_boundary": (
            "Monetary unit prices are not measured here and remain separate hypotheses in "
            "reports/cost-model.md."
        ),
    }
    return ResourceReport(
        measurements=tuple(measurements),
        hardware=_environment(),
        workloads=workloads,
        methodology=methodology,
    )


def measure_stream(
    profile_name: str = "smoke",
    repetitions: int = 3,
    *,
    strategies: Sequence[str] = DEFAULT_STRATEGIES,
) -> ResourceReport:
    return measure_profiles((profile_name,), repetitions, strategies=strategies)


def _summary_rows(report: ResourceReport) -> list[str]:
    lines = [
        "",
        "## Summary by profile and strategy",
        "",
        "| Profile | Strategy | Runs | Correct | Mean wall s | Wall stdev s | Mean CPU s | "
        "CPU stdev s | Events/s | CPU s/event | CPU s/finding | Mean peak MB |",
        "|---|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    grouped: dict[tuple[str, str], list[ResourceMeasurement]] = {}
    for item in report.measurements:
        grouped.setdefault((item.profile, item.strategy), []).append(item)
    for (profile, strategy), items in grouped.items():
        walls = [item.wall_seconds for item in items]
        cpus = [item.cpu_seconds for item in items]
        mean_wall = statistics.mean(walls)
        mean_cpu = statistics.mean(cpus)
        events = items[0].events or 1
        findings = items[0].findings or 1
        correct = all(item.findings_correct for item in items)
        wall_stdev = f"{statistics.pstdev(walls):.3f}" if len(walls) > 1 else "n/a"
        cpu_stdev = f"{statistics.pstdev(cpus):.3f}" if len(cpus) > 1 else "n/a"
        mean_peak = statistics.mean(item.peak_memory_bytes for item in items) / 1_048_576
        lines.append(
            f"| {profile} | {strategy} | {len(items)} | {correct} | {mean_wall:.3f} | "
            f"{wall_stdev} | {mean_cpu:.3f} | {cpu_stdev} | {events / mean_wall:.1f} | "
            f"{mean_cpu / events:.8f} | {mean_cpu / findings:.6f} | {mean_peak:.2f} |"
        )
    lines.append("")
    return lines


def _strategy_comparison_lines(report: ResourceReport) -> list[str]:
    lines = [
        "",
        "## Strategy comparison",
        "",
        "Comparison is permitted only when every strategy produced the exact same required",
        "finding set. Observed local deltas are descriptive, not superiority claims.",
        "",
    ]
    profiles = sorted({item.profile for item in report.measurements})
    for profile in profiles:
        items = [item for item in report.measurements if item.profile == profile]
        strategies = sorted({item.strategy for item in items})
        if any(not item.findings_correct for item in items):
            lines.append(
                f"- `{profile}`: correctness prerequisite failed; no optimization comparison "
                "is reported."
            )
            continue
        if len(strategies) < 2:
            lines.append(f"- `{profile}`: only one strategy measured.")
            continue
        means = {
            strategy: statistics.mean(
                item.wall_seconds for item in items if item.strategy == strategy
            )
            for strategy in strategies
        }
        cpu_means = {
            strategy: statistics.mean(
                item.cpu_seconds for item in items if item.strategy == strategy
            )
            for strategy in strategies
        }
        baseline = "checkpointed" if "checkpointed" in strategies else strategies[0]
        for strategy in strategies:
            if strategy == baseline:
                continue
            wall_delta = (means[strategy] - means[baseline]) / means[baseline] * 100.0
            cpu_delta = (cpu_means[strategy] - cpu_means[baseline]) / cpu_means[baseline] * 100.0
            lines.append(
                f"- `{profile}`: `{strategy}` vs `{baseline}` observed mean wall-time delta "
                f"{wall_delta:+.1f}% and mean CPU-time delta {cpu_delta:+.1f}% with identical "
                "required findings."
            )
    lines.append("")
    return lines


def render_resource_report(report: ResourceReport) -> str:
    lines = [
        "# Resource Economics",
        "",
        "Generated by `edl cost measure`. Do not edit by hand.",
        "",
        "These are local experimental measurements, not production scale claims.",
        "Monetary cost figures in `reports/cost-model.md` remain separately modeled",
        "hypotheses and are not derived from these measurements.",
        "",
        "## Environment",
        "",
        "| Item | Value |",
        "|---|---|",
    ]
    for key, value in report.hardware.items():
        lines.append(f"| {key} | {value} |")
    if report.methodology:
        lines.extend(["", "## Methodology", "", "| Item | Value |", "|---|---|"])
        for key, value in report.methodology.items():
            lines.append(f"| {key} | {value} |")
    if report.workloads:
        lines.extend(
            [
                "",
                "## Workload configuration",
                "",
                "| Profile | Target | Generated | Seed | Input payload B | Security | "
                "Duplicate | Invalid | Late | Lateness s |",
                "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
            ]
        )
        for name, workload in report.workloads.items():
            lines.append(
                f"| {name} | {workload.get('target_events')} | "
                f"{workload.get('generated_events')} | {workload.get('seed')} | "
                f"{workload.get('input_payload_bytes')} | {workload.get('security_rate')} | "
                f"{workload.get('duplicate_rate')} | {workload.get('invalid_rate')} | "
                f"{workload.get('late_rate')} | {workload.get('allowed_lateness_seconds')} |"
            )
    lines.extend(
        [
            "",
            "## Measurements",
            "",
            "| Profile | Strategy | Rep | Events | Processed | Findings | Wall s | CPU s | "
            "Peak MB | Checkpoint KB | State groups | Queue depth | Bytes | Queries | "
            "Batch ms | Correct |",
            "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|",
        ]
    )
    for item in report.measurements:
        lines.append(
            f"| {item.profile} | {item.strategy} | {item.repetition} | {item.events} | "
            f"{item.processed} | {item.findings} | {item.wall_seconds:.3f} | "
            f"{item.cpu_seconds:.3f} | {item.peak_memory_bytes / 1_048_576:.2f} | "
            f"{item.checkpoint_bytes / 1024:.1f} | {item.state_groups} | "
            f"{item.max_queue_depth} | {item.bytes_scanned} | {item.query_count} | "
            f"{item.batch_latency_ms:.3f} | {item.findings_correct} |"
        )
    lines.extend(_summary_rows(report))
    lines.extend(_strategy_comparison_lines(report))
    all_correct = all(item.findings_correct for item in report.measurements)
    lines.extend(
        [
            "",
            "## Correctness prerequisite",
            "",
            (
                "All repeated and strategy runs produced the same finding identity, evidence "
                "event, and revision set."
                if all_correct
                else "At least one run lost or changed required findings; no strategy is "
                "reported as an optimization."
            ),
            "A strategy that loses required findings is not treated as an optimization.",
            "",
        ]
    )
    if report.measurements:
        walls = [item.wall_seconds for item in report.measurements]
        cpus = [item.cpu_seconds for item in report.measurements]
        lines.extend(
            [
                "## Overall measurement variance",
                "",
                f"- Runs: {len(report.measurements)}",
                f"- Mean wall time: {statistics.mean(walls):.3f}s",
                f"- Wall-time standard deviation: {statistics.pstdev(walls):.3f}s",
                f"- Mean CPU time: {statistics.mean(cpus):.3f}s",
                f"- CPU-time standard deviation: {statistics.pstdev(cpus):.3f}s",
                "",
            ]
        )
    return "\n".join(lines)


def write_resource_economics(
    path: Path = config.ROOT / "reports" / "resource-economics.md",
    *,
    profiles: Sequence[str] = DEFAULT_PROFILES,
    repetitions: int = 3,
) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    report = measure_profiles(profiles, repetitions)
    path.write_text(render_resource_report(report), encoding="utf-8")
    return path
