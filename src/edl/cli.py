"""Command-line interface for the Enterprise Detection Lab."""

from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from . import __version__, config
from . import lab as lab_controller
from .activation import activate as activate_package
from .activation import render_activation_state
from .activation import rollback as rollback_package
from .artifacts import discover_artifacts
from .authority import assess_authority, load_authority_scenarios, render_assessment_report
from .authority_eval import evaluate_authority, render_authority_evaluation
from .authority_findings import build_authority_findings, render_authority_findings
from .automation import (
    execute_playbook,
    inspect_state,
    issue_approval,
    load_playbooks,
    recover_incomplete_runs,
    recover_playbook_run,
    rollback_playbook,
    seed_synthetic_target,
)
from .backends import run_conformance, write_conformance
from .campaign_runtime import (
    evaluate_campaign_instances,
    load_campaign_instances,
    render_campaign_execution_report,
    write_campaign_execution_report,
)
from .campaigns import (
    attack_navigator_layer,
    evaluate_campaigns,
    load_campaigns,
    render_campaign_report,
    results_from_metrics,
    validate_campaigns,
    write_attack_navigator,
    write_campaign_report,
)
from .correlation import (
    audit_correlations,
    render_correlation_report,
    write_correlation_report,
)
from .correlation_conformance import (
    render_correlation_conformance,
    run_correlation_conformance,
)
from .cost import write_cost_model
from .counterfactual import (
    render_counterfactual_report,
    run_counterfactuals,
    write_counterfactual_report,
)
from .detection import BaselineResult, DetectionResult, run_baseline, run_detections
from .docs_check import check_all
from .drift import evaluate_drift, write_drift_report, write_telemetry_health
from .economics import measure_profiles, render_resource_report
from .errors import EDLError, ValidationError
from .evidence import write_all_evidence
from .health import evaluate_detection_health, render_health_report, write_health_report
from .hunts import load_hunts, render_hunt_report, validate_hunts, write_hunt_report
from .ingest import IngestResult
from .ingest import ingest_domain as run_ingest_domain
from .lab import ServiceStatus
from .lifecycle import write_codeowners, write_lifecycle_report
from .loader import load_mapping
from .metrics import (
    load_detection_metrics,
    metrics_report_is_current,
    write_metrics_report,
)
from .oauth_authority import build_oauth_lineage, render_oauth_lineage
from .provenance import run_gate, write_evidence
from .quality import (
    quality_summary,
    recompute_derived_metrics,
    write_debt_register,
    write_scorecards,
)
from .release import deploy as deploy_release
from .release import rollback as rollback_release
from .release import verify_manifest, write_changelog, write_manifest
from .replay import generate_replay, run_backtest, write_backtest, write_replay_manifest
from .report import render_json, render_markdown, render_table
from .shadow import promote as promote_detection
from .shadow import rollback as rollback_detection
from .shadow import run_shadow, write_shadow_report
from .shadow_eval import load_shadow_comparisons, render_shadow_report
from .status import repository_status, write_status
from .streaming import StreamingConfig, run_stream
from .telemetry import load_sources, matrix_is_current, write_matrix
from .template import new_detection as create_detection
from .template import new_investigation as create_investigation
from .translations import build_translations, validate_translations, write_translation_report
from .validation import validate_repository
from .workload import generate_workload, profile_for

console = Console()
app = typer.Typer(no_args_is_help=True, add_completion=False)
lab_app = typer.Typer(no_args_is_help=True, help="Local lab lifecycle.")
telemetry_app = typer.Typer(no_args_is_help=True, help="Telemetry source contracts.")
new_app = typer.Typer(no_args_is_help=True, help="Scaffold reference artifacts.")
ingest_app = typer.Typer(no_args_is_help=True, help="Ingest telemetry into the local lab.")
detection_app = typer.Typer(no_args_is_help=True, help="Execute detection packages.")
campaign_app = typer.Typer(no_args_is_help=True, help="Validate and report adversary campaigns.")
correlation_app = typer.Typer(
    no_args_is_help=True, help="Audit correlation keys, tenant scope, and attribution."
)
counterfactual_app = typer.Typer(
    no_args_is_help=True, help="Run semantic counterfactual validation suites."
)
hunt_app = typer.Typer(no_args_is_help=True, help="Validate and report threat hunts.")
playbook_app = typer.Typer(
    no_args_is_help=True, help="Approval-gated simulated response playbooks."
)
quality_app = typer.Typer(no_args_is_help=True, help="Quality metrics, scorecards, and debt.")
lifecycle_app = typer.Typer(no_args_is_help=True, help="Lifecycle inventory and ownership.")
shadow_app = typer.Typer(no_args_is_help=True, help="Replay-shadow evidence and promotion.")
drift_app = typer.Typer(no_args_is_help=True, help="Telemetry drift injection and health.")
backtest_app = typer.Typer(no_args_is_help=True, help="Deterministic replay and backtest.")
backend_app = typer.Typer(no_args_is_help=True, help="Multi-backend conformance.")
translation_app = typer.Typer(no_args_is_help=True, help="Sigma translation validation.")
release_app = typer.Typer(no_args_is_help=True, help="Release manifest, deploy, and rollback.")
cost_app = typer.Typer(no_args_is_help=True, help="Scale and cost model.")
status_app = typer.Typer(no_args_is_help=True, help="Generated repository status.")
authority_app = typer.Typer(no_args_is_help=True, help="Agent authority lineage and evaluation.")
workload_app = typer.Typer(no_args_is_help=True, help="Seeded streaming workload generation.")
stream_app = typer.Typer(no_args_is_help=True, help="Bounded event-time streaming replay.")
health_app = typer.Typer(no_args_is_help=True, help="Observability-aware detection health.")
activation_app = typer.Typer(no_args_is_help=True, help="Versioned activation and exact rollback.")
docs_app = typer.Typer(no_args_is_help=True, help="Documentation style and link checks.")
app.add_typer(lab_app, name="lab")
app.add_typer(telemetry_app, name="telemetry")
app.add_typer(new_app, name="new")
app.add_typer(ingest_app, name="ingest")
app.add_typer(detection_app, name="detection")
app.add_typer(campaign_app, name="campaign")
app.add_typer(correlation_app, name="correlation")
app.add_typer(counterfactual_app, name="counterfactual")
app.add_typer(hunt_app, name="hunt")
app.add_typer(playbook_app, name="playbook")
app.add_typer(quality_app, name="quality")
app.add_typer(lifecycle_app, name="lifecycle")
app.add_typer(shadow_app, name="shadow")
app.add_typer(drift_app, name="drift")
app.add_typer(backtest_app, name="backtest")
app.add_typer(backend_app, name="backend")
app.add_typer(translation_app, name="translation")
app.add_typer(release_app, name="release")
app.add_typer(cost_app, name="cost")
app.add_typer(status_app, name="status")
app.add_typer(authority_app, name="authority")
app.add_typer(workload_app, name="workload")
app.add_typer(stream_app, name="stream")
app.add_typer(health_app, name="health")
app.add_typer(activation_app, name="activation")
app.add_typer(docs_app, name="docs")


@app.command()
def version() -> None:
    """Print the CLI version."""
    console.print(f"edl {__version__}")


@app.command()
def validate(
    path: Path | None = typer.Option(
        None,
        "--path",
        help="Only validate artifacts under this path.",
    ),
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON."),
    strict: bool = typer.Option(False, "--strict", help="Treat warnings as errors."),
    sigma: bool = typer.Option(False, "--sigma", help="Run sigma check on rules."),
) -> None:
    """Validate detection, investigation, and telemetry artifacts."""
    try:
        report = validate_repository(
            config.ROOT,
            include_path=path,
            check_sigma=sigma,
            strict=strict,
        )
    except (EDLError, OSError) as exc:
        console.print(f"[red]Validation failed to run:[/red] {exc}")
        raise typer.Exit(2) from exc

    if json_output:
        typer.echo(render_json(report))
    else:
        console.print(render_table(report))

    if not report.ok:
        raise typer.Exit(1)


@app.command()
def report(
    output_format: str = typer.Option(
        "table",
        "--format",
        case_sensitive=False,
        help="table, json, or markdown",
    ),
) -> None:
    """Validate the repository and render a report."""
    selected = output_format.lower()
    if selected not in {"table", "json", "markdown"}:
        console.print("[red]--format must be table, json, or markdown[/red]")
        raise typer.Exit(2)

    try:
        validation_report = validate_repository(config.ROOT)
    except (EDLError, OSError) as exc:
        console.print(f"[red]Validation failed to run:[/red] {exc}")
        raise typer.Exit(2) from exc

    if selected == "json":
        typer.echo(render_json(validation_report))
    elif selected == "markdown":
        typer.echo(render_markdown(validation_report), nl=False)
    else:
        console.print(render_table(validation_report))

    if not validation_report.ok:
        raise typer.Exit(1)


@telemetry_app.command("matrix")
def telemetry_matrix(
    check: bool = typer.Option(False, "--check", help="Fail if the committed matrix is stale."),
    output: Path = typer.Option(
        config.ROOT / "docs" / "telemetry-matrix.md",
        "--output",
        help="Matrix output path.",
    ),
) -> None:
    """Generate or verify the telemetry source matrix."""
    try:
        sources = load_sources(config.ROOT)
    except ValidationError as exc:
        console.print(f"[red]Could not load telemetry sources:[/red] {exc}")
        raise typer.Exit(2) from exc

    target = output if output.is_absolute() else config.ROOT / output
    if check:
        if not matrix_is_current(target, sources):
            console.print(f"[red]Telemetry matrix is stale:[/red] {target}")
            console.print("Run `edl telemetry matrix` to regenerate it.")
            raise typer.Exit(1)
        console.print(f"[green]Telemetry matrix is current:[/green] {target}")
        return

    write_matrix(target, sources)
    console.print(f"[green]Wrote telemetry matrix:[/green] {target}")


@new_app.command("detection")
def new_detection(
    domain: str = typer.Option(
        ...,
        "--domain",
        help="identity, endpoint, cloud, saas, network, kubernetes, agent",
    ),
    slug: str = typer.Option(..., "--slug", help="Lowercase hyphen-separated slug."),
    detection_id: str = typer.Option(..., "--id", help="Stable DET-XXX-NNN ID."),
    title: str = typer.Option(..., "--title", help="Detection title."),
    dry_run: bool = typer.Option(False, "--dry-run", help="Print the target without writing."),
) -> None:
    """Scaffold a valid detection package from the reference template."""
    try:
        target = create_detection(
            domain=domain,
            slug=slug,
            detection_id=detection_id,
            title=title,
            dry_run=dry_run,
        )
    except EDLError as exc:
        console.print(f"[red]Could not create detection:[/red] {exc}")
        raise typer.Exit(1) from exc

    if dry_run:
        console.print(f"Would create: {target}")
    else:
        console.print(f"[green]Created:[/green] {target}")
        console.print("Run `make validate` after editing the reference behavior.")


@new_app.command("investigation")
def new_investigation(
    slug: str = typer.Option(..., "--slug", help="Lowercase hyphen-separated slug."),
    investigation_id: str = typer.Option(..., "--id", help="Stable INV-NNN ID."),
    title: str = typer.Option(..., "--title", help="Investigation title."),
    dry_run: bool = typer.Option(False, "--dry-run", help="Print the target without writing."),
) -> None:
    """Scaffold a valid investigation package from the reference template."""
    try:
        target = create_investigation(
            slug=slug,
            investigation_id=investigation_id,
            title=title,
            dry_run=dry_run,
        )
    except EDLError as exc:
        console.print(f"[red]Could not create investigation:[/red] {exc}")
        raise typer.Exit(1) from exc

    if dry_run:
        console.print(f"Would create: {target}")
    else:
        console.print(f"[green]Created:[/green] {target}")
        console.print("Run `make validate` after editing the reference scenario.")


def _run_ingest_command(
    domain: str,
    source: str | None,
    dry_run: bool,
    json_output: bool,
    refresh: bool,
    batch_size: int,
) -> None:
    requested = tuple(part.strip() for part in source.split(",") if part.strip()) if source else ()
    domain_label = {
        "identity": "Identity",
        "endpoint": "Endpoint",
        "cloud": "Cloud",
        "saas": "SaaS",
        "network": "Network",
        "kubernetes": "Kubernetes",
        "agent": "AI Agent",
    }.get(domain, domain.title())
    try:
        results = run_ingest_domain(
            domain,
            config.ROOT,
            sources=requested,
            dry_run=dry_run,
            refresh=refresh,
            batch_size=batch_size,
        )
    except EDLError as exc:
        console.print(f"[red]Ingest failed:[/red] {exc}")
        raise typer.Exit(2) from exc

    if json_output:
        typer.echo(
            json.dumps(
                [result.to_dict() for result in results],
                indent=2,
                sort_keys=True,
            )
        )
    else:
        console.print(render_ingest_table(results, title=f"{domain_label} Telemetry Ingest"))


@ingest_app.command("identity")
def ingest_identity(
    source: str | None = typer.Option(
        None,
        "--source",
        help="Comma-separated identity source IDs; defaults to all.",
    ),
    dry_run: bool = typer.Option(
        False,
        "--dry-run",
        help="Normalize and validate without writing to OpenSearch.",
    ),
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON."),
    refresh: bool = typer.Option(
        True,
        "--refresh/--no-refresh",
        help="Refresh indices before counting documents.",
    ),
    batch_size: int = typer.Option(
        500,
        "--batch-size",
        min=1,
        help="Documents per bulk request.",
    ),
) -> None:
    """Ingest Entra sign-in and audit telemetry into OpenSearch."""
    _run_ingest_command("identity", source, dry_run, json_output, refresh, batch_size)


@ingest_app.command("endpoint")
def ingest_endpoint(
    source: str | None = typer.Option(
        None,
        "--source",
        help="Comma-separated endpoint source IDs; defaults to all.",
    ),
    dry_run: bool = typer.Option(
        False,
        "--dry-run",
        help="Normalize and validate without writing to OpenSearch.",
    ),
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON."),
    refresh: bool = typer.Option(
        True,
        "--refresh/--no-refresh",
        help="Refresh indices before counting documents.",
    ),
    batch_size: int = typer.Option(
        500,
        "--batch-size",
        min=1,
        help="Documents per bulk request.",
    ),
) -> None:
    """Ingest Sysmon and Windows Security telemetry into OpenSearch."""
    _run_ingest_command("endpoint", source, dry_run, json_output, refresh, batch_size)


@ingest_app.command("cloud")
def ingest_cloud(
    source: str | None = typer.Option(
        None,
        "--source",
        help="Comma-separated cloud source IDs; defaults to all.",
    ),
    dry_run: bool = typer.Option(
        False,
        "--dry-run",
        help="Normalize and validate without writing to OpenSearch.",
    ),
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON."),
    refresh: bool = typer.Option(
        True,
        "--refresh/--no-refresh",
        help="Refresh indices before counting documents.",
    ),
    batch_size: int = typer.Option(
        500,
        "--batch-size",
        min=1,
        help="Documents per bulk request.",
    ),
) -> None:
    """Ingest AWS CloudTrail telemetry into OpenSearch."""
    _run_ingest_command("cloud", source, dry_run, json_output, refresh, batch_size)


@ingest_app.command("saas")
def ingest_saas(
    source: str | None = typer.Option(
        None,
        "--source",
        help="Comma-separated SaaS source IDs; defaults to all.",
    ),
    dry_run: bool = typer.Option(
        False,
        "--dry-run",
        help="Normalize and validate without writing to OpenSearch.",
    ),
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON."),
    refresh: bool = typer.Option(
        True,
        "--refresh/--no-refresh",
        help="Refresh indices before counting documents.",
    ),
    batch_size: int = typer.Option(
        500,
        "--batch-size",
        min=1,
        help="Documents per bulk request.",
    ),
) -> None:
    """Ingest Microsoft 365 and GitHub audit telemetry into OpenSearch."""
    _run_ingest_command("saas", source, dry_run, json_output, refresh, batch_size)


@ingest_app.command("network")
def ingest_network(
    source: str | None = typer.Option(
        None,
        "--source",
        help="Comma-separated network source IDs; defaults to all.",
    ),
    dry_run: bool = typer.Option(
        False,
        "--dry-run",
        help="Normalize and validate without writing to OpenSearch.",
    ),
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON."),
    refresh: bool = typer.Option(
        True,
        "--refresh/--no-refresh",
        help="Refresh indices before counting documents.",
    ),
    batch_size: int = typer.Option(
        500,
        "--batch-size",
        min=1,
        help="Documents per bulk request.",
    ),
) -> None:
    """Ingest Zeek and Suricata network telemetry into OpenSearch."""
    _run_ingest_command("network", source, dry_run, json_output, refresh, batch_size)


@ingest_app.command("kubernetes")
def ingest_kubernetes(
    source: str | None = typer.Option(
        None,
        "--source",
        help="Comma-separated Kubernetes source IDs; defaults to all.",
    ),
    dry_run: bool = typer.Option(
        False,
        "--dry-run",
        help="Normalize and validate without writing to OpenSearch.",
    ),
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON."),
    refresh: bool = typer.Option(
        True,
        "--refresh/--no-refresh",
        help="Refresh indices before counting documents.",
    ),
    batch_size: int = typer.Option(
        500,
        "--batch-size",
        min=1,
        help="Documents per bulk request.",
    ),
) -> None:
    """Ingest Kubernetes audit and Falco telemetry into OpenSearch."""
    _run_ingest_command("kubernetes", source, dry_run, json_output, refresh, batch_size)


@ingest_app.command("agent")
def ingest_agent(
    source: str | None = typer.Option(
        None,
        "--source",
        help="Comma-separated AI agent source IDs; defaults to all.",
    ),
    dry_run: bool = typer.Option(
        False,
        "--dry-run",
        help="Normalize and validate without writing to OpenSearch.",
    ),
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON."),
    refresh: bool = typer.Option(
        True,
        "--refresh/--no-refresh",
        help="Refresh indices before counting documents.",
    ),
    batch_size: int = typer.Option(
        500,
        "--batch-size",
        min=1,
        help="Documents per bulk request.",
    ),
) -> None:
    """Ingest AI agent runtime telemetry into OpenSearch."""
    _run_ingest_command("agent", source, dry_run, json_output, refresh, batch_size)


def render_ingest_table(results: list[IngestResult], *, title: str) -> Table:
    """Render ingest results as a compact table."""
    table = Table(title=title)
    table.add_column("Source")
    table.add_column("Events", justify="right")
    table.add_column("Unique", justify="right")
    table.add_column("Dups", justify="right")
    table.add_column("Written", justify="right")
    table.add_column("Indices")
    table.add_column("Mode")

    for result in results:
        table.add_row(
            result.source,
            str(result.read),
            str(result.unique),
            str(result.duplicates),
            str(result.written),
            ", ".join(result.indices),
            result.mode,
        )
    return table


@detection_app.command("test")
def detection_test(
    detection_id: str | None = typer.Option(
        None,
        "--id",
        help="Detection ID to run; defaults to all non-template detections.",
    ),
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON."),
    include_templates: bool = typer.Option(
        False,
        "--include-templates",
        help="Include reference templates when running all detections.",
    ),
    write_metrics: bool = typer.Option(
        False,
        "--write-metrics",
        help="Write metrics.json for passing detections.",
    ),
    latency_runs: int = typer.Option(
        5,
        "--latency-runs",
        min=1,
        help="Query repetitions used for latency percentiles.",
    ),
) -> None:
    """Run detection queries against their fixtures in OpenSearch."""
    try:
        results = run_detections(
            config.ROOT,
            detection_id=detection_id,
            include_templates=include_templates,
            write_metrics=write_metrics,
            latency_runs=latency_runs,
        )
    except EDLError as exc:
        console.print(f"[red]Detection test failed:[/red] {exc}")
        raise typer.Exit(2) from exc

    if json_output:
        typer.echo(
            json.dumps(
                [result.to_dict() for result in results],
                indent=2,
                sort_keys=True,
            )
        )
    else:
        console.print(render_detection_table(results))

    if not all(result.passed for result in results):
        raise typer.Exit(1)


@detection_app.command("baseline")
def detection_baseline(
    detection_id: str = typer.Option(..., "--id", help="Detection ID to evaluate."),
    dataset: Path = typer.Option(..., "--dataset", help="Benign baseline JSON dataset."),
    query: Path | None = typer.Option(
        None,
        "--query",
        help="Alternative query path relative to the detection package.",
    ),
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON."),
    latency_runs: int = typer.Option(
        3,
        "--latency-runs",
        min=1,
        help="Query repetitions used for latency percentiles.",
    ),
) -> None:
    """Evaluate a detection query against a benign baseline dataset."""
    try:
        result = run_baseline(
            detection_id,
            dataset,
            query_path=query,
            latency_runs=latency_runs,
        )
    except EDLError as exc:
        console.print(f"[red]Baseline evaluation failed:[/red] {exc}")
        raise typer.Exit(2) from exc

    if json_output:
        typer.echo(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    else:
        console.print(render_baseline_table(result))


def render_baseline_table(result: BaselineResult) -> Table:
    """Render a baseline evaluation result."""
    table = Table(title="Benign Baseline Evaluation")
    table.add_column("Detection", no_wrap=True)
    table.add_column("Dataset", no_wrap=True)
    table.add_column("Unit", no_wrap=True)
    table.add_column("Cases", justify="right")
    table.add_column("Matched", justify="right")
    table.add_column("FPR", justify="right")
    table.add_column("p95ms", justify="right")
    table.add_row(
        result.detection_id,
        result.dataset.name,
        result.evaluation_unit,
        str(result.sample_size),
        str(result.matched_count),
        f"{result.false_positive_rate:.2f}",
        f"{result.latency_ms_p95:.1f}",
    )
    return table


def render_detection_table(results: list[DetectionResult]) -> Table:
    """Render detection fixture results."""
    table = Table(title="Detection Fixture Replay")
    table.add_column("Detection", no_wrap=True)
    table.add_column("Cases", justify="right")
    table.add_column("TP/FN/FP/TN", justify="right", no_wrap=True)
    table.add_column("Prec", justify="right")
    table.add_column("Rec", justify="right")
    table.add_column("FPR", justify="right")
    table.add_column("p95ms", justify="right", no_wrap=True)
    table.add_column("Status", no_wrap=True)

    for result in results:
        status = "[green]passed[/green]" if result.passed else "[red]failed[/red]"
        table.add_row(
            result.detection_id,
            str(result.sample_size),
            f"{result.true_positives}/{result.false_negatives}/"
            f"{result.false_positives}/{result.true_negatives}",
            f"{result.precision:.2f}",
            f"{result.recall:.2f}",
            f"{result.false_positive_rate:.2f}",
            f"{result.latency_ms_p95:.1f}",
            status,
        )
    return table


@detection_app.command("report")
def detection_report(
    output: Path = typer.Option(
        config.ROOT / "reports" / "detection-metrics.md",
        "--output",
        help="Metrics report output path.",
    ),
    check: bool = typer.Option(
        False,
        "--check",
        help="Fail if the committed metrics report is stale.",
    ),
) -> None:
    """Generate or verify the aggregated detection metrics report."""
    try:
        metrics = load_detection_metrics(config.ROOT)
    except EDLError as exc:
        console.print(f"[red]Could not load detection metrics:[/red] {exc}")
        raise typer.Exit(2) from exc

    target = output if output.is_absolute() else config.ROOT / output
    if check:
        if not metrics_report_is_current(target, metrics):
            console.print(f"[red]Detection metrics report is stale:[/red] {target}")
            console.print("Run `edl detection report` to regenerate it.")
            raise typer.Exit(1)
        console.print(f"[green]Detection metrics report is current:[/green] {target}")
        return

    write_metrics_report(target, metrics)
    console.print(f"[green]Wrote detection metrics report:[/green] {target}")


@lab_app.command("up")
def lab_up() -> None:
    """Start the local lab and wait for health."""
    try:
        lab_controller.up()
    except (EDLError, RuntimeError) as exc:
        console.print(f"[red]Lab start failed:[/red] {exc}")
        raise typer.Exit(2) from exc
    console.print("[green]Lab is healthy.[/green]")


@lab_app.command("down")
def lab_down() -> None:
    """Stop the local lab without deleting data."""
    lab_controller.down()
    console.print("Lab stopped.")


@lab_app.command("status")
def lab_status() -> None:
    """Show the health of every lab component."""
    statuses = lab_controller.status()
    console.print(render_lab_table(statuses))
    if not all(item.healthy for item in statuses):
        raise typer.Exit(1)


def render_lab_table(statuses: list[ServiceStatus]) -> Table:
    """Render the lab health table."""
    table = Table(title="Enterprise Detection Lab")
    table.add_column("Service")
    table.add_column("URL")
    table.add_column("State")
    table.add_column("Detail")

    for item in statuses:
        state = "[green]healthy[/green]" if item.healthy else "[red]unhealthy[/red]"
        table.add_row(item.name, item.url, state, item.detail)
    return table


@lab_app.command("wait")
def lab_wait(timeout: int = typer.Option(180, help="Seconds to wait.")) -> None:
    """Wait for the lab to become healthy."""
    try:
        lab_controller.wait(timeout=timeout)
    except EDLError as exc:
        console.print(f"[red]Lab not ready:[/red] {exc}")
        raise typer.Exit(1) from exc
    console.print("[green]Lab is healthy.[/green]")


@lab_app.command("bootstrap")
def lab_bootstrap() -> None:
    """Apply OpenSearch templates, Kusto schema, and DuckDB schema."""
    try:
        lab_controller.bootstrap()
    except EDLError as exc:
        console.print(f"[red]Bootstrap failed:[/red] {exc}")
        raise typer.Exit(2) from exc
    console.print("[green]Lab bootstrap complete.[/green]")


@lab_app.command("reset")
def lab_reset(yes: bool = typer.Option(False, "--yes", help="Confirm data deletion.")) -> None:
    """Stop the lab and delete its named volumes."""
    if not yes:
        console.print("[red]Refusing to delete lab data without --yes.[/red]")
        raise typer.Exit(1)
    lab_controller.reset()
    console.print("Lab reset. Volumes deleted.")


@lab_app.command("logs")
def lab_logs(
    service: str | None = typer.Argument(None, help="Optional service name."),
    follow: bool = typer.Option(True, "--follow/--no-follow", help="Follow logs."),
) -> None:
    """Stream compose logs."""
    lab_controller.logs(service=service, follow=follow)


def _artifact_ids() -> tuple[set[str], set[str]]:
    detection_ids: set[str] = set()
    investigation_ids: set[str] = set()
    for ref in discover_artifacts(config.ROOT):
        try:
            meta = load_mapping(ref.meta_path)
        except Exception:  # pragma: no cover - validation reports the real error
            continue
        artifact_id = meta.get("id")
        if not isinstance(artifact_id, str):
            continue
        if ref.kind == "detection":
            detection_ids.add(artifact_id)
        else:
            investigation_ids.add(artifact_id)
    return detection_ids, investigation_ids


@campaign_app.command("validate")
def campaign_validate() -> None:
    """Validate campaign syntax and cross-references."""
    try:
        campaigns = load_campaigns(config.ROOT)
        detection_ids, investigation_ids = _artifact_ids()
        errors = validate_campaigns(campaigns, detection_ids, investigation_ids)
    except EDLError as exc:
        console.print(f"[red]Campaign validation failed:[/red] {exc}")
        raise typer.Exit(2) from exc
    if errors:
        for error in errors:
            console.print(f"[red]{error}[/red]")
        raise typer.Exit(1)
    console.print(f"[green]Campaigns valid:[/green] {len(campaigns)}")


@campaign_app.command("execute")
def campaign_execute(
    output: Path = typer.Option(
        config.ROOT / "reports" / "campaign-execution.md",
        "--output",
        help="Campaign instance execution report path.",
    ),
    check: bool = typer.Option(
        False, "--check", help="Fail if the committed execution report is stale."
    ),
) -> None:
    """Execute campaign instances through the detection pipeline."""
    target = output if output.is_absolute() else config.ROOT / output
    try:
        instances = load_campaign_instances(config.ROOT)
        results = evaluate_campaign_instances(instances, root=config.ROOT)
    except EDLError as exc:
        console.print(f"[red]Campaign execution failed:[/red] {exc}")
        raise typer.Exit(2) from exc
    expected = render_campaign_execution_report(results)
    if check:
        if not target.exists() or target.read_text(encoding="utf-8").strip() != expected.strip():
            console.print(f"[red]Campaign execution report is stale:[/red] {target}")
            raise typer.Exit(1)
        console.print("[green]Campaign execution report is current.[/green]")
        return
    write_campaign_execution_report(target, results)
    console.print(f"[green]Wrote campaign execution report:[/green] {target}")


@correlation_app.command("report")
def correlation_report(
    output: Path = typer.Option(
        config.ROOT / "reports" / "correlation-audit.md",
        "--output",
        help="Correlation audit path.",
    ),
    check: bool = typer.Option(False, "--check", help="Fail if the committed audit is stale."),
) -> None:
    """Write or verify the correlation semantics audit."""
    target = output if output.is_absolute() else config.ROOT / output
    expected = render_correlation_report(audit_correlations(config.ROOT))
    if check:
        if not target.exists() or target.read_text(encoding="utf-8").strip() != expected.strip():
            console.print(f"[red]Correlation audit is stale:[/red] {target}")
            raise typer.Exit(1)
        console.print("[green]Correlation audit is current.[/green]")
        return
    write_correlation_report(target, config.ROOT)
    console.print(f"[green]Wrote correlation audit:[/green] {target}")


@counterfactual_app.command("run")
def counterfactual_run(
    output: Path = typer.Option(
        config.ROOT / "reports" / "counterfactual-results.md",
        "--output",
        help="Counterfactual results report path.",
    ),
    check: bool = typer.Option(False, "--check", help="Fail if the committed report is stale."),
) -> None:
    """Run semantic counterfactual suites and write or verify the report."""
    target = output if output.is_absolute() else config.ROOT / output
    try:
        results = run_counterfactuals(root=config.ROOT)
    except EDLError as exc:
        console.print(f"[red]Counterfactual run failed:[/red] {exc}")
        raise typer.Exit(2) from exc
    expected = render_counterfactual_report(results)
    if check:
        if not target.exists() or target.read_text(encoding="utf-8").strip() != expected.strip():
            console.print(f"[red]Counterfactual report is stale:[/red] {target}")
            raise typer.Exit(1)
        console.print("[green]Counterfactual report is current.[/green]")
        return
    write_counterfactual_report(target, results)
    console.print(f"[green]Wrote counterfactual report:[/green] {target}")


@campaign_app.command("report")
def campaign_report(
    output: Path = typer.Option(
        config.ROOT / "reports" / "campaign-coverage.md",
        "--output",
        help="Campaign coverage report path.",
    ),
    navigator: Path = typer.Option(
        config.ROOT / "reports" / "attack-navigator.json",
        "--navigator",
        help="ATT&CK Navigator layer path.",
    ),
    check: bool = typer.Option(False, "--check", help="Fail if the committed reports are stale."),
) -> None:
    """Generate or verify campaign coverage and the ATT&CK Navigator layer."""
    try:
        campaigns = load_campaigns(config.ROOT)
        coverage = evaluate_campaigns(campaigns, results_from_metrics(config.ROOT))
        target = output if output.is_absolute() else config.ROOT / output
        navigator_target = navigator if navigator.is_absolute() else config.ROOT / navigator
    except EDLError as exc:
        console.print(f"[red]Campaign report failed:[/red] {exc}")
        raise typer.Exit(2) from exc

    if check:
        expected = render_campaign_report(coverage)
        expected_layer = json.dumps(attack_navigator_layer(campaigns, config.ROOT), indent=2) + "\n"
        if not target.exists() or target.read_text(encoding="utf-8").strip() != expected.strip():
            console.print(f"[red]Campaign report is stale:[/red] {target}")
            raise typer.Exit(1)
        if (
            not navigator_target.exists()
            or navigator_target.read_text(encoding="utf-8") != expected_layer
        ):
            console.print(f"[red]ATT&CK Navigator layer is stale:[/red] {navigator_target}")
            raise typer.Exit(1)
        console.print("[green]Campaign reports are current.[/green]")
        return

    write_campaign_report(target, coverage)
    write_attack_navigator(navigator_target, campaigns, config.ROOT)
    console.print(f"[green]Wrote campaign coverage:[/green] {target}")
    console.print(f"[green]Wrote ATT&CK Navigator layer:[/green] {navigator_target}")


@hunt_app.command("validate")
def hunt_validate() -> None:
    """Validate hunt syntax and conversion links."""
    try:
        hunts = load_hunts(config.ROOT)
        detection_ids, _ = _artifact_ids()
        errors = validate_hunts(hunts, detection_ids)
    except EDLError as exc:
        console.print(f"[red]Hunt validation failed:[/red] {exc}")
        raise typer.Exit(2) from exc
    if errors:
        for error in errors:
            console.print(f"[red]{error}[/red]")
        raise typer.Exit(1)
    console.print(f"[green]Hunts valid:[/green] {len(hunts)}")


@hunt_app.command("report")
def hunt_report(
    output: Path = typer.Option(
        config.ROOT / "reports" / "hunt-results.md",
        "--output",
        help="Hunt results report path.",
    ),
    check: bool = typer.Option(False, "--check", help="Fail if the committed report is stale."),
) -> None:
    """Generate or verify the hunt results report."""
    try:
        hunts = load_hunts(config.ROOT)
        target = output if output.is_absolute() else config.ROOT / output
        expected = render_hunt_report(hunts)
    except EDLError as exc:
        console.print(f"[red]Hunt report failed:[/red] {exc}")
        raise typer.Exit(2) from exc
    if check:
        if not target.exists() or target.read_text(encoding="utf-8").strip() != expected.strip():
            console.print(f"[red]Hunt report is stale:[/red] {target}")
            raise typer.Exit(1)
        console.print("[green]Hunt report is current.[/green]")
        return
    write_hunt_report(target, hunts)
    console.print(f"[green]Wrote hunt report:[/green] {target}")


@playbook_app.command("validate")
def playbook_validate() -> None:
    """Validate playbooks and safety metadata."""
    try:
        playbooks = load_playbooks(config.ROOT)
    except EDLError as exc:
        console.print(f"[red]Playbook validation failed:[/red] {exc}")
        raise typer.Exit(2) from exc
    if not playbooks:
        console.print("[red]No playbooks found.[/red]")
        raise typer.Exit(1)
    console.print(f"[green]Playbooks valid:[/green] {len(playbooks)}")


@playbook_app.command("list")
def playbook_list() -> None:
    """List available response playbooks."""
    table = Table(title="Response Playbooks")
    table.add_column("ID")
    table.add_column("Name")
    table.add_column("Approval role")
    table.add_column("Actions", justify="right")
    for playbook in load_playbooks(config.ROOT):
        table.add_row(
            playbook.id, playbook.name, playbook.approval_role, str(len(playbook.actions))
        )
    console.print(table)


@playbook_app.command("seed")
def playbook_seed(
    target_type: str = typer.Option(..., "--target-type", help="Synthetic target type."),
    target_id: str = typer.Option(..., "--target-id", help="Synthetic target identity."),
    overwrite: bool = typer.Option(False, "--overwrite", help="Reset existing synthetic state."),
) -> None:
    """Seed harmless synthetic resources for local response simulation."""
    try:
        keys = seed_synthetic_target(target_type, target_id, overwrite=overwrite)
    except EDLError as exc:
        console.print(f"[red]Seed failed:[/red] {exc}")
        raise typer.Exit(2) from exc
    typer.echo(json.dumps({"seeded": keys}, indent=2, sort_keys=True))


@playbook_app.command("issue")
def playbook_issue(
    playbook_id: str = typer.Option(..., "--id", help="Playbook ID."),
    incident_id: str = typer.Option(..., "--incident", help="Incident identity."),
    target_type: str = typer.Option(..., "--target-type", help="Exact target type."),
    target_id: str = typer.Option(..., "--target-id", help="Exact target identity."),
    approved_by: str = typer.Option(..., "--approver", help="Approver identity."),
    role: str = typer.Option(..., "--role", help="Approver role."),
    ttl_seconds: int | None = typer.Option(None, "--ttl", help="Approval TTL in seconds."),
    actions: str | None = typer.Option(
        None, "--actions", help="Comma-separated allowed action IDs; defaults to all."
    ),
) -> None:
    """Issue a signed, target-bound approval JWT for the local simulation."""
    playbooks = {playbook.id: playbook for playbook in load_playbooks(config.ROOT)}
    if playbook_id not in playbooks:
        console.print(f"[red]Unknown playbook:[/red] {playbook_id}")
        raise typer.Exit(1)
    selected = actions.split(",") if actions else None
    try:
        token = issue_approval(
            playbooks[playbook_id],
            incident_id=incident_id,
            target={"type": target_type, "id": target_id},
            approved_by=approved_by,
            role=role,
            actions=selected,
            ttl_seconds=ttl_seconds,
        )
    except EDLError as exc:
        console.print(f"[red]Approval failed:[/red] {exc}")
        raise typer.Exit(1) from exc
    typer.echo(json.dumps(token, indent=2, sort_keys=True))


@playbook_app.command("run")
def playbook_run(
    playbook_id: str = typer.Option(..., "--id", help="Playbook ID."),
    token_file: Path = typer.Option(..., "--token-file", help="Approval token JSON file."),
    incident_id: str | None = typer.Option(None, "--incident", help="Expected incident."),
    target_type: str | None = typer.Option(None, "--target-type", help="Expected target type."),
    target_id: str | None = typer.Option(None, "--target-id", help="Expected target identity."),
    actions: str | None = typer.Option(
        None, "--actions", help="Comma-separated requested action IDs; defaults to all."
    ),
    apply: bool = typer.Option(
        False,
        "--apply/--dry-run",
        help="Simulate application. Real changes are never performed.",
    ),
) -> None:
    """Run a playbook in simulation after approval verification."""
    playbooks = {playbook.id: playbook for playbook in load_playbooks(config.ROOT)}
    if playbook_id not in playbooks:
        console.print(f"[red]Unknown playbook:[/red] {playbook_id}")
        raise typer.Exit(1)
    if (target_type is None) != (target_id is None):
        console.print(
            "[red]Playbook run failed:[/red] target type and id must be provided together"
        )
        raise typer.Exit(2)
    target = {"type": target_type, "id": target_id} if target_type and target_id else None
    selected = actions.split(",") if actions else None
    try:
        token = json.loads(token_file.read_text(encoding="utf-8"))
        if not isinstance(token, (dict, str)):
            raise ValueError("token must be a JSON object or signed JWT string")
        run = execute_playbook(
            playbooks[playbook_id],
            token,
            incident_id=incident_id,
            target=target,
            actions=selected,
            dry_run=not apply,
        )
    except (EDLError, OSError, ValueError) as exc:
        console.print(f"[red]Playbook run failed:[/red] {exc}")
        raise typer.Exit(2) from exc
    typer.echo(json.dumps(run, indent=2, sort_keys=True))
    if run.get("status") in {"failed", "partially_applied"}:
        raise typer.Exit(2)


@playbook_app.command("rollback")
def playbook_rollback(
    run_id: str = typer.Option(..., "--run-id", help="Playbook run ID."),
) -> None:
    """Roll back reversible simulated transitions or mark compensation required."""
    try:
        run = rollback_playbook(run_id)
    except EDLError as exc:
        console.print(f"[red]Rollback failed:[/red] {exc}")
        raise typer.Exit(2) from exc
    typer.echo(json.dumps(run, indent=2, sort_keys=True))


@playbook_app.command("recover")
def playbook_recover(
    run_id: str | None = typer.Option(None, "--run-id", help="Specific interrupted run ID."),
) -> None:
    """Recover interrupted runs only when current synthetic state verifies."""
    try:
        if run_id is not None:
            recovered = [recover_playbook_run(run_id)]
        else:
            recovered = recover_incomplete_runs()
    except EDLError as exc:
        console.print(f"[red]Recovery failed:[/red] {exc}")
        raise typer.Exit(2) from exc
    typer.echo(json.dumps(recovered, indent=2, sort_keys=True))


@playbook_app.command("state")
def playbook_state() -> None:
    """Show the local simulated response resource registry."""
    try:
        state = inspect_state()
    except EDLError as exc:
        console.print(f"[red]State inspection failed:[/red] {exc}")
        raise typer.Exit(2) from exc
    typer.echo(json.dumps(state, indent=2, sort_keys=True))


@quality_app.command("upgrade")
def quality_upgrade() -> None:
    """Recompute derived statistics from committed sufficient statistics."""
    try:
        written = recompute_derived_metrics(config.ROOT)
    except EDLError as exc:
        console.print(f"[red]Metric upgrade failed:[/red] {exc}")
        raise typer.Exit(2) from exc
    console.print(f"[green]Recomputed metrics:[/green] {len(written)}")


@quality_app.command("evidence")
def quality_evidence(
    detection_id: str | None = typer.Option(None, "--id", help="One detection ID."),
) -> None:
    """Record actual holdout, mutation, and drift evidence."""
    try:
        ids = [detection_id] if detection_id else None
        written = write_all_evidence(config.ROOT, detection_ids=ids)
    except EDLError as exc:
        console.print(f"[red]Evidence run failed:[/red] {exc}")
        raise typer.Exit(2) from exc
    console.print(f"[green]Wrote evidence artifacts:[/green] {len(written)}")


@quality_app.command("scorecards")
def quality_scorecards(
    output: Path = typer.Option(
        config.ROOT / "reports" / "detection-scorecards.md",
        "--output",
        help="Scorecard report path.",
    ),
    check: bool = typer.Option(
        False, "--check", help="Fail if the committed scorecards are stale."
    ),
) -> None:
    """Generate or verify per-detection scorecards."""
    from .quality import load_evidence_profiles, render_scorecards

    target = output if output.is_absolute() else config.ROOT / output
    expected = render_scorecards(load_evidence_profiles(config.ROOT))
    if check:
        if not target.exists() or target.read_text(encoding="utf-8").strip() != expected.strip():
            console.print(f"[red]Scorecards are stale:[/red] {target}")
            raise typer.Exit(1)
        console.print("[green]Scorecards are current.[/green]")
        return
    write_scorecards(target, config.ROOT)
    console.print(f"[green]Wrote scorecards:[/green] {target}")


@quality_app.command("debt")
def quality_debt(
    output: Path = typer.Option(
        config.ROOT / "reports" / "detection-debt.md",
        "--output",
        help="Debt register path.",
    ),
    check: bool = typer.Option(False, "--check", help="Fail if the committed register is stale."),
) -> None:
    """Generate or verify the detection debt register."""
    from .quality import render_debt_register

    target = output if output.is_absolute() else config.ROOT / output
    expected = render_debt_register(config.ROOT)
    if check:
        if not target.exists() or target.read_text(encoding="utf-8").strip() != expected.strip():
            console.print(f"[red]Debt register is stale:[/red] {target}")
            raise typer.Exit(1)
        console.print("[green]Debt register is current.[/green]")
        return
    write_debt_register(target, config.ROOT)
    console.print(f"[green]Wrote debt register:[/green] {target}")


@quality_app.command("summary")
def quality_report() -> None:
    """Print a machine-readable quality summary."""
    typer.echo(json.dumps(quality_summary(config.ROOT), indent=2, sort_keys=True))


@shadow_app.command("run")
def shadow_run(
    detection_id: str = typer.Option(..., "--id", help="Detection ID."),
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON."),
) -> None:
    """Run fixture, holdout, and mutation checks without promoting."""
    try:
        result = run_shadow(detection_id)
    except EDLError as exc:
        console.print(f"[red]Shadow run failed:[/red] {exc}")
        raise typer.Exit(2) from exc
    if json_output:
        typer.echo(json.dumps(result.__dict__, indent=2, sort_keys=True))
    else:
        console.print(
            f"{detection_id}: {'passed' if result.passed else 'failed'} ({result.detail})"
        )
    if not result.passed:
        raise typer.Exit(1)


@shadow_app.command("promote")
def shadow_promote(
    detection_id: str = typer.Option(..., "--id", help="Detection ID."),
    yes: bool = typer.Option(False, "--yes", help="Confirm promotion after shadow evidence."),
) -> None:
    """Promote a detection after passing shadow and quality gates."""
    if not yes:
        console.print("[red]Refusing to promote without --yes.[/red]")
        raise typer.Exit(1)
    try:
        result = promote_detection(detection_id)
    except EDLError as exc:
        console.print(f"[red]Promotion failed:[/red] {exc}")
        raise typer.Exit(2) from exc
    console.print(f"[green]Promoted:[/green] {detection_id} ({result.detail})")


@shadow_app.command("rollback")
def shadow_rollback(
    detection_id: str = typer.Option(..., "--id", help="Detection ID."),
) -> None:
    """Return a promoted detection to tested state."""
    try:
        rollback_detection(detection_id)
    except EDLError as exc:
        console.print(f"[red]Rollback failed:[/red] {exc}")
        raise typer.Exit(2) from exc
    console.print(f"[green]Rolled back:[/green] {detection_id}")


@shadow_app.command("report")
def shadow_report(
    output: Path = typer.Option(
        config.ROOT / "reports" / "shadow-evidence.md",
        "--output",
        help="Shadow evidence report path.",
    ),
    check: bool = typer.Option(False, "--check", help="Fail if the committed report is stale."),
) -> None:
    """Generate or verify the shadow evidence report."""
    from .shadow import render_shadow_report

    target = output if output.is_absolute() else config.ROOT / output
    expected = render_shadow_report(config.ROOT)
    if check:
        if not target.exists() or target.read_text(encoding="utf-8").strip() != expected.strip():
            console.print(f"[red]Shadow evidence is stale:[/red] {target}")
            raise typer.Exit(1)
        console.print("[green]Shadow evidence is current.[/green]")
        return
    write_shadow_report(target, config.ROOT)
    console.print(f"[green]Wrote shadow evidence:[/green] {target}")


@drift_app.command("run")
def drift_run(
    output: Path = typer.Option(
        config.ROOT / "reports" / "drift-results.md",
        "--output",
        help="Drift report path.",
    ),
    check: bool = typer.Option(False, "--check", help="Fail if the committed report is stale."),
) -> None:
    """Inject the five drift classes and report whether each is observable."""
    from .drift import render_drift_report

    target = output if output.is_absolute() else config.ROOT / output
    results = evaluate_drift(config.ROOT)
    expected = render_drift_report(results)
    if check:
        if not target.exists() or target.read_text(encoding="utf-8").strip() != expected.strip():
            console.print(f"[red]Drift report is stale:[/red] {target}")
            raise typer.Exit(1)
        if not all(result.detected for result in results):
            console.print("[red]One or more drift classes were not detected.[/red]")
            raise typer.Exit(1)
        console.print("[green]Drift report is current.[/green]")
        return
    write_drift_report(target, results)
    console.print(f"[green]Wrote drift report:[/green] {target}")


@drift_app.command("health")
def drift_health(
    output: Path = typer.Option(
        config.ROOT / "reports" / "telemetry-health.md",
        "--output",
        help="Telemetry health report path.",
    ),
    check: bool = typer.Option(False, "--check", help="Fail if the committed report is stale."),
) -> None:
    """Generate or verify source health and dependent detections."""
    from .drift import render_telemetry_health

    target = output if output.is_absolute() else config.ROOT / output
    from .drift import telemetry_health

    expected = render_telemetry_health(telemetry_health(config.ROOT))
    if check:
        if not target.exists() or target.read_text(encoding="utf-8").strip() != expected.strip():
            console.print(f"[red]Telemetry health report is stale:[/red] {target}")
            raise typer.Exit(1)
        console.print("[green]Telemetry health report is current.[/green]")
        return
    write_telemetry_health(target, config.ROOT)
    console.print(f"[green]Wrote telemetry health:[/green] {target}")


@backtest_app.command("run")
def backtest_run(
    output: Path = typer.Option(
        config.ROOT / "reports" / "backtest.md",
        "--output",
        help="Backtest report path.",
    ),
    manifest: Path = typer.Option(
        config.ROOT / "reports" / "replay-manifest.json",
        "--manifest",
        help="Replay manifest path.",
    ),
) -> None:
    """Replay 30 days of synthetic telemetry and backtest every detection."""
    try:
        events = generate_replay(config.ROOT)
        rows = run_backtest(config.ROOT)
    except EDLError as exc:
        console.print(f"[red]Backtest failed:[/red] {exc}")
        raise typer.Exit(2) from exc
    target = output if output.is_absolute() else config.ROOT / output
    manifest_target = manifest if manifest.is_absolute() else config.ROOT / manifest
    write_backtest(target, rows, len(events))
    write_replay_manifest(manifest_target, events)
    console.print(f"[green]Wrote backtest:[/green] {target}")
    console.print(f"[green]Wrote replay manifest:[/green] {manifest_target}")


@backend_app.command("correlation")
def backend_correlation(
    output: Path = typer.Option(
        config.ROOT / "reports" / "correlation-conformance.md",
        "--output",
    ),
) -> None:
    """Run native correlation conformance and semantic differential cases."""
    try:
        result, differential = run_correlation_conformance(config.ROOT)
    except EDLError as exc:
        console.print(f"[red]Correlation conformance failed:[/red] {exc}")
        raise typer.Exit(2) from exc
    target = output if output.is_absolute() else config.ROOT / output
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_correlation_conformance(result, differential), encoding="utf-8")
    console.print(f"[green]Wrote correlation conformance:[/green] {target}")


@backend_app.command("conformance")
def backend_conformance(
    output: Path = typer.Option(
        config.ROOT / "reports" / "backend-conformance.md",
        "--output",
        help="Conformance report path.",
    ),
) -> None:
    """Execute supported detections on OpenSearch, DuckDB, and Kusto."""
    try:
        rows, matrix = run_conformance(config.ROOT)
    except Exception as exc:  # noqa: BLE001 - backend errors are reported to the operator
        console.print(f"[red]Conformance failed:[/red] {exc}")
        raise typer.Exit(2) from exc
    target = output if output.is_absolute() else config.ROOT / output
    write_conformance(target, rows, matrix)
    failed = [row for row in rows if not (row.opensearch and row.duckdb and row.kusto)]
    console.print(f"[green]Wrote conformance:[/green] {target}")
    if failed:
        console.print(f"[red]{len(failed)} detection(s) failed conformance.[/red]")
        raise typer.Exit(1)


@translation_app.command("build")
def translation_build() -> None:
    """Write SPL and Elasticsearch translations for every Sigma rule."""
    try:
        written = build_translations(config.ROOT)
    except EDLError as exc:
        console.print(f"[red]Translation build failed:[/red] {exc}")
        raise typer.Exit(2) from exc
    console.print(f"[green]Wrote translations:[/green] {len(written)}")


@translation_app.command("check")
def translation_check() -> None:
    """Validate translation presence and parser shape."""
    errors = validate_translations(config.ROOT)
    if errors:
        for error in errors:
            console.print(f"[red]{error}[/red]")
        raise typer.Exit(1)
    console.print("[green]Translations are valid.[/green]")


@translation_app.command("report")
def translation_report(
    output: Path = typer.Option(
        config.ROOT / "reports" / "translation-report.md",
        "--output",
        help="Translation report path.",
    ),
    check: bool = typer.Option(False, "--check", help="Fail if the committed report is stale."),
) -> None:
    """Write or verify the translation coverage report."""
    from .translations import render_translation_report

    target = output if output.is_absolute() else config.ROOT / output
    if check:
        expected = render_translation_report(config.ROOT)
        if not target.exists() or target.read_text(encoding="utf-8").strip() != expected.strip():
            console.print(f"[red]Translation report is stale:[/red] {target}")
            raise typer.Exit(1)
        console.print("[green]Translation report is current.[/green]")
        return
    write_translation_report(target, config.ROOT)
    console.print(f"[green]Wrote translation report:[/green] {target}")


@release_app.command("build")
def release_build() -> None:
    """Build the release manifest from current repository counts and hashes."""
    target = config.ROOT / "release" / "manifest.json"
    write_manifest(target, config.ROOT)
    console.print(f"[green]Wrote release manifest:[/green] {target}")


@release_app.command("verify")
def release_verify() -> None:
    """Verify manifest schema, counts, and artifact hashes."""
    target = config.ROOT / "release" / "manifest.json"
    errors = verify_manifest(target, config.ROOT)
    if errors:
        for error in errors:
            console.print(f"[red]{error}[/red]")
        raise typer.Exit(1)
    console.print("[green]Release manifest verified.[/green]")


@release_app.command("deploy")
def release_deploy(
    apply: bool = typer.Option(False, "--apply/--dry-run", help="Simulate apply."),
) -> None:
    """Simulate a release deployment after verification."""
    target = config.ROOT / "release" / "manifest.json"
    try:
        payload = deploy_release(target, config.ROOT, dry_run=not apply)
    except EDLError as exc:
        console.print(f"[red]Deploy failed:[/red] {exc}")
        raise typer.Exit(2) from exc
    typer.echo(json.dumps(payload, indent=2, sort_keys=True))


@release_app.command("rollback")
def release_rollback() -> None:
    """Simulate a release rollback."""
    target = config.ROOT / "release" / "manifest.json"
    try:
        payload = rollback_release(target, config.ROOT)
    except EDLError as exc:
        console.print(f"[red]Rollback failed:[/red] {exc}")
        raise typer.Exit(2) from exc
    typer.echo(json.dumps(payload, indent=2, sort_keys=True))


@release_app.command("changelog")
def release_changelog() -> None:
    """Regenerate CHANGELOG.md from repository history."""
    target = write_changelog(config.ROOT / "CHANGELOG.md", config.ROOT)
    console.print(f"[green]Wrote changelog:[/green] {target}")


@cost_app.command("measure")
def cost_measure(
    profile: str = typer.Option(
        "smoke,functional", "--profile", help="Comma-separated workload profiles."
    ),
    repetitions: int = typer.Option(3, "--repetitions", min=1),
    output: Path = typer.Option(config.ROOT / "reports" / "resource-economics.md", "--output"),
) -> None:
    """Measure local streaming resource consumption across strategies and profiles."""
    profiles = [item.strip() for item in profile.split(",") if item.strip()]
    try:
        report = measure_profiles(profiles, repetitions)
    except (ValueError, KeyError) as exc:
        console.print(f"[red]Resource measurement failed:[/red] {exc}")
        raise typer.Exit(2) from exc
    target = output if output.is_absolute() else config.ROOT / output
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_resource_report(report), encoding="utf-8")
    console.print(f"[green]Wrote resource economics:[/green] {target}")


@cost_app.command("report")
def cost_report() -> None:
    """Generate the scale and cost model."""
    target = write_cost_model(config.ROOT / "reports" / "cost-model.md")
    console.print(f"[green]Wrote cost model:[/green] {target}")


@lifecycle_app.command("report")
def lifecycle_report(
    output: Path = typer.Option(
        config.ROOT / "reports" / "lifecycle.md",
        "--output",
        help="Lifecycle inventory path.",
    ),
) -> None:
    """Write the lifecycle inventory."""
    target = output if output.is_absolute() else config.ROOT / output
    write_lifecycle_report(target, config.ROOT)
    console.print(f"[green]Wrote lifecycle inventory:[/green] {target}")


@lifecycle_app.command("owners")
def lifecycle_owners() -> None:
    """Regenerate .github/CODEOWNERS from detection metadata."""
    target = write_codeowners(config.ROOT)
    console.print(f"[green]Wrote CODEOWNERS:[/green] {target}")


@status_app.command("report")
def status_report(
    output: Path = typer.Option(
        config.ROOT / "reports" / "repository-status.md",
        "--output",
        help="Status report path.",
    ),
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON."),
    check: bool = typer.Option(False, "--check", help="Fail if the committed status is stale."),
) -> None:
    """Write or verify the generated repository status."""
    if json_output:
        typer.echo(json.dumps(repository_status(config.ROOT), indent=2, sort_keys=True))
        return
    from .status import status_report_is_current

    target = output if output.is_absolute() else config.ROOT / output
    if check:
        if not status_report_is_current(target, config.ROOT):
            console.print(f"[red]Repository status is stale:[/red] {target}")
            raise typer.Exit(1)
        console.print("[green]Repository status is current.[/green]")
        return
    write_status(target, config.ROOT)
    console.print(f"[green]Wrote repository status:[/green] {target}")


@authority_app.command("report")
def authority_report(
    output: Path = typer.Option(
        config.ROOT / "reports" / "agent-authority-assessment.md",
        "--output",
        help="Authority assessment report path.",
    ),
    check: bool = typer.Option(False, "--check", help="Fail if the committed report is stale."),
) -> None:
    """Write or verify the authority assessment report."""
    target = output if output.is_absolute() else config.ROOT / output
    expected = render_assessment_report(
        [assess_authority(scenario) for scenario in load_authority_scenarios(config.ROOT)]
    )
    if check:
        if not target.exists() or target.read_text(encoding="utf-8").strip() != expected.strip():
            console.print(f"[red]Authority assessment is stale:[/red] {target}")
            raise typer.Exit(1)
        console.print("[green]Authority assessment is current.[/green]")
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(expected, encoding="utf-8")
    console.print(f"[green]Wrote authority assessment:[/green] {target}")


@authority_app.command("oauth")
def authority_oauth(
    output: Path = typer.Option(
        config.ROOT / "reports" / "oauth-authority-lineage.md",
        "--output",
    ),
) -> None:
    """Write the OAuth authority lineage mapping."""
    target = output if output.is_absolute() else config.ROOT / output
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_oauth_lineage(build_oauth_lineage(config.ROOT)), encoding="utf-8")
    console.print(f"[green]Wrote OAuth authority lineage:[/green] {target}")


@authority_app.command("findings")
def authority_findings(
    output: Path = typer.Option(
        config.ROOT / "reports" / "agent-authority-findings.md",
        "--output",
        help="Authority-enriched findings report path.",
    ),
    check: bool = typer.Option(False, "--check", help="Fail if the committed report is stale."),
) -> None:
    """Write or verify authority-enriched agent findings."""
    target = output if output.is_absolute() else config.ROOT / output
    expected = render_authority_findings(build_authority_findings(config.ROOT))
    if check:
        if not target.exists() or target.read_text(encoding="utf-8").strip() != expected.strip():
            console.print(f"[red]Authority findings are stale:[/red] {target}")
            raise typer.Exit(1)
        console.print("[green]Authority findings are current.[/green]")
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(expected, encoding="utf-8")
    console.print(f"[green]Wrote authority findings:[/green] {target}")


@authority_app.command("evaluate")
def authority_evaluate(
    output: Path = typer.Option(
        config.ROOT / "reports" / "agent-authority-evaluation.md",
        "--output",
        help="Authority evaluation report path.",
    ),
    check: bool = typer.Option(False, "--check", help="Fail if the committed report is stale."),
) -> None:
    """Write or verify the execution-backed authority evaluation report."""
    target = output if output.is_absolute() else config.ROOT / output
    expected = render_authority_evaluation(evaluate_authority(config.ROOT))
    if check:
        if not target.exists() or target.read_text(encoding="utf-8").strip() != expected.strip():
            console.print(f"[red]Authority evaluation is stale:[/red] {target}")
            raise typer.Exit(1)
        console.print("[green]Authority evaluation is current.[/green]")
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(expected, encoding="utf-8")
    console.print(f"[green]Wrote authority evaluation:[/green] {target}")


@workload_app.command("run")
def workload_run(
    profile: str = typer.Option(
        "smoke", "--profile", help="smoke, functional, benchmark, or stress."
    ),
    seed: int = typer.Option(20261201, "--seed", help="Deterministic workload seed."),
    output: Path = typer.Option(config.ROOT / "reports" / "workload-smoke.md", "--output"),
) -> None:
    """Generate a seeded workload and report actual cardinality."""
    events, manifest = generate_workload(profile_for(profile), seed=seed)
    lines = [
        "# Workload Generation",
        "",
        "Generated by `edl workload run`. Do not edit by hand.",
        "",
        f"- Profile: {manifest.profile}",
        f"- Seed: {manifest.seed}",
        f"- Target events: {manifest.target_events}",
        f"- Generated events: {manifest.generated_events}",
        f"- Ordinary: {manifest.ordinary_events}",
        f"- Administrative: {manifest.admin_events}",
        f"- Security-relevant: {manifest.security_events}",
        f"- Entity counts: {manifest.entity_counts}",
        f"- Scenario counts: {manifest.scenario_counts}",
        "",
    ]
    target = output if output.is_absolute() else config.ROOT / output
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("\n".join(lines), encoding="utf-8")
    console.print(f"[green]Wrote workload report:[/green] {target}")


@stream_app.command("run")
def stream_run(
    profile: str = typer.Option("smoke", "--profile"),
    seed: int = typer.Option(20261201, "--seed"),
    output: Path = typer.Option(config.ROOT / "reports" / "streaming-smoke.md", "--output"),
) -> None:
    """Run bounded event-time replay and report accounting."""
    events, _ = generate_workload(profile_for(profile), seed=seed)
    result = run_stream(events, config=StreamingConfig())
    lines = [
        "# Streaming Replay",
        "",
        "Generated by `edl stream run`. Do not edit by hand.",
        "",
        f"- Generated: {result.accounting.generated}",
        f"- Accepted: {result.accounting.accepted}",
        f"- Processed: {result.accounting.processed}",
        f"- Duplicates: {result.accounting.duplicate}",
        f"- Late: {result.accounting.late}",
        f"- Rejected: {result.accounting.rejected}",
        f"- Findings: {len(result.findings)}",
        f"- Max queue depth: {result.max_queue_depth}",
        "",
    ]
    target = output if output.is_absolute() else config.ROOT / output
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("\n".join(lines), encoding="utf-8")
    console.print(f"[green]Wrote streaming report:[/green] {target}")


@health_app.command("report")
def health_report(
    output: Path = typer.Option(config.ROOT / "reports" / "detection-health.md", "--output"),
    check: bool = typer.Option(False, "--check"),
) -> None:
    """Write or verify observability-aware detection health."""
    target = output if output.is_absolute() else config.ROOT / output
    expected = render_health_report(evaluate_detection_health(config.ROOT))
    if check:
        if not target.exists() or target.read_text(encoding="utf-8").strip() != expected.strip():
            console.print(f"[red]Detection health is stale:[/red] {target}")
            raise typer.Exit(1)
        console.print("[green]Detection health is current.[/green]")
        return
    write_health_report(target, config.ROOT)
    console.print(f"[green]Wrote detection health:[/green] {target}")


@shadow_app.command("compare")
def shadow_compare(
    output: Path = typer.Option(config.ROOT / "reports" / "shadow-comparison.md", "--output"),
    check: bool = typer.Option(False, "--check"),
) -> None:
    """Write or verify genuine incumbent/candidate shadow comparison."""
    target = output if output.is_absolute() else config.ROOT / output
    expected = render_shadow_report(load_shadow_comparisons(config.ROOT))
    if check:
        if not target.exists() or target.read_text(encoding="utf-8").strip() != expected.strip():
            console.print(f"[red]Shadow comparison is stale:[/red] {target}")
            raise typer.Exit(1)
        console.print("[green]Shadow comparison is current.[/green]")
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(expected, encoding="utf-8")
    console.print(f"[green]Wrote shadow comparison:[/green] {target}")


@activation_app.command("show")
def activation_show(
    output: Path = typer.Option(config.ROOT / "reports" / "activation-state.md", "--output"),
) -> None:
    """Write the current simulated activation state."""
    target = output if output.is_absolute() else config.ROOT / output
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_activation_state(), encoding="utf-8")
    console.print(f"[green]Wrote activation state:[/green] {target}")


@activation_app.command("activate")
def activation_activate(
    detection_id: str = typer.Option(..., "--id"),
    version: str = typer.Option(..., "--version"),
    digest: str = typer.Option(..., "--digest"),
    evidence: str = typer.Option("shadow:promote", "--evidence"),
    approver: str = typer.Option("release-owner", "--approver"),
    state_path: Path = typer.Option(config.ROOT / "reports" / "activation-state.json", "--state"),
) -> None:
    """Activate a version after validating evidence and digest."""
    target = state_path if state_path.is_absolute() else config.ROOT / state_path
    record = activate_package(
        detection_id, version, digest, evidence=evidence, approver=approver, state_path=target
    )
    console.print(f"[green]Activated {record.detection_id} {record.version}[/green]")


@activation_app.command("rollback")
def activation_rollback(
    detection_id: str = typer.Option(..., "--id"),
    state_path: Path = typer.Option(config.ROOT / "reports" / "activation-state.json", "--state"),
) -> None:
    """Restore the exact previous activation record."""
    target = state_path if state_path.is_absolute() else config.ROOT / state_path
    record = rollback_package(detection_id, state_path=target)
    console.print(f"[green]Rolled back {record.detection_id} to {record.version}[/green]")


@docs_app.command("check")
def docs_check() -> None:
    """Check documentation style, links, and JSON duplicate keys."""
    errors = check_all(config.ROOT)
    if errors:
        for error in errors:
            console.print(f"[red]{error}[/red]")
        raise typer.Exit(1)
    console.print("[green]Documentation checks passed.[/green]")


@release_app.command("gate")
def release_gate(
    name: str = typer.Option(..., "--name", help="Stable gate name."),
    command: str = typer.Option(..., "--command", help="Command to execute."),
) -> None:
    """Execute one release gate and record the actual result."""
    try:
        record = run_gate(name, command, root=config.ROOT)
    except OSError as exc:
        console.print(f"[red]Gate execution failed:[/red] {exc}")
        raise typer.Exit(2) from exc
    console.print(f"[green]{record.name}:[/green] {record.status} ({record.duration_seconds}s)")
    if record.status != "passed":
        raise typer.Exit(1)


@release_app.command("evidence")
def release_evidence() -> None:
    """Build the detached evidence bundle from recorded gates."""
    try:
        path, digest = write_evidence(config.ROOT)
    except EDLError as exc:
        console.print(f"[red]Evidence build failed:[/red] {exc}")
        raise typer.Exit(2) from exc
    console.print(f"[green]Wrote evidence:[/green] {path}")
    console.print(f"digest: {digest}")


if __name__ == "__main__":  # pragma: no cover
    app()
