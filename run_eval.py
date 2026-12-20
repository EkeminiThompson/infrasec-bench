#!/usr/bin/env python3
"""
Infrasec-Bench Evaluation Harness
=================================
Stage 3 Testing Prototype — VergelAI

This script orchestrates the evaluation of AI agents (or gold solutions)
against the Infrasec-Bench task suite. It supports single-task and full-suite
runs, Docker isolation (optional), and pure test-mode validation.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich import box
except ImportError:
    print("Missing dependency: rich. Install with: pip install -r requirements.txt")
    sys.exit(1)

console = Console()

ROOT = Path(__file__).resolve().parent
TASKS_DIR = ROOT / "tasks"
DEFAULT_OUTPUT_ROOT = ROOT / "eval_results"


@dataclass
class TaskResult:
    task_id: str
    status: str  # "passed" | "failed" | "error"
    duration_seconds: float
    tests_passed: int
    tests_failed: int
    tests_total: int
    message: str
    artifacts: List[str]


def discover_tasks() -> List[str]:
    """Return sorted list of task directory names."""
    if not TASKS_DIR.exists():
        return []
    return sorted(
        d.name
        for d in TASKS_DIR.iterdir()
        if d.is_dir() and d.name.startswith("task_")
    )


def validate_task_structure(task_id: str) -> List[str]:
    """Return list of missing required files/directories for a task."""
    task_path = TASKS_DIR / task_id
    required = [
        "Dockerfile",
        "instruction.md",
        "solution.sh",
        "environment",
        "tests/test_outputs.py",
    ]
    missing = []
    for rel in required:
        if not (task_path / rel).exists():
            missing.append(rel)
    return missing


def prepare_workspace(task_id: str, workspace: Path) -> None:
    """Copy task environment and instruction into a clean workspace."""
    task_path = TASKS_DIR / task_id
    env_src = task_path / "environment"
    if env_src.exists():
        shutil.copytree(env_src, workspace / "environment")
    # Always copy instruction for agent visibility
    shutil.copy2(task_path / "instruction.md", workspace / "instruction.md")
    # Create standard output directory
    (workspace / "output").mkdir(exist_ok=True)


def run_gold_solution(task_id: str, workspace: Path, timeout: int = 120) -> subprocess.CompletedProcess:
    """Execute the gold-standard solution.sh inside the workspace."""
    task_path = TASKS_DIR / task_id
    solution = task_path / "solution.sh"
    # Make executable
    solution.chmod(solution.stat().st_mode | 0o111)

    env = os.environ.copy()
    env["TASK_ROOT"] = str(workspace)
    env["OUTPUT_DIR"] = str(workspace / "output")

    return subprocess.run(
        ["bash", str(solution)],
        cwd=str(workspace),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def run_tests(task_id: str, workspace: Path, timeout: int = 60) -> subprocess.CompletedProcess:
    """Run the task's pytest suite against the workspace outputs."""
    task_path = TASKS_DIR / task_id
    test_file = task_path / "tests" / "test_outputs.py"

    env = os.environ.copy()
    env["TASK_ROOT"] = str(workspace)
    env["OUTPUT_DIR"] = str(workspace / "output")
    env["ENVIRONMENT_DIR"] = str(workspace / "environment")

    # We run pytest with the workspace as the current directory so relative
    # imports and path assumptions remain simple.
    return subprocess.run(
        [
            sys.executable, "-m", "pytest",
            str(test_file),
            "-v",
            "--tb=short",
            f"--timeout={timeout}",
            "--no-header",
        ],
        cwd=str(workspace),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout + 30,
    )


def parse_pytest_summary(stdout: str, returncode: int) -> tuple[int, int, int]:
    """Extract passed / failed / total counts from pytest output."""
    import re
    passed = failed = errors = 0
    # Match patterns like:
    # "17 passed in 0.88s"
    # "2 failed, 5 passed in 0.12s"
    # "3 failed, 2 passed, 1 error in 1.23s"
    # "============================== 17 passed in 0.88s =============================="
    for line in stdout.splitlines():
        line = line.strip()
        if "passed" in line or "failed" in line or "error" in line:
            # Prefer the final summary line that contains "in X.XXs"
            if " in " in line and ("passed" in line or "failed" in line):
                m = re.search(r"(\d+)\s+passed", line)
                if m:
                    passed = int(m.group(1))
                m = re.search(r"(\d+)\s+failed", line)
                if m:
                    failed = int(m.group(1))
                m = re.search(r"(\d+)\s+error", line)
                if m:
                    errors = int(m.group(1))
    total = passed + failed + errors
    if total == 0 and returncode != 0:
        failed = 1
        total = 1
    return passed, failed + errors, total


def evaluate_task(
    task_id: str,
    use_gold: bool = True,
    test_only: bool = False,
    keep_workspace: bool = False,
    timeout: int = 120,
) -> TaskResult:
    """Full evaluation pipeline for a single task."""
    start = time.perf_counter()
    missing = validate_task_structure(task_id)
    if missing:
        return TaskResult(
            task_id=task_id,
            status="error",
            duration_seconds=0.0,
            tests_passed=0,
            tests_failed=0,
            tests_total=0,
            message=f"Invalid task structure. Missing: {', '.join(missing)}",
            artifacts=[],
        )

    with tempfile.TemporaryDirectory(prefix=f"infrasec_{task_id}_") as tmp:
        workspace = Path(tmp)
        prepare_workspace(task_id, workspace)

        if not test_only and use_gold:
            try:
                sol_result = run_gold_solution(task_id, workspace, timeout=timeout)
                if sol_result.returncode != 0:
                    duration = time.perf_counter() - start
                    return TaskResult(
                        task_id=task_id,
                        status="error",
                        duration_seconds=duration,
                        tests_passed=0,
                        tests_failed=0,
                        tests_total=0,
                        message=f"Gold solution failed (rc={sol_result.returncode}):\n{sol_result.stderr[:800]}",
                        artifacts=[],
                    )
            except subprocess.TimeoutExpired:
                duration = time.perf_counter() - start
                return TaskResult(
                    task_id=task_id,
                    status="error",
                    duration_seconds=duration,
                    tests_passed=0,
                    tests_failed=0,
                    tests_total=0,
                    message=f"Gold solution timed out after {timeout}s",
                    artifacts=[],
                )

        # Collect artifacts before tests (for reporting)
        output_dir = workspace / "output"
        artifacts = sorted(str(p.relative_to(workspace)) for p in output_dir.rglob("*") if p.is_file())

        try:
            test_result = run_tests(task_id, workspace, timeout=timeout // 2)
        except subprocess.TimeoutExpired:
            duration = time.perf_counter() - start
            return TaskResult(
                task_id=task_id,
                status="error",
                duration_seconds=duration,
                tests_passed=0,
                tests_failed=0,
                tests_total=0,
                message="Test suite timed out",
                artifacts=artifacts,
            )

        passed, failed, total = parse_pytest_summary(test_result.stdout, test_result.returncode)
        duration = time.perf_counter() - start

        if test_result.returncode == 0 and failed == 0:
            status = "passed"
            message = "All tests passed"
        else:
            status = "failed"
            # Prefer the last 40 lines of pytest output for diagnostics
            lines = (test_result.stdout + "\n" + test_result.stderr).strip().splitlines()
            message = "\n".join(lines[-40:]) if lines else "Tests failed (no output captured)"

        if keep_workspace:
            keep_path = DEFAULT_OUTPUT_ROOT / f"{task_id}_{int(time.time())}"
            keep_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(workspace, keep_path)
            message += f"\n[Workspace preserved at {keep_path}]"

        return TaskResult(
            task_id=task_id,
            status=status,
            duration_seconds=round(duration, 3),
            tests_passed=passed,
            tests_failed=failed,
            tests_total=total,
            message=message,
            artifacts=artifacts,
        )


def print_results(results: List[TaskResult]) -> None:
    """Pretty-print evaluation summary."""
    table = Table(title="Infrasec-Bench Evaluation Results", box=box.ROUNDED)
    table.add_column("Task", style="cyan", no_wrap=True)
    table.add_column("Status", justify="center")
    table.add_column("Tests", justify="center")
    table.add_column("Duration", justify="right")
    table.add_column("Artifacts", justify="right")

    for r in results:
        status_style = {
            "passed": "[bold green]PASSED[/]",
            "failed": "[bold red]FAILED[/]",
            "error": "[bold yellow]ERROR[/]",
        }.get(r.status, r.status)
        tests_str = f"{r.tests_passed}/{r.tests_total}" if r.tests_total else "—"
        table.add_row(
            r.task_id,
            status_style,
            tests_str,
            f"{r.duration_seconds:.2f}s",
            str(len(r.artifacts)),
        )

    console.print(table)

    # Detailed failures
    for r in results:
        if r.status != "passed":
            console.print(Panel(
                r.message,
                title=f"[bold]{r.task_id}[/] — Diagnostic",
                border_style="red" if r.status == "failed" else "yellow",
            ))


def save_json_report(results: List[TaskResult], path: Path) -> None:
    """Write machine-readable report."""
    report = {
        "benchmark": "infrasec-bench",
        "version": "0.3.0-stage3",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "total": len(results),
            "passed": sum(1 for r in results if r.status == "passed"),
            "failed": sum(1 for r in results if r.status == "failed"),
            "error": sum(1 for r in results if r.status == "error"),
        },
        "results": [asdict(r) for r in results],
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2))
    console.print(f"[dim]Report written to {path}[/]")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Infrasec-Bench Evaluation Harness (VergelAI Stage 3)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--task",
        type=str,
        help="Run a single task (e.g. task_001_substation_scada_breach)",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Run every discovered task",
    )
    parser.add_argument(
        "--test-only",
        action="store_true",
        help="Skip gold solution; only run tests against existing outputs",
    )
    parser.add_argument(
        "--keep-workspace",
        action="store_true",
        help="Preserve temporary workspaces under eval_results/",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=120,
        help="Per-task timeout in seconds (default: 120)",
    )
    parser.add_argument(
        "--report",
        type=str,
        default=None,
        help="Path for JSON report (default: eval_results/report_<ts>.json)",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="List available tasks and exit",
    )

    args = parser.parse_args()

    tasks = discover_tasks()
    if not tasks:
        console.print("[red]No tasks found under tasks/[/]")
        return 1

    if args.list:
        console.print("[bold]Available tasks:[/]")
        for t in tasks:
            missing = validate_task_structure(t)
            status = "[green]OK[/]" if not missing else f"[red]MISSING: {', '.join(missing)}[/]"
            console.print(f"  • {t}  {status}")
        return 0

    if not args.task and not args.all:
        parser.print_help()
        console.print("\n[yellow]Specify --task <id> or --all[/]")
        return 1

    selected = [args.task] if args.task else tasks
    for t in selected:
        if t not in tasks:
            console.print(f"[red]Unknown task: {t}[/]")
            return 1

    console.print(Panel.fit(
        "[bold]Infrasec-Bench[/] — Stage 3 Testing Prototype\n"
        f"Tasks: {', '.join(selected)}",
        border_style="blue",
    ))

    results: List[TaskResult] = []
    for task_id in selected:
        console.print(f"\n[bold cyan]→ Evaluating {task_id}[/]")
        result = evaluate_task(
            task_id=task_id,
            use_gold=not args.test_only,
            test_only=args.test_only,
            keep_workspace=args.keep_workspace,
            timeout=args.timeout,
        )
        results.append(result)
        icon = {"passed": "✓", "failed": "✗", "error": "!"}.get(result.status, "?")
        color = {"passed": "green", "failed": "red", "error": "yellow"}.get(result.status, "white")
        console.print(f"  [{color}]{icon} {result.status.upper()}[/{color}] "
                      f"({result.tests_passed}/{result.tests_total} tests, {result.duration_seconds:.2f}s)")

    print_results(results)

    report_path = Path(args.report) if args.report else (
        DEFAULT_OUTPUT_ROOT / f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    )
    save_json_report(results, report_path)

    # Exit code: 0 only if every selected task passed
    return 0 if all(r.status == "passed" for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
