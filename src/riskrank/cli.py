"""Typer CLI for riskrank."""

from __future__ import annotations

import json
import sys
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Annotated

import typer

from riskrank.loader import read_stdin_if_available
from riskrank.migrate import migrate_output_line
from riskrank.runner import RunConfig, run_riskrank
from riskrank.validate import validate_output_line

app = typer.Typer(
    name="riskrank",
    help="Score and prioritize recon assets from ReconForge JSONL outputs.",
    add_completion=False,
    rich_markup_mode=None,
    context_settings={"help_option_names": ["-h", "--help"]},
)


def _package_version() -> str:
    try:
        return version("riskrank")
    except PackageNotFoundError:
        return "0.1.0"


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"riskrank {_package_version()}")
        raise typer.Exit()


@app.callback(invoke_without_command=True)
def cli_main(
    ctx: typer.Context,
    input_files: Annotated[
        list[str],
        typer.Option("-i", "--input", help="ReconForge JSONL input file (repeatable)."),
    ] = [],
    input_dirs: Annotated[
        list[str],
        typer.Option("-d", "--directory", help="Directory of *.jsonl files (repeatable)."),
    ] = [],
    output_file: Annotated[
        str | None,
        typer.Option("-o", "--output", help="Write report to file (default: stdout)."),
    ] = None,
    output_format: Annotated[
        str,
        typer.Option("--format", help="Output format: jsonl or markdown."),
    ] = "jsonl",
    min_score: Annotated[
        int | None,
        typer.Option("--min-score", help="Only emit assets with score >= N."),
    ] = None,
    top: Annotated[
        int | None,
        typer.Option("--top", help="Only emit top N assets by score."),
    ] = None,
    group_by: Annotated[
        str,
        typer.Option("--group-by", help="Group input by asset or host."),
    ] = "asset",
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Diagnostics on stderr.")] = False,
    show_version: Annotated[
        bool | None,
        typer.Option("--version", callback=_version_callback, is_eager=True),
    ] = None,
) -> None:
    """Score recon JSONL outputs and emit a prioritized target list."""
    if ctx.invoked_subcommand is not None:
        return
    del show_version

    if output_format not in {"jsonl", "markdown"}:
        raise typer.BadParameter("--format must be jsonl or markdown")
    if group_by not in {"asset", "host"}:
        raise typer.BadParameter("--group-by must be asset or host")
    if min_score is not None and min_score < 0:
        raise typer.BadParameter("--min-score must be >= 0")
    if top is not None and top <= 0:
        raise typer.BadParameter("--top must be > 0")

    stdin_text: str | None = None
    if not input_files and not input_dirs:
        stdin_text = read_stdin_if_available()
        if stdin_text is None:
            raise typer.BadParameter("Provide at least one -i file, -d directory, or JSONL on stdin.")

    run_riskrank(
        RunConfig(
            input_files=input_files,
            input_dirs=input_dirs,
            stdin_text=stdin_text,
            output_path=output_file,
            output_format=output_format,  # type: ignore[arg-type]
            min_score=min_score,
            top=top,
            group_by=group_by,  # type: ignore[arg-type]
            verbose=verbose,
        ),
    )


@app.command("validate")
def validate_cmd(
    input_file: Annotated[Path, typer.Argument(help="riskrank JSONL output file to validate.")],
) -> None:
    """Validate riskrank JSONL output (reason.signal, score sum, etc.)."""
    lines = [ln for ln in input_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not lines:
        typer.echo("no records", err=True)
        raise typer.Exit(code=1)

    for index, line in enumerate(lines, start=1):
        try:
            validate_output_line(json.loads(line))
        except (ValueError, KeyError, json.JSONDecodeError) as exc:
            typer.echo(f"line {index}: {exc}", err=True)
            raise typer.Exit(code=1) from exc

    top = json.loads(lines[0])
    if top["score"] <= 0:
        typer.echo("top score should be > 0", err=True)
        raise typer.Exit(code=1)
    if not top["reasons"]:
        typer.echo("top record missing reasons", err=True)
        raise typer.Exit(code=1)

    signals = {r["signal"] for r in top["reasons"]}
    typer.echo(f"top asset: {top['asset']}")
    typer.echo(f"score: {top['score']}")
    typer.echo(f"risk: {top['risk_level']}")
    typer.echo(f"signals: {sorted(signals)}")
    typer.echo("scoring output looks valid")


@app.command("repair")
def repair_cmd(
    input_file: Annotated[Path, typer.Argument(help="Legacy or mixed riskrank JSONL file.")],
    output_file: Annotated[
        Path | None,
        typer.Option("-o", "--output", help="Write repaired JSONL (default: stdout)."),
    ] = None,
) -> None:
    """Upgrade legacy reason objects to signal/points/source_tool/evidence."""
    lines = [ln for ln in input_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not lines:
        typer.echo("no records", err=True)
        raise typer.Exit(code=1)

    repaired: list[str] = []
    for index, line in enumerate(lines, start=1):
        try:
            data = migrate_output_line(json.loads(line))
            validate_output_line(data)
            repaired.append(json.dumps(data, ensure_ascii=False))
        except (ValueError, KeyError, json.JSONDecodeError) as exc:
            typer.echo(f"line {index}: {exc}", err=True)
            raise typer.Exit(code=1) from exc

    content = "\n".join(repaired) + "\n"
    if output_file:
        output_file.write_text(content, encoding="utf-8")
    else:
        sys.stdout.write(content)


def entrypoint() -> None:
    try:
        app()
    except typer.Exit:
        raise
    except Exception as exc:
        print(f"riskrank: error: {exc}", file=sys.stderr)
        raise typer.Exit(code=1) from exc
