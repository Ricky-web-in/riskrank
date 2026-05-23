"""riskrank — recon asset scoring and prioritization."""

from riskrank.cli import entrypoint

__all__ = ["entrypoint", "main"]


def main() -> None:
    """Console script entry point (`riskrank` command)."""
    entrypoint()
