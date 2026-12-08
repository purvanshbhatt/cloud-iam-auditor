"""CliRunner that keeps stderr out of `result.stdout` on every Click version.

Click < 8.2 (the newest release for Python 3.8/3.9) mixes stderr into stdout unless
`mix_stderr=False`; Click 8.2+ always separates them and no longer takes the argument.
"""

from __future__ import annotations

from typer.testing import CliRunner


def make_runner() -> CliRunner:
    try:
        return CliRunner(mix_stderr=False)
    except TypeError:
        return CliRunner()
