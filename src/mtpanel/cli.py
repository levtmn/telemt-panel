"""``mtpanel`` command line.

Sub-commands live in ``mtpanel.cli_cmds.<module>``. Each module exposes ``app`` (a
``typer.Typer``) and may set ``COMMAND_NAME`` (defaults to the module name). They are
discovered here, so parallel work on different commands never touches this file.
"""

from __future__ import annotations

import importlib
import os
import pkgutil

import typer

import mtpanel
from mtpanel import cli_cmds

app = typer.Typer(no_args_is_help=True, add_completion=False, help="telemt-panel admin CLI")


@app.callback()
def _main() -> None:
    # The DB and state dirs belong to the unprivileged `mtpanel` user; running as root
    # would create root-owned files there (design §11). Dev containers and tests opt in.
    if os.geteuid() == 0 and os.environ.get("MTPANEL_ALLOW_ROOT") != "1":
        typer.echo(
            "mtpanel must not run as root; use the /usr/local/bin/mtpanel wrapper.", err=True
        )
        raise typer.Exit(2)


@app.command()
def version() -> None:
    """Print the panel version."""
    typer.echo(mtpanel.__version__)


def _register_subcommands() -> None:
    for info in pkgutil.iter_modules(cli_cmds.__path__):
        mod = importlib.import_module(f"{cli_cmds.__name__}.{info.name}")
        sub = getattr(mod, "app", None)
        if isinstance(sub, typer.Typer):
            app.add_typer(sub, name=getattr(mod, "COMMAND_NAME", info.name))


_register_subcommands()


if (
    __name__ == "__main__"
):  # `python -m mtpanel.cli ...` is what the systemd units and the wrapper run
    app()
