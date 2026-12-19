"""``python -m mtpanel.worker`` runs the worker (what ``mtpanel-worker.service`` executes)."""

from mtpanel.cli_cmds.worker import main

if __name__ == "__main__":
    main()
