# Contributing

Thank you for helping. This page is the whole process; the project overview is in [`README.md`](README.md) and the
documentation map in [`docs/README.md`](docs/README.md).

## Language
- **Code, comments, commit messages, docs: English.**
- **The web UI and every message that reaches an end user (Telegram, e-mail): Russian.**

## Workflow
1. Branch from `main` (`git switch -c my-change`).
2. Develop with the checks below; keep the change small and focused.
3. Open a pull request into `main` (a draft until it is ready for review).
4. **CI must be green** (ruff, format check, mypy, the full test suite).
5. Merge into `main` with a merge commit.
6. **Release:** update `CHANGELOG.md` and the version in `pyproject.toml` in a PR, merge it, tag the merge commit
   `X.Y.Z` (for example `git tag 1.0.1 && git push origin 1.0.1`), and publish a GitHub release for the tag whose
   text is the matching section of `CHANGELOG.md`. Versions follow [Semantic Versioning](https://semver.org/).

## Development setup
```
uv sync --frozen        # .venv with the dev dependencies (use `uv sync` when you change dependencies)
make check              # ruff check + format check, mypy, pytest
make check-fast         # lint + mypy + the tests mapped to the files you changed
make test-chunks        # the whole suite in resumable chunks
```
Do not run `ruff format .` over `docs/`: it rewrites code blocks inside the markdown (`docs` is excluded in
`pyproject.toml`).

## Tests run as a non-root user
Some tests depend on file permissions, the node helper and the CLI refuse to run as root, so **run the tests as an
ordinary user** (CI does). Keep `TMPDIR` short: Unix socket paths have a length limit. The full suite is about
22,000 tests; use `make check-fast` while you work and leave the full run to CI or `make test-chunks`.

## Ground rules of the design (change them only with the maintainer's agreement)
- The panel database is the single source of truth. Node sync is level-based (desired vs observed); the worker is the
  only process that talks to nodes or SSH.
- **Never limit connections.** Device overuse only flags the user and notifies the admin.
- Expiry is always 23:59 Europe/Moscow of a date; at expiry the user is disabled on every node.
- Automation never deletes users it does not know: unknown users on a node raise an alert and need a human.
- Never commit user secrets, `ee<secret>` links, tokens or keys; logs must redact them; backups are age-encrypted.
- **Never put real hosts, addresses, domains or node names into the repository** (code, tests, docs, examples):
  use the documentation ranges (`203.0.113.0/24`, `198.51.100.0/24`, `2001:db8::/32`), `example.com` / `example.net`
  and neutral names such as `node-a`.
- Design changes go into [`docs/design/architecture.md`](docs/design/architecture.md) and its Russian original
  [`docs/design/architecture.ru.md`](docs/design/architecture.ru.md) in the same pull request.
