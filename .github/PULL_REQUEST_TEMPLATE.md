<!-- Thanks for contributing to Bastion. Keep the PR focused; small PRs review faster. -->

## What and why

<!-- One or two sentences: what does this change, and why? Link the issue it closes. -->

Closes #

## Type of change

- [ ] Bug fix (a wrong or missing finding, a crash)
- [ ] New rule / new resource kind
- [ ] Scoring or output change
- [ ] Docs / examples only
- [ ] Tooling / CI

## Checklist

<!-- The project's non-negotiables. See CONTRIBUTING.md. -->

- [ ] `pytest` passes locally, and I added a **fixture + test** for the case this PR changes
- [ ] `ruff check .` and `mypy src/bastion` are clean
- [ ] The **hardened fixture stays silent** (no new findings on `tests/fixtures/hardened/`)
- [ ] If I changed report rendering, I ran `python tools/generate_docs_assets.py` and committed the result
- [ ] If I changed a rule, I updated its entry in `src/bastion/rules/catalog.py` (including its false-positive note) and the README rule table
- [ ] New fixtures are **inert** (they declare, they do not run anything)

## Notes for the reviewer

<!-- Anything non-obvious: a scope decision, a confidence trade-off, a deliberate limitation. -->
