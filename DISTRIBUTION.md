# Distribution & launch checklist

Everything in the repository is done and verified. This is the list of the
remaining steps that need **your accounts and a human click** — none of them can
be automated from inside the repo. Do them roughly in this order.

Legend: ⬜ to do · 🔗 where · 💡 how

---

## 0. One-time account setup (do once, ever)

- ⬜ **PyPI Trusted Publisher**
  🔗 <https://pypi.org/manage/project/bastion-k8s/settings/publishing/>
  💡 Add a publisher: owner `mk12002`, repo `Bastion`, workflow `release.yml`,
  environment `pypi`. (You may need to register the project name first by doing a
  manual `twine upload` of the first build, or reserve it.) This lets
  `release.yml` publish with no stored token.

- ⬜ **Zenodo ↔ GitHub**
  🔗 <https://zenodo.org> → sign in with GitHub → **Settings → GitHub**
  💡 Find `mk12002/Bastion` and flip the switch **On**. Do this **before** you
  publish the release in step 2 — Zenodo only archives releases created while the
  switch is on.

- ⬜ **GitHub Pages source**
  🔗 repo → **Settings → Pages → Build and deployment → Source: GitHub Actions**
  💡 That's all — the `docs` workflow does the rest on the next push to `main`.

---

## 1. Cut the version (in the repo, then push)

- ⬜ Confirm the version is what you want in `pyproject.toml`,
  `src/bastion/__init__.py`, `CITATION.cff`, `.zenodo.json` (all currently `0.1.0`).
- ⬜ In `CHANGELOG.md`, move the `## [Unreleased]` block under
  `## [0.1.0] — <today>` and add the compare/tag links at the bottom.
- ⬜ Commit, then tag and push:
  ```bash
  git add -A && git commit -m "Release v0.1.0"
  git tag v0.1.0
  git push origin main --tags
  ```
  💡 The tag push triggers `.github/workflows/release.yml`: it builds the wheel,
  verifies it runs a full **offline** scan, checks the tag matches the version,
  and publishes to PyPI. Watch it under the repo's **Actions** tab.

Full detail: [`RELEASING.md`](RELEASING.md).

---

## 2. Publish the GitHub Release (this is what mints the DOI)

- ⬜ 🔗 repo → **Releases → Draft a new release** → choose tag `v0.1.0`.
- ⬜ 💡 Paste the body from [`docs/RELEASE_NOTES_v0.1.0.md`](docs/RELEASE_NOTES_v0.1.0.md).
  Publish. Because the Zenodo switch is on (step 0), Zenodo receives the webhook,
  archives the release, reads `.zenodo.json`/`CITATION.cff`, and mints a DOI.

---

## 3. Wire the DOI back in

- ⬜ 🔗 On the new Zenodo record, copy the **concept DOI** (the one that always
  points to the latest version) and its badge Markdown.
- ⬜ 💡 Paste the badge under the other badges at the top of `README.md`:
  ```markdown
  [![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.XXXXXXX.svg)](https://doi.org/10.5281/zenodo.XXXXXXX)
  ```
- ⬜ Add the version DOI to `CITATION.cff` (`doi: "10.5281/zenodo.XXXXXXX"`) and
  to the paper's *Availability* section.
- ⬜ Commit the two-line change.

---

## 4. Verify the public surface

- ⬜ **PyPI page** live: <https://pypi.org/project/bastion-k8s/> — try
  `pip install bastion-k8s` in a clean venv and run `bastion version`.
- ⬜ **Docs site** live: `https://mk12002.github.io/Bastion/` (a few minutes after
  the `docs` workflow finishes).
- ⬜ **Cite this repository** button shows on the repo home (from `CITATION.cff`).
- ⬜ **Badges** green in the README (CI, and now DOI).

---

## 5. Research paper (optional, when you want the "researcher" tier)

- ⬜ 💡 Build the PDF: `pandoc paper/bastion.md -o bastion.pdf --pdf-engine=xelatex`.
- ⬜ Fill the author block, affiliation/ORCID, and references; cross-check every
  number against `docs/CALIBRATION.md` and `docs/COMPARISON.md`.
- ⬜ 🔗 Submit to **arXiv** (`cs.CR` or `cs.SE`) — <https://arxiv.org/submit>. A
  first-time `cs.CR` submission may need an endorsement; check arXiv's rules.
  Details: [`paper/README.md`](paper/README.md).

---

## 6. Content (you have the blogs; just publish)

- ⬜ Post the canonical long-form (Hashnode / Dev.to / Medium *InfoSec Write-ups*).
- ⬜ Link the docs site + repo + (once live) the DOI from each post — that is the
  "here is exactly how it works / here is the evidence" the write-up points to.
- ⬜ Short versions to LinkedIn / X; selective to Reddit (r/kubernetes) / HN.

---

## 7. Later, if you want the credibility jump

- ⬜ **OWASP Kubernetes** contribution around attack-path reasoning for K03 /
  a shared RBAC-escalation benchmark. Starting point:
  [`docs/OWASP_KUBERNETES_MAPPING.md`](docs/OWASP_KUBERNETES_MAPPING.md).

---

*Nothing above is blocked by the code — every artifact it references already
exists and is verified. These are purely the account-and-click steps.*
