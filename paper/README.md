# Paper: Bastion

A draft research manuscript, *"Bastion: Offline Attack-Path Analysis of Kubernetes
RBAC and Pod Security."* It is written for a security/software-engineering
audience (arXiv **cs.CR** or **cs.SE**), not as a re-post of a blog — it states a
threat model, a method, and a reproducible evaluation with real numbers.

- **Manuscript:** [`bastion.md`](bastion.md) (Pandoc-flavoured Markdown with a
  YAML front-matter header).

## Build a PDF

```bash
# Markdown → PDF via Pandoc + a LaTeX engine
pandoc paper/bastion.md -o bastion.pdf --pdf-engine=xelatex -V geometry:margin=1in

# Or Markdown → LaTeX (to polish into an arXiv submission)
pandoc paper/bastion.md -o bastion.tex --standalone
```

## Before submitting to arXiv

- arXiv **cs.CR** may require an endorsement for a first-time submitter; check the
  current submission rules.
- Fill in the author block (name/affiliation/ORCID) and the references with
  proper citations.
- Cross-check every number against the current `docs/CALIBRATION.md` and
  `docs/COMPARISON.md`, and re-run the calibration harness if the engine changed
  since this draft.
- Do **not** submit the blog version. This manuscript and the blog are different
  artifacts for different audiences.

## Status

This is a **draft**. It reflects the repository at the time of writing; treat the
evaluation numbers as reproducible-with-the-harness, not frozen. Once a release is
cut and a Zenodo DOI minted (see [`../RELEASING.md`](../RELEASING.md)), cite the
DOI in the paper's Availability section.
