# Bastion as a CI gate

Copy-paste recipes. All of them are offline: no cluster credentials are needed
in the job, which is the point.

---

## Choosing a gate

There are two useful gates and they answer different questions.

| Gate | Question | Use when |
|---|---|---|
| `bastion diff --fail-on-new-path` | *Does this change create a route that did not exist?* | Always. This is the one teams keep switched on. |
| `bastion scan --fail-on P0` | *Is the absolute state acceptable?* | Once you have driven existing findings down, or on a new repository. |

Start with the diff gate. Turning on an absolute gate against an existing
codebase produces a wall of findings on day one and gets disabled by Friday.

---

## GitHub Actions

### The diff gate (recommended)

```yaml
name: rbac
on: pull_request

permissions:
  contents: read

jobs:
  escalation-paths:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0          # the base branch must be reachable

      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - run: pip install bastion-k8s

      - name: No new routes to cluster-admin
        run: |
          git worktree add /tmp/base "origin/${GITHUB_BASE_REF}"
          bastion diff /tmp/base . --fail-on-new-path
```

### The same gate, via the reusable Action

`action.yml` at the repo root packages the install-and-gate steps, so the whole
job is three lines. Pass `base` to run the diff gate; omit it to run a full scan
against `fail-on` (default `P0`).

```yaml
name: rbac
on: pull_request
permissions:
  contents: read
jobs:
  escalation-paths:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - name: Fetch the base branch
        run: git worktree add /tmp/base "origin/${GITHUB_BASE_REF}"
      - uses: mk12002/Bastion@v0.1.0
        with:
          base: /tmp/base            # diff gate; drop this line for a full scan
          fail-on-new-path: "true"
          version: "0.1.0"           # pin; omit for latest
```

### With a pull-request comment

```yaml
      - name: Analyse
        id: bastion
        run: |
          git worktree add /tmp/base "origin/${GITHUB_BASE_REF}"
          bastion diff /tmp/base . --json > diff.json || true
          python - <<'PY' >> "$GITHUB_STEP_SUMMARY"
          import json, pathlib
          d = json.loads(pathlib.Path("diff.json").read_text())
          s = d["summary"]
          print("## Bastion\n")
          print(f"**{s['headline']}**\n")
          print(f"Posture score: {s['postureScoreBaseline']} -> "
                f"{s['postureScoreCandidate']} ({s['postureScoreDelta']:+d})\n")
          for p in d["introducedPaths"]:
              print(f"\n### {p['source']['label']} -> {p['terminal']['label']} "
                    f"({p['length']} steps)\n")
              for i, e in enumerate(p["edges"], 1):
                  print(f"{i}. **{e['edgeType']}** -> `{e['to']['label']}`  ")
                  print(f"   {e['justification']}  ")
                  print(f"   _{e['evidence']['file']}:{e['evidence']['line']}_\n")
          PY

      - name: Fail on a new path
        run: |
          python -c "
          import json,sys
          d=json.load(open('diff.json'))
          sys.exit(1 if d['summary']['introducedCriticalPathCount'] else 0)"
```

### Code scanning (SARIF)

Findings appear inline on the pull request diff, with the escalation chain in
the alert message.

```yaml
permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - run: pip install bastion-k8s

      - run: bastion scan ./manifests --format sarif --out ./out
        continue-on-error: true      # upload the results even when the gate trips

      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ./out/bastion-report.sarif.json
          category: bastion
```

### With a Helm chart

Bastion refuses to guess at unrendered templates, so render first.

```yaml
      - uses: azure/setup-helm@v4
      - run: |
          mkdir -p /tmp/rendered
          for chart in charts/*/; do
            helm template "$chart" > "/tmp/rendered/$(basename "$chart").yaml"
          done
          bastion scan /tmp/rendered --format all --out ./report --fail-on P0
```

---

## GitLab CI

```yaml
bastion:
  image: python:3.12-slim
  stage: test
  script:
    - pip install bastion-k8s
    - git fetch origin "$CI_MERGE_REQUEST_TARGET_BRANCH_NAME"
    - git worktree add /tmp/base "origin/$CI_MERGE_REQUEST_TARGET_BRANCH_NAME"
    - bastion diff /tmp/base . --fail-on-new-path
  artifacts:
    when: always
    paths: [bastion-report/]
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
```

---

## pre-commit

The repository ships a ready-to-use [`.pre-commit-config.yaml`](https://github.com/mk12002/Bastion/blob/main/.pre-commit-config.yaml)
that runs ruff, mypy, and a Bastion gate on its own escalation fixture. For your
own repository, the minimal hook is:

```yaml
# .pre-commit-config.yaml
repos:
  - repo: local
    hooks:
      - id: bastion
        name: bastion (no P0 escalation paths)
        entry: bastion scan --quiet --fail-on P0 --format json --out /tmp/bastion
        language: system
        pass_filenames: false
        files: '\.(ya?ml)$'
```

Install it with `pip install pre-commit && pre-commit install`.

---

## Jenkins

```groovy
stage('RBAC escalation paths') {
  steps {
    sh '''
      pip install --quiet bastion-k8s
      bastion scan ./manifests --format all --out ./bastion-report --fail-on P0
    '''
  }
  post {
    always {
      publishHTML(target: [
        reportDir: 'bastion-report',
        reportFiles: 'bastion-report.html',
        reportName: 'Bastion escalation paths',
        keepAll: true
      ])
    }
  }
}
```

The HTML report is a single self-contained file with no JavaScript, so it
survives Jenkins' Content-Security-Policy without the usual `System.setProperty`
workaround.

---

## Tuning the gate

**Too noisy on first run.** Start with `--fail-on P0` and only the diff gate.
Move to `P1` once the P0s are closed.

**A legitimate operator keeps tripping it.** Check the false-positive note first
(`bastion rules list`). If the grant really is required, the right fix is usually
to narrow it — `resourceNames`, or a RoleBinding instead of a ClusterRoleBinding
— rather than to suppress the finding. Bastion has no suppression file by
design: a suppressed path is still a path, and the record of the decision belongs
in your RBAC, where the next reviewer will see it.

**A large monorepo is slow.** Scan the directory that changed:

```bash
bastion scan "$(git diff --name-only origin/main | xargs -n1 dirname | sort -u | head -1)"
```

Or lower `--max-depth`. Note the trade-off: a lower depth finds fewer paths, and
the ones it misses are the long ones — which are also the least urgent.

**Restrict to one tenant:**

```bash
bastion scan ./manifests --namespace team-a --namespace team-a-staging
```

---

## What the exit codes mean

| Code | Meaning |
|---|---|
| `0` | Clean, or below the gate threshold |
| `1` | The gate tripped |
| `2` | Usage error — a bad flag or a missing path |
| `130` | Interrupted |

A malformed manifest never fails a scan. It produces a warning plus a LOW
finding (rule `L1`) and the scan continues, because a blind spot you are told
about is better than a red build with no report.
