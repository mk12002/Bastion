# Bastion's threat model — for Bastion itself

This is not a threat model of Kubernetes. It is a threat model of **the tool**:
Bastion reads files it did not write, in environments where the files may be
hostile, and it is often run by CI with credentials in the environment. This
document states what it does with that input, what it guarantees, and how each
guarantee is enforced rather than merely intended.

---

## What Bastion is trusted to do

| | |
|---|---|
| **Input** | Kubernetes manifests, `helm template` output, `kubectl get -o yaml` exports. Untrusted. |
| **Output** | A JSON, HTML or SARIF report, written to a directory the operator names. |
| **Runs as** | An ordinary user, usually in CI. It needs no privileges of any kind. |
| **Network** | None, at any point in a scan. |
| **Cluster access** | None, at any point, by design. There is no code path for it. |

---

## Guarantees, and how each one is enforced

### 1. Bastion never contacts a cluster

There is no kubeconfig handling, no API client, and no HTTP code in the package.
This is enforced by `tests/test_edgecases.py`, which parses the abstract syntax
tree of every module in `bastion/` and fails on any import of `socket`, `ssl`,
`http`, `urllib`, `requests`, `httpx`, `kubernetes`, or a dozen others.

An AST check rather than a text search, deliberately: a `grep` for `import
socket` is defeated by `__import__("soc" + "ket")`, and a docstring that merely
*mentions* kubeconfig trips it for no reason.

**Why it matters:** a security tool that reaches out to a cluster becomes a
credential-using component, and then it needs its own RBAC review. Bastion
avoids the entire category.

### 2. Bastion never executes what it reads

Manifests are parsed as data. There is no `eval`, no `exec`, no `compile`, no
`__import__`, no `subprocess`, no `os.system`. The same AST check enforces this.

YAML is parsed with `ruamel.yaml` in round-trip mode, which does not construct
arbitrary Python objects — the deserialisation-to-object-instantiation class of
YAML vulnerability does not apply. Duplicate keys are tolerated rather than
fatal, because a real export sometimes has them and a crashed scan helps nobody.

### 3. Bastion never generates attack tooling

Bastion identifies escalation chains. It does not walk them. There is no code in
the package that acts on a cluster, and the fixtures contain no exploit tooling,
no payloads, and no attack automation — enforced by `tests/test_inertness.py`,
which fails the build on shell invocations, reverse-shell plumbing, container
runtime interaction, `command:`/`args:` in any fixture, or credential-shaped
strings.

**This is a deliberate product boundary, not an oversight.** The tool reports the
path so a defender can close it. A tool that also demonstrated the path would be
an attack tool with a report attached.

### 4. Secret values never reach the output

Two independent layers:

- **They are never read.** The parsers take a Secret's `metadata`, `type` and
  annotations. `data` and `stringData` are not accessed by any code path.
- **They are scrubbed on the way out.** `bastion/core/redaction.py` runs over
  every emitted document, replacing JWT-shaped strings, long base64 runs, and the
  values of sensitive keys with `[REDACTED]`.

The second layer exists because the first is a claim about code and the second is
a check on output. Both are tested, including a test that redaction does *not*
destroy ordinary identifiers — over-redaction makes a report useless, which is
its own kind of failure.

### 5. Reports are inert

The HTML report is a single self-contained file: inline CSS, hand-generated
inline SVG, **no JavaScript**, no external stylesheet, no remote font, no image
fetch, no CDN. Opening one makes zero network requests.

Every value interpolated into it — resource names, namespaces, file paths — is
HTML-escaped. Resource names come from untrusted input and a manifest may
legitimately contain a name that looks like markup, so this is a real injection
boundary and it is tested against a battery of hostile names (`<script>`,
`"><img onerror=...>`, `</title></svg>...`).

The JSON and SARIF reports go one step further: the three HTML-significant
characters `<`, `>` and `&` are unicode-escaped (`<` …). This keeps the
output byte-for-byte valid JSON while making it safe even when a web UI — GitHub
code scanning, a dashboard — embeds it inside a `<script>` block, where a raw
`</script>` in a resource name would otherwise break out. Tested in
`test_hardening.py::test_json_and_sarif_remain_valid_after_html_escaping`.

### 6. Bastion writes only where told

Only `bastion/cli.py` writes to disk, and only into the `--out` directory (or
stdout). A test walks the AST of every other module and fails on any
`write_text`, `write_bytes`, `mkdir`, or `unlink`.

Bastion does not modify, move, or delete input. Scanning a directory leaves it
byte-identical, which is also tested.

---

## Residual risks, stated plainly

| Risk | Assessment |
|---|---|
| **Denial of service via crafted input** | Every loop over untrusted input is bounded: a 20 MB per-file cap, a 100,000-file discovery cap, `--max-depth`, a per-terminal alternates cap, and a global graph-expansion budget that degrades to a truncated-but-labelled report. A YAML alias bomb ("billion laughs") is contained because the round-trip loader resolves aliases as shared references (verified bounded in `test_hardening.py`); a pathologically deep document is caught as a malformed file rather than crashing; a FIFO or device with a manifest suffix is skipped rather than blocking a read. Not eliminated: a sufficiently large *valid* input directory will be slow. Bastion is not intended to run on untrusted input as a network service. |
| **A false negative read as assurance** | The most likely real harm. A clean scan means *no path was found in the manifests provided*. Mitigated by stating five assumptions in every report, in the CLI, in the HTML footer and in the README. Not eliminated: people skim. |
| **A false positive causing a real grant to be removed** | Every finding names the exact rule and binding, cites file and line, and carries a false-positive note. Confidence is lowered when a precondition is unproven. Still, someone may delete a grant a controller needs. |
| **Dependency compromise** | One runtime dependency (`ruamel.yaml`). Small surface, but not zero. Pin it in any environment where that matters. |
| **Report disclosure** | A Bastion report is a map of how to escalate in your cluster. It contains no credentials, but it is sensitive. Treat it as you would an internal pentest report; do not attach it to a public issue. |

---

## Reporting a vulnerability in Bastion

Open a private security advisory on the repository, or contact the maintainers
directly. Please do not open a public issue for a vulnerability in Bastion
itself.

## Reporting a finding Bastion made about someone else

If Bastion finds a genuinely exploitable escalation path in a real project's
shipped manifests:

1. **Disclose privately to those maintainers**, through their security policy.
2. **Never publish a working exploit.**
3. **Never name a project on an unverified finding.** Static analysis of a chart
   is not proof that any deployed cluster is exploitable.

This is a hard rule for this project, and it applies to the maintainers too.
