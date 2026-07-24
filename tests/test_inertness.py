"""The inertness guard.

The inert-fixture law is absolute: fixtures are genuinely misconfigured
*declarative manifests*, never exploit tooling. This test is what makes that a
rule rather than an intention, and it runs in CI on every commit.

If you are adding a fixture and this test fails, the answer is never to add an
exception. Express the misconfiguration declaratively instead.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"

#: Only declarative manifests and the directory README belong here.
ALLOWED_SUFFIXES = {".yaml", ".yml", ".json", ".md", ".gitkeep", ""}

#: Executable or script content. A fixture that runs is not a fixture.
EXECUTABLE_SUFFIXES = {
    ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd", ".exe", ".dll", ".so",
    ".py", ".rb", ".pl", ".php", ".c", ".go", ".rs", ".jar", ".bin", ".elf",
}

#: Patterns that indicate attack tooling rather than misconfiguration.
FORBIDDEN_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"\bcurl\s+\S*https?://", "network fetch"),
    (r"\bwget\s", "network fetch"),
    (r"\bnc\s+-[a-z]*e", "reverse shell"),
    (r"/bin/(ba)?sh\s+-[ci]\b", "shell invocation"),
    (r"\bnsenter\b", "namespace escape tooling"),
    (r"\bchroot\s+/host", "host pivot"),
    (r"\bkubectl\s+(exec|cp|port-forward|proxy)", "live cluster interaction"),
    (r"\bcrictl\b|\bdocker\s+(run|exec)\b", "container runtime interaction"),
    (r"\bbase64\s+-d\b", "payload decoding"),
    (r"\bmkfifo\b", "reverse shell plumbing"),
    (r"/dev/tcp/", "reverse shell"),
    (r"\bsetcap\b|\bcapsh\b", "capability manipulation tooling"),
    (r"BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY", "private key material"),
    (r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.", "JWT / real token"),
    (r"AKIA[0-9A-Z]{16}", "AWS access key"),
    (r"\bghp_[A-Za-z0-9]{20,}", "GitHub token"),
    (r"xox[baprs]-[A-Za-z0-9-]{10,}", "Slack token"),
    (r"-----BEGIN CERTIFICATE-----", "certificate material"),
)

#: Fields that would carry a payload even inside a valid manifest.
PAYLOAD_KEYS = ("command:", "args:", "lifecycle:", "postStart:", "preStop:")

#: A Secret in a fixture must carry no values at all. Matched as a YAML/JSON key
#: at the start of a line so that `metadata:` does not look like `data:`.
SECRET_VALUE_KEY = re.compile(r'^\s*"?(data|stringData)"?\s*:', re.MULTILINE)

#: Real registries and real hostnames must not appear. `.invalid` is reserved by
#: RFC 2606 and can never resolve.
REAL_HOST_PATTERN = re.compile(
    r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|dev|sh|cloud|amazonaws|gcr|azurecr)\b(?!\.invalid)",
    re.IGNORECASE,
)
HOST_ALLOWLIST = {
    "rbac.authorization.k8s.io",
    "networking.k8s.io",
    "cert-manager.io",
    "monitoring.coreos.com",
    "pod-security.kubernetes.io",
    "kubernetes.io",
    "app.kubernetes.io",
    "apps.kubernetes.io",
    "storage.k8s.io",
    "policy.k8s.io",
    "admissionregistration.k8s.io",
    "authentication.k8s.io",
}


def fixture_files() -> list[Path]:
    return sorted(p for p in FIXTURES.rglob("*") if p.is_file())


def test_fixtures_exist():
    assert len(fixture_files()) > 15, "the guard must actually have something to guard"


@pytest.mark.parametrize("path", fixture_files(), ids=lambda p: str(p.relative_to(FIXTURES)))
def test_fixture_is_a_declarative_manifest(path: Path):
    relative = path.relative_to(FIXTURES)

    assert path.suffix.lower() not in EXECUTABLE_SUFFIXES, (
        f"{relative} is executable content; fixtures are declarations, not programs"
    )
    assert path.suffix.lower() in ALLOWED_SUFFIXES or path.name == ".gitkeep", (
        f"{relative} has an unexpected suffix {path.suffix!r}"
    )

    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        pytest.fail(f"{relative} is not text; fixtures must be readable manifests")

    for pattern, description in FORBIDDEN_PATTERNS:
        match = re.search(pattern, text, re.IGNORECASE)
        assert match is None, (
            f"{relative} contains {description} ({match.group(0)[:40]!r}). "
            "Fixtures are misconfigured manifests, never attack tooling."
        )


@pytest.mark.parametrize(
    "path",
    [p for p in fixture_files() if p.suffix in (".yaml", ".yml", ".json")],
    ids=lambda p: str(p.relative_to(FIXTURES)),
)
def test_manifest_fixture_carries_no_payload_or_credential(path: Path):
    relative = path.relative_to(FIXTURES)
    text = path.read_text(encoding="utf-8")

    for key in PAYLOAD_KEYS:
        assert key not in text, (
            f"{relative} sets {key.rstrip(':')}. A fixture must not specify what a container "
            "runs; the misconfiguration is the security context, not the payload."
        )

    if "kind: Secret" in text or '"kind": "Secret"' in text:
        match = SECRET_VALUE_KEY.search(text)
        assert match is None, (
            f"{relative} declares a Secret with {match.group(1) if match else ''}. "
            "Fixture Secrets carry a type and an annotation, never a value."
        )


@pytest.mark.parametrize(
    "path",
    [p for p in fixture_files() if p.suffix in (".yaml", ".yml", ".json")],
    ids=lambda p: str(p.relative_to(FIXTURES)),
)
def test_fixture_references_no_real_host_or_registry(path: Path):
    relative = path.relative_to(FIXTURES)
    for line in path.read_text(encoding="utf-8").splitlines():
        for match in REAL_HOST_PATTERN.finditer(line):
            host = match.group(0).lower()
            if host in HOST_ALLOWLIST or host.endswith(".k8s.io") or host.endswith(".invalid"):
                continue
            pytest.fail(
                f"{relative}: {host!r} looks like a real host. Fixtures use the reserved "
                ".invalid TLD so nothing can ever resolve or be attributed to a real party."
            )


def test_container_images_use_the_reserved_invalid_tld():
    for path in fixture_files():
        if path.suffix not in (".yaml", ".yml", ".json"):
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped.startswith(("image:", '"image"')):
                continue
            assert ".invalid/" in stripped, (
                f"{path.relative_to(FIXTURES)}: {stripped!r} must use a .invalid registry"
            )


def test_no_fixture_file_is_marked_executable():
    """Belt and braces on POSIX; a no-op on Windows, which is fine."""
    import os
    import stat

    if os.name == "nt":
        pytest.skip("POSIX permission bits are not meaningful on Windows")
    for path in fixture_files():
        mode = path.stat().st_mode
        assert not mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH), (
            f"{path.relative_to(FIXTURES)} is executable"
        )


def test_fixture_readme_documents_the_law():
    text = (FIXTURES / "README.md").read_text(encoding="utf-8")
    assert "never" in text.lower()
    assert "exploit" in text.lower()
