"""Workload parsing: podSpec extraction across every controller kind.

Every controller nests its podSpec somewhere different, and getting that wrong
means silently analysing nothing. The nesting is declared once in
:data:`POD_SPEC_PATHS` and everything else is shared, so adding a kind is a
one-line change (see CONTRIBUTING.md).

Workloads matter to Bastion for two reasons: they are what a subject can
*become* (a workload runs as a ServiceAccount), and they are where pod-security
misconfiguration lives. The link between those two facts is the cross-linkage
that makes a privileged pod a *path* rather than a lint.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

from bastion.core.models import Evidence, NodeRef
from bastion.parsers.loader import LoadedDocument, deep_get, deep_line

#: Where each controller kind hides its podSpec.
POD_SPEC_PATHS: dict[str, tuple[str, ...]] = {
    "Pod": ("spec",),
    "Deployment": ("spec", "template", "spec"),
    "StatefulSet": ("spec", "template", "spec"),
    "DaemonSet": ("spec", "template", "spec"),
    "ReplicaSet": ("spec", "template", "spec"),
    "ReplicationController": ("spec", "template", "spec"),
    "Job": ("spec", "template", "spec"),
    "CronJob": ("spec", "jobTemplate", "spec", "template", "spec"),
}

WORKLOAD_KINDS = frozenset(POD_SPEC_PATHS)

#: hostPath mounts that hand over the node outright.
CRITICAL_HOST_PATHS = (
    "/",
    "/etc",
    "/var/log",
    "/var/run/docker.sock",
    "/var/run/containerd/containerd.sock",
    "/var/run/crio/crio.sock",
    "/proc",
    "/sys",
    "/dev",
    "/var/lib/kubelet",
    "/etc/kubernetes",
    "/root",
    "/home",
)

#: Linux capabilities whose addition is effectively a node-breakout primitive.
DANGEROUS_CAPABILITIES = frozenset(
    {
        "ALL",
        "SYS_ADMIN",
        "SYS_PTRACE",
        "SYS_MODULE",
        "SYS_RAWIO",
        "SYS_BOOT",
        "NET_ADMIN",
        "NET_RAW",
        "DAC_READ_SEARCH",
        "DAC_OVERRIDE",
        "BPF",
        "PERFMON",
        "SETUID",
        "SETGID",
    }
)


def _as_bool(value: object) -> bool | None:
    return value if isinstance(value, bool) else None


def _as_str_tuple(value: object) -> tuple[str, ...]:
    if isinstance(value, (list, tuple)):
        return tuple(str(v) for v in value)
    if isinstance(value, str):
        return (value,)
    return ()


@dataclass(frozen=True)
class SecurityContext:
    """The subset of securityContext Bastion reasons about."""

    privileged: bool | None = None
    allow_privilege_escalation: bool | None = None
    run_as_non_root: bool | None = None
    run_as_user: int | None = None
    read_only_root_filesystem: bool | None = None
    capabilities_add: tuple[str, ...] = ()
    capabilities_drop: tuple[str, ...] = ()
    seccomp_profile_type: str | None = None

    @staticmethod
    def from_mapping(raw: object) -> SecurityContext:
        if not isinstance(raw, dict):
            return SecurityContext()
        capabilities = raw.get("capabilities")
        capabilities = capabilities if isinstance(capabilities, dict) else {}
        seccomp = raw.get("seccompProfile")
        seccomp_type = None
        if isinstance(seccomp, dict) and seccomp.get("type"):
            seccomp_type = str(seccomp["type"])
        run_as_user = raw.get("runAsUser")
        return SecurityContext(
            privileged=_as_bool(raw.get("privileged")),
            allow_privilege_escalation=_as_bool(raw.get("allowPrivilegeEscalation")),
            run_as_non_root=_as_bool(raw.get("runAsNonRoot")),
            run_as_user=int(run_as_user) if isinstance(run_as_user, int) else None,
            read_only_root_filesystem=_as_bool(raw.get("readOnlyRootFilesystem")),
            capabilities_add=tuple(sorted(_as_str_tuple(capabilities.get("add")))),
            capabilities_drop=tuple(sorted(_as_str_tuple(capabilities.get("drop")))),
            seccomp_profile_type=seccomp_type,
        )

    def dangerous_capabilities(self) -> tuple[str, ...]:
        return tuple(c for c in self.capabilities_add if c.upper() in DANGEROUS_CAPABILITIES)

    def drops_all(self) -> bool:
        return any(c.upper() == "ALL" for c in self.capabilities_drop)


@dataclass(frozen=True)
class ContainerSpec:
    """One container (or init container) inside a workload."""

    name: str
    image: str
    security_context: SecurityContext
    evidence: Evidence
    init: bool = False
    has_cpu_limit: bool = False
    has_memory_limit: bool = False
    secret_refs: tuple[str, ...] = ()
    #: Evidence for individual fields, so a finding points at the offending line
    #: rather than at the container as a whole.
    field_lines: dict[str, int] = field(default_factory=dict, compare=False, hash=False)

    def evidence_for(self, key: str) -> Evidence:
        line = self.field_lines.get(key)
        if line is None:
            return self.evidence
        return Evidence(self.evidence.file, line, self.evidence.resource_ref)

    @property
    def has_limits(self) -> bool:
        return self.has_cpu_limit and self.has_memory_limit


@dataclass(frozen=True)
class VolumeSpec:
    """A pod volume, reduced to the parts that carry risk."""

    name: str
    evidence: Evidence
    host_path: str | None = None
    secret_name: str | None = None
    projected_sa_token: bool = False


@dataclass
class WorkloadDef:
    """A normalised workload of any controller kind."""

    kind: str
    name: str
    namespace: str
    evidence: Evidence
    service_account_name: str = "default"
    service_account_explicit: bool = False
    automount_token: bool | None = None
    host_network: bool = False
    host_pid: bool = False
    host_ipc: bool = False
    share_process_namespace: bool = False
    pod_security_context: SecurityContext = field(default_factory=SecurityContext)
    containers: tuple[ContainerSpec, ...] = ()
    volumes: tuple[VolumeSpec, ...] = ()
    owner_kind: str | None = None
    owner_name: str | None = None
    labels: dict[str, str] = field(default_factory=dict)
    field_lines: dict[str, int] = field(default_factory=dict)

    def to_node(self) -> NodeRef:
        return NodeRef.workload(self.kind, self.name, self.namespace)

    def service_account_node(self) -> NodeRef:
        return NodeRef.service_account(self.service_account_name, self.namespace)

    def evidence_for(self, key: str) -> Evidence:
        line = self.field_lines.get(key)
        if line is None:
            return self.evidence
        return Evidence(self.evidence.file, line, self.evidence.resource_ref)

    @property
    def has_owner(self) -> bool:
        """True when this resource is generated by a controller in the same set."""
        return self.owner_kind is not None

    @property
    def all_containers(self) -> tuple[ContainerSpec, ...]:
        return self.containers

    def host_namespaces(self) -> tuple[str, ...]:
        flags = []
        if self.host_network:
            flags.append("hostNetwork")
        if self.host_pid:
            flags.append("hostPID")
        if self.host_ipc:
            flags.append("hostIPC")
        if self.share_process_namespace:
            flags.append("shareProcessNamespace")
        return tuple(flags)

    def host_path_volumes(self) -> tuple[VolumeSpec, ...]:
        return tuple(v for v in self.volumes if v.host_path)

    def secret_volumes(self) -> tuple[VolumeSpec, ...]:
        return tuple(v for v in self.volumes if v.secret_name)

    def is_privileged(self) -> bool:
        return any(c.security_context.privileged is True for c in self.containers)

    def reaches_node(self) -> tuple[str, ...]:
        """Reasons this workload can plausibly reach the host. Empty means no."""
        reasons: list[str] = []
        if self.is_privileged():
            reasons.append("a container runs with privileged: true")
        for volume in self.host_path_volumes():
            if _is_critical_host_path(volume.host_path or ""):
                reasons.append(f"hostPath volume {volume.name} mounts {volume.host_path}")
        if self.host_pid:
            reasons.append("hostPID shares the host process namespace")
        for container in self.containers:
            dangerous = container.security_context.dangerous_capabilities()
            if any(c.upper() in ("SYS_ADMIN", "SYS_MODULE", "SYS_RAWIO", "ALL") for c in dangerous):
                reasons.append(
                    f"container {container.name} adds capability {', '.join(sorted(dangerous))}"
                )
            # SYS_PTRACE only reaches the host when the host process namespace
            # is also shared; on its own it stays inside the container.
            if self.host_pid and any(c.upper() == "SYS_PTRACE" for c in dangerous):
                reasons.append(
                    f"container {container.name} combines SYS_PTRACE with hostPID, which "
                    "permits attaching to host processes"
                )
        return tuple(dict.fromkeys(reasons))


def _is_critical_host_path(path: str) -> bool:
    normalised = path.rstrip("/") or "/"
    for critical in CRITICAL_HOST_PATHS:
        if normalised == critical or normalised.startswith(critical.rstrip("/") + "/"):
            return True
    return False


def is_workload(doc: LoadedDocument) -> bool:
    return doc.kind in WORKLOAD_KINDS


def parse_workload(doc: LoadedDocument) -> WorkloadDef | None:
    """Extract a :class:`WorkloadDef`, or None when there is no podSpec."""
    spec_path = POD_SPEC_PATHS.get(doc.kind)
    if spec_path is None:
        return None
    pod_spec = deep_get(doc.body, spec_path)
    if not isinstance(pod_spec, dict):
        return None

    namespace = doc.namespace or "default"
    base_evidence = doc.evidence

    def line(*rest: str | int) -> int | None:
        return deep_line(doc.body, [*spec_path, *rest])

    field_lines: dict[str, int] = {}

    def record(key: str, *rest: str | int) -> None:
        found = line(*rest)
        if found is not None:
            field_lines[key] = found

    sa_name = pod_spec.get("serviceAccountName") or pod_spec.get("serviceAccount")
    service_account_explicit = bool(sa_name)
    record("serviceAccountName", "serviceAccountName")
    record("automountServiceAccountToken", "automountServiceAccountToken")
    record("hostNetwork", "hostNetwork")
    record("hostPID", "hostPID")
    record("hostIPC", "hostIPC")
    record("shareProcessNamespace", "shareProcessNamespace")
    record("securityContext", "securityContext")

    owner_kind, owner_name = _owner_reference(doc)

    containers = _parse_containers(doc, spec_path, base_evidence)
    volumes = _parse_volumes(doc, spec_path, base_evidence)

    return WorkloadDef(
        kind=doc.kind,
        name=doc.name,
        namespace=namespace,
        evidence=base_evidence,
        service_account_name=str(sa_name) if sa_name else "default",
        service_account_explicit=service_account_explicit,
        automount_token=_as_bool(pod_spec.get("automountServiceAccountToken")),
        host_network=bool(pod_spec.get("hostNetwork") is True),
        host_pid=bool(pod_spec.get("hostPID") is True),
        host_ipc=bool(pod_spec.get("hostIPC") is True),
        share_process_namespace=bool(pod_spec.get("shareProcessNamespace") is True),
        pod_security_context=SecurityContext.from_mapping(pod_spec.get("securityContext")),
        containers=containers,
        volumes=volumes,
        owner_kind=owner_kind,
        owner_name=owner_name,
        labels=doc.labels,
        field_lines=field_lines,
    )


def _owner_reference(doc: LoadedDocument) -> tuple[str | None, str | None]:
    owners = deep_get(doc.body, ("metadata", "ownerReferences"))
    if isinstance(owners, list) and owners:
        first = owners[0]
        if isinstance(first, dict):
            return (
                str(first.get("kind")) if first.get("kind") else None,
                str(first.get("name")) if first.get("name") else None,
            )
    return (None, None)


def _parse_containers(
    doc: LoadedDocument, spec_path: Sequence[str], base_evidence: Evidence
) -> tuple[ContainerSpec, ...]:
    parsed: list[ContainerSpec] = []
    for list_key, init in (("initContainers", True), ("containers", False)):
        raw = deep_get(doc.body, [*spec_path, list_key])
        if not isinstance(raw, list):
            continue
        for i, container in enumerate(raw):
            if not isinstance(container, dict):
                continue
            here: list[str | int] = [*spec_path, list_key, i]
            line = deep_line(doc.body, here) or base_evidence.line
            security_context = SecurityContext.from_mapping(container.get("securityContext"))
            limits = deep_get(doc.body, [*here, "resources", "limits"])
            limits = limits if isinstance(limits, dict) else {}

            field_lines: dict[str, int] = {}
            for key, sub in (
                ("securityContext", ["securityContext"]),
                ("privileged", ["securityContext", "privileged"]),
                ("allowPrivilegeEscalation", ["securityContext", "allowPrivilegeEscalation"]),
                ("runAsNonRoot", ["securityContext", "runAsNonRoot"]),
                ("readOnlyRootFilesystem", ["securityContext", "readOnlyRootFilesystem"]),
                ("capabilities", ["securityContext", "capabilities"]),
                ("resources", ["resources"]),
                ("image", ["image"]),
            ):
                found = deep_line(doc.body, [*here, *sub])
                if found is not None:
                    field_lines[key] = found

            parsed.append(
                ContainerSpec(
                    name=str(container.get("name", f"container-{i}")),
                    image=str(container.get("image", "")),
                    security_context=security_context,
                    evidence=Evidence(base_evidence.file, line, base_evidence.resource_ref),
                    init=init,
                    has_cpu_limit="cpu" in limits,
                    has_memory_limit="memory" in limits,
                    secret_refs=_container_secret_refs(container),
                    field_lines=field_lines,
                )
            )
    return tuple(parsed)


def _container_secret_refs(container: dict) -> tuple[str, ...]:
    """Secrets referenced through env or envFrom."""
    names: list[str] = []
    env = container.get("env")
    if isinstance(env, list):
        for entry in env:
            if not isinstance(entry, dict):
                continue
            ref = deep_get(entry, ("valueFrom", "secretKeyRef", "name"))
            if ref:
                names.append(str(ref))
    env_from = container.get("envFrom")
    if isinstance(env_from, list):
        for entry in env_from:
            if not isinstance(entry, dict):
                continue
            ref = deep_get(entry, ("secretRef", "name"))
            if ref:
                names.append(str(ref))
    return tuple(sorted(set(names)))


def _parse_volumes(
    doc: LoadedDocument, spec_path: Sequence[str], base_evidence: Evidence
) -> tuple[VolumeSpec, ...]:
    raw = deep_get(doc.body, [*spec_path, "volumes"])
    if not isinstance(raw, list):
        return ()
    volumes: list[VolumeSpec] = []
    for i, volume in enumerate(raw):
        if not isinstance(volume, dict):
            continue
        here: list[str | int] = [*spec_path, "volumes", i]
        line = deep_line(doc.body, here) or base_evidence.line
        host_path = deep_get(volume, ("hostPath", "path"))
        secret_name = deep_get(volume, ("secret", "secretName"))
        projected = False
        sources = deep_get(volume, ("projected", "sources"))
        if isinstance(sources, list):
            for source in sources:
                if isinstance(source, dict):
                    if "serviceAccountToken" in source:
                        projected = True
                    nested_secret = deep_get(source, ("secret", "name"))
                    if nested_secret and not secret_name:
                        secret_name = nested_secret
        volumes.append(
            VolumeSpec(
                name=str(volume.get("name", f"volume-{i}")),
                evidence=Evidence(base_evidence.file, line, base_evidence.resource_ref),
                host_path=str(host_path) if host_path else None,
                secret_name=str(secret_name) if secret_name else None,
                projected_sa_token=projected,
            )
        )
    return tuple(volumes)


def parse_workloads(documents: Sequence[LoadedDocument]) -> list[WorkloadDef]:
    """Parse every workload document, deterministically ordered.

    Pods that carry an ``ownerReference`` to a controller present in the same
    manifest set are dropped: a Deployment and the Pod it produced are the same
    misconfiguration counted twice, and double-counting inflates every number
    downstream. Pods with an owner that is *not* in the input are kept, since
    they are all Bastion can see of that workload.
    """
    parsed: list[WorkloadDef] = []
    for doc in documents:
        if not is_workload(doc):
            continue
        workload = parse_workload(doc)
        if workload is not None:
            parsed.append(workload)

    present = {(w.kind, w.namespace, w.name) for w in parsed}
    deduped = [
        w
        for w in parsed
        if not (
            w.owner_kind
            and w.owner_name
            and (w.owner_kind, w.namespace, w.owner_name) in present
        )
    ]
    deduped.sort(key=lambda w: (w.namespace, w.kind, w.name, w.evidence.file, w.evidence.line))
    return deduped
