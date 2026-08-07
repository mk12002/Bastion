"""Bastion - Kubernetes RBAC and pod-security attack-path analyzer.

Bastion statically analyses Kubernetes manifests and cluster resource exports,
builds a *privilege graph* of subjects, permissions and workloads, and computes
**escalation paths**: concrete, explainable chains by which a low-privilege
identity can reach cluster-admin, cluster secrets, or the node.

Bastion reads files only. It never contacts a cluster, never uses a kubeconfig,
and never makes a network call at scan time.
"""

__all__ = ["__version__"]

__version__ = "0.1.0"
