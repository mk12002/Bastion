"""Detection rules.

Rules operate on the parsed resource model and the privilege graph. They never
touch raw YAML - by the time a rule runs, line numbers and scoping have already
been resolved, and a rule that re-parsed input would be able to disagree with
the graph about what the manifests say.

Rule families:

* ``escalation`` - E1-E9, the permission-derived edges. This is the product.
* ``podsec``     - P1-P8, dangerous securityContext / host namespaces / mounts.
* ``isolation``  - N1-N3, missing or over-broad network policy.
* ``hygiene``    - H1-H5, wildcards, cluster-admin grants, dead config.
"""
