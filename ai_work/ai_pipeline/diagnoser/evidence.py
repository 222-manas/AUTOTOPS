"""A bounded catalog of exact evidence references, shared by prompt and validator.

References are JSON pointers relative to the immutable incident's evidence object.
Only non-empty scalar values are included; previews are bounded for model context.
A reference proves presence in the snapshot, not the truth of a causal claim.
"""
import math
from itertools import islice

ROOT_LIMITS = (
    ("pod_status", 48), ("metrics", 16), ("affected_container", 1),
    ("collection_errors", 8), ("kubernetes_events", 24), ("logs", 24),
)
MAX_REF_LENGTH = 512
MAX_PREVIEW_LENGTH = 300
MAX_DEPTH = 12


def _escape(key):
    return key.replace("~", "~0").replace("/", "~1")


def _leaves(value, path, depth=0):
    if len(path) > MAX_REF_LENGTH or depth > MAX_DEPTH:
        return
    if isinstance(value, dict):
        for key in sorted(value):
            yield from _leaves(value[key], path + "/" + _escape(key), depth + 1)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _leaves(item, path + "/" + str(index), depth + 1)
    elif isinstance(value, str) and value.strip():
        yield path, value[:MAX_PREVIEW_LENGTH]
    elif type(value) is bool or type(value) is int:
        yield path, value
    elif type(value) is float and math.isfinite(value):
        yield path, value


def evidence_catalog(incident_or_context):
    evidence = incident_or_context.get("evidence", incident_or_context)
    catalog = {}
    for root, limit in ROOT_LIMITS:
        catalog.update(islice(_leaves(evidence.get(root), "/" + root), limit))
    return catalog
