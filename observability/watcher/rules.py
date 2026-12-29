"""Read-only detection rules. Missing telemetry is unknown, not healthy."""
import math

if __package__:
    from .collectors import prom
    from .settings import Target
else:
    from collectors import prom
    from settings import Target


def check_crashloop(status):
    return "HIGH" if any(
        c.get("waiting_reason") == "CrashLoopBackOff" for c in status["containers"]
    ) else None


def oom_event(container):
    """Return the identity of a confirmed OOM termination, not just SIGKILL (137)."""
    if container.get("terminated_reason") == "OOMKilled":
        return (container.get("terminated_at") or ("attempt", container.get("restart_count")))
    if container.get("last_terminated_reason") == "OOMKilled":
        # A running replacement has already incremented restart_count. Normalize
        # its last termination to the same attempt seen before the restart.
        count = container.get("restart_count")
        return (container.get("last_terminated_at") or
                ("attempt", max(0, count - 1) if isinstance(count, int) else count))
    return None


def check_oom(status):
    return "HIGH" if any(oom_event(c) is not None for c in status["containers"]) else None


def check_5xx(namespace="default", service="demo-api", *, min_errors=5, error_ratio=0.10):
    target = Target(namespace, service)
    labels = f'namespace="{target.namespace}",service="{target.service}"'
    total_query = f'sum(increase(http_requests_total{{{labels}}}[1m]))'
    # A healthy workload may never have emitted a 5xx-labelled series.
    # Use zero only if the corresponding total request metric exists.
    errors_query = (
        f'sum(increase(http_requests_total{{{labels},status=~"5.."}}[1m]))'
        f' or (0 * {total_query})'
    )
    errors = prom.query(errors_query)
    total = prom.query(total_query)
    valid = all(
        isinstance(value, (int, float)) and not isinstance(value, bool)
        and math.isfinite(value) and value >= 0
        for value in (errors, total)
    ) and errors <= total
    ratio = errors / total if valid and total > 0 else (0.0 if valid else None)
    metrics = {
        "http_5xx_last_minute": round(errors, 1) if valid else None,
        "requests_last_minute": round(total, 1) if valid else None,
        "request_rate_per_sec": round(total / 60, 3) if valid else None,
        "http_5xx_ratio": round(ratio, 4) if ratio is not None else None,
        "min_errors": min_errors,
        "error_ratio_threshold": error_ratio,
        "telemetry_available": valid,
    }
    if valid and errors >= min_errors and ratio >= error_ratio:
        return "HIGH", metrics
    return None, metrics
