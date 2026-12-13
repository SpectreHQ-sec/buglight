"""CT-log subdomain discovery: a recon source with the destination nailed shut.

Certificate Transparency logs record every public certificate issued, so a
query for a registrable domain returns the subdomains someone bothered to get a
cert for - the cheapest passive source of attack surface there is. crt.sh is
that query, aggregated.

Why this is a module and not a `send`: the egress door is the consent boundary
- it reaches only the target, and only in scope. A CT lookup is not the target,
so it does not ride that door. Instead the destination lives here, in code: the
one host is a constant, the request shape is fixed, and the caller supplies only
a domain (which the caller scope-checks before handing it over). No argument
redirects the path - the same discipline that lets OAST talk to its own server
without widening scope. The response is parsed to names and nothing else, so the
log can never be a channel for carrying bytes back into a run.

crt.sh is famously flaky (502s, long stalls). Every failure - transport error,
non-200, unparseable body - reads as "no records", never an exception: a dead
recon source is a quiet empty result, not a crashed worker.
"""

from __future__ import annotations

import json

import httpx

# The destination, nailed shut. No caller argument touches this.
CT_BASE = "https://crt.sh"
CT_TIMEOUT = 20.0


def subdomains(
    domain: str,
    *,
    transport: httpx.BaseTransport | None = None,
    verify: bool = True,
    timeout: float = CT_TIMEOUT,
) -> list[str]:
    """Hostnames CT logs have seen under ``domain``, deduped and sorted.

    The request is fixed: ``GET https://crt.sh/?q=%.<domain>&output=json``.
    ``%`` is crt.sh's wildcard; httpx encodes it. Any failure returns ``[]`` -
    crt.sh being down is not the run's problem to crash on."""
    dom = str(domain).strip().strip(".").lower()
    if not dom:
        return []
    try:
        client = httpx.Client(transport=transport, verify=verify, timeout=timeout)
        try:
            resp = client.get(
                f"{CT_BASE}/",
                params={"q": f"%.{dom}", "output": "json"},
                headers={"user-agent": "ct-recon/1.0"},
            )
        finally:
            client.close()
    except httpx.HTTPError:
        return []
    if resp.status_code != 200:
        return []
    try:
        rows = json.loads(resp.text)
    except (json.JSONDecodeError, ValueError):
        return []
    if not isinstance(rows, list):
        return []
    names: set[str] = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        # name_value is newline-joined SANs; common_name is one host.
        raw = str(row.get("name_value", "")).split("\n") + [
            str(row.get("common_name", ""))
        ]
        for n in raw:
            host = n.strip().strip(".").lower().removeprefix("*.")
            # a CT row can carry an email SAN or a bare label; keep hostnames
            # that actually sit under the queried domain (apex included).
            if not host or "@" in host:
                continue
            if host == dom or host.endswith("." + dom):
                names.add(host)
    return sorted(names)
