"""Interpret Docker's health result for the seven Compose services only."""

SERVICES = {
    "waf-gateway": "wb-gateway",
    "vulnerable-app": "wb-app",
    "app-db": "wb-app-db",
    "mock-internal": "wb-mock",
    "telemetry-worker": "wb-telemetry",
    "event-db": "wb-event-db",
    "dashboard": "wb-dashboard",
}
PS_FORMAT = ('{{.Names}}\t{{.Status}}\t{{.Label "com.docker.compose.service"}}'
             '\t{{.Label "com.docker.compose.project"}}')


def compose_health(output: str, project: str = "") -> dict[str, bool]:
    """Use explicit project membership when provided, otherwise the standard names."""
    ready = dict.fromkeys(SERVICES.values(), False)
    for line in output.splitlines():
        fields = line.split("\t")
        if len(fields) != 4:
            continue
        name, status, service, owner = fields
        key = SERVICES.get(service)
        if not key or (owner != project if project else name != key):
            continue
        ready[key] = status.startswith("Up ") and status.endswith("(healthy)")
    return ready
