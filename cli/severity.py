"""Local inbound display bands. HTTP results and outbound scores are separate."""

from cli.observation import number


def format_severity(row, inbound_threshold):
    if row.get("state") == "Direct-to-App" or str(row.get("target", "")).lower() == "website":
        return "[dim]N/A[/dim]"
    if row.get("audit_status") in {"pending", "expired", "source_error"}:
        return "[dim]UNKNOWN[/dim]"
    threshold = number(row.get("inbound_threshold", inbound_threshold))
    score = number(row.get("inbound_score", row.get("anomaly_score")))
    if not threshold or score is None:
        return "[dim]UNKNOWN[/dim]" if row.get("state") else "[dim]-[/dim]"
    if score >= threshold:
        return "[bold bright_red]CRITICAL[/bold bright_red]"
    if score > 0:
        return "[bold bright_yellow]WARNING[/bold bright_yellow]"
    return "[bright_green]NORMAL[/bright_green]"


def severity_legend(inbound_threshold, has_website=False):
    return (f"Inbound limits {inbound_threshold} | CRITICAL at limit or higher | WARNING below limit (>0) | "
            "NORMAL 0 | ~ estimate, ? unverified | N/A Direct or Website")
