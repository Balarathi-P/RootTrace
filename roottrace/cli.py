from __future__ import annotations

import argparse
import json

from roottrace.agent import InvestigationAgent
from roottrace.models import InvestigationLimits
from roottrace.tools import load_case


def _build_real_provider(incident_id: str):
    """Build a real telemetry provider from environment variables.

    Returns the provider.  Prints a capability report to stderr before
    running so the user knows which backends are available.
    """
    import sys
    from roottrace.capability import check_capabilities
    from roottrace.config import ProviderConfig
    from roottrace.providers import RealTelemetryProvider

    config = ProviderConfig.from_env()
    report = check_capabilities(config)
    print(str(report), file=sys.stderr)
    return RealTelemetryProvider(config)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="roottrace", description="Plan a bounded incident investigation"
    )
    parser.add_argument("incident", nargs="?", default="checkout-latency")
    parser.add_argument("--max-tool-calls", type=int, default=5)
    parser.add_argument("--json", action="store_true")
    parser.add_argument(
        "--provider",
        choices=["fixture", "real"],
        default="fixture",
        help=(
            "telemetry source: 'fixture' (default) uses bundled JSON fixtures; "
            "'real' reads from Jaeger/Prometheus/OpenSearch via environment variables "
            "ROOTTRACE_JAEGER_URL, ROOTTRACE_PROMETHEUS_URL, ROOTTRACE_OPENSEARCH_URL"
        ),
    )
    args = parser.parse_args(argv)

    if args.provider == "real":
        # For real mode we still need an IncidentContext; load it from the
        # fixture so the incident metadata (service, window) is available.
        # The fixture source is not used to execute queries.
        incident, _fixture_source = load_case(args.incident)
        source = _build_real_provider(args.incident)
    else:
        incident, source = load_case(args.incident)

    state = InvestigationAgent(
        incident,
        source,
        InvestigationLimits(max_tool_calls=args.max_tool_calls),
    ).run()

    if args.json:
        print(state.model_dump_json(indent=2))
        return 0

    for plan in state.plans:
        action = plan.action.value if plan.action else "stop"
        print(f"[{plan.source.value}] {action}: {plan.reason}")
    if state.stop is not None and state.stop.reason is not None:
        print(f"stop: {state.stop.reason.value} ({state.stop.explanation})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
