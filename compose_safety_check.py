#!/usr/bin/env python3
"""Explain a small set of risky Docker Compose settings to beginners."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


VERSION = "0.1.0"
SECRET_NAME = re.compile(r"(password|passwd|secret|token|api[_-]?key|private[_-]?key)", re.I)
WIDE_CAPABILITIES = {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE"}
DOCKER_SOCK = re.compile(r"(^|/)docker\.sock($|:)", re.I)


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    service: str
    title: str
    explanation: str
    suggestion: str


def finding(rule: str, severity: str, service: str, title: str, explanation: str, suggestion: str) -> Finding:
    return Finding(rule, severity, service, title, explanation, suggestion)


def _as_mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _mount_text(mount: Any) -> str:
    if isinstance(mount, str):
        return mount
    mount = _as_mapping(mount)
    source = str(mount.get("source", ""))
    target = str(mount.get("target", ""))
    return f"{source}:{target}"


def _image_is_unpinned(image: str) -> bool:
    """Return true for a tagless image or the mutable `latest` tag."""
    image = image.strip()
    if not image or "@sha256:" in image:
        return False
    last_component = image.rsplit("/", 1)[-1]
    if ":" not in last_component:
        return True
    return last_component.rsplit(":", 1)[-1].lower() == "latest"


def inspect_model(model: dict[str, Any]) -> list[Finding]:
    """Return findings from canonical Compose JSON without including raw values."""
    services = _as_mapping(model.get("services"))
    findings: list[Finding] = []

    for service_name, raw_service in sorted(services.items()):
        service = _as_mapping(raw_service)
        name = str(service_name)

        if service.get("privileged") is True:
            findings.append(finding(
                "CSC001", "high", name, "Privileged mode is enabled",
                "This gives the container broad access to host devices and kernel capabilities.",
                "Remove `privileged: true`. Add only the specific capability or device the service needs.",
            ))

        for namespace in ("network_mode", "pid", "ipc"):
            if str(service.get(namespace, "")).lower() == "host":
                findings.append(finding(
                    "CSC002", "high", name, f"Host {namespace.replace('_mode', '')} namespace is shared",
                    "Host namespace sharing weakens the isolation between this container and the host.",
                    "Remove the host namespace setting unless the workload has a documented requirement.",
                ))

        for mount in service.get("volumes", []) or []:
            text = _mount_text(mount)
            if DOCKER_SOCK.search(text):
                findings.append(finding(
                    "CSC003", "high", name, "Docker socket is mounted",
                    "Access to the Docker socket can allow control over the host's Docker daemon.",
                    "Avoid mounting the socket. If management access is required, use a narrowly scoped alternative.",
                ))
                break

        for capability in service.get("cap_add", []) or []:
            cap = str(capability).upper().removeprefix("CAP_")
            if cap in WIDE_CAPABILITIES:
                findings.append(finding(
                    "CSC004", "medium", name, f"Broad Linux capability added: {cap}",
                    "This capability grants extra kernel-level powers to the container.",
                    "Remove it or document why the service needs it; prefer the narrowest capability possible.",
                ))

        image = str(service.get("image", ""))
        if image and _image_is_unpinned(image):
            findings.append(finding(
                "CSC005", "medium", name, "Image version is not pinned",
                "An untagged image or the `latest` tag can resolve to different software on a later pull.",
                "Choose an explicit version tag. For release builds, consider pinning a verified digest.",
            ))

        for port in service.get("ports", []) or []:
            port = _as_mapping(port)
            host_ip = str(port.get("host_ip", "0.0.0.0"))
            published = str(port.get("published", ""))
            if published and host_ip not in {"127.0.0.1", "::1", "localhost"}:
                target = str(port.get("target", "?"))
                findings.append(finding(
                    "CSC006", "medium", name, f"Host port {published} is exposed beyond localhost",
                    f"The published port forwards host traffic to container port {target} on a non-loopback interface.",
                    "For local development, bind the host side to `127.0.0.1`, for example `127.0.0.1:8080:80`.",
                ))
                break

        environment = _as_mapping(service.get("environment"))
        for key, value in sorted(environment.items()):
            if not SECRET_NAME.search(str(key)) or value is None:
                continue
            # Compose interpolation is disabled for this check. Treat variable references
            # as references; never print the value even if it appears to be literal.
            findings.append(finding(
                "CSC007", "high", name, f"Potential secret in environment key `{key}`",
                "Environment values can be exposed through inspection, logs, or process diagnostics. The value is intentionally not shown.",
                "Remove secrets from the Compose file. Use a runtime secret store or a documented local-only secret file.",
            ))
            break

    return sorted(findings, key=lambda item: (item.severity, item.service, item.rule))


def load_compose(files: list[Path]) -> dict[str, Any]:
    if not shutil.which("docker"):
        raise RuntimeError("Docker CLI was not found. Install Docker Desktop or Docker Engine with the Compose plugin.")
    command = ["docker", "compose"]
    for file in files:
        if not file.is_file():
            raise RuntimeError(f"Compose file not found: {file}")
        command.extend(["-f", str(file)])
    command.extend(["config", "--format", "json", "--no-interpolate", "--no-env-resolution"])
    try:
        result = subprocess.run(command, check=False, capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired as error:
        raise RuntimeError("Docker Compose did not finish rendering the configuration within 30 seconds.") from error
    except OSError as error:
        raise RuntimeError("Could not start the Docker CLI.") from error
    if result.returncode != 0:
        # Do not echo Compose stderr; configuration errors can contain user-provided values.
        raise RuntimeError("Docker Compose could not render this configuration. Run `docker compose config` yourself to inspect the error locally.")
    try:
        model = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError("Docker Compose returned data that was not valid JSON. Update the Compose plugin and try again.") from error
    if not isinstance(model, dict):
        raise RuntimeError("Docker Compose returned an unexpected configuration shape.")
    return model


def render_text(findings: list[Finding], files: list[Path]) -> str:
    lines = [f"Compose Safety Check {VERSION}", f"Files: {', '.join(file.name for file in files)}"]
    if not findings:
        lines.extend(["", "No findings from the current beginner-focused rules."])
        return "\n".join(lines)
    labels = {"high": "HIGH", "medium": "MEDIUM", "low": "LOW"}
    for item in findings:
        lines.extend([
            "",
            f"[{labels.get(item.severity, item.severity.upper())}] {item.rule} · {item.service}: {item.title}",
            f"  Why: {item.explanation}",
            f"  Try: {item.suggestion}",
        ])
    lines.extend(["", f"{len(findings)} finding(s). This is a learning aid, not a complete security audit."])
    return "\n".join(lines)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Explain selected risky Docker Compose settings. Does not start containers.",
        epilog="Example: python3 compose_safety_check.py -f compose.yaml",
    )
    parser.add_argument("-f", "--file", action="append", type=Path, dest="files", help="Compose file (repeat to merge files in order)")
    parser.add_argument("--json", action="store_true", help="Print machine-readable findings without secret values")
    parser.add_argument("--version", action="version", version=f"Compose Safety Check {VERSION}")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv or sys.argv[1:])
    files = args.files or [Path("compose.yaml")]
    try:
        model = load_compose(files)
    except RuntimeError as error:
        if args.json:
            print(json.dumps({"error": str(error), "findings": []}))
        else:
            print(f"Error: {error}", file=sys.stderr)
        return 2

    results = inspect_model(model)
    if args.json:
        print(json.dumps({"version": VERSION, "files": [file.name for file in files], "findings": [asdict(item) for item in results]}, indent=2))
    else:
        print(render_text(results, files))
    return 1 if any(item.severity == "high" for item in results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
