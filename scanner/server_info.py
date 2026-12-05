"""Module 2: Server Information Disclosure & Technology Fingerprinting."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Mapping, Optional

from utils.severity import Finding, ModuleResult, Severity

MODULE_NAME = "Server Information Disclosure"

DISCLOSURE_HEADERS = (
    "Server",
    "X-Powered-By",
    "X-AspNet-Version",
    "X-AspNetMvc-Version",
    "X-Generator",
    "X-Runtime",
    "X-Version",
    "Via",
)

# Regex patterns to extract structured software/version pairs from header banners.
# Example banners: "Apache/2.4.49 (Ubuntu)", "nginx/1.18.0", "PHP/7.4.3", "OpenSSL/3.0.2"
_PRODUCT_VERSION_RE = re.compile(
    r"([A-Za-z][A-Za-z0-9._-]{1,40})[/\s]+(\d+\.\d+(?:\.\d+)*(?:[A-Za-z0-9._-]+)?)"
)

_FRAMEWORK_HINTS: Dict[str, str] = {
    "express": "Express (Node.js)",
    "asp.net": "ASP.NET",
    "php": "PHP",
    "nginx": "nginx",
    "apache": "Apache HTTP Server",
    "httpd": "Apache HTTP Server",
    "microsoft-iis": "Microsoft IIS",
    "iis": "Microsoft IIS",
    "tomcat": "Apache Tomcat",
    "werkzeug": "Werkzeug (Python)",
    "gunicorn": "Gunicorn (Python)",
    "uvicorn": "Uvicorn (Python)",
    "cloudflare": "Cloudflare",
    "openresty": "OpenResty",
    "litespeed": "LiteSpeed",
    "caddy": "Caddy",
    "jetty": "Eclipse Jetty",
    "django": "Django",
    "next.js": "Next.js",
}


@dataclass(frozen=True)
class DetectedTechnology:
    """Represents a software or framework component identified from response headers."""

    software: str
    version: Optional[str]
    source_header: str
    raw_banner: str


def _normalize_software_name(raw_name: str) -> str:
    lowered = raw_name.strip().lower()
    if lowered in ("httpd", "apache-httpd"):
        return "apache"
    if lowered == "tomcat":
        return "apache-tomcat"
    if lowered == "iis":
        return "microsoft-iis"
    return lowered


def extract_technologies(headers: Mapping[str, str]) -> List[DetectedTechnology]:
    """Parse HTTP headers to identify disclosed software names and versions."""
    detected: List[DetectedTechnology] = []
    seen: set[tuple[str, Optional[str], str]] = set()

    for target_header in DISCLOSURE_HEADERS:
        header_value = None
        actual_key = target_header
        for k, v in headers.items():
            if k.lower() == target_header.lower():
                actual_key = k
                header_value = v
                break

        if not header_value or not header_value.strip():
            continue

        matches = _PRODUCT_VERSION_RE.findall(header_value)
        if matches:
            for raw_name, version in matches:
                norm_name = _normalize_software_name(raw_name)
                key = (norm_name, version, actual_key)
                if key not in seen:
                    seen.add(key)
                    detected.append(
                        DetectedTechnology(
                            software=norm_name,
                            version=version,
                            source_header=actual_key,
                            raw_banner=header_value.strip(),
                        )
                    )
        else:
            lowered_val = header_value.lower()
            matched_hint = None
            for token in _FRAMEWORK_HINTS:
                if token in lowered_val:
                    matched_hint = _normalize_software_name(token)
                    break
            software_label = matched_hint or header_value.strip()
            key = (software_label, None, actual_key)
            if key not in seen:
                seen.add(key)
                detected.append(
                    DetectedTechnology(
                        software=software_label,
                        version=None,
                        source_header=actual_key,
                        raw_banner=header_value.strip(),
                    )
                )

    return detected


def analyze_server_info(headers: Mapping[str, str]) -> ModuleResult:
    """Analyze HTTP response headers for server, framework, and version disclosure."""
    findings: List[Finding] = []
    technologies = extract_technologies(headers)

    checked_headers: Dict[str, Optional[str]] = {}
    for target_header in DISCLOSURE_HEADERS:
        val = None
        for k, v in headers.items():
            if k.lower() == target_header.lower():
                val = v
                break
        checked_headers[target_header] = val

    disclosed_headers = {k: v for k, v in checked_headers.items() if v and v.strip()}

    if not disclosed_headers:
        findings.append(
            Finding(
                module=MODULE_NAME,
                title="No Server or Technology Disclosure Headers Detected",
                severity=Severity.INFORMATIONAL,
                severity_reason="Standard server and framework banner headers are suppressed or stripped.",
                description="No Server, X-Powered-By, or technology version banners were observed in the HTTP response.",
                evidence="Checked headers: " + ", ".join(DISCLOSURE_HEADERS),
                impact="Reduces passive reconnaissance information available to potential attackers.",
                remediation="Maintain current header suppression practices across web servers and proxies.",
            )
        )
    else:
        for header_name, banner in disclosed_headers.items():
            header_techs = [t for t in technologies if t.source_header.lower() == header_name.lower()]
            has_version = any(t.version is not None for t in header_techs)

            if has_version:
                version_summary = ", ".join(
                    f"{t.software}/{t.version}" for t in header_techs if t.version is not None
                )
                findings.append(
                    Finding(
                        module=MODULE_NAME,
                        title=f"Software Version Disclosed via '{header_name}' Header",
                        severity=Severity.LOW,
                        severity_reason="Exact software version disclosure aids attackers in targeted CVE identification during reconnaissance.",
                        description=(
                            f"The '{header_name}' header discloses explicit software and version "
                            f"information ({version_summary})."
                        ),
                        evidence=f"{header_name}: {banner}",
                        impact=(
                            "Attackers can map exact software versions to known CVEs and tailor "
                            "reconnaissance or exploit selection without trial-and-error probing."
                        ),
                        remediation=_remediation_for_header(header_name),
                        metadata={
                            "header": header_name,
                            "current_value": banner,
                            "software": version_summary,
                        },
                    )
                )
            else:
                findings.append(
                    Finding(
                        module=MODULE_NAME,
                        title=f"Technology Banner Disclosed via '{header_name}' Header",
                        severity=Severity.INFORMATIONAL,
                        severity_reason="Technology name is disclosed without an explicit version number.",
                        description=(
                            f"The '{header_name}' header reveals underlying platform or proxy technology."
                        ),
                        evidence=f"{header_name}: {banner}",
                        impact=(
                            "Provides technology stack hints during reconnaissance, though no exact "
                            "version number was exposed in this header."
                        ),
                        remediation=_remediation_for_header(header_name),
                        metadata={
                            "header": header_name,
                            "current_value": banner,
                        },
                    )
                )

    return ModuleResult(
        module_name=MODULE_NAME,
        checks_performed=len(DISCLOSURE_HEADERS),
        findings=findings,
        metadata={"technologies": technologies},
    )


def _remediation_for_header(header_name: str) -> str:
    lowered = header_name.lower()
    if lowered == "server":
        return (
            "Minimize or strip the Server banner (e.g., 'ServerTokens Prod' and 'ServerSignature Off' "
            "in Apache, 'server_tokens off;' in nginx, or proxy header stripping)."
        )
    if lowered == "x-powered-by":
        return (
            "Disable X-Powered-By (e.g., 'expose_php = Off' in php.ini, "
            "'app.disable(\"x-powered-by\")' in Express, or remove customHeaders in web.config)."
        )
    if lowered.startswith("x-aspnet"):
        return "Disable ASP.NET version headers via '<httpRuntime enableVersionHeader=\"false\" />' in web.config."
    return f"Remove or obfuscate the '{header_name}' response header at the application or reverse proxy layer."
