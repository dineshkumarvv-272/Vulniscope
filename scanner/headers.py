"""Module 1: HTTP Security Header Analysis."""

from __future__ import annotations

import re
from typing import Dict, Mapping, Optional
from urllib.parse import urlparse

from utils.severity import Finding, ModuleResult, Severity

MODULE_NAME = "HTTP Security Header Analysis"


def _get_header_ci(headers: Mapping[str, str], target_name: str) -> Optional[str]:
    """Retrieve a header value case-insensitively."""
    lowered = target_name.lower()
    for key, value in headers.items():
        if key.lower() == lowered:
            return value
    return None


def _analyze_csp(value: Optional[str]) -> Finding:
    expected = "A restrictive Content-Security-Policy defining explicit trusted sources (e.g., default-src 'self'; object-src 'none'; frame-ancestors 'self')."
    remediation = (
        "Configure a Content-Security-Policy header restricting script, style, object, "
        "and frame sources. Avoid 'unsafe-inline', 'unsafe-eval', and wildcard '*' directives."
    )

    if not value or not value.strip():
        return Finding(
            module=MODULE_NAME,
            title="Missing Content-Security-Policy (CSP) Header",
            severity=Severity.MEDIUM,
            severity_reason="Missing CSP weakens defense-in-depth against Cross-Site Scripting (XSS) and data injection.",
            description="The HTTP response does not include a Content-Security-Policy header.",
            evidence="Header 'Content-Security-Policy' was absent from the HTTP response.",
            impact="Without CSP, browsers allow inline scripts and external resources by default, increasing the impact of XSS flaws.",
            remediation=remediation,
            metadata={
                "header": "Content-Security-Policy",
                "current_value": "Missing",
                "expected_behavior": expected,
            },
        )

    lowered = value.lower()
    weaknesses = []
    if "'unsafe-inline'" in lowered:
        weaknesses.append("'unsafe-inline'")
    if "'unsafe-eval'" in lowered:
        weaknesses.append("'unsafe-eval'")
    if re.search(r"(?:^|;\s*)(?:default-src|script-src)\s+[^;]*\*", lowered):
        weaknesses.append("wildcard '*'")
    if "http:" in lowered:
        weaknesses.append("insecure 'http:' source")

    if weaknesses:
        return Finding(
            module=MODULE_NAME,
            title="Weak Content-Security-Policy (CSP) Configuration",
            severity=Severity.MEDIUM if ("'unsafe-inline'" in weaknesses or "'unsafe-eval'" in weaknesses or "wildcard '*'" in weaknesses) else Severity.LOW,
            severity_reason=f"CSP is present but contains permissive directive(s): {', '.join(weaknesses)}.",
            description="Content-Security-Policy is configured with permissive directives that reduce XSS mitigation strength.",
            evidence=f"Content-Security-Policy: {value}",
            impact="Permissive directives such as 'unsafe-inline', 'unsafe-eval', or wildcards can allow attacker-controlled scripts to execute.",
            remediation=remediation,
            metadata={
                "header": "Content-Security-Policy",
                "current_value": value,
                "expected_behavior": expected,
            },
        )

    return Finding(
        module=MODULE_NAME,
        title="Content-Security-Policy (CSP) Header Configured",
        severity=Severity.INFORMATIONAL,
        severity_reason="CSP is present without obvious permissive wildcard or unsafe directives.",
        description="Content-Security-Policy header is configured on the response.",
        evidence=f"Content-Security-Policy: {value}",
        impact="Helps mitigate XSS, clickjacking, and unauthorized resource loading.",
        remediation="Periodically review CSP directives and consider enforcing reporting via report-to.",
        metadata={
            "header": "Content-Security-Policy",
            "current_value": value,
            "expected_behavior": expected,
        },
    )


def _analyze_hsts(value: Optional[str], is_https: bool) -> Finding:
    expected = "Strict-Transport-Security: max-age=31536000; includeSubDomains (over HTTPS)."
    remediation = (
        "Serve the application exclusively over HTTPS and configure "
        "'Strict-Transport-Security: max-age=31536000; includeSubDomains'."
    )

    if not is_https:
        return Finding(
            module=MODULE_NAME,
            title="Target Served Over Plaintext HTTP (HSTS Not Applicable)",
            severity=Severity.MEDIUM,
            severity_reason="Plaintext HTTP exposes traffic to interception; browsers ignore HSTS headers over HTTP.",
            description="The scanned endpoint uses HTTP rather than HTTPS, so transport encryption and HSTS enforcement are absent.",
            evidence=f"Scheme is http:// (Strict-Transport-Security header: {value or 'Missing'}).",
            impact="Traffic, cookies, and session tokens transmitted over plaintext HTTP may be intercepted or modified in transit.",
            remediation=remediation,
            metadata={
                "header": "Strict-Transport-Security",
                "current_value": value or "Missing (HTTP endpoint)",
                "expected_behavior": expected,
            },
        )

    if not value or not value.strip():
        return Finding(
            module=MODULE_NAME,
            title="Missing Strict-Transport-Security (HSTS) Header",
            severity=Severity.MEDIUM,
            severity_reason="Missing HSTS over HTTPS allows initial plaintext HTTP downgrade or SSL-stripping risks.",
            description="The HTTPS response does not specify a Strict-Transport-Security header.",
            evidence="Header 'Strict-Transport-Security' was absent from the HTTPS response.",
            impact="Users visiting via plain HTTP before redirection may be vulnerable to man-in-the-middle downgrade attacks.",
            remediation=remediation,
            metadata={
                "header": "Strict-Transport-Security",
                "current_value": "Missing",
                "expected_behavior": expected,
            },
        )

    match = re.search(r"max-age\s*=\s*(\d+)", value, re.IGNORECASE)
    if not match:
        return Finding(
            module=MODULE_NAME,
            title="Invalid Strict-Transport-Security (HSTS) Header",
            severity=Severity.MEDIUM,
            severity_reason="HSTS header lacks a valid max-age directive.",
            description="Strict-Transport-Security is present but does not define a numeric max-age directive.",
            evidence=f"Strict-Transport-Security: {value}",
            impact="Browsers ignore malformed HSTS policies lacking max-age.",
            remediation=remediation,
            metadata={
                "header": "Strict-Transport-Security",
                "current_value": value,
                "expected_behavior": expected,
            },
        )

    max_age = int(match.group(1))
    if max_age < 15768000:
        return Finding(
            module=MODULE_NAME,
            title="Weak Strict-Transport-Security (HSTS) max-age",
            severity=Severity.LOW,
            severity_reason=f"HSTS max-age={max_age} is shorter than the recommended minimum of 15768000 seconds (6 months).",
            description="Strict-Transport-Security is configured with a short max-age duration.",
            evidence=f"Strict-Transport-Security: {value}",
            impact="Short max-age windows limit how long browsers remember to enforce HTTPS.",
            remediation=remediation,
            metadata={
                "header": "Strict-Transport-Security",
                "current_value": value,
                "expected_behavior": expected,
            },
        )

    if "includesubdomains" not in value.lower():
        return Finding(
            module=MODULE_NAME,
            title="Strict-Transport-Security (HSTS) Missing includeSubDomains",
            severity=Severity.LOW,
            severity_reason="HSTS max-age is strong, but subdomains are not covered by includeSubDomains.",
            description="Strict-Transport-Security does not include the includeSubDomains directive.",
            evidence=f"Strict-Transport-Security: {value}",
            impact="Subdomains remain susceptible to HTTP downgrade attacks unless independently covered.",
            remediation="Add '; includeSubDomains' to the Strict-Transport-Security header if all subdomains support HTTPS.",
            metadata={
                "header": "Strict-Transport-Security",
                "current_value": value,
                "expected_behavior": expected,
            },
        )

    return Finding(
        module=MODULE_NAME,
        title="Strict-Transport-Security (HSTS) Header Properly Configured",
        severity=Severity.INFORMATIONAL,
        severity_reason="HSTS enforces HTTPS with a strong max-age and includeSubDomains.",
        description="Strict-Transport-Security header is properly configured.",
        evidence=f"Strict-Transport-Security: {value}",
        impact="Instructs compliant browsers to communicate solely over HTTPS.",
        remediation="Maintain HTTPS across the domain and subdomains.",
        metadata={
            "header": "Strict-Transport-Security",
            "current_value": value,
            "expected_behavior": expected,
        },
    )


def _analyze_x_content_type_options(value: Optional[str]) -> Finding:
    expected = "X-Content-Type-Options: nosniff"
    remediation = "Set the response header 'X-Content-Type-Options: nosniff'."

    if not value or not value.strip():
        return Finding(
            module=MODULE_NAME,
            title="Missing X-Content-Type-Options Header",
            severity=Severity.LOW,
            severity_reason="Absence of nosniff permits MIME-type sniffing on certain legacy or misconfigured content types.",
            description="The HTTP response does not include X-Content-Type-Options.",
            evidence="Header 'X-Content-Type-Options' was absent from the HTTP response.",
            impact="Browsers may MIME-sniff non-executable responses and interpret them as active content such as JavaScript or HTML.",
            remediation=remediation,
            metadata={
                "header": "X-Content-Type-Options",
                "current_value": "Missing",
                "expected_behavior": expected,
            },
        )

    if value.strip().lower() != "nosniff":
        return Finding(
            module=MODULE_NAME,
            title="Invalid X-Content-Type-Options Header Value",
            severity=Severity.LOW,
            severity_reason="X-Content-Type-Options is set to an unrecognized value instead of 'nosniff'.",
            description="X-Content-Type-Options does not specify 'nosniff'.",
            evidence=f"X-Content-Type-Options: {value}",
            impact="Browsers ignore non-standard values and may still perform MIME sniffing.",
            remediation=remediation,
            metadata={
                "header": "X-Content-Type-Options",
                "current_value": value,
                "expected_behavior": expected,
            },
        )

    return Finding(
        module=MODULE_NAME,
        title="X-Content-Type-Options Header Properly Configured",
        severity=Severity.INFORMATIONAL,
        severity_reason="Header is explicitly set to 'nosniff'.",
        description="X-Content-Type-Options is configured to prevent MIME-type sniffing.",
        evidence=f"X-Content-Type-Options: {value}",
        impact="Prevents browsers from overriding declared Content-Type headers.",
        remediation="No action required.",
        metadata={
            "header": "X-Content-Type-Options",
            "current_value": value,
            "expected_behavior": expected,
        },
    )


def _analyze_x_frame_options(value: Optional[str], csp_value: Optional[str]) -> Finding:
    expected = "X-Frame-Options: DENY or SAMEORIGIN (complemented by CSP frame-ancestors)."
    remediation = "Set 'X-Frame-Options: DENY' (or 'SAMEORIGIN') and configure CSP 'frame-ancestors'."
    has_frame_ancestors = bool(csp_value and "frame-ancestors" in csp_value.lower())

    if not value or not value.strip():
        if has_frame_ancestors:
            return Finding(
                module=MODULE_NAME,
                title="Missing X-Frame-Options Header (Mitigated by CSP frame-ancestors)",
                severity=Severity.INFORMATIONAL,
                severity_reason="X-Frame-Options is absent, but CSP frame-ancestors provides modern clickjacking defense.",
                description="X-Frame-Options is missing while Content-Security-Policy includes frame-ancestors.",
                evidence=f"X-Frame-Options: Missing; CSP: {csp_value}",
                impact="Minimal impact for modern browsers; very old browsers rely on X-Frame-Options.",
                remediation="Optionally add 'X-Frame-Options: SAMEORIGIN' or 'DENY' for legacy browser compatibility.",
                metadata={
                    "header": "X-Frame-Options",
                    "current_value": "Missing (CSP frame-ancestors present)",
                    "expected_behavior": expected,
                },
            )

        return Finding(
            module=MODULE_NAME,
            title="Missing X-Frame-Options Header (Clickjacking Risk)",
            severity=Severity.MEDIUM,
            severity_reason="Neither X-Frame-Options nor CSP frame-ancestors is set, leaving pages embeddable in third-party frames.",
            description="The response lacks framing restrictions via X-Frame-Options or CSP frame-ancestors.",
            evidence="Header 'X-Frame-Options' is missing and CSP does not define 'frame-ancestors'.",
            impact="Attackers may embed application pages inside invisible iframes to perform UI redressing (clickjacking).",
            remediation=remediation,
            metadata={
                "header": "X-Frame-Options",
                "current_value": "Missing",
                "expected_behavior": expected,
            },
        )

    normalized = value.strip().upper()
    if normalized in ("DENY", "SAMEORIGIN"):
        return Finding(
            module=MODULE_NAME,
            title="X-Frame-Options Header Properly Configured",
            severity=Severity.INFORMATIONAL,
            severity_reason=f"X-Frame-Options is set to '{normalized}'.",
            description="X-Frame-Options restricts third-party framing.",
            evidence=f"X-Frame-Options: {value}",
            impact="Protects users against clickjacking in legacy and modern browsers.",
            remediation="Consider also specifying CSP 'frame-ancestors' for modern policy consistency.",
            metadata={
                "header": "X-Frame-Options",
                "current_value": value,
                "expected_behavior": expected,
            },
        )

    return Finding(
        module=MODULE_NAME,
        title="Weak or Deprecated X-Frame-Options Configuration",
        severity=Severity.LOW,
        severity_reason=f"X-Frame-Options value '{value}' is neither DENY nor SAMEORIGIN.",
        description="X-Frame-Options uses ALLOW-FROM (deprecated) or an invalid directive.",
        evidence=f"X-Frame-Options: {value}",
        impact="Modern browsers ignore ALLOW-FROM and unrecognized directives, weakening clickjacking protection.",
        remediation=remediation,
        metadata={
            "header": "X-Frame-Options",
            "current_value": value,
            "expected_behavior": expected,
        },
    )


def _analyze_x_xss_protection(value: Optional[str]) -> Finding:
    expected = "X-XSS-Protection: 0 (when a strong CSP is used) or omitted; avoid legacy '1' without mode=block."
    remediation = (
        "Prefer a strong Content-Security-Policy over X-XSS-Protection. "
        "If retained for legacy compatibility, set 'X-XSS-Protection: 0' to avoid browser XSS auditor bugs."
    )

    if not value or not value.strip():
        return Finding(
            module=MODULE_NAME,
            title="X-XSS-Protection Header Absent (Legacy Header)",
            severity=Severity.INFORMATIONAL,
            severity_reason="X-XSS-Protection is deprecated in modern browsers in favor of CSP.",
            description="The legacy X-XSS-Protection header is not present.",
            evidence="Header 'X-XSS-Protection' was absent from the HTTP response.",
            impact="No negative impact in modern browsers; legacy XSS auditors have been retired due to security flaws.",
            remediation="Ensure a strong Content-Security-Policy is enforced.",
            metadata={
                "header": "X-XSS-Protection",
                "current_value": "Missing (deprecated header)",
                "expected_behavior": expected,
            },
        )

    cleaned = value.strip().lower()
    if cleaned.startswith("1") and "mode=block" not in cleaned:
        return Finding(
            module=MODULE_NAME,
            title="Insecure Legacy X-XSS-Protection Configuration",
            severity=Severity.LOW,
            severity_reason="X-XSS-Protection is set to '1' without 'mode=block', which historically enabled selective script-blocking side channels in older browsers.",
            description="X-XSS-Protection enables the legacy XSS filter without mode=block.",
            evidence=f"X-XSS-Protection: {value}",
            impact="Older browsers using XSS auditors could be abused to selectively disable legitimate scripts.",
            remediation=remediation,
            metadata={
                "header": "X-XSS-Protection",
                "current_value": value,
                "expected_behavior": expected,
            },
        )

    return Finding(
        module=MODULE_NAME,
        title="Legacy X-XSS-Protection Header Present",
        severity=Severity.INFORMATIONAL,
        severity_reason="Legacy X-XSS-Protection header is configured safely or disabled ('0').",
        description="The deprecated X-XSS-Protection header is present in the HTTP response.",
        evidence=f"X-XSS-Protection: {value}",
        impact="Modern browsers ignore X-XSS-Protection; rely on CSP for XSS defense.",
        remediation=remediation,
        metadata={
            "header": "X-XSS-Protection",
            "current_value": value,
            "expected_behavior": expected,
        },
    )


def _analyze_referrer_policy(value: Optional[str]) -> Finding:
    expected = "Referrer-Policy: strict-origin-when-cross-origin, no-referrer, or same-origin."
    remediation = "Set 'Referrer-Policy: strict-origin-when-cross-origin' (or 'no-referrer' for sensitive apps)."
    safe_policies = {
        "no-referrer",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
    }

    if not value or not value.strip():
        return Finding(
            module=MODULE_NAME,
            title="Missing Referrer-Policy Header",
            severity=Severity.LOW,
            severity_reason="Missing Referrer-Policy relies on browser defaults, which may vary across older clients.",
            description="The HTTP response does not include a Referrer-Policy header.",
            evidence="Header 'Referrer-Policy' was absent from the HTTP response.",
            impact="Full URLs or query parameters could be leaked in Referer headers to third-party origins in older browsers.",
            remediation=remediation,
            metadata={
                "header": "Referrer-Policy",
                "current_value": "Missing",
                "expected_behavior": expected,
            },
        )

    tokens = [part.strip().lower() for part in value.split(",") if part.strip()]
    effective = tokens[-1] if tokens else ""
    if effective in safe_policies:
        return Finding(
            module=MODULE_NAME,
            title="Referrer-Policy Header Properly Configured",
            severity=Severity.INFORMATIONAL,
            severity_reason=f"Referrer-Policy uses safe policy '{effective}'.",
            description="Referrer-Policy limits referrer information sent to external origins.",
            evidence=f"Referrer-Policy: {value}",
            impact="Reduces leakage of sensitive URL paths and query parameters.",
            remediation="No action required.",
            metadata={
                "header": "Referrer-Policy",
                "current_value": value,
                "expected_behavior": expected,
            },
        )

    return Finding(
        module=MODULE_NAME,
        title="Permissive Referrer-Policy Header",
        severity=Severity.LOW,
        severity_reason=f"Referrer-Policy '{effective}' can leak full URL paths or cross-origin referrer data.",
        description="Referrer-Policy uses a permissive policy that may disclose URL paths or origins.",
        evidence=f"Referrer-Policy: {value}",
        impact="Sensitive URL paths, tokens, or internal endpoints could be exposed in Referer headers.",
        remediation=remediation,
        metadata={
            "header": "Referrer-Policy",
            "current_value": value,
            "expected_behavior": expected,
        },
    )


def _analyze_permissions_policy(value: Optional[str]) -> Finding:
    expected = "Permissions-Policy disabling unused browser features (e.g., geolocation=(), camera=(), microphone=())."
    remediation = (
        "Add a Permissions-Policy header explicitly restricting powerful browser APIs "
        "such as camera, microphone, geolocation, and payment."
    )

    if not value or not value.strip():
        return Finding(
            module=MODULE_NAME,
            title="Missing Permissions-Policy Header",
            severity=Severity.INFORMATIONAL,
            severity_reason="Permissions-Policy is a defense-in-depth hardening header; absence alone does not expose a direct exploit.",
            description="The HTTP response does not define a Permissions-Policy header.",
            evidence="Header 'Permissions-Policy' was absent from the HTTP response.",
            impact="Embedded third-party frames or injected scripts are not explicitly restricted from requesting browser features.",
            remediation=remediation,
            metadata={
                "header": "Permissions-Policy",
                "current_value": "Missing",
                "expected_behavior": expected,
            },
        )

    if "=*" in value.replace(" ", ""):
        return Finding(
            module=MODULE_NAME,
            title="Permissive Permissions-Policy Header",
            severity=Severity.LOW,
            severity_reason="Permissions-Policy contains wildcard '*' grants allowing any origin to access restricted APIs.",
            description="Permissions-Policy grants one or more features to all origins via '*'.",
            evidence=f"Permissions-Policy: {value}",
            impact="Third-party embedded content may access enabled sensitive browser features.",
            remediation="Replace wildcard '*' feature allowlists with explicit origins or '()'.",
            metadata={
                "header": "Permissions-Policy",
                "current_value": value,
                "expected_behavior": expected,
            },
        )

    return Finding(
        module=MODULE_NAME,
        title="Permissions-Policy Header Configured",
        severity=Severity.INFORMATIONAL,
        severity_reason="Permissions-Policy restricts browser feature access.",
        description="Permissions-Policy header is configured on the response.",
        evidence=f"Permissions-Policy: {value}",
        impact="Reduces risk of unauthorized browser API usage by embedded frames or scripts.",
        remediation="Review restricted features periodically as application needs evolve.",
        metadata={
            "header": "Permissions-Policy",
            "current_value": value,
            "expected_behavior": expected,
        },
    )


def analyze_headers(headers: Mapping[str, str], target_url: str) -> ModuleResult:
    """Analyze the 7 core HTTP security headers from a target response.

    Args:
        headers: HTTP response header mapping.
        target_url: Normalized target URL (used to determine HTTP vs HTTPS).

    Returns:
        ModuleResult containing findings for each evaluated header.
    """
    is_https = urlparse(target_url).scheme.lower() == "https"
    csp_val = _get_header_ci(headers, "Content-Security-Policy")
    hsts_val = _get_header_ci(headers, "Strict-Transport-Security")
    xcto_val = _get_header_ci(headers, "X-Content-Type-Options")
    xfo_val = _get_header_ci(headers, "X-Frame-Options")
    xxss_val = _get_header_ci(headers, "X-XSS-Protection")
    ref_val = _get_header_ci(headers, "Referrer-Policy")
    perm_val = _get_header_ci(headers, "Permissions-Policy")

    findings = [
        _analyze_csp(csp_val),
        _analyze_hsts(hsts_val, is_https=is_https),
        _analyze_x_content_type_options(xcto_val),
        _analyze_x_frame_options(xfo_val, csp_value=csp_val),
        _analyze_x_xss_protection(xxss_val),
        _analyze_referrer_policy(ref_val),
        _analyze_permissions_policy(perm_val),
    ]

    return ModuleResult(
        module_name=MODULE_NAME,
        checks_performed=7,
        findings=findings,
        metadata={"is_https": is_https},
    )
