
import re
import requests

from urllib.parse import urlparse


MAX_RESPONSE_SIZE = 2 * 1024 * 1024
TIMEOUT = 10

WALLET_INDICATORS = {
    "MetaMask": r"metamask",
    "WalletConnect": r"walletconnect",
    "Coinbase Wallet": r"coinbasewallet",
    "Ethers.js": r"ethers(?:\.min)?\.js",
    "Web3.js": r"web3(?:\.min)?\.js",
    "Solana Web3": r"@solana/web3\.js",
}

RPC_PATTERN = re.compile(
    r"""https?://[a-zA-Z0-9._-]+(?::\d{1,5})?
    (?:/[a-zA-Z0-9._~:/?#\[\]@!$&'()*+,;=%-]*)?""",
    re.VERBOSE | re.IGNORECASE
)

ADDRESS_PATTERN = re.compile(
    r"\b0x[a-fA-F0-9]{40}\b"
)

SOURCE_MAP_PATTERN = re.compile(
    r"sourceMappingURL\s*=\s*([^\s*]+)"
)

SECURITY_HEADERS = {
    "content-security-policy": "Missing Content Security Policy",
    "strict-transport-security": "Missing HSTS",
    "x-content-type-options": "Missing X-Content-Type-Options",
    "referrer-policy": "Missing Referrer Policy",
    "permissions-policy": "Missing Permissions Policy",
}


def finding(severity, title, evidence, recommendation):
    return {
        "severity": severity,
        "module": "BLOCKCHAIN-WEB",
        "title": title,
        "evidence": evidence,
        "recommendation": recommendation
    }


def normalize_target(target):
    target = target.strip()

    if "://" not in target:
        target = "https://" + target

    parsed = urlparse(target)

    if (
        parsed.scheme not in ("https", "http")
        or not parsed.hostname
        or parsed.username
        or parsed.password
    ):
        raise ValueError("Invalid website URL.")

    if parsed.port and not (1 <= parsed.port <= 65535):
        raise ValueError("Invalid target port.")

    if parsed.query or parsed.fragment:
        raise ValueError(
            "Supply a base website URL without query parameters or fragments."
        )

    return target.rstrip("/")


def fetch_page(target):
    session = requests.Session()

    session.headers.update({
        "User-Agent": "IMMACULATE/3.2 Security Assessment"
    })

    response = session.get(
        target,
        timeout=TIMEOUT,
        allow_redirects=True,
        verify=True,
        stream=True
    )

    try:
        if response.status_code >= 400:
            raise RuntimeError(
                f"Website returned HTTP {response.status_code}"
            )

        final_url = urlparse(response.url)
        original = urlparse(target)

        if (
            final_url.hostname != original.hostname
            or final_url.scheme != original.scheme
            or final_url.port != original.port
        ):
            raise RuntimeError(
                "Cross-origin redirect detected. "
                "Assessment stopped to avoid scanning another host."
            )

        if (
            response.headers.get("Content-Length")
            and int(response.headers["Content-Length"]) > MAX_RESPONSE_SIZE
        ):
            raise RuntimeError("Website response exceeds size limit.")

        chunks = []
        size = 0

        for chunk in response.iter_content(chunk_size=16384):
            size += len(chunk)

            if size > MAX_RESPONSE_SIZE:
                raise RuntimeError("Website response exceeds size limit.")

            chunks.append(chunk)

        content = b"".join(chunks)

        encoding = response.encoding or "utf-8"

        html = content.decode(encoding, errors="replace")

        return response, html

    finally:
        response.close()
        session.close()


def scan_blockchain_website(target):
    findings = []

    target = normalize_target(target)

    response, html = fetch_page(target)

    lowered = html.lower()

    # Transport security
    if response.url.startswith("http://"):
        findings.append(finding(
            "HIGH",
            "Website uses HTTP",
            response.url,
            "Configure HTTPS and enforce secure redirects."
        ))

    # Browser security headers
    headers = {
        key.lower(): value
        for key, value in response.headers.items()
    }

    for header, description in SECURITY_HEADERS.items():
        if header not in headers:
            findings.append(finding(
                "MEDIUM",
                description,
                header,
                "Review and configure the appropriate security header."
            ))

    # Wallet and Web3 technology indicators
    detected_wallets = []

    for name, pattern in WALLET_INDICATORS.items():
        if re.search(pattern, lowered):
            detected_wallets.append(name)

    if detected_wallets:
        findings.append(finding(
            "INFO",
            "Blockchain wallet integration indicators detected",
            ", ".join(detected_wallets),
            "Review wallet connection flows, origin validation "
            "and transaction approval safeguards."
        ))

    # RPC endpoints embedded in public HTML
    rpc_urls = set(RPC_PATTERN.findall(html))

    for rpc_url in sorted(rpc_urls):
        parsed_rpc = urlparse(rpc_url)

        if parsed_rpc.scheme == "http":
            findings.append(finding(
                "HIGH",
                "Insecure HTTP blockchain endpoint reference",
                parsed_rpc.hostname or "Unknown endpoint",
                "Use HTTPS for blockchain RPC communications."
            ))

        else:
            findings.append(finding(
                "INFO",
                "Public blockchain RPC reference detected",
                parsed_rpc.hostname or "Unknown endpoint",
                "Verify that the endpoint is intentionally public "
                "and apply appropriate rate limits and access controls."
            ))

    # Contract address indicators
    addresses = sorted(set(ADDRESS_PATTERN.findall(html)))

    if addresses:
        findings.append(finding(
            "INFO",
            "Smart contract address references detected",
            f"{len(addresses)} address reference(s)",
            "Verify that the referenced contracts match the intended "
            "network and deployment."
        ))

    # Source map references
    source_maps = SOURCE_MAP_PATTERN.findall(html)

    if source_maps:
        findings.append(finding(
            "LOW",
            "Source map reference detected",
            f"{len(source_maps)} source map reference(s)",
            "Review whether publishing source maps is intentional "
            "and whether they contain sensitive development information."
        ))

    # Insecure form actions
    insecure_forms = re.findall(
        r'<form\b[^>]*\baction\s*=\s*["\']http://[^"\']*["\']',
        html,
        re.IGNORECASE
    )

    if insecure_forms:
        findings.append(finding(
            "HIGH",
            "Insecure HTTP form action",
            f"{len(insecure_forms)} form(s) reference HTTP",
            "Ensure form submissions use HTTPS."
        ))

    return findings
