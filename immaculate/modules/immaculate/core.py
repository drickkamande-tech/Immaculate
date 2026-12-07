
from .modules.webscan import scan_web
from .modules.blockchain_web import scan_blockchain_website
from .modules.rpcscan import scan_rpc
from .modules.secretscan import scan_secrets
from .modules.apiscan import scan_api
from .modules.dependencyscan import scan_dependencies

from .modules.slither_engine import SlitherEngine
from .modules.finding_normalizer import normalize_slither_results


def run_assessment(target=None, source=None, contracts=None):
    findings = []

    if target:
        print("\n[+] WEBSCAN")
        findings.extend(scan_web(target))

        print("[+] BLOCKCHAIN-WEB SCANNER")
        findings.extend(scan_blockchain_website(target))

        print("[+] RPCSCAN")
        findings.extend(scan_rpc(target))

        print("[+] APISCAN")
        findings.extend(scan_api(target))

    if contracts:
        print("\n[+] SLITHER SMART CONTRACT ANALYSIS")

        engine = SlitherEngine()

        raw_results = engine.analyze(contracts)

        findings.extend(
            normalize_slither_results(raw_results)
        )

    if source:
        print("\n[+] SECRETSCAN")
        findings.extend(scan_secrets(source))

        print("[+] DEPENDENCYSCAN")
        findings.extend(scan_dependencies(source))

    return findings


def calculate_summary(findings):
    severities = [
        "CRITICAL",
        "HIGH",
        "MEDIUM",
        "LOW",
        "INFO"
    ]

    return {
        severity: sum(
            1 for item in findings
            if item.get("severity") == severity
        )
        for severity in severities
    }
