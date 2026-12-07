
import argparse

from rich.console import Console
from rich.table import Table
from rich.panel import Panel

from .banner import show_banner
from .core import run_assessment, calculate_summary
from .reporting.reporter import save_report

console = Console()


def main():
    parser = argparse.ArgumentParser(
        prog="immaculate",
        description="IMMACULATE V3.2 Security Framework"
    )

    parser.add_argument(
        "-t", "--target",
        help="Authorized website URL"
    )

    parser.add_argument(
        "-s", "--source",
        help="Local project directory"
    )

    parser.add_argument(
        "-c", "--contracts",
        help="Local Solidity project directory"
    )

    parser.add_argument(
        "--version",
        action="version",
        version="IMMACULATE 3.2.0"
    )

    args = parser.parse_args()

    show_banner()

    if not any([args.target, args.source, args.contracts]):
        parser.print_help()
        return

    console.print(
        Panel(
            "Only assess websites and source code that you own "
            "or have explicit permission to assess.",
            title="AUTHORIZATION NOTICE",
            border_style="yellow"
        )
    )

    if input("Confirm authorization. Type YES: ").strip() != "YES":
        console.print("[red]Assessment cancelled.[/red]")
        return

    try:
        console.print("\n[bold cyan]Starting IMMACULATE V3.2[/bold cyan]")

        findings = run_assessment(
            target=args.target,
            source=args.source,
            contracts=args.contracts
        )

        table = Table(title="IMMACULATE SECURITY FINDINGS")

        table.add_column("Severity")
        table.add_column("Module")
        table.add_column("Finding")
        table.add_column("Evidence")

        for item in findings:
            table.add_row(
                str(item.get("severity", "INFO")),
                str(item.get("module", "UNKNOWN")),
                str(item.get("title", "Finding")),
                str(item.get("evidence", "Unavailable"))
            )

        console.print(table)

        summary = calculate_summary(findings)

        console.print("\n[bold cyan]ASSESSMENT SUMMARY[/bold cyan]")

        for severity, count in summary.items():
            console.print(f"{severity}: {count}")

        json_file, html_file, sarif_file = save_report(
            args.target,
            findings
        )

        console.print("\n[green]Assessment completed.[/green]")
        console.print(f"JSON:  {json_file}")
        console.print(f"HTML:  {html_file}")
        console.print(f"SARIF: {sarif_file}")

    except (RuntimeError, ValueError, OSError) as error:
        console.print(f"\n[red]ASSESSMENT ERROR: {error}[/red]")


if __name__ == "__main__":
    main()
