
from rich.console import Console
from rich.panel import Panel
from rich.text import Text

console = Console()

BANNER = r"""
  ___ __  __ __  __    _    ____ _   _ _        _  _____ _____
 |_ _|  \/  |  \/  |  / \  / ___| | | | |      / \|_   _| ____|
  | || |\/| | |\/| | / _ \| |   | |_| | |     / _ \ | | |  _|
  | || |  | | |  | |/ ___ \ |___|  _  | |___ / ___ \| | | |___
 |___|_|  |_|_|  |_/_/   \_\____|_| |_|_____/_/   \_\_| |_____|

       BLOCKCHAIN & WEB APPLICATION SECURITY
"""


def show_banner():
    console.print(
        Panel(
            Text(BANNER, style="bold cyan"),
            border_style="bright_blue",
            subtitle="[white]IMMACULATE SECURITY FRAMEWORK[/white]"
        )
    )

    console.print(
        "[bold cyan]IMMACULATE[/bold cyan] "
        "[white]V3.2.0[/white] "
        "[green]● READY[/green]"
    )

    console.print(
        "[dim]WEBSCAN | BLOCKCHAIN-WEB | SLITHER | RPCSCAN | APISCAN[/dim]\n"
    )
