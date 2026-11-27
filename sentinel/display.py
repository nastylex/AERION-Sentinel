from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text


console = Console()


def banner(version):
    console.print(
        Panel(
            Text("AERION SENTINEL", justify="center", style="bold red")
            + Text(f"\nLocal Network Intelligence · v{version}", justify="center", style="white"),
            border_style="red",
            padding=(1, 2),
        )
    )
    console.print(
        "[dim]Type 'help' to list commands. Monitor only networks you are authorized to inspect.[/dim]\n"
    )


def table(title, columns, rows):
    view = Table(title=title, border_style="red")
    for name in columns:
        view.add_column(str(name))
    for row in rows:
        view.add_row(*[Text(str(value)) for value in row])
    console.print(view)


def block(title, content):
    console.print(Panel(Text(str(content or "No information available.")), title=title, border_style="red"))


# Author: nastylex
