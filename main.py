import argparse
from rich.console import Console
from rich.panel import Panel
from rich.markdown import Markdown
from rich.prompt import Prompt, Confirm
from parser import load_logs
from analyzer import analyze, parse_severity

console = Console()

SEVERITY_COLORS = {
    "Critical": "bold red",
    "High":     "bold orange1",
    "Medium":   "bold yellow",
    "Low":      "bold green",
    "Unknown":  "dim",
}

def run(log_path, log_type, depth):
    console.print("\n[bold]IDS Threat Analyzer[/bold]\n", style="dim")
    logs = load_logs(log_path)
    line_count = len([l for l in logs.splitlines() if l.strip()])
    console.print(f"  Loaded [bold]{line_count}[/bold] log lines | Source: {log_type} | Depth: {depth}\n", style="dim")
    with console.status("[bold green]Analyzing with AI...[/bold green]", spinner="dots"):
        result = analyze(logs, log_type, depth)
    severity = parse_severity(result)
    color = SEVERITY_COLORS.get(severity, "white")
    console.print(Panel(f"[{color}]? {severity}[/{color}]", title="Overall Severity", expand=False))
    console.print(Markdown(result))

def interactive():
    console.print(Panel("[bold]IDS Threat Analyzer[/bold]\nAI-powered — NIDS + HIDS", style="cyan"))
    log_path = Prompt.ask("\nLog file path (leave blank for sample)", default="") or None
    log_type = Prompt.ask("Log source type", choices=["auto","network","host","firewall","auth","web"], default="auto")
    depth = Prompt.ask("Analysis depth", choices=["quick","standard","deep"], default="standard")
    run(log_path, log_type, depth)
    if Confirm.ask("\nRun another analysis?"):
        interactive()

def main():
    parser = argparse.ArgumentParser(description="AI-powered IDS log analyzer")
    parser.add_argument("--log", help="Path to log file")
    parser.add_argument("--type", default="auto", choices=["auto","network","host","firewall","auth","web"])
    parser.add_argument("--depth", default="standard", choices=["quick","standard","deep"])
    parser.add_argument("--interactive", action="store_true")
    args = parser.parse_args()
    if args.interactive:
        interactive()
    else:
        run(args.log, args.type, args.depth)

if __name__ == "__main__":
    main()

