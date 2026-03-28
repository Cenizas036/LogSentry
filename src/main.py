"""LogSentry CLI."""
import click, time

@click.group()
def cli():
    """LogSentry — Log Analyzer & Anomaly Detection"""
    pass

@cli.command()
@click.argument("logfile")
@click.option("--pattern", default=None, help="Regex pattern to filter")
@click.option("--anomaly", is_flag=True, default=True)
@click.option("--security", is_flag=True, default=True)
def watch(logfile, pattern, anomaly, security):
    """Watch a log file in real-time."""
    from .analysis.log_analyzer import FileWatcher, LogAnomalyDetector, SecurityAnalyzer
    watcher = FileWatcher(logfile)
    detector = LogAnomalyDetector() if anomaly else None
    sec = SecurityAnalyzer() if security else None
    import re
    pat = re.compile(pattern, re.IGNORECASE) if pattern else None
    click.echo(f"👁️ Watching {logfile}...")
    try:
        while True:
            entries = watcher.read_new()
            for entry in entries:
                if pat and not pat.search(entry.message):
                    continue
                icon = {"error": "🔴", "warning": "🟡"}.get(entry.level, "⚪")
                click.echo(f"{icon} [{entry.level.upper()}] {entry.message[:120]}")
                if detector:
                    for a in detector.check(entry):
                        click.echo(f"  🚨 ANOMALY: {a['message']}")
                if sec:
                    for a in sec.analyze(entry):
                        click.echo(f"  🔒 SECURITY: {a['message']}")
            time.sleep(1)
    except KeyboardInterrupt:
        click.echo("\n✅ Stopped watching.")

@cli.command()
@click.argument("logfile")
@click.option("--detect-anomalies", is_flag=True)
def analyze(logfile, detect_anomalies):
    """Analyze a log file."""
    from pathlib import Path
    from .analysis.log_analyzer import LogParser
    parser = LogParser()
    lines = Path(logfile).read_text(errors="replace").split("\n")
    levels = {"error": 0, "warning": 0, "info": 0, "debug": 0}
    for line in lines:
        entry = parser.parse(line)
        if entry:
            levels[entry.level] = levels.get(entry.level, 0) + 1
    total = sum(levels.values())
    click.echo(f"\n📊 Log Analysis: {logfile}")
    click.echo(f"Total entries: {total}")
    for level, count in sorted(levels.items(), key=lambda x: x[1], reverse=True):
        bar = "█" * int(count / max(total, 1) * 40)
        click.echo(f"  {level:8s} {bar} {count}")

if __name__ == "__main__":
    cli()
