import sqlite3
import sys
import json
import time

from pathlib import Path
from datetime import datetime

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich import box
# Project configuration
PROJECT_DIR = Path(__file__).resolve().parent.parent

if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

from monitoring.folder_manager import (
    add_folder,
    remove_folder,
    get_monitored_folders,
)
import json
from database.database import (
    create_database,
    insert_event,
    count_events,
    get_recent_events,
    count_events_older_than,
    delete_events_older_than,
    export_events_to_csv,
    search_events,
    get_event_statistics,
)
console = Console()

FOLDER_TO_WATCH = PROJECT_DIR / "test_watch"

ACTIVE_OBSERVERS = {}


# Event colours
EVENT_STYLES = {
    "CREATED": "green",
    "MODIFIED": "yellow",
    "DELETED": "red",
    "MOVED": "cyan",
}


def show_banner():
    """Display the E-SAG startup banner."""

    banner = Text()
    banner.append("E-SAG\n", style="bold bright_cyan")
    banner.append(
        "ENDPOINT SECURITY & ACCESS GUARD",
        style="bold white"
    )

    console.print()
    console.print(
        Panel(
            banner,
            subtitle="[bold green]FILE MONITORING SYSTEM[/]",
            border_style="bright_cyan",
            padding=(1, 4),
        )
    )


def show_event(event_type, timestamp, source_path,
               destination_path, is_directory):
    """Display a formatted file-system event."""

    style = EVENT_STYLES.get(event_type, "white")

    table = Table(
        box=box.ROUNDED,
        show_header=False,
        border_style=style,
        expand=True,
    )

    table.add_column("Field", style="bold white", width=18)
    table.add_column(
        "Details",
        style="white",
        overflow="fold",
        no_wrap=False,
    )

    table.add_row("Time", timestamp)
    table.add_row("File / Folder", source_path)

    if destination_path:
        table.add_row("Moved to", destination_path)

    table.add_row(
        "Type",
        "Directory" if is_directory else "File"
    )

    console.print(
        Panel(
            table,
            title=f"[bold {style}] {event_type} [/]",
            border_style=style,
        )
    )

class FileMonitorHandler(FileSystemEventHandler):
    """Handle file-system events and prevent duplicate notifications."""

    def __init__(self, duplicate_window=0.75):
        super().__init__()
        self.recent_events = {}
        self.duplicate_window = duplicate_window

    def record_event(self, event_type, event):
        event_key = (
            event_type,
            event.src_path,
            getattr(event, "dest_path", None),
            event.is_directory,
        )

        current_time = time.monotonic()

        # Remove expired entries to prevent unlimited memory growth.
        self.recent_events = {
            key: timestamp
            for key, timestamp in self.recent_events.items()
            if current_time - timestamp < self.duplicate_window
        }

        previous_time = self.recent_events.get(event_key)

        if previous_time is not None:
            console.print(
                "[dim yellow]Duplicate event ignored.[/]"
            )
            return

        self.recent_events[event_key] = current_time

        timestamp = datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )

        source_path = event.src_path
        destination_path = getattr(
            event, "dest_path", None
        )

        try:
            insert_event(
                timestamp,
                event_type,
                source_path,
                destination_path,
                event.is_directory,
            )

            console.print(
                "[bold green]✓ Event saved to database[/]"
            )

        except sqlite3.Error as error:
            console.print(
                f"[bold red]Database error: {error}[/]"
            )

        show_event(
            event_type,
            timestamp,
            source_path,
            destination_path,
            event.is_directory,
        )

    def on_created(self, event):
        self.record_event("CREATED", event)

    def on_modified(self, event):
        self.record_event("MODIFIED", event)

    def on_deleted(self, event):
        self.record_event("DELETED", event)

    def on_moved(self, event):
        self.record_event("MOVED", event)


def start_folder(folder_path):
    """Start monitoring a saved folder."""

    folder = Path(folder_path).expanduser().resolve()

    if folder not in get_monitored_folders():
        console.print(
            "[bold red]✗ Add this folder to the folder manager first.[/]"
        )
        return False

    if folder in ACTIVE_OBSERVERS:
        console.print(
            "[yellow]This folder is already being monitored.[/]"
        )
        return False

    observer = Observer()
    handler = FileMonitorHandler()

    try:
        observer.schedule(handler, str(folder), recursive=True)
        observer.start()

    except Exception as error:
        console.print(
            f"[bold red]Could not start monitoring: {error}[/]"
        )
        return False

    ACTIVE_OBSERVERS[folder] = observer

    console.print(
        f"[bold green]✓ Monitoring started:[/] {folder}"
    )
    return True


def stop_folder(folder_path):
    """Stop monitoring one folder."""

    folder = Path(folder_path).expanduser().resolve()
    observer = ACTIVE_OBSERVERS.get(folder)

    if observer is None:
        console.print(
            "[yellow]This folder is not currently monitored.[/]"
        )
        return False

    observer.stop()
    observer.join()

    del ACTIVE_OBSERVERS[folder]

    console.print(
        f"[bold yellow]Monitoring stopped:[/] {folder}"
    )
    return True


def start_all_folders():
    """Start monitoring all saved folders."""

    for folder in get_monitored_folders():
        start_folder(folder)


def stop_all_folders():
    """Stop every active observer."""

    for folder in list(ACTIVE_OBSERVERS.keys()):
        stop_folder(folder)


def show_folders():
    """Display saved monitored folders in a table."""

    folders = get_monitored_folders()

    table = Table(
        title="E-SAG | Monitored Folders",
        box=box.ROUNDED,
        border_style="bright_cyan",
    )

    table.add_column("#", style="dim", justify="right")

    table.add_column(
        "Folder Path",
        style="white",
        overflow="fold",
        no_wrap=False,
    )

    table.add_column("Status", justify="center")

    for index, folder in enumerate(folders, start=1):
        active = folder in ACTIVE_OBSERVERS

        status = (
            "[bold green]ACTIVE[/]"
            if active
            else "[yellow]INACTIVE[/]"
        )

        table.add_row(str(index), str(folder), status)

    if not folders:
        table.add_row("-", "No folders saved", "-")

    console.print(table)
def show_commands():
    """Display available commands."""

    table = Table(
        title="Available Commands",
        box=box.SIMPLE,
        border_style="bright_cyan",
    )

    table.add_column("Command", style="bold cyan")
    table.add_column("Description", style="white")

    table.add_row("add <folder_path>", "Add and monitor a folder")
    table.add_row("remove <folder_path>", "Stop and remove a folder")
    table.add_row("list", "Show saved monitored folders")
    table.add_row("export", "Export event history to CSV")
    table.add_row("quit", "Stop the monitoring system")
    table.add_row("search <keyword>", "Search stored file events")
    console.print(table)
def show_dashboard():
    """Display event statistics and recent activity."""

    total = count_events()
    recent_events = get_recent_events(5)
    statistics = get_event_statistics()

    console.print()

    # System overview
    stats = Table(
        title="E-SAG | SYSTEM OVERVIEW",
        box=box.ROUNDED,
        border_style="bright_cyan",
        expand=True,
    )
    stats.add_column("Metric", style="bold white")
    stats.add_column("Value", justify="center")
    stats.add_row("Total recorded events", str(total))
    stats.add_row("Recent events displayed", str(len(recent_events)))

    console.print(stats)

    # Event statistics
    event_stats = Table(
        title="Event Statistics",
        box=box.ROUNDED,
        border_style="bright_cyan",
        expand=True,
    )
    event_stats.add_column("Event Type", style="bold")
    event_stats.add_column("Total", justify="right")

    for event_type, total_count in statistics.items():
        style = EVENT_STYLES.get(event_type, "white")
        event_stats.add_row(
            f"[{style}]{event_type}[/]",
            str(total_count),
        )

    console.print(event_stats)

    # Recent file activity
    activity = Table(
        title="Recent File Activity",
        box=box.ROUNDED,
        border_style="bright_cyan",
        expand=True,
    )
    activity.add_column("Time", style="dim")
    activity.add_column("Event", style="bold")
    activity.add_column("File", overflow="fold")

    for event in recent_events:
        timestamp = str(event[1])
        event_type = event[2]
        source = Path(event[3]).name
        destination = event[4]

        style = EVENT_STYLES.get(event_type, "white")
        filename = source

        if destination:
            filename += f" -> {Path(destination).name}"

        activity.add_row(
            timestamp,
            f"[{style}]{event_type}[/]",
            filename,
        )

    if not recent_events:
        activity.add_row("-", "No events yet", "-")

    console.print(activity)
def run_event_retention():
    """Clean up expired events only when retention is enabled."""

    config_path = PROJECT_DIR / "config.json"

    try:
        with open(config_path, "r", encoding="utf-8") as file:
            config = json.load(file)

        enabled = config.get("event_retention_enabled", False)
        retention_days = int(config.get("event_retention_days", 30))

        if retention_days < 1:
            raise ValueError("Retention period must be at least 1 day.")

        if not enabled:
            console.print(
                "[yellow]Event retention is disabled. No records deleted.[/]"
            )
            return

        expired_count = count_events_older_than(retention_days)

        console.print(
            f"[cyan]Found {expired_count} expired event records.[/]"
        )

        deleted_count = delete_events_older_than(retention_days)

        console.print(
            f"[green]Retention completed: {deleted_count} records deleted.[/]"
        )

    except (OSError, json.JSONDecodeError, ValueError, TypeError) as error:
        console.print(
            f"[bold red]Event retention skipped: {error}[/]"
        )
def search_event_history(keyword):
    """Search stored file events by path."""

    if not keyword.strip():
        console.print("[yellow]Please enter a search keyword.[/]")
        return

    from database.database import search_events

    try:
        events = search_events(keyword.strip(), limit=50)

        if not events:
            console.print("[yellow]No matching events found.[/]")
            return

        table = Table(
            title=f"Search Results: {keyword}",
            box=box.ROUNDED,
            border_style="bright_cyan",
        )

        table.add_column("ID", style="dim")
        table.add_column("Timestamp")
        table.add_column("Event", style="bold")
        table.add_column("File Path", overflow="fold")

        for event in events:
            table.add_row(
                str(event[0]),
                str(event[1]),
                str(event[2]),
                str(event[3]),
            )

        console.print(table)

    except sqlite3.Error as error:
        console.print(f"[red]Search failed: {error}[/]")       
def start_monitoring():
    create_database()
    run_event_retention()
    start_all_folders()

    show_banner()
    show_dashboard()

    console.print(
        "\n[bold green]● E-SAG monitoring system is running[/]"
    )

    show_commands()

    try:
        while True:
            command = console.input(
                "\n[bold bright_cyan]E-SAG[/] [white]> [/]"
            ).strip()

            if command.lower() == "quit":
                break

            elif command.lower() == "list":
                show_folders()

            elif command.lower().startswith("add "):
                folder_path = command[4:].strip()

                if add_folder(folder_path):
                    start_folder(folder_path)

            elif command.lower().startswith("remove "):
                folder_path = command[7:].strip()

                stop_folder(folder_path)
                remove_folder(folder_path)

            elif command.lower() == "export":
                output_path = PROJECT_DIR / "exports" / "file_events.csv"

                try:
                    exported_count = export_events_to_csv(output_path)

                    console.print(
                        f"[green]Exported {exported_count} events to:[/]"
                    )
                    console.print(f"[cyan]{output_path}[/]")

                except (OSError, sqlite3.Error) as error:
                    console.print(f"[red]Export failed: {error}[/]")

            elif command.lower().startswith("search "):
                keyword = command[7:].strip()
                search_event_history(keyword)

            else:
                console.print(
                    "[bold red]Unknown command.[/] "
                    "Use add, remove, list, search, export, or quit."
                )

    except KeyboardInterrupt:
        console.print(
            "\n[yellow]Stopping file monitoring...[/]"
        )

    finally:
        stop_all_folders()

        console.print(
            Panel(
                "[bold green]E-SAG monitoring stopped successfully.[/]",
                border_style="green",
            )
        )


if __name__ == "__main__":
    start_monitoring()
