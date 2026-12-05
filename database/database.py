import csv
import sqlite3

from pathlib import Path
from datetime import datetime, timedelta
from contextlib import contextmanager


# ============================================================
# DATABASE CONFIGURATION
# ============================================================

# Find the main E-SAG project folder
PROJECT_DIR = Path(__file__).resolve().parent.parent

# Database location
DATABASE_PATH = PROJECT_DIR / "database" / "file_events.db"


# ============================================================
# DATABASE CONNECTION MANAGEMENT
# ============================================================
@contextmanager
def get_connection():
    """Manage database connections and automatically initialize tables."""

    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        connection.execute("PRAGMA foreign_keys = ON")

        connection.execute("""
            CREATE TABLE IF NOT EXISTS file_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                source_path TEXT NOT NULL,
                destination_path TEXT,
                is_directory INTEGER NOT NULL DEFAULT 0
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS monitored_folders (
                folder_path TEXT PRIMARY KEY,
                added_at TEXT NOT NULL
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_event_type
            ON file_events(event_type)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_event_timestamp
            ON file_events(timestamp)
        """)

        connection.commit()

        yield connection

        # Save all changes made by the calling function
        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()

# ============================================================
# DATABASE INITIALIZATION
# ============================================================

def create_database():
    """Initialize the E-SAG database."""

    with get_connection():
        pass

    print("E-SAG database initialized successfully!")

    return DATABASE_PATH


# ============================================================
# FILE EVENT INSERTION
# ============================================================

def insert_event(
    timestamp,
    event_type,
    source_path,
    destination_path=None,
    is_directory=False
):
    """Save a file-system event into the database."""

    if not event_type or not str(event_type).strip():
        raise ValueError("Event type cannot be empty.")

    if not source_path:
        raise ValueError("Source path cannot be empty.")

    event_type = str(event_type).strip().upper()

    if isinstance(timestamp, datetime):
        timestamp = timestamp.strftime("%Y-%m-%d %H:%M:%S")
    elif not isinstance(timestamp, str) or not timestamp.strip():
        raise ValueError("A valid timestamp is required.")

    if not isinstance(is_directory, (bool, int)):
        raise ValueError("is_directory must be True or False.")

    with get_connection() as connection:

        cursor = connection.execute("""
            INSERT INTO file_events (
                timestamp,
                event_type,
                source_path,
                destination_path,
                is_directory
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            timestamp,
            event_type,
            str(source_path),
            str(destination_path) if destination_path is not None else None,
            int(bool(is_directory))
        ))

        return cursor.lastrowid


# ============================================================
# RETRIEVE RECENT EVENTS
# ============================================================

def get_recent_events(limit=20):
    """Return the most recent file events."""

    _validate_limit(limit)

    with get_connection() as connection:

        cursor = connection.execute("""
            SELECT *
            FROM file_events
            ORDER BY id DESC
            LIMIT ?
        """, (limit,))

        return cursor.fetchall()


# ============================================================
# RETRIEVE EVENTS BY TYPE
# ============================================================

def get_events_by_type(event_type, limit=50):
    """Retrieve events matching a specific event type."""

    _validate_limit(limit)

    if not event_type or not str(event_type).strip():
        raise ValueError("Event type cannot be empty.")

    event_type = str(event_type).strip().upper()

    with get_connection() as connection:

        cursor = connection.execute("""
            SELECT *
            FROM file_events
            WHERE event_type = ?
            ORDER BY id DESC
            LIMIT ?
        """, (event_type, limit))

        return cursor.fetchall()


# ============================================================
# SEARCH FILE EVENTS
# ============================================================

def search_events(path_keyword, limit=50):
    """Search event records using part of a file path."""

    _validate_limit(limit)

    if not path_keyword or not str(path_keyword).strip():
        raise ValueError("Search keyword cannot be empty.")

    keyword = str(path_keyword).strip()

    # Escape SQL LIKE wildcards so they are treated literally
    keyword = keyword.replace("\\", "\\\\")
    keyword = keyword.replace("%", "\\%")
    keyword = keyword.replace("_", "\\_")

    search_pattern = f"%{keyword}%"

    with get_connection() as connection:

        cursor = connection.execute("""
            SELECT *
            FROM file_events
            WHERE source_path LIKE ? ESCAPE '\\'
               OR destination_path LIKE ? ESCAPE '\\'
            ORDER BY id DESC
            LIMIT ?
        """, (search_pattern, search_pattern, limit))

        return cursor.fetchall()


# ============================================================
# CLEAR EVENT HISTORY
# ============================================================

def clear_event_history(confirm=False):
    """Clear event history only after explicit confirmation."""

    if confirm is not True:
        print("History was not cleared.")
        print("Call clear_event_history(confirm=True) to confirm.")
        return False

    with get_connection() as connection:

        connection.execute("""
            DELETE FROM file_events
        """)

    print("Event history cleared successfully!")

    return True


# ============================================================
# COUNT ALL EVENTS
# ============================================================

def count_events():
    """Return the total number of stored file events."""

    with get_connection() as connection:

        cursor = connection.execute("""
            SELECT COUNT(*)
            FROM file_events
        """)

        return cursor.fetchone()[0]


# ============================================================
# EVENT STATISTICS
# ============================================================

def get_event_statistics():
    """Return event counts grouped by event type."""

    statistics = {
        "CREATED": 0,
        "MODIFIED": 0,
        "DELETED": 0,
        "MOVED": 0
    }

    with get_connection() as connection:

        cursor = connection.execute("""
            SELECT event_type, COUNT(*)
            FROM file_events
            GROUP BY event_type
        """)

        results = cursor.fetchall()

    for event_type, total in results:

        # Also preserve any additional event types
        statistics[event_type] = total

    return statistics


# ============================================================
# COUNT OLD EVENTS
# ============================================================

def count_events_older_than(days):
    """Count events older than the specified number of days."""

    _validate_days(days)

    cutoff_date = datetime.now() - timedelta(days=days)
    cutoff_text = cutoff_date.strftime("%Y-%m-%d %H:%M:%S")

    with get_connection() as connection:

        cursor = connection.execute("""
            SELECT COUNT(*)
            FROM file_events
            WHERE timestamp < ?
        """, (cutoff_text,))

        return cursor.fetchone()[0]


# ============================================================
# DELETE OLD EVENTS
# ============================================================

def delete_events_older_than(days):
    """Delete events older than the specified number of days."""

    _validate_days(days)

    cutoff_date = datetime.now() - timedelta(days=days)
    cutoff_text = cutoff_date.strftime("%Y-%m-%d %H:%M:%S")

    with get_connection() as connection:

        cursor = connection.execute("""
            DELETE FROM file_events
            WHERE timestamp < ?
        """, (cutoff_text,))

        deleted_count = cursor.rowcount

    print(f"Deleted {deleted_count} old event records.")

    return deleted_count


# ============================================================
# MONITORED FOLDER MANAGEMENT
# ============================================================

def save_monitored_folder(folder_path):
    """Save a folder path in the database."""

    folder_path = str(
        Path(folder_path).expanduser().resolve()
    )

    with get_connection() as connection:

        cursor = connection.execute("""
            INSERT OR IGNORE INTO monitored_folders (
                folder_path,
                added_at
            )
            VALUES (?, ?)
        """, (
            folder_path,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ))

        return cursor.rowcount > 0


def delete_monitored_folder(folder_path):
    """Remove a saved folder path from the database."""

    folder_path = str(
        Path(folder_path).expanduser().resolve()
    )

    with get_connection() as connection:

        cursor = connection.execute("""
            DELETE FROM monitored_folders
            WHERE folder_path = ?
        """, (folder_path,))

        return cursor.rowcount > 0


def load_monitored_folders():
    """Return all saved monitored folder paths."""

    with get_connection() as connection:

        cursor = connection.execute("""
            SELECT folder_path
            FROM monitored_folders
            ORDER BY folder_path
        """)

        folders = [
            Path(row[0])
            for row in cursor.fetchall()
        ]

        return folders


# ============================================================
# EXPORT EVENTS TO CSV
# ============================================================

def export_events_to_csv(output_path):
    """Export all file events into a CSV report."""

    if not output_path:
        raise ValueError("Output path cannot be empty.")

    output_path = Path(output_path).expanduser()

    # Create output directory if necessary
    output_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with get_connection() as connection:

        cursor = connection.execute("""
            SELECT
                id,
                timestamp,
                event_type,
                source_path,
                destination_path,
                is_directory
            FROM file_events
            ORDER BY id ASC
        """)

        events = cursor.fetchall()

    with output_path.open(
        "w",
        newline="",
        encoding="utf-8-sig"
    ) as csv_file:

        writer = csv.writer(csv_file)

        writer.writerow([
            "ID",
            "Timestamp",
            "Event Type",
            "Source Path",
            "Destination Path",
            "Is Directory"
        ])

        writer.writerows(events)

    print(f"CSV report exported successfully: {output_path}")

    return len(events)


# ============================================================
# INPUT VALIDATION HELPERS
# ============================================================

def _validate_limit(limit):
    """Validate database query limits."""

    if (
        not isinstance(limit, int)
        or isinstance(limit, bool)
        or limit <= 0
    ):
        raise ValueError("Limit must be a positive integer.")


def _validate_days(days):
    """Validate retention period in days."""

    if (
        not isinstance(days, int)
        or isinstance(days, bool)
        or days <= 0
    ):
        raise ValueError("Days must be a positive integer.")


# ============================================================
# MAIN EXECUTION
# ============================================================

if __name__ == "__main__":

    create_database()

    print("\nDatabase location:")
    print(DATABASE_PATH)

    print("\nTotal stored events:")
    print(count_events())

    print("\nEvent statistics:")
    print(get_event_statistics())

    print("\nMonitored folders:")
    for folder in load_monitored_folders():
        print(folder)