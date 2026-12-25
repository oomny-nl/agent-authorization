"""The grant register: which job in which run got a lease, recorded before the first write.

Per (repo, run, environment) the register binds the first `check_run_id`. A second deployment job
in the same run (a second call to deploy.yml, a matrix) therefore never gets a lease, not even
after the first one has been revoked. The reservation is committed (`BEGIN IMMEDIATE`,
`synchronous=FULL`) before the broker writes anything to Azure; a crash after that leaves the
binding in place, and the cleaner removes the lease after `expires`.

ponytail: SQLite on a volume of one broker instance. `claim()` stops a second instance on the same
volume (flock on a lock file next to the register); it does not see instances on another volume.
The upgrade path is a lease lock and table in Azure Storage or a database with the same
transaction.
"""

import fcntl
import os
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

ACTIVE = ("reserved", "issued")
_SCHEMA = """
CREATE TABLE IF NOT EXISTS grants (
    repo TEXT NOT NULL,
    run_id INTEGER NOT NULL,
    environment TEXT NOT NULL,
    check_run_id INTEGER NOT NULL,
    grant_id TEXT NOT NULL,
    principal TEXT NOT NULL,
    expires TEXT NOT NULL,
    status TEXT NOT NULL,
    PRIMARY KEY (repo, run_id, environment)
);
CREATE TABLE IF NOT EXISTS revoked (
    repo TEXT NOT NULL,
    run_id INTEGER NOT NULL,
    check_run_id INTEGER NOT NULL,
    PRIMARY KEY (repo, run_id, check_run_id)
)
"""


class RegisterError(RuntimeError):
    """The register denies the grant, or is unusable (then the broker denies as well)."""


@dataclass(frozen=True)
class Reservation:
    """One row from the register."""

    repo: str
    run_id: int
    environment: str
    check_run_id: int
    grant_id: str
    principal: str
    expires: datetime
    status: str


class Register:
    """An SQLite file; every operation is one transaction with its own connection."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._claim: int | None = None
        try:
            with closing(self._connect()) as db:
                db.executescript(_SCHEMA)
        except sqlite3.Error as error:
            raise RegisterError(f"Register {path} unusable: {error}") from error

    def claim(self) -> None:
        """Make this process the only broker on this register, until the process stops.

        Raises:
            RegisterError: another instance already holds the register.
        """
        lock = self._path.with_name(self._path.name + ".lock")
        fd = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            os.close(fd)
            raise RegisterError(
                f"Register {self._path} is in use by another broker instance ({lock}). "
                "Run exactly one broker per register."
            ) from error
        self._claim = fd

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self._path, isolation_level=None, timeout=10)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def reserve(self, r: Reservation) -> None:
        """Bind this job to (repo, run, environment), or resume the same grant.

        Raises:
            RegisterError: another job or request already has this run and environment.
        """
        try:
            with closing(self._connect()) as db:
                db.execute("BEGIN IMMEDIATE")
                removed = db.execute(
                    "SELECT 1 FROM revoked WHERE repo = ? AND run_id = ? AND check_run_id = ?",
                    (r.repo, r.run_id, r.check_run_id),
                ).fetchone()
                row = db.execute(
                    "SELECT check_run_id, grant_id, status FROM grants "
                    "WHERE repo = ? AND run_id = ? AND environment = ?",
                    (r.repo, r.run_id, r.environment),
                ).fetchone()
                if row is None and removed is None:
                    db.execute(
                        "INSERT INTO grants VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            r.repo,
                            r.run_id,
                            r.environment,
                            r.check_run_id,
                            r.grant_id,
                            r.principal,
                            r.expires.isoformat(),
                            "reserved",
                        ),
                    )
                db.execute("COMMIT")
        except sqlite3.Error as error:
            raise RegisterError(f"Register unusable: {error}") from error
        if removed is not None:
            raise RegisterError(
                f"Job {r.check_run_id} of run {r.run_id} has already been revoked; a new lease "
                "requires a new, approved run."
            )
        if row is not None and (row[0], row[1]) != (r.check_run_id, r.grant_id):
            raise RegisterError(
                f"Run {r.run_id} of {r.repo} already had a grant for {r.environment} "
                f"(job {row[0]}); every deployment job belongs in its own approved run."
            )
        if row is not None and row[2] == "revoked":
            raise RegisterError(
                f"Grant {row[1]} of run {r.run_id} has already been revoked; a new lease "
                "requires a new, approved run."
            )

    def mark(self, grant_id: str, status: str) -> None:
        """Set the status (issued, denied, rolled back, revoked); the binding stays."""
        try:
            with closing(self._connect()) as db:
                db.execute("UPDATE grants SET status = ? WHERE grant_id = ?", (status, grant_id))
        except sqlite3.Error as error:
            raise RegisterError(f"Register unusable: {error}") from error

    def revoke(self, repo: str, run_id: int, check_run_id: int) -> list[Reservation]:
        """Mark this job as revoked, also if it has not reserved anything yet.

        In one transaction with `reserve`: a reservation that comes after this is denied; one that
        came earlier is in the result. That way a revocation cannot miss a running grant.
        """
        key = (repo, run_id, check_run_id)
        try:
            with closing(self._connect()) as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute("INSERT OR IGNORE INTO revoked VALUES (?, ?, ?)", key)
                rows = db.execute(
                    "SELECT * FROM grants WHERE repo = ? AND run_id = ? AND check_run_id = ?",
                    key,
                ).fetchall()
                db.execute("COMMIT")
        except sqlite3.Error as error:
            raise RegisterError(f"Register unusable: {error}") from error
        return [_reservation(r) for r in rows]

    def _rows(self, sql: str, values: tuple[object, ...]) -> list[Reservation]:
        try:
            with closing(self._connect()) as db:
                rows = db.execute(sql, values).fetchall()
        except sqlite3.Error as error:
            raise RegisterError(f"Register unusable: {error}") from error
        return [_reservation(r) for r in rows]

    def active(self, principal: str, now: datetime) -> list[Reservation]:
        """Grants for this work identity that have not expired and are not revoked."""
        all_items = self._rows(
            "SELECT * FROM grants WHERE principal = ? AND status IN (?, ?)", (principal, *ACTIVE)
        )
        return [r for r in all_items if r.expires > now]


def _reservation(r: tuple) -> Reservation:
    return Reservation(r[0], r[1], r[2], r[3], r[4], r[5], datetime.fromisoformat(r[6]), r[7])
