"""The database: PostgreSQL on the server, SQLite for development and fast tests."""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from importlib import resources
from pathlib import Path

from sqlalchemy import URL, Engine, create_engine, event, make_url
from sqlalchemy.orm import Session, sessionmaker


def _sqlite_pragmas(connection, _record) -> None:
    cursor = connection.cursor()
    for pragma in ("foreign_keys=ON", "journal_mode=WAL", "busy_timeout=5000"):
        cursor.execute(f"PRAGMA {pragma}")
    cursor.close()


class Database:
    def __init__(self, engine: Engine):
        self.engine = engine
        self._sessions = sessionmaker(engine, expire_on_commit=False)

    @classmethod
    def open(cls, target: str | Path, *, migrate: bool = False) -> Database:
        """`target` is a URL, or the path of an SQLite file (any characters allowed)."""
        url = URL.create("sqlite", database=str(target)) if isinstance(target, Path) else make_url(target)
        if url.get_backend_name() == "sqlite":
            engine = create_engine(url)
            event.listen(engine, "connect", _sqlite_pragmas)
        else:
            engine = create_engine(url, pool_pre_ping=True, pool_size=5, max_overflow=5, pool_recycle=1800)
        db = cls(engine)
        if migrate:
            db.migrate()
        return db

    def _alembic(self):
        from alembic.config import Config
        config = Config()
        config.set_main_option("script_location", str(resources.files("autopwn.db").joinpath("migrations")).replace("%", "%%"))
        return config

    def migrate(self, revision: str = "head") -> None:
        from alembic import command
        with self.engine.begin() as connection:
            config = self._alembic()
            config.attributes["connection"] = connection
            command.upgrade(config, revision)

    def drift(self) -> list:
        """Differences between the tables in code and the database: [] when the migrations are complete."""
        from alembic.autogenerate import compare_metadata
        from alembic.runtime.migration import MigrationContext

        from .tables import Base
        with self.engine.connect() as connection:
            return compare_metadata(MigrationContext.configure(connection, opts={"compare_type": True}), Base.metadata)

    @contextmanager
    def session(self) -> Iterator[Session]:
        """One unit of work: committed on success, rolled back on any error."""
        with self._sessions() as s, s.begin():
            yield s

    def close(self) -> None:
        self.engine.dispose()
