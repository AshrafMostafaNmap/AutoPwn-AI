"""Alembic environment. Database.migrate() passes the connection in."""
from __future__ import annotations

from alembic import context

from autopwn.db.tables import Base


def run() -> None:
    connection = context.config.attributes["connection"]
    context.configure(connection=connection, target_metadata=Base.metadata,
                      render_as_batch=connection.dialect.name == "sqlite", compare_type=True)
    with context.begin_transaction():
        context.run_migrations()


run()
