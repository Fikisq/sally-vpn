import os
from pathlib import Path

from alembic import context
from sqlalchemy import create_engine

root = Path(os.environ.get("DATA_DIR", "data")).absolute()
root.mkdir(parents=True, exist_ok=True)
engine = create_engine("sqlite:///" + (root / "bot.db").as_posix())
try:
    with engine.begin() as connection:
        context.configure(connection=connection)
        with context.begin_transaction():
            context.run_migrations()
finally:
    engine.dispose()
