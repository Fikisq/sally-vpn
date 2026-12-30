import pytest
from alembic import command
from alembic.config import Config

from vps_bot.db import Store


@pytest.fixture
async def db(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    command.upgrade(Config("alembic.ini"), "head")
    store = Store(tmp_path / "bot.db")
    yield store
    await store.engine.dispose()
