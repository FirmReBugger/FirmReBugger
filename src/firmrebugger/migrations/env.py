from alembic import context

from firmrebugger.core.db import get_engine
from firmrebugger.core.models import SQLModel

with get_engine().begin() as connection:
    context.configure(
        connection=connection,
        target_metadata=SQLModel.metadata,
        render_as_batch=True,
    )
    with context.begin_transaction():
        context.run_migrations()
