from collections.abc import Iterator
from typing import Annotated

from fastapi import Depends
from sqlmodel import Session

from firmrebugger.core.db import get_engine


def db_session() -> Iterator[Session]:
    with Session(get_engine(), expire_on_commit=False) as session:
        yield session


SessionDep = Annotated[Session, Depends(db_session)]
