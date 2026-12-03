from fastapi import Request
from sqlalchemy.orm import Session


def get_session(request: Request):
    with request.app.state.session_factory() as session:
        yield session


def get_execution_service(request: Request):
    return request.app.state.execution_service
