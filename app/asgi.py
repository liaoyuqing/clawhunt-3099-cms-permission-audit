"""Entry point for the ASGI server."""

from app.main import create_app

app = create_app()
