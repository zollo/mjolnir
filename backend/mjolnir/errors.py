"""Domain errors raised by the service layer; main.py maps them to HTTP responses."""
from zollo_platform.errors import AppError as MjolnirError
from zollo_platform.errors import Conflict, Forbidden, Invalid, NotFound

__all__ = ["Conflict", "Forbidden", "Invalid", "MjolnirError", "NotFound"]
