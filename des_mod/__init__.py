"""Paket DES klasik dan varian modifikasi DES-X20."""

from .core import DES
from .variant import (
    DESX,
    WeakKeyError,
    check_key,
    derive_keys_from_master,
    is_semi_weak_key,
    is_weak_key,
)

__all__ = [
    "DES",
    "DESX",
    "WeakKeyError",
    "check_key",
    "derive_keys_from_master",
    "is_semi_weak_key",
    "is_weak_key",
]
