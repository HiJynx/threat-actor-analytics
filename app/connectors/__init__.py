"""Connector registry. Every module in this package is imported at startup, and any
class decorated with ``@register`` becomes available to the scheduler, API and UI."""

import importlib
import logging
import pkgutil

from app.config import Settings

log = logging.getLogger(__name__)

REGISTRY: dict[str, type] = {}


def register(cls):
    if not cls.name:
        raise ValueError(f"{cls.__name__} must define a unique 'name'")
    REGISTRY[cls.name] = cls
    return cls


def load_connectors() -> None:
    for module in pkgutil.iter_modules(__path__):
        if module.name.startswith("_") or module.name == "base":
            continue
        try:
            importlib.import_module(f"{__name__}.{module.name}")
        except Exception:  # a broken plugin must not take the app down
            log.exception("Failed to load connector module %s", module.name)


def get_connector(name: str, settings: Settings):
    cls = REGISTRY.get(name)
    return cls(settings) if cls else None


def all_connectors(settings: Settings) -> list:
    return [cls(settings) for cls in REGISTRY.values()]
