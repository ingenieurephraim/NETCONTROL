"""Explicit adapter registry; unsupported vendors fail closed."""
from __future__ import annotations

from typing import Any, Callable


class AdapterNotSupported(LookupError):
    pass


class AdapterRegistry:
    def __init__(self) -> None:
        self._factories: dict[str, Callable[..., Any]] = {}

    def register(self, provider_id: str, factory: Callable[..., Any]) -> None:
        key = provider_id.strip().lower()
        if not key or not callable(factory):
            raise ValueError("A provider id and callable factory are required")
        if key in self._factories:
            raise ValueError(f"Adapter already registered: {key}")
        self._factories[key] = factory

    def create(self, provider_id: str, **config: Any) -> Any:
        key = provider_id.strip().lower()
        factory = self._factories.get(key)
        if factory is None:
            raise AdapterNotSupported(f"No operational adapter registered for provider: {key or 'unknown'}")
        return factory(**config)

    def providers(self) -> list[str]:
        return sorted(self._factories)


def default_adapter_registry() -> AdapterRegistry:
    from .connector import MikroTikConnector, RouterOSConfig
    registry = AdapterRegistry()
    registry.register("mikrotik-routeros", lambda **kwargs: MikroTikConnector(RouterOSConfig(**kwargs)))
    return registry
