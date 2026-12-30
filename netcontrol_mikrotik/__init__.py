"""NETCONTROL MikroTik RouterOS v7 connector and FastAPI adapter."""
from .connector import MikroTikConnector, RouterOSConfig, RouterOSAPIError, CapabilityError
from .api import build_routeros_router
from .registry import RouterRegistry, RouterNotFound, SecretConfigurationError
from .management_api import build_router_management_router
from .monitoring import MonitoringStore, collect_router_sample
from .monitoring_api import build_monitoring_router

__all__ = [
    "MikroTikConnector",
    "RouterOSConfig",
    "RouterOSAPIError",
    "CapabilityError",
    "build_routeros_router",
    "RouterRegistry",
    "RouterNotFound",
    "SecretConfigurationError",
    "build_router_management_router",
    "MonitoringStore",
    "collect_router_sample",
    "build_monitoring_router",
]

__version__ = "0.13.0"
from .traffic import TrafficAlertStore, derive_interface_rates
from .monitoring_service import MonitoringWorker
__all__ += ["TrafficAlertStore", "derive_interface_rates", "MonitoringWorker"]
__version__ = "0.14.0"
from .dashboard_api import build_dashboard_router
__all__ += ["build_dashboard_router"]
__version__ = "0.16.0"

from .devices import DeviceInventoryStore
__all__ += ["DeviceInventoryStore"]
__version__ = "0.25.0"

from .adapters import (RouterCapabilities, VendorModel, MODEL_CATALOG, normalize_mac, normalize_ip, normalize_device, identify_model)
from .adapter_registry import AdapterRegistry, AdapterNotSupported, default_adapter_registry
__all__ += ["RouterCapabilities", "VendorModel", "MODEL_CATALOG", "normalize_mac", "normalize_ip", "normalize_device", "identify_model", "AdapterRegistry", "AdapterNotSupported", "default_adapter_registry"]
__version__ = "0.17.0"
