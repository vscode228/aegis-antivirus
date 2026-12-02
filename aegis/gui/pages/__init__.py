"""GUI pages for Aegis."""

from .about import AboutPage
from .audit import AuditPage
from .dashboard import DashboardPage
from .history import HistoryPage
from .monitor import MonitorPage
from .processes import ProcessesPage
from .protection import ProtectionPage
from .quarantine import QuarantinePage
from .scan import ScanPage
from .settings import SettingsPage

PAGE_CLASSES = [
    DashboardPage,
    ProtectionPage,
    ScanPage,
    ProcessesPage,
    AuditPage,
    MonitorPage,
    QuarantinePage,
    HistoryPage,
    SettingsPage,
    AboutPage,
]

__all__ = [
    "AboutPage",
    "AuditPage",
    "DashboardPage",
    "HistoryPage",
    "MonitorPage",
    "ProcessesPage",
    "ProtectionPage",
    "QuarantinePage",
    "ScanPage",
    "SettingsPage",
    "PAGE_CLASSES",
]
