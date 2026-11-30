"""GUI pages for Aegis."""

from .about import AboutPage
from .dashboard import DashboardPage
from .history import HistoryPage
from .monitor import MonitorPage
from .processes import ProcessesPage
from .quarantine import QuarantinePage
from .scan import ScanPage
from .settings import SettingsPage

PAGE_CLASSES = [
    DashboardPage,
    ScanPage,
    ProcessesPage,
    MonitorPage,
    QuarantinePage,
    HistoryPage,
    SettingsPage,
    AboutPage,
]

__all__ = [
    "AboutPage",
    "DashboardPage",
    "HistoryPage",
    "MonitorPage",
    "ProcessesPage",
    "QuarantinePage",
    "ScanPage",
    "SettingsPage",
    "PAGE_CLASSES",
]
