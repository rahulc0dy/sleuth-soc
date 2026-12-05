"""SleuthSOC: evidence-grounded, read-only investigation of security alerts."""
from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("sleuthsoc")
except PackageNotFoundError:  # running from a source tree without installing
    __version__ = "0.0.0+unknown"
