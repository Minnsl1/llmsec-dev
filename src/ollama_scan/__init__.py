from importlib import metadata

__version__ = "1.2.0"


def get_version() -> str:
    """Installed package version, falling back to ``__version__`` when there is no metadata."""
    try:
        return metadata.version("ollama-scan")
    except metadata.PackageNotFoundError:
        return __version__


def main() -> None:
    print("Hello from ollama-scan!")
