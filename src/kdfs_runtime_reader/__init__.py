"""Offline runtime identification; specialized analyzers are intentionally separate."""

__version__ = "0.1.0"


def analyze(core, manifest=None, options=None):
    """Identify resident engines and prepare, but never execute, analysis requests."""
    from .reader import analyze as read_capture
    return read_capture(core, manifest, options)


__all__ = ["analyze", "__version__"]
