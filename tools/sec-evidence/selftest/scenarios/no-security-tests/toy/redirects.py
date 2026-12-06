from urllib.parse import urlsplit


def safe_next(target, default="/"):
    """Return the post-login redirect target if it stays on this site."""
    if not target or not target.startswith("/") or target.startswith(("//", "/\\")):
        return default
    parts = urlsplit(target)
    if parts.scheme or parts.netloc:
        return default
    return target
