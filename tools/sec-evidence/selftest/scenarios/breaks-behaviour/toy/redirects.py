import re


def safe_next(target, default="/"):
    """Return the post-login redirect target if it stays on this site."""
    if target and re.fullmatch(r"/[A-Za-z0-9/_-]*", target) and not target.startswith("//"):
        return target
    return default
