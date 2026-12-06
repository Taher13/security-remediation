def safe_next(target, default="/"):
    """Return the post-login redirect target if it stays on this site."""
    if target and target.startswith("/"):
        return target
    return default
