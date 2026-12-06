def collapse_spaces(text):
    """Collapse runs of whitespace into a single space."""
    return " ".join(text.split())


def word_count(text):
    return len(text.split())


def last_word(text):
    parts = text.split()
    return parts[-1] if parts else ""
