"""Text from a repository or from OSV.dev, made safe to put in a message for the user or for Claude.

A package name or a file path comes from files anyone can write, so it may hold a line break, an ANSI escape or
a bidirectional control character: a line break would start a line of its own in Claude's context, and the
others change what a terminal shows. Normal names and paths have none of these and pass unchanged.
"""
import re

CONTROL = re.compile(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]")
NOT_TOKEN = re.compile(r"[^A-Za-z0-9._:+~!-]")  # ! for a PEP 440 epoch (1!2.0); ids and versions use no others


def plain(text, limit=None):
    """text without control and bidirectional characters, cut to limit characters (ending in "...")."""
    text = CONTROL.sub("", str(text))
    if limit is not None and len(text) > limit:
        text = text[:max(limit - 3, 0)] + "..."
    return text


def token(text, limit=64):
    """An advisory id or a fixed version from OSV.dev, kept to the characters those use, cut to limit."""
    return NOT_TOKEN.sub("", str(text))[:limit]
