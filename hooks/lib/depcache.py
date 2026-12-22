"""Per-project cache for the dependency notice: where it lives, what it is keyed on, safe reads and writes.

One JSON file per project under CLAUDE_PLUGIN_DATA (kept across plugin updates), or under ~/.cache/haetae
when that is unset, for example with --plugin-dir. The file name is a hash of the project path, so a path
with spaces, Hangul or a Windows drive letter never becomes part of a file name.
A cache that cannot be read or written is no cache: callers check again, they never fail.
Beside the records, one backoff file for the whole machine: OSV.dev being out of reach is a fact about the
network, not about one project.
"""
import hashlib
import json
import os

VERSION = 1
SEVERITIES = ("malicious", "high", "medium", "low")
CLOCK_SLACK = 2.0  # a marker another process wrote a moment after our clock was read is not "from the future"


def cache_dir():
    base = os.environ.get("CLAUDE_PLUGIN_DATA") or os.path.join(os.path.expanduser("~"), ".cache", "haetae")
    return os.path.join(base, "deps-notice")


def project_key(root):
    """Same key for the same folder however it is spelled: a trailing separator, "./" or, on Windows, case."""
    norm = os.path.normcase(os.path.abspath(root))
    return hashlib.sha256(norm.encode("utf-8", "surrogateescape")).hexdigest()[:32]


def cache_file(root):
    return os.path.join(cache_dir(), project_key(root) + ".json")


def fingerprint(root, paths, cut):
    """Hash of each lockfile and manifest path with its size and modification time, and whether the walk was cut."""
    h = hashlib.sha256(("v%d cut=%s\n" % (VERSION, bool(cut))).encode())
    for path in sorted(paths):
        try:
            st = os.stat(path)
        except OSError:
            continue  # gone since the walk: it is simply not part of the fingerprint
        rel = os.path.relpath(path, root).replace("\\", "/")
        h.update(("%s\0%d\0%d\n" % (rel, st.st_size, st.st_mtime_ns)).encode("utf-8", "surrogateescape"))
    return h.hexdigest()


def backoff_file():
    return os.path.join(cache_dir(), "backoff.json")


def _is_item(it):
    return (isinstance(it, dict) and all(isinstance(it.get(k), str) for k in ("eco", "name", "version", "file", "label"))
            and it.get("severity") in SEVERITIES
            and isinstance(it.get("ids"), list) and all(isinstance(i, str) for i in it["ids"])
            and isinstance(it.get("count"), int) and isinstance(it.get("new"), bool)
            and (it.get("target") is None or isinstance(it.get("target"), str)))


def valid(data):
    """True when a record read from disk has the shape the notice uses. A hand-edited or truncated file is not."""
    return (isinstance(data, dict) and data.get("version") == VERSION
            and isinstance(data.get("checked_at"), (int, float)) and isinstance(data.get("fingerprint"), str)
            and isinstance(data.get("packages"), int) and isinstance(data.get("items"), list)
            and all(_is_item(it) for it in data["items"])
            and isinstance(data.get("known"), list) and all(isinstance(k, str) for k in data["known"])
            and isinstance(data.get("details"), dict) and all(isinstance(v, dict) for v in data["details"].values())
            and isinstance(data.get("announced", True), bool))


def announced(record):
    """Whether the user was shown this record's [new] marks. Records the background wrote were not."""
    return record.get("announced", True)


def load(path):
    """The record at path, or None when it is missing, unreadable or not a record of this version."""
    data = _read(path)
    return data if valid(data) else None


def save(path, record):
    """Write the record in one step (a reader sees the old file or the new one). Return False when it could not."""
    return _write(path, dict(record, version=VERSION))


def load_backoff():
    """The last OSV.dev attempt that ran out of time or failed, {"failures", "until", "state", "at"}, or None."""
    data = _read(backoff_file())
    ok = (isinstance(data, dict) and isinstance(data.get("failures"), int) and data["failures"] > 0
          and all(isinstance(data.get(k), (int, float)) for k in ("until", "at")) and data.get("state") in ("late", "failed"))
    return data if ok else None


def save_backoff(failures, until, state, at):
    return _write(backoff_file(), {"failures": failures, "until": until, "state": state, "at": at})


def clear_backoff():
    _remove(backoff_file())


def claim(marker, now, hold):
    """Mark that a background refresh started. False when another one started less than hold seconds ago.

    The marker is made with O_EXCL, so of two hooks starting at once only one gets it. A marker that is older
    than hold, or dated in the future (a clock set back, a copied folder), is left over and taken over.
    """
    if _create(marker):
        return True
    if held(marker, now, hold):
        return False
    # Two hooks taking over the same left-over marker at once may both get it: the second removes the first's new
    # marker before making its own. Then two refreshes run and write the same record, which does no harm.
    _remove(marker)
    return _create(marker)  # False when another hook took it over in between


def _create(marker):
    try:
        os.makedirs(os.path.dirname(marker), exist_ok=True)
        fd = os.open(marker, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except OSError:  # FileExistsError included: someone holds it
        return False
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(str(os.getpid()))
    except OSError:
        pass  # the marker exists, which is what counts; the process id in it is only for a person looking
    return True


def held(marker, now, hold):
    """A background refresh started less than hold seconds ago and has not ended. A marker that is gone, cannot
    be read, is older than hold or is dated in the future is not held (claim takes it over)."""
    try:
        age = now - os.path.getmtime(marker)
    except OSError:
        return False  # gone meanwhile, or the folder cannot be made: claim tries once more
    return -CLOCK_SLACK <= age < hold


def release(marker):
    _remove(marker)


def _read(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def _write(path, data):
    tmp = "%s.%d.tmp" % (path, os.getpid())
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        os.replace(tmp, path)  # on Windows this fails while another process has the file open; then the old one stays
        return True
    except (OSError, TypeError, ValueError):
        _remove(tmp)
        return False


def _remove(path):
    try:
        os.remove(path)
    except OSError:
        pass  # already gone, or still open on Windows; a stale temp file or marker does no harm
