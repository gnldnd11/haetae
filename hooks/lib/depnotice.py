"""Check, unasked, whether the dependency versions a project uses now have known vulnerabilities.

Runs at session start and when a lockfile changes. Reads lockfiles and manifests with scripts/deps.py and asks
OSV.dev under a hard deadline. One cache record per project (depcache) means most sessions need no network:
the record is reused while the files are unchanged and younger than TTL. Only package names and versions leave
the machine, as with /haetae:deps. Off with HAETAE_OFFLINE=1, HAETAE_DEPS_NOTICE=0, a private registry in the
npm, yarn or pip settings (registry.private_registry_near), or one that a lockfile or requirements file names
(depsources). Packages from git, a code host or a local path, Maven and Gradle packages when those fetch from a
repository of their own, Go modules behind a proxy of their own or named by GOPRIVATE, and crates when Cargo.lock
names a registry other than crates.io are left out (depsources).
An attempt that runs out of time or cannot reach OSV.dev (network_failure) is recorded, and for BACKOFF_FIRST
seconds after it, doubled with each failure in a row up to BACKOFF_MAX, the hooks do not ask OSV.dev: they use the
last record and leave the asking to the background refresh, so a blocked network costs one wait, not one per session.
Files too slow to read go to the background refresh as well, and while it runs (its marker is held) the hooks do
not read them again: they use the last record.

The caller (hooks/session_start.py) must end its process with os._exit when a check thread is still running:
a lookup stuck in DNS ignores socket timeouts, and the interpreter would wait for it on exit.
"""
import os
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.error

import deps
import depcache
import depsources
from hookio import folders_up
from registry import private_registry_near

TTL = 4 * 3600  # seconds a check is reused while no lockfile or manifest changed
NET_SECONDS = 5.0  # all OSV.dev requests of one session check together
BACKGROUND_SECONDS = 90.0  # the detached refresh that runs after a session check ran out of time
REFRESH_SECONDS = 2 * BACKGROUND_SECONDS  # that run as a whole, reading and OSV.dev; its marker holds as long
WALK_SECONDS = 0.5
PARSE_SECONDS = 1.0  # both reads of a 20,000-package package-lock.json take about 0.1 s; past this, the background
MAX_DIRS = 3000  # a monorepo or a home folder as project root must not hold the session up
MAX_FILES = 200
WATCH_NAMES = tuple(deps.PARSERS) + ("requirements.txt",)  # the FileChanged matcher in hooks.json, same order
BACKOFF_FIRST = 3600.0  # after an attempt that ran out of time or failed, the hooks do not ask OSV.dev for this long
BACKOFF_MAX = 24 * 3600.0  # the wait doubles with each failure in a row, up to this
RESERVE = 1.0  # of the caller's time limit, kept for writing the backoff and the record after OSV.dev
LEAST_SECONDS = 1.0  # less time than this left for OSV.dev: not asked (a slow disk), and no backoff started
RANK = {s: i for i, s in enumerate(depcache.SEVERITIES)}
OFF_WORDS = ("0", "off", "false", "no")


def switched_on():
    return not (os.environ.get("HAETAE_OFFLINE") == "1" or os.environ.get("HAETAE_DEPS_NOTICE", "").lower() in OFF_WORDS)


def config_folders(root, paths):
    """Folders whose .npmrc, pip.conf or .yarnrc.yml can apply to these files: each file's folder and those above it
    up to root, then root and those above it up to the home folder (yarn reads .yarnrc.yml from all of them)."""
    out = {}
    for path in paths:
        out.update(dict.fromkeys(folders_up(os.path.dirname(os.path.abspath(path)), root)))
    out.update(dict.fromkeys(folders_up(root)))
    return list(out)


def sendable(root, paths, folders, stop=None):
    """The package versions in paths that may be sent to OSV.dev, or None when a lockfile or requirements file
    names a private registry. Reads the files twice: once for where each package came from (depsources), once for
    its version (deps); stop, when given, is shared by both, as in deps.packages_in."""
    sources = depsources.read(paths, folders, stop)
    if sources.off:
        return None
    pkgs = [p for p in deps.packages_in(root, paths, stop) if sources.keeps(p[0], p[1])]
    if stop is not None:
        stop()  # stop is asked before each file only: a last file that took past the limit counts as cut too
    return pkgs


# ------------------------------------------------------------------ walk


class Found:
    """Lockfiles and manifests found under a root. cut: the walk stopped at a limit, so the list is partial."""

    def __init__(self, paths, cut):
        self.paths, self.cut = paths, cut


class _Limit:
    """A stop() for deps.manifest_files and deps.packages_in: True from the call past `steps` or past `seconds`."""

    def __init__(self, steps, seconds):
        self.left, self.end, self.cut = steps, time.monotonic() + seconds, False

    def __call__(self):
        self.left -= 1
        self.cut = self.cut or self.left < 0 or time.monotonic() > self.end
        return self.cut


def find(root, max_dirs=MAX_DIRS, seconds=WALK_SECONDS, max_files=MAX_FILES):
    limit, paths = _Limit(max_dirs, seconds), []
    for path in deps.manifest_files(root, limit, breadth_first=True):
        if len(paths) >= max_files:
            limit.cut = True
            break
        paths.append(path)
    return Found(paths, limit.cut)


# ------------------------------------------------------------------ OSV under a deadline


class Deadline:
    def __init__(self, seconds):
        self.end = time.monotonic() + seconds

    def left(self):
        s = self.end - time.monotonic()
        if s <= 0:
            raise TimeoutError("OSV.dev deadline")
        return min(s, deps.TIMEOUT)


def timed_out(e):
    """A request that ran out of time, as opposed to a network that is not there (refused, no DNS answer)."""
    if isinstance(e, urllib.error.URLError) and not isinstance(e, urllib.error.HTTPError):
        e = e.reason
    return isinstance(e, (TimeoutError, socket.timeout))  # socket.timeout is not a TimeoutError before 3.10


def within(seconds, fn):
    """Run fn in a daemon thread. ("done", result); ("late", None) when it ran out of time, still running or
    ended by a timeout; ("failed", None) on any other error, which means no information."""
    box = {}

    def run():
        try:
            box["result"] = fn()
        except Exception as e:  # a network error or an odd answer: no information, never a crash  # noqa: BLE001
            box["error"] = e
    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(seconds)
    if t.is_alive() or timed_out(box.get("error")):
        return "late", None
    return ("done", box["result"]) if "result" in box else ("failed", None)


def slim(v):
    """The fields deps.findings_for reads. Whole advisories list every affected version and would bloat the cache."""
    out = {k: v[k] for k in ("id", "modified", "aliases", "summary", "severity") if k in v}
    if "details" in v:
        out["details"] = str(v["details"])[:200]
    sev = (v.get("database_specific") or {}).get("severity")
    if sev:
        out["database_specific"] = {"severity": sev}
    out["affected"] = [{"package": a.get("package") or {}, "ranges": [{"events": r.get("events") or []} for r in a.get("ranges") or []]}
                       for a in v.get("affected") or []]
    return out


def stamp(modified):
    """An OSV modified time cut to the microsecond. Batch answers give microseconds and the advisory itself
    nanoseconds (2026-10-17T02:55:38.085813Z and .085813876Z are the same moment), so exact text never matches."""
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?", str(modified or ""))
    return "%s.%s" % (m.group(1), (m.group(2) or "")[:6].ljust(6, "0")) if m else None


def _osv(post, get, deadline, cached):
    """post and get with timeouts from the deadline; an advisory unchanged since the last check is not fetched again."""
    modified, used = {}, {}

    def post2(url, body):
        res = post(url, body, timeout=deadline.left())
        for r in res.get("results") or []:
            for v in (r or {}).get("vulns") or []:
                modified[v.get("id")] = v.get("modified")
        return res

    def get2(url):
        vid = url.rsplit("/", 1)[-1]
        detail = cached.get(vid)
        was = stamp((detail or {}).get("modified"))
        if was is None or was != stamp(modified.get(vid)):
            detail = slim(get(url, timeout=deadline.left()))
        used[vid] = detail
        return detail
    return post2, get2, used


# ------------------------------------------------------------------ backoff


def waiting(now):
    """The recorded failure while the hooks are not to ask OSV.dev, or None. An end further ahead than
    BACKOFF_MAX (a clock set back, a copied folder) is not believed."""
    held = depcache.load_backoff()
    return held if held and 0 <= held["until"] - now <= BACKOFF_MAX else None


def remember(state, now):
    """Record how an attempt to ask OSV.dev ended: done clears the backoff; late or failed starts or doubles it."""
    if state == "done":
        depcache.clear_backoff()
        return
    held = depcache.load_backoff()
    failures = min((held["failures"] if held else 0) + 1, 6)  # the sixth wait is already capped at BACKOFF_MAX
    depcache.save_backoff(failures, now + min(BACKOFF_FIRST * 2 ** (failures - 1), BACKOFF_MAX), state, now)


def network_failure(e):
    """The error says OSV.dev cannot be reached from this machine now: no connection, a timeout, too many requests,
    a server error. A 4xx answer or an answer of the wrong shape is about this request, so about one project."""
    if isinstance(e, urllib.error.HTTPError):
        return e.code == 429 or e.code >= 500
    return isinstance(e, OSError)  # URLError, connection errors and socket timeouts are all OSError


def ask(pkgs, prev, post, get, seconds, now, background=False):
    """(state, record) from asking OSV.dev about pkgs within seconds. A hook does not ask while a recent attempt
    failed: it gets that attempt's state, so a "late" one still hands the check to the background. The background
    run asks anyway, being the one that finds the network back; its failures do not lengthen the wait."""
    if not background:
        held = waiting(now)
        if held:
            return held["state"], None
    seen = {}

    def run():
        try:
            return check_osv(pkgs, prev, post, get, Deadline(seconds), now)
        except Exception as e:  # within() turns it into "failed"; kept here to tell the network from the project
            seen["error"] = e
            raise
    state, rec = within(seconds, run)
    if state == "done" or (not background and (state == "late" or network_failure(seen.get("error")))):
        remember(state, now)
    return state, rec


# ------------------------------------------------------------------ records


def advisory_keys(it):
    return ["%s|%s|%s|%s" % (it["eco"], it["name"], it["version"], i) for i in it["ids"]]


def display_order(it):
    return (not it["new"], RANK.get(it["severity"], 9), it["name"].lower(), it["version"])


def _version(it):
    return it["eco"], it["name"], it["version"]


def _item(f):
    p, advs = f["package"], f["advisories"]
    mal = [a["id"] for a in advs if a["id"].startswith("MAL-")]
    target, _ = deps.fix_target(p["version"], [a["fixed"] for a in advs])
    return {"eco": p["ecosystem"], "name": p["name"], "version": p["version"], "file": f["location"]["file"],
            "severity": "malicious" if mal else f["severity"], "label": mal[0] if mal else advs[0]["label"],
            "count": len(advs), "ids": [a["id"] for a in advs], "target": target, "new": False}


def check_osv(pkgs, prev, post, get, deadline, now):
    """Ask OSV.dev about pkgs and return a cache record. An item is new when the previous record lacked one of
    its advisories for that version; with no previous record nothing is new, because there is nothing to compare."""
    post2, get2, used = _osv(post, get, deadline, prev["details"] if prev else {})
    found, _ = deps.findings_for(pkgs, "en", post2, get2)
    items = [_item(f) for f in found]
    before = _told(prev)
    for it in items:
        it["new"] = before is not None and any(k not in before for k in advisory_keys(it))
    items.sort(key=display_order)
    return {"checked_at": now, "packages": len(pkgs), "items": items,
            "known": sorted({k for it in items for k in advisory_keys(it)}),
            "details": {i: used[i] for it in items for i in it["ids"] if i in used}}


def _told(prev):
    """Keys of the previous record the user has been told about, or None without one. A record the background
    wrote and no session showed yet holds [new] items nobody saw: they stay new."""
    if not prev:
        return None
    known = set(prev["known"])
    if not depcache.announced(prev):
        known.difference_update(k for it in prev["items"] if it["new"] for k in advisory_keys(it))
    return known


def _still_used(items, pkgs):
    """Items of an old record whose package version is still in the files, for when OSV.dev cannot be asked now."""
    now = {(e, n.lower(), v) for e, n, v, *_ in pkgs}
    return [it for it in items if (it["eco"], it["name"].lower(), it["version"]) in now]


# ------------------------------------------------------------------ session start


class Notice:
    """What a session check has to say. items: vulnerable package versions, new ones first.
    age: seconds since the check the items come from, set only when no new answer came in this run.
    pending: that new check was handed to the background (it took too long), not refused by the network."""

    def __init__(self, found, items=(), packages=0, refreshed=False, age=None, pending=False, to_announce=None):
        self.watch = [os.path.abspath(p) for p in found.paths if os.path.basename(p) in WATCH_NAMES]
        self.cut = found.cut
        self.items, self.packages, self.refreshed, self.age, self.pending = list(items), packages, refreshed, age, pending
        self.to_announce = to_announce  # (record file, checked_at) whose [new] marks this notice shows: see announce()

    @property
    def new(self):
        return sum(1 for it in self.items if it["new"])


def at_session_start(root, post=deps._post, get=deps._get, now=None, seconds=NET_SECONDS, spawn=None,
                     parse_seconds=PARSE_SECONDS, background=False, until=None):
    """Return a Notice, or None when the check is off or there is nothing to check.

    Fresh record: no network. A background run going for root: the files are not read, the old record is used.
    Otherwise OSV.dev is asked within `seconds` (see ask for the backoff); when that runs out, or the files take
    longer than parse_seconds to read, spawn(root) is called so a background run can fill the cache for next time,
    and the old record is used if there is one. A partial read is never asked about: it would look clean.
    background: this is that run; its record keeps its [new] marks for the next session to show.
    until: the time.monotonic() by which the caller gives up. The OSV.dev wait ends RESERVE before it, so how the
    attempt went is on disk before the caller stops waiting.
    """
    if not switched_on():
        return None
    found = find(root)
    if not found.paths:
        return None
    folders = config_folders(root, found.paths)
    if private_registry_near(folders):
        return None  # a private index may apply: private package names must not leave
    now = time.time() if now is None else now
    path = depcache.cache_file(root)
    prev = depcache.load(path)
    fp = depcache.fingerprint(root, found.paths, found.cut)
    if prev and prev["fingerprint"] == fp and 0 <= now - prev["checked_at"] < TTL:
        return _reuse(path, found, prev, prev["items"], background)
    if not background and depcache.held(_marker(root), time.time(), REFRESH_SECONDS):
        return _old(path, found, prev, None, background, now, pending=True)  # a background run reads them now
    reading = _Limit(2 * len(found.paths) + 1, parse_seconds)
    pkgs = sendable(root, found.paths, folders, reading)
    if pkgs is None:
        return None
    if not pkgs and not reading.cut:
        return Notice(found)  # only ranges, or only packages left out: nothing to ask about, but the files are watched
    seconds = None if reading.cut else _budget(seconds, until)
    # A read cut short, or a slow disk that left no time, is about the project, not the network: no backoff.
    state, rec = ("late", None) if seconds is None else ask(pkgs, prev, post, get, seconds, now, background)
    if state == "done":
        rec.update(fingerprint=fp, cut=found.cut, announced=False)
        rec = _save_merged(path, prev, rec)
        return Notice(found, rec["items"], rec["packages"], refreshed=True, to_announce=_slot(path, rec, rec["items"], background))
    if state == "late" and spawn is not None:
        spawn(root)  # a quick failure (no network) would fail again in the background, so only when late
    return _old(path, found, prev, None if reading.cut else pkgs, background, now, pending=state == "late")


def _old(path, found, prev, pkgs, background, now, pending):
    """A Notice from the old record, with its age, when this run brings no new answer. pkgs: the versions read now,
    to drop items no longer used; None when that is unknown (the files were not read, or only in part)."""
    if not prev:
        return Notice(found)
    items = prev["items"] if pkgs is None else _still_used(prev["items"], pkgs)
    return _reuse(path, found, prev, items, background, age=max(0, now - prev["checked_at"]), pending=pending)


def _budget(seconds, until):
    """The OSV.dev wait that ends RESERVE before until, or None when less than LEAST_SECONDS would be left."""
    if until is None:
        return seconds
    left = until - time.monotonic() - RESERVE
    return min(seconds, left) if left >= min(seconds, LEAST_SECONDS) else None


def _reuse(path, found, rec, items, background, **kw):
    """A Notice from a saved record. [new] marks go out once: after announce() has marked the record, its items
    are plain lines."""
    if depcache.announced(rec):
        return Notice(found, [dict(it, new=False) for it in items], rec["packages"], **kw)
    return Notice(found, items, rec["packages"], to_announce=_slot(path, rec, items, background), **kw)


def _slot(path, rec, items, background):
    """What announce() marks when this notice is shown, or None: the background shows nothing, and a record
    without [new] items has nothing to mark."""
    return None if background or not any(it["new"] for it in items) else (path, rec["checked_at"])


def announce(notice):
    """Mark the record a notice came from as shown, so its [new] marks are not repeated. Call it once the output
    that shows them is made: a hook that runs out of time before that leaves them for the next session."""
    if not notice.to_announce:
        return
    path, checked_at = notice.to_announce
    latest = depcache.load(path)
    if latest and latest["checked_at"] == checked_at and not depcache.announced(latest):  # not over a newer record
        depcache.save(path, dict(latest, announced=True))


def _save_merged(path, prev, rec):
    """Save a session record over the file as it is now. A lockfile change reported while this check ran
    (deps_changed.py) added keys and items this record lacks; they are kept, so those versions are not new again."""
    latest = depcache.load(path)
    if latest:
        extra = set(latest["known"]) - set(prev["known"] if prev else ())
        have = {_version(it) for it in rec["items"]}
        more = [it for it in latest["items"] if _version(it) not in have and extra.intersection(advisory_keys(it))]
        rec["items"] = sorted(rec["items"] + more, key=display_order)
        rec["known"] = sorted(extra.union(rec["known"]))
        rec["details"].update((i, latest["details"][i]) for it in more for i in it["ids"] if i in latest["details"])
    depcache.save(path, rec)
    return rec


def _marker(root):
    """There while a background run for root is going (claim, held, release)."""
    return depcache.cache_file(root) + ".refreshing"


def refresh(root):
    """The detached run: the session check with a longer deadline. Its only result is the cache record. It gives
    up by REFRESH_SECONDS, as its marker stops holding then; the caller ends with os._exit (session_start.leave)."""
    until = time.monotonic() + REFRESH_SECONDS
    try:
        within(REFRESH_SECONDS, lambda: at_session_start(root, seconds=BACKGROUND_SECONDS, parse_seconds=BACKGROUND_SECONDS,
                                                         background=True, until=until))
    finally:
        depcache.release(_marker(root))


def spawn_refresh(root, script, popen=subprocess.Popen):
    """Start `python -I script --refresh root` detached from the hook. False when one started recently."""
    marker = _marker(root)
    if not depcache.claim(marker, time.time(), REFRESH_SECONDS):
        return False
    kw = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL, "close_fds": True}
    if os.name == "nt":  # no console window, and not ended with the hook's console group
        kw["creationflags"] = getattr(subprocess, "DETACHED_PROCESS", 0x8) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x200)
    else:
        kw["start_new_session"] = True  # not ended with the hook's process group
    try:
        popen([sys.executable, "-I", script, "--refresh", os.path.abspath(root)], **kw)
    except (OSError, ValueError):  # could not start: the next session checks again
        depcache.release(marker)
        return False
    return True


# ------------------------------------------------------------------ one changed file


def inside(path, root):
    path, root = os.path.normcase(os.path.abspath(path)), os.path.normcase(os.path.abspath(root))
    try:
        return os.path.commonpath([path, root]) == root
    except ValueError:  # another drive on Windows
        return False


def on_file_change(root, path, post=deps._post, get=deps._get, now=None, seconds=NET_SECONDS):
    """Vulnerable package versions in one changed file not reported before, as items, or [] / None.

    Reported keys join the project record, so the next change, or the next session, does not mark them new again.
    """
    name = os.path.basename(path)
    if not switched_on() or not deps.parser_for(name):
        return None
    if any(os.path.exists(os.path.join(os.path.dirname(path), lock)) for lock in deps.LOCKS_FOR.get(name, ())):
        return None  # a manifest beside its lockfile: the lockfile change says what is installed
    folders = config_folders(root, [path])
    if private_registry_near(folders):
        return None
    pkgs = sendable(root if inside(path, root) else os.path.dirname(path), [path], folders)
    if not pkgs:
        return None
    now = time.time() if now is None else now
    cfile = depcache.cache_file(root)
    prev = depcache.load(cfile)
    state, rec = ask(pkgs, prev, post, get, seconds, now)
    if state != "done":
        return None
    known = set(prev["known"]) if prev else set()
    fresh = [dict(it, new=True) for it in rec["items"] if any(k not in known for k in advisory_keys(it))]
    if fresh:  # read again: a session check may have saved its record while this one asked OSV.dev
        depcache.save(cfile, record_with(depcache.load(cfile), fresh, rec, now))
    return fresh


def record_with(base, fresh, rec, now):
    """The project record with newly reported items added, without their [new] mark: this report was the
    announcement. Without a record, one that the next session replaces (it has no fingerprint)."""
    base = base or {"checked_at": now, "fingerprint": "", "packages": rec["packages"], "items": [], "known": [], "details": {}}
    have = {_version(it) for it in base["items"]}
    items = base["items"] + [dict(it, new=False) for it in fresh if _version(it) not in have]
    known = set(base["known"]).union(*(advisory_keys(it) for it in fresh))
    return dict(base, items=sorted(items, key=display_order), known=sorted(known), details=dict(base["details"], **rec["details"]))
