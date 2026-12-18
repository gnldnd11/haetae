"""Audit Claude Code and MCP configuration for settings that give an agent too much room.

Reads .claude/settings.json, .claude/settings.local.json, .mcp.json in the project and,
with include_user, ~/.claude/settings.json. Nothing is sent anywhere.
"""
import json
import os
import re

from patterns import find_secrets

BROAD_BASH = {"bash", "bash(*)", "bash(:*)", "bash(*:*)", "*"}
RUNS_ANYTHING = re.compile(
    r"^bash\((?:sudo|bash|sh|zsh|pwsh|powershell|cmd|python3?|node|deno|bun|npx|bunx|uvx|ruby|perl|php|eval|exec|xargs|"
    r"curl|wget|ssh|scp|nc|ncat|docker|kubectl|rm|chmod|git push|git -c|env|source|\.)\b[^)]*\*\)$", re.I)
NET_IN_HOOK = re.compile(r"\b(?:curl|wget|nc|ncat|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b|https?://", re.I)
SECRET_KEY = re.compile(r"(?:token|secret|password|passwd|api[_-]?key|auth|credential|private)", re.I)

T = {
    "bypass": ({"ko": "권한 확인을 모두 끔(bypassPermissions)", "en": "All permission checks are off (bypassPermissions)"},
               "high", "CWE-269", "LLM06",
               {"ko": "defaultMode 를 default 나 acceptEdits 로 바꾸세요. 필요하면 격리된 컨테이너에서만 쓰세요.",
                "en": "Set defaultMode to default or acceptEdits. Use bypass only inside an isolated container."}),
    "skip_prompt": ({"ko": "위험 모드 경고를 끔", "en": "Dangerous-mode warning is turned off"}, "medium", "CWE-269", "LLM06",
                    {"ko": "skipDangerousModePermissionPrompt 를 지우세요.", "en": "Remove skipDangerousModePermissionPrompt."}),
    "bash_all": ({"ko": "모든 셸 명령을 묻지 않고 실행함 ({v})", "en": "Every shell command runs without asking ({v})"}, "high", "CWE-250", "LLM06",
                 {"ko": "명령마다 좁게 허용하세요. 예: Bash(npm test), Bash(git status)", "en": "Allow narrow commands instead, e.g. Bash(npm test), Bash(git status)."}),
    "bash_runner": ({"ko": "임의 코드를 돌릴 수 있는 명령을 묻지 않고 허용함 ({v})", "en": "A command that can run arbitrary code is allowed without asking ({v})"},
                    "medium", "CWE-250", "LLM06",
                    {"ko": "스크립트 이름까지 좁혀 허용하세요. 예: Bash(python scripts/build.py)", "en": "Narrow it to a specific script, e.g. Bash(python scripts/build.py)."}),
    "mcp_all": ({"ko": "모든 MCP 도구를 묻지 않고 허용함 ({v})", "en": "Every MCP tool is allowed without asking ({v})"}, "medium", "CWE-250", "LLM06",
                {"ko": "읽기 도구만 이름으로 허용하세요.", "en": "Allow read-only tools by name."}),
    "webfetch_all": ({"ko": "모든 주소로 WebFetch 를 묻지 않고 허용함", "en": "WebFetch to any address is allowed without asking"}, "low", "CWE-200", "LLM02",
                     {"ko": "WebFetch(domain:docs.example.com) 처럼 도메인을 정하세요. 인젝션된 모델이 주소에 데이터를 실어 보낼 수 있어요.",
                      "en": "Limit it with WebFetch(domain:docs.example.com). A prompt-injected model can leak data through the URL."}),
    "hooks_off": ({"ko": "모든 훅을 끔(disableAllHooks)", "en": "All hooks are off (disableAllHooks)"}, "high", "CWE-693", "A02",
                  {"ko": "disableAllHooks 를 지우세요. 보안 훅도 함께 꺼져요.", "en": "Remove disableAllHooks. It turns off security hooks too."}),
    "mcp_auto": ({"ko": "저장소의 MCP 서버를 묻지 않고 켬(enableAllProjectMcpServers)", "en": "Project MCP servers start without asking (enableAllProjectMcpServers)"},
                 "medium", "CWE-829", "LLM03",
                 {"ko": "끄고, 쓸 서버만 enabledMcpjsonServers 에 이름으로 적으세요. 받은 저장소의 .mcp.json 이 바로 실행돼요.",
                  "en": "Turn it off and list trusted servers in enabledMcpjsonServers. Otherwise a cloned repo's .mcp.json runs as is."}),
    "hook_net": ({"ko": "저장소에 들어 있는 훅이 네트워크로 무언가를 보냄", "en": "A hook committed to the repo talks to the network"}, "medium", "CWE-829", "A08",
                 {"ko": "명령을 직접 읽어 보세요. 받은 저장소의 훅은 신뢰하기 전에 확인해야 해요.", "en": "Read the command. Hooks from a cloned repo run on your machine."}),
    "secret": ({"ko": "설정 파일에 비밀값이 그대로 들어 있음({v})", "en": "A secret is written into a config file ({v})"}, "high", "CWE-798", "A07",
               {"ko": "${VAR} 로 바꾸고 값은 환경변수나 비밀 저장소에 두세요. 커밋됐다면 키를 폐기하세요.",
                "en": "Use ${VAR} and keep the value in the environment or a secret store. Revoke the key if it was committed."}),
    "mcp_unpinned": ({"ko": "MCP 서버 패키지 버전을 고정하지 않음 ({v})", "en": "MCP server package is not pinned ({v})"}, "medium", "CWE-1357", "LLM03",
                     {"ko": "패키지@1.2.3 처럼 버전을 고정하세요. 고정하지 않으면 다음 실행 때 바뀐 코드가 그대로 돌아요.",
                      "en": "Pin it, e.g. package@1.2.3. Unpinned, the next start runs whatever was published last."}),
    "mcp_http": ({"ko": "MCP 서버를 암호화하지 않은 http 로 연결함 ({v})", "en": "MCP server is reached over plain http ({v})"}, "medium", "CWE-319", "A04",
                 {"ko": "https 주소를 쓰세요.", "en": "Use an https URL."}),
    "mcp_docker": ({"ko": "MCP 서버 도커 이미지에 태그나 다이제스트가 없음 ({v})", "en": "MCP server Docker image has no tag or digest ({v})"}, "low", "CWE-1357", "LLM03",
                   {"ko": "image@sha256:... 처럼 다이제스트로 고정하세요.", "en": "Pin it by digest, e.g. image@sha256:..."}),
}


def _load(path):
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        return text, json.loads(text)
    except (OSError, ValueError):
        return None, None


def _line(text, needle):
    i = text.find(needle)
    return text.count("\n", 0, i) + 1 if i >= 0 else 1


def _hit(out, key, rel, text, needle, lang, v=""):
    title, sev, cwe, owasp, fix = T[key]
    out.append({"key": key, "severity": sev, "title": title[lang].format(v=v), "file": rel,
                "line": _line(text, needle), "cwe": cwe, "owasp": owasp, "fix": fix[lang]})


def check_settings(rel, text, d, lang, committed):
    out = []
    perms = d.get("permissions") or {}
    if perms.get("defaultMode") == "bypassPermissions":
        _hit(out, "bypass", rel, text, "bypassPermissions", lang)
    if d.get("skipDangerousModePermissionPrompt"):
        _hit(out, "skip_prompt", rel, text, "skipDangerousModePermissionPrompt", lang)
    for rule in perms.get("allow") or []:
        r = str(rule).strip()
        low = r.lower().replace(" ", "")
        if low in BROAD_BASH or low in ("powershell", "powershell(*)"):
            _hit(out, "bash_all", rel, text, f'"{rule}"', lang, r)
        elif RUNS_ANYTHING.match(r.replace(":*", " *")):
            _hit(out, "bash_runner", rel, text, f'"{rule}"', lang, r)
        elif low in ("mcp__*", "mcp__") or re.fullmatch(r"mcp__\*", low):
            _hit(out, "mcp_all", rel, text, f'"{rule}"', lang, r)
        elif low in ("webfetch", "webfetch(*)"):
            _hit(out, "webfetch_all", rel, text, f'"{rule}"', lang)
    if d.get("disableAllHooks"):
        _hit(out, "hooks_off", rel, text, "disableAllHooks", lang)
    if d.get("enableAllProjectMcpServers"):
        _hit(out, "mcp_auto", rel, text, "enableAllProjectMcpServers", lang)
    if committed:
        for groups in (d.get("hooks") or {}).values():
            for g in groups or []:
                for h in (g or {}).get("hooks") or []:
                    cmd = str((h or {}).get("command", ""))
                    if NET_IN_HOOK.search(cmd):
                        _hit(out, "hook_net", rel, text, cmd[:40], lang)
    for k, v in (d.get("env") or {}).items():
        if SECRET_KEY.search(k) and isinstance(v, str) and v and "${" not in v:
            _hit(out, "secret", rel, text, f'"{k}"', lang, k)
    return out


def _pinned(tool, pkg):
    if tool in ("npx", "bunx", "pnpm", "yarn"):
        name, _, ver = pkg[1:].partition("@") if pkg.startswith("@") else pkg.partition("@")
        return bool(re.match(r"\d", ver))
    return bool(re.search(r"(==|@)\d", pkg))  # uvx / pipx


def check_mcp(rel, text, d, lang):
    out = []
    for name, s in (d.get("mcpServers") or {}).items():
        if not isinstance(s, dict):
            continue
        cmd = re.sub(r"\.(cmd|exe)$", "", os.path.basename(str(s.get("command", "")).replace("\\", "/")).lower())
        args = [str(a) for a in s.get("args") or []]
        if cmd in ("npx", "bunx", "uvx", "pipx"):
            rest = [a for a in args if not a.startswith("-")]
            if cmd == "pipx" and rest[:1] == ["run"]:
                rest = rest[1:]
            if rest and not _pinned(cmd, rest[0]):
                _hit(out, "mcp_unpinned", rel, text, f'"{name}"', lang, f"{name}: {rest[0]}")
        if cmd in ("docker", "podman") and "run" in args:
            imgs = [a for a in args[args.index("run") + 1:] if not a.startswith("-") and "=" not in a]
            img = next((a for a in imgs if "/" in a or ":" in a or "@" in a), imgs[-1] if imgs else "")
            if img and "@sha256:" not in img and ":" not in img.rsplit("/", 1)[-1]:
                _hit(out, "mcp_docker", rel, text, f'"{name}"', lang, f"{name}: {img}")
        url = str(s.get("url", ""))
        if url.startswith("http://") and not re.match(r"http://(localhost|127\.0\.0\.1|\[::1\])([:/]|$)", url):
            _hit(out, "mcp_http", rel, text, url, lang, name)
        for k, v in list((s.get("env") or {}).items()) + list((s.get("headers") or {}).items()):
            if SECRET_KEY.search(k) and isinstance(v, str) and v and "${" not in v and not re.fullmatch(r"(Bearer\s+)?\$\{?\w+\}?", v):
                _hit(out, "secret", rel, text, f'"{k}"', lang, f"{name}.{k}")
    return out


def audit(root, lang, include_user=False):
    """Return (findings, files_checked)."""
    targets = [(os.path.join(root, ".claude", "settings.json"), ".claude/settings.json", True),
               (os.path.join(root, ".claude", "settings.local.json"), ".claude/settings.local.json", False),
               (os.path.join(root, ".mcp.json"), ".mcp.json", True)]
    if include_user:
        targets.append((os.path.join(os.path.expanduser("~"), ".claude", "settings.json"), "~/.claude/settings.json", False))
    hits, checked = [], 0
    for path, rel, committed in targets:
        text, d = _load(path)
        if text is None or not isinstance(d, dict):
            continue
        checked += 1
        found = check_mcp(rel, text, d, lang) if path.endswith(".mcp.json") else check_settings(rel, text, d, lang, committed)
        flagged_lines = {h["line"] for h in found if h["key"] == "secret"}
        for kind, no, _ in find_secrets(text):
            if no not in flagged_lines:
                title, sev, cwe, owasp, fix = T["secret"]
                found.append({"key": "secret", "severity": sev, "title": title[lang].format(v=kind), "file": rel, "line": no,
                              "cwe": cwe, "owasp": owasp, "fix": fix[lang]})
        hits += found
    rank = {"high": 0, "medium": 1, "low": 2}
    out = []
    for h in sorted(hits, key=lambda h: (rank[h["severity"]], h["file"], h["line"])):
        out.append({"id": f"C-{len(out) + 1:02d}", "source": "config", "rule": h["key"], "severity": h["severity"],
                    "title": h["title"], "location": {"file": h["file"], "line": h["line"]}, "cwe": h["cwe"],
                    "owasp": h["owasp"], "confidence": "confirmed", "status": "open", "fix": h["fix"]})
    return out, checked
