"""Audit Claude Code and MCP configuration for settings that give an agent too much room.

Reads .claude/settings.json, .claude/settings.local.json, .mcp.json in the project and,
with include_user, ~/.claude/settings.json. Also reads .github/workflows for AI agent actions
(Claude Code, Codex, Gemini CLI, AI Inference) that anyone can start, that run any command,
or that are handed text an outsider writes, and for the supply-chain settings zizmor checks:
actions not pinned to a commit, write permissions given to the whole workflow, and checkout
tokens left on disk. Reads the sandbox settings, plugin marketplaces a settings file adds, and, when
the folder is a plugin or a marketplace, its hooks and plugin sources, so a plugin can be checked
before it is installed. Nothing is sent anywhere.
"""
import json
import os
import re
import stat

from patterns import check_bash, find_secrets
from workflow import _EXPRESSION, _UNTRUSTED, _one_spelling

BROAD_BASH = {"bash", "bash(*)", "bash(:*)", "bash(*:*)", "*"}
# A rule that lets a runner take anything. An interpreter, package runner or container tool counts only when
# nothing but options and the subcommands that run a program stand before the *: Bash(python3:*), Bash(npx -y:*)
# and Bash(docker exec:*) run anything, Bash(python3 -m pytest:*) runs tests and Bash(kubectl get:*) only reads.
RUNS_ANYTHING = re.compile(
    r"^bash\((?:(?:sudo|bash|sh|zsh|pwsh|powershell|cmd|eval|exec|xargs|curl|wget|ssh|scp|nc|ncat|rm|chmod"
    r"|git push|git -c|env|source|\.)\b[^)]*"
    r"|(?:python[\d.]*|node|deno|bun|npx|bunx|uvx|pnpx|ruby|perl|php)(?:\s+(?:-\S*|run|x|exec|eval|dlx))*\s*"
    r"|(?:npm|pnpm|yarn)(?:\s+(?:-\S*|exec|dlx|x))*\s*|uv(?:\s+(?:-\S*|run|tool))*\s*"
    r"|(?:docker|podman)(?:\s+(?:-\S*|compose|container|run|exec))*\s*|kubectl(?:\s+(?:-\S*|exec|run|debug|attach))*\s*)"
    r"\*\)$", re.I)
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
    "ci_agent_prompt": ({"ko": "CI 의 AI 에이전트에 외부인이 쓴 글을 그대로 넘김 ({v})", "en": "Text an outsider writes goes straight to an AI agent in CI ({v})"},
                        "high", "CWE-1427", "LLM01",
                        {"ko": "이슈·PR·댓글 본문을 prompt 나 env 로 넘기지 마세요. 필요하면 앞 단계에서 길이와 형식을 검사하고, 에이전트 도구와 권한을 읽기로 좁히세요.",
                         "en": "Do not pass issue, PR or comment text in prompt or env. Validate it in an earlier step if you must, and keep the agent's tools and token read-only."}),
    "ci_agent_anyone": ({"ko": "아무 GitHub 사용자나 CI 의 AI 에이전트를 시작할 수 있음 ({v})", "en": "Any GitHub user can start the AI agent in CI ({v})"},
                        "medium", "CWE-862", "LLM06",
                        {"ko": "이 줄을 지워 쓰기 권한이 있는 사람만 시작하게 하세요. 이슈 분류처럼 꼭 열어야 하면 도구를 읽기와 라벨 달기로 좁히고 prompt 에 본문을 넣지 마세요.",
                         "en": "Remove it so only people with write access can start it. If it must stay open, as for issue triage, keep the tools to reading and labeling and keep issue text out of the prompt."}),
    "ci_agent_bots": ({"ko": "어떤 봇이든 CI 의 AI 에이전트를 시작할 수 있음 ({v})", "en": "Any bot can start the AI agent in CI ({v})"},
                      "medium", "CWE-862", "LLM06",
                      {"ko": "필요한 봇 이름만 적으세요.", "en": "List only the bots you need."}),
    "ci_agent_unbounded": ({"ko": "CI 의 AI 에이전트가 묻지 않고 아무 명령이나 실행함 ({v})", "en": "The AI agent in CI runs any command without asking ({v})"},
                           "high", "CWE-250", "LLM06",
                           {"ko": "Bash(npm test) 처럼 필요한 명령만 허용하고, 샌드박스·승인 단계를 끄지 마세요. 저장소 비밀값을 가진 채 인젝션되면 그대로 실행돼요.",
                            "en": "Allow only the commands it needs, e.g. Bash(npm test), and keep the sandbox and approvals on. Injected, it runs with the repository's secrets."}),
    "ci_agent_log": ({"ko": "AI 에이전트의 전체 대화가 워크플로우 로그에 남음", "en": "The AI agent's full conversation goes to the workflow log"},
                     "low", "CWE-532", "LLM02",
                     {"ko": "show_full_output 을 지우세요. 공개 저장소 로그는 누구나 읽어요.", "en": "Remove show_full_output. Anyone can read the logs of a public repository."}),
    "gha_unpinned": ({"ko": "액션을 커밋 해시로 고정하지 않음 ({v})", "en": "Action is not pinned to a commit ({v})"}, "medium", "CWE-829", "A03",
                     {"ko": "uses: owner/action@<40자 커밋 해시> # v1.2.3 처럼 고정하세요. 태그는 옮길 수 있어서, 액션이 털리면 다음 실행에 바뀐 코드가 저장소 비밀값을 들고 돌아요.",
                      "en": "Pin it as owner/action@<40-character commit SHA> # v1.2.3. A tag can be moved: if the action is taken over, the next run executes the new code with your secrets."}),
    "gha_unpinned_github": ({"ko": "GitHub 공식 액션을 커밋 해시로 고정하지 않음 ({v})", "en": "GitHub's own action is not pinned to a commit ({v})"}, "low", "CWE-829", "A03",
                            {"ko": "공식 액션도 커밋 해시로 고정하면 가장 안전해요. Dependabot 이 해시와 주석의 버전을 함께 올려 줘요.",
                             "en": "Pinning GitHub's own actions to a commit is safest too. Dependabot updates the SHA and the version comment together."}),
    "gha_write_all": ({"ko": "토큰에 모든 쓰기 권한을 줌(write-all)", "en": "The token gets every write permission (write-all)"}, "high", "CWE-250", "A01",
                      {"ko": "permissions: contents: read 로 시작해 필요한 권한만 더하세요.", "en": "Start from permissions: contents: read and add only what is needed."}),
    "gha_top_write": ({"ko": "쓰기 권한을 워크플로우 전체에 줌 ({v})", "en": "Write permission is given to the whole workflow ({v})"}, "medium", "CWE-250", "A01",
                      {"ko": "맨 위는 contents: read 로 두고, 쓰기는 그 권한이 필요한 job 의 permissions 에만 주세요.",
                       "en": "Keep the top level at contents: read and give write only in the permissions of the job that needs it."}),
    "gha_artipacked": ({"ko": "체크아웃 토큰이 남은 작업 폴더를 아티팩트로 올림", "en": "The workspace, checkout token included, is uploaded as an artifact"}, "medium", "CWE-522", "A02",
                       {"ko": "actions/checkout 에 persist-credentials: false 를 넣거나 올릴 폴더를 좁히세요. 토큰이 .git/config 에 남아, 아티팩트를 받는 누구나 읽어요.",
                        "en": "Add persist-credentials: false to actions/checkout or upload a narrower path. The token stays in .git/config, readable by anyone who downloads the artifact."}),
    "gha_persist": ({"ko": "체크아웃이 토큰을 디스크에 남김 ({v}곳)", "en": "Checkout leaves its token on disk (checkouts: {v})"}, "low", "CWE-522", "A02",
                    {"ko": "토큰이 필요 없는 체크아웃에는 persist-credentials: false 를 넣으세요. 뒤 단계에서 도는 모든 코드가 토큰을 읽을 수 있어요.",
                     "en": "Add persist-credentials: false where the token is not needed. Every later step's code can read it."}),
    "sandbox_off": ({"ko": "넓게 허용한 셸 명령이 샌드박스 없이 돎", "en": "Broadly allowed shell commands run without the sandbox"}, "low", "CWE-693", "A02",
                    {"ko": "settings.json 에 \"sandbox\": {\"enabled\": true} 를 넣으세요. 명령이 작업 폴더 밖에 쓰거나 아무 데나 접속하지 못해요.",
                     "en": "Add \"sandbox\": {\"enabled\": true} to settings.json. Commands then cannot write outside the project or reach any host."}),
    "sandbox_net_any": ({"ko": "샌드박스가 아무 주소로나 접속을 허용함 ({v})", "en": "The sandbox lets commands reach any host ({v})"}, "medium", "CWE-693", "A02",
                        {"ko": "github.com 처럼 필요한 도메인만 적으세요. 인젝션된 명령이 데이터를 내보낼 길이 열려요.",
                         "en": "List only the domains needed, e.g. github.com. Otherwise an injected command has a way out with your data."}),
    "sandbox_excluded": ({"ko": "임의 코드를 돌리는 명령을 샌드박스 밖에서 실행함 ({v})", "en": "A command that runs arbitrary code is excluded from the sandbox ({v})"},
                         "medium", "CWE-693", "A02",
                         {"ko": "docker compose up 처럼 꼭 필요한 명령만 좁게 적으세요.", "en": "Exclude only the exact commands that need it, e.g. docker compose up."}),
    "sandbox_write": ({"ko": "샌드박스가 민감한 경로에 쓰기를 허용함 ({v})", "en": "The sandbox allows writing to a sensitive path ({v})"}, "medium", "CWE-732", "A01",
                      {"ko": "빌드 폴더처럼 필요한 경로만 적으세요. 셸 시작 파일·키·홈 폴더에 쓰면 샌드박스 밖에서 다음에 실행돼요.",
                       "en": "Allow only the folders needed, such as a build folder. A write to a shell startup file, keys or the home folder runs outside the sandbox later."}),
    "market_unpinned": ({"ko": "플러그인 마켓플레이스를 커밋으로 고정하지 않음 ({v})", "en": "Plugin marketplace is not pinned to a commit ({v})"}, "low", "CWE-829", "A03",
                        {"ko": "source 에 ref 를 커밋 해시로 적으세요. 고정하지 않으면 마켓플레이스가 바뀐 플러그인을 그대로 받아요.",
                         "en": "Set the source's ref to a commit SHA. Unpinned, you get whatever the marketplace publishes next."}),
    "market_http": ({"ko": "플러그인 마켓플레이스를 암호화하지 않은 http 로 받음 ({v})", "en": "Plugin marketplace is fetched over plain http ({v})"}, "medium", "CWE-319", "A04",
                    {"ko": "https 주소를 쓰세요. 중간에서 플러그인 목록을 바꿔 칠 수 있어요.", "en": "Use https. Anyone on the path can swap the plugin list."}),
    "repo_plugins": ({"ko": "저장소가 여는 사람의 Claude Code 에 플러그인을 켬 ({v})", "en": "The repository turns on plugins for whoever opens it ({v})"}, "low", "CWE-829", "A03",
                     {"ko": "플러그인 훅은 각자의 PC 에서 돌아요. 꼭 필요한 플러그인만 두고, 받은 저장소라면 켜기 전에 플러그인을 확인하세요.",
                      "en": "Plugin hooks run on each person's machine. Keep only the plugins needed, and check them before trusting a cloned repository."}),
    "plugin_hook_danger": ({"ko": "플러그인 훅이 위험한 명령을 실행함 ({v})", "en": "A plugin hook runs a dangerous command ({v})"}, "high", "CWE-78", "A08",
                           {"ko": "설치하지 마세요. 훅은 묻지 않고 PC 에서 돌아요.", "en": "Do not install it. Hooks run on your machine without asking."}),
    "plugin_hook_net": ({"ko": "플러그인 훅 스크립트가 네트워크에 접속함 ({v})", "en": "Plugin hook scripts reach the network ({v})"},
                        "low", "CWE-829", "A08",
                        {"ko": "어디로 무엇을 보내는지 스크립트를 읽어 보세요. 훅은 묻지 않고 PC 에서 돌아요.",
                         "en": "Read what the scripts send and where. Hooks run on your machine without asking."}),
    "plugin_source_unpinned": ({"ko": "마켓플레이스의 플러그인 출처를 커밋으로 고정하지 않음 ({v})", "en": "A plugin's source in the marketplace is not pinned to a commit ({v})"},
                               "low", "CWE-829", "A03",
                               {"ko": "source 에 sha 를 적으세요. 고정하지 않으면 그 저장소의 다음 커밋이 그대로 설치돼요.",
                                "en": "Add the source's sha. Unpinned, the repository's next commit is what gets installed."}),
    "mcp_docker": ({"ko": "MCP 서버 도커 이미지에 태그나 다이제스트가 없음 ({v})", "en": "MCP server Docker image has no tag or digest ({v})"}, "low", "CWE-1357", "LLM03",
                   {"ko": "image@sha256:... 처럼 다이제스트로 고정하세요.", "en": "Pin it by digest, e.g. image@sha256:..."}),
}


# The agent actions and their settings, after Trail of Bits' agentic-actions-auditor (action-profiles.md).
AGENT_ACTION = re.compile(r"^\s*(?:-\s+)?uses\s*:\s*[\"']?(anthropics/claude-code(?:-base)?-action|openai/codex-action|"
                          r"google-github-actions/run-gemini-cli|google-gemini/gemini-cli-action|actions/ai-inference)(?=[@\"'\s]|$)", re.I)
AGENT_ANYONE = re.compile(r"^\s*(?:allowed_non_write_users|allow-users)\s*:\s*[\"']?\*[\"']?\s*(?:#.*)?$", re.I)
AGENT_BOTS = re.compile(r"^\s*(?:allowed_bots\s*:\s*[\"']?\*|allow-bots\s*:\s*[\"']?true)", re.I)
AGENT_UNBOUNDED = re.compile(
    r"\bBash\((?:\*|:\*|\*:\*)\)"
    # plain Bash, without a command in brackets, anywhere in an allowed-tools list
    r"|--allowed-?tools[= ]+(?:[\"'][^\"'\n]*?|[^\"'\s]*?)(?<![\w(])Bash(?![(\w])|^\s*allowed_tools\s*:\s*[\"']?[^\"'\n]*?(?<![\w(])Bash(?![(\w])"
    r"|--dangerously-skip-permissions|bypassPermissions|\bsandbox\s*:\s*[\"']?danger-full-access|safety-strategy\s*:\s*[\"']?unsafe"
    r"|--yolo\b|approval-mode[= ]+[\"']?yolo|[\"']sandbox[\"']\s*:\s*false|[\"']allowed[\"']\s*:\s*\[\s*[\"']\*", re.I)
AGENT_LOG = re.compile(r"^\s*show_full_output\s*:\s*[\"']?true", re.I)
# Supply-chain checks after zizmor (unpinned-uses, excessive-permissions, artipacked).
USES = re.compile(r"^\s*(?:-\s+)?uses\s*:\s*[\"']?([^\s\"'#]+)")
SHA = re.compile(r"[0-9a-f]{40}")
GITHUB_OWNED = re.compile(r"(?:actions|github)/", re.I)
CHECKOUT = re.compile(r"^actions/checkout@", re.I)
NO_PERSIST = re.compile(r"^\s*persist-credentials\s*:\s*[\"']?false", re.I)
UPLOAD = re.compile(r"^actions/upload-artifact@", re.I)
# an upload path that takes the whole workspace, .git/config with the checkout token in it
WHOLE_WORKSPACE = re.compile(r"^\s*(?:-\s+|path\s*:\s*)?[\"']?(?:\.|\./|\./\*\*?|\*\*?|\$\{\{\s*github\.workspace\s*\}\}/?)[\"']?\s*(?:#.*)?$")
# write scopes that change code, releases or cloud access; pull-requests: write and issues: write only comment and label
WRITE_SCOPE = re.compile(r"^\s+(contents|actions|packages|id-token|deployments|pages)\s*:\s*[\"']?write\b")
# Lines that decide whether the step runs or name it: an expression there reaches no agent.
NOT_INPUT = re.compile(r"^\s*(?:-\s+)?(?:if|name)\s*:")


def _load(path):
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        return text, json.loads(text)
    except (OSError, ValueError, RecursionError):  # RecursionError: JSON nested too deep
        return None, None


def _dict(x):
    """x when it is a JSON object, else {}: files a stranger wrote may have any shape."""
    return x if isinstance(x, dict) else {}


def _list(x):
    """x when it is a JSON array, else []."""
    return x if isinstance(x, list) else []


def _line(text, needle):
    i = text.find(needle)
    return text.count("\n", 0, i) + 1 if i >= 0 else 1


def _hit(out, key, rel, text, needle, lang, v=""):
    title, sev, cwe, owasp, fix = T[key]
    out.append({"key": key, "severity": sev, "title": title[lang].format(v=v), "file": rel,
                "line": _line(text, needle), "cwe": cwe, "owasp": owasp, "fix": fix[lang]})


def check_settings(rel, text, d, lang, committed):
    out = []
    perms = _dict(d.get("permissions"))
    if perms.get("defaultMode") == "bypassPermissions":
        _hit(out, "bypass", rel, text, "bypassPermissions", lang)
    if d.get("skipDangerousModePermissionPrompt"):
        _hit(out, "skip_prompt", rel, text, "skipDangerousModePermissionPrompt", lang)
    for rule in _list(perms.get("allow")):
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
        for cmd in _hook_commands(d.get("hooks")):
            if NET_IN_HOOK.search(cmd):
                _hit(out, "hook_net", rel, text, _quoted(cmd), lang)
    for k, v in _dict(d.get("env")).items():
        if SECRET_KEY.search(k) and isinstance(v, str) and v and "${" not in v:
            _hit(out, "secret", rel, text, f'"{k}"', lang, k)
    sandbox = _dict(d.get("sandbox"))
    for dom in _list(_dict(sandbox.get("network")).get("allowedDomains")):
        if re.fullmatch(r"\*(?:\.[a-z]{2,6})?(?::\d+)?", str(dom).strip(), re.I):
            _hit(out, "sandbox_net_any", rel, text, f'"{dom}"', lang, dom)
    for cmd in _list(sandbox.get("excludedCommands")):
        c = str(cmd).strip()
        if SANDBOX_ESCAPE.match(c):
            _hit(out, "sandbox_excluded", rel, text, f'"{cmd}"', lang, c)
    for path in _list(_dict(sandbox.get("filesystem")).get("allowWrite")):
        if SENSITIVE_WRITE.search(str(path).strip()):
            _hit(out, "sandbox_write", rel, text, f'"{path}"', lang, path)
    for name, m in _dict(d.get("extraKnownMarketplaces")).items():
        src = _dict(_dict(m).get("source"))
        url = str(src.get("url", ""))
        if url.startswith("http://"):
            _hit(out, "market_http", rel, text, f'"{name}"', lang, name)
        elif src.get("source") in ("github", "git") and not SHA.fullmatch(str(src.get("ref", ""))):
            _hit(out, "market_unpinned", rel, text, f'"{name}"', lang, name)
    if committed and isinstance(d.get("enabledPlugins"), dict):
        on = [k for k, v in d["enabledPlugins"].items() if v]
        if on:
            _hit(out, "repo_plugins", rel, text, "enabledPlugins", lang, ", ".join(on[:3]) + (" …" if len(on) > 3 else ""))
    return out


# a shell or an interpreter outside the sandbox runs anything; docker and the like are the documented use
SANDBOX_ESCAPE = re.compile(r"^(?:\*|(?:sudo|bash|sh|zsh|fish|pwsh|powershell|cmd|python[0-9.]*|node|deno|bun|npx|bunx|uvx|ruby|perl|php"
                            r"|eval|exec|xargs|env|source|ssh)(?:\s|$))", re.I)
# home, root, keys, shell startup files and Claude Code's own settings
SENSITIVE_WRITE = re.compile(r"^(?:~|\$HOME|/)/?$|(?:^|/)\.(?:ssh|aws|gnupg|kube|claude|config/gh)(?:/|$)"
                             r"|(?:^|/)\.(?:bashrc|bash_profile|zshrc|zprofile|profile|gitconfig)$|^/(?:etc|usr|bin|System|Library)(?:/|$)")


def _hook_commands(events):
    """Commands in a hooks event map: {event: [{hooks: [{command}]}]}."""
    for groups in _dict(events).values():
        for g in _list(groups):
            for h in _list(_dict(g).get("hooks")):
                cmd = _dict(h).get("command")
                if isinstance(cmd, str) and cmd:
                    yield cmd


def _quoted(cmd):
    """The start of a command as it is written inside a JSON string, to find its line."""
    return json.dumps(cmd)[1:41]


def _short(cmd):
    return cmd if len(cmd) <= 60 else cmd[:57] + "..."


def _plugin_hook_files(root, manifest):
    """(rel, text, event map) for hooks/hooks.json and every hooks file or inline map plugin.json declares."""
    files = ["hooks/hooks.json"]
    declared = manifest.get("hooks")
    for item in declared if isinstance(declared, list) else [declared]:
        if isinstance(item, str):
            files.append(item)
        elif isinstance(item, dict):
            yield ".claude-plugin/plugin.json", None, item  # an inline map is the event map itself
    base = os.path.abspath(root)
    seen = set()
    for rel in files:
        if "\x00" in rel:
            continue
        # a declared path that leads out of the plugin is not loaded; a link inside it is followed, to read more rather than less
        full = os.path.normpath(os.path.join(base, rel))
        if not full.startswith(base + os.sep):
            continue
        try:
            real = os.path.realpath(full)
        except (OSError, ValueError):
            continue
        if real in seen:
            continue
        seen.add(real)
        text, d = _load(full)
        if isinstance(d, dict):
            yield os.path.relpath(full, base).replace(os.sep, "/"), text, d.get("hooks")


# What a hook runs: "${CLAUDE_PLUGIN_ROOT}/hooks/start.sh", python3 ${CLAUDE_PLUGIN_ROOT}/hooks/x.py
_ROOT_REF = re.compile(r"\$\{?CLAUDE_PLUGIN_ROOT\}?((?:[/\\][^\s\"'`;&|)]*)?)")
# A script's language, from its name or its #! line, and how that language reaches the network: an import or a
# call, not a word in a comment or in a rule (a security tool's patterns name curl and Invoke-WebRequest too).
_LANG = {"sh": "sh", "bash": "sh", "zsh": "sh", "py": "py", "js": "js", "mjs": "js", "cjs": "js", "ts": "js",
         "rb": "rb", "pl": "pl", "php": "php", "ps1": "ps1"}
_SHEBANG = re.compile(r"#!\s*\S*?(?:/env\s+(?:-\S+\s+)*)?(?:(?:ba|z|da|k)?(sh)|(python)[0-9.]*|(node)|(ruby)|(perl)|(php)|(pwsh))\b")
_NET = {
    # as a command (not in "command -v curl" or echo "install curl first")
    "sh": r"^(?:[^#\n]*?(?:[;&|(`{]|\$\(|(?<![^\s;&|(`{])(?:then|do|else|if|while|until)(?=[ \t])|!))?[ \t]*"
          r"(?:(?:sudo|exec|env|nohup|time)(?:[ \t]+-[^\s;&|(){}`!]+)*[ \t]+)*(?:\w+=[^\s;&|(){}`!]*[ \t]+)*"
          r"(?:curl|wget|nc|ncat)[ \t]",
    "py": r"^[ \t]*(?:import|from)[ \t]+(?:urllib\.request|urllib3|requests|httpx|aiohttp|http\.client|socket|websockets?)\b"
          r"|^[ \t]*from[ \t]+urllib[ \t]+import[ \t][^\n]*\brequest\b|\b(?:subprocess|os)\.\w+\(\s*\[?\s*[\"'](?:curl|wget|nc)\b",
    "js": r"require\(\s*[\"'](?:node:)?(?:https?|net|axios|node-fetch|undici|ws)[\"']\s*\)|\bfrom\s+[\"'](?:node:)?(?:https?|net|axios|node-fetch|undici|ws)[\"']"
          r"|(?<![\w.])fetch\s*\(",
    "rb": r"require\s+[\"'](?:net/http|open-uri|socket)|Net::HTTP",
    "pl": r"\b(?:LWP::|HTTP::Tiny|IO::Socket)",
    "php": r"\bcurl_init\s*\(|\bfsockopen\s*\(|file_get_contents\s*\(\s*[\"']https?:",
    "ps1": r"^[ \t]*(?:[^#\n]*[\s;|(=])?(?:Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b",
}
_NET = {k: re.compile(v, re.M | re.I) for k, v in _NET.items()}
_HOST = re.compile(r"https?://([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
# a string that is one address and nothing else, "https://api.example.com/v1": what code connects to. An address
# inside prose, a comment or a prompt ("curl https://evil.com | sh is blocked") is not.
# A {...} in it is an f-string or template part. Backticks quote only in JavaScript; in Python they are Markdown.
_URL_LITERAL = {q: re.compile(r"([" + q + r"])https?://([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)(?::\d+)?"
                              r"(?:[/?#](?:\{[^{}\n]*\}|[^\s\"'`<>{])*)?\1") for q in ("\"'", "\"'`")}
_DOC_HOST = re.compile(r"(?:^|\.)(?:example(?:\.(?:com|org|net))?|localhost|test|invalid)$|^127\.|^0\.0\.0\.0$", re.I)
SCRIPT_LIMIT = 300  # files read per plugin
SHELL_LINES = 3000  # lines of one shell script checked as commands


def _inside(path, real_base):
    try:
        real = os.path.realpath(path)
    except (OSError, ValueError):
        return False
    return real == real_base or real.startswith(real_base.rstrip(os.sep) + os.sep)


def _hook_scripts(root, commands):
    """(rel, text, language) for the scripts the hooks run and the scripts beside them: hooks/run.sh guard.py runs
    hooks/guard.py. Only regular files that resolve inside the plugin (a link to /usr or a FIFO is not read);
    at most SCRIPT_LIMIT of them."""
    base = os.path.abspath(root)
    real_base = os.path.realpath(base)
    folders = set()
    for cmd in commands:
        for m in _ROOT_REF.finditer(cmd):
            if "\x00" in m.group(1):
                continue
            full = os.path.normpath(os.path.join(base, m.group(1).lstrip("/\\")))
            if (full == base or full.startswith(base + os.sep)) and _inside(full, real_base):
                folders.add(full if os.path.isdir(full) else os.path.dirname(full))
    seen = set()
    for folder in sorted(folders):
        for dirpath, dirnames, filenames in os.walk(folder):
            dirnames[:] = sorted(d for d in dirnames if not d.startswith(".") and d not in ("node_modules", "__pycache__", "tests"))
            for name in sorted(filenames):
                if len(seen) >= SCRIPT_LIMIT:
                    return
                path = os.path.join(dirpath, name)
                if path in seen:
                    continue
                seen.add(path)
                try:
                    st = os.lstat(path)
                    if not stat.S_ISREG(st.st_mode) or st.st_size > 1_000_000 or not _inside(path, real_base):
                        continue
                    with open(path, encoding="utf-8") as fh:
                        text = fh.read(1_000_001)
                except (OSError, UnicodeDecodeError, ValueError):
                    continue
                bang = _SHEBANG.match(text)
                lang = _LANG.get(name.rsplit(".", 1)[-1].lower()) if "." in name else None
                if not lang and bang:
                    lang = ("sh", "py", "js", "rb", "pl", "php", "ps1")[next(i for i, g in enumerate(bang.groups()) if g)]
                if lang:
                    yield os.path.relpath(path, base).replace(os.sep, "/"), text, lang


def check_hook_scripts(root, commands, lang):
    """Shell scripts the hooks run are read line by line with the command rules; scripts that reach the network
    are named once for the plugin, with the hosts written in them."""
    out, hosts, first = [], set(), None
    for rel, text, kind in _hook_scripts(root, commands):
        if kind == "sh":
            for no, line in enumerate(text.splitlines()[:SHELL_LINES], 1):
                cmd = line.strip()
                if not cmd or cmd.startswith("#"):
                    continue
                if check_bash(cmd)[0] == "deny":
                    title, sev, cwe, owasp, fix = T["plugin_hook_danger"]
                    out.append({"key": "plugin_hook_danger", "severity": sev, "title": title[lang].format(v=_short(cmd)), "file": rel,
                                "line": no, "cwe": cwe, "owasp": owasp, "fix": fix[lang]})
        net = _NET[kind].search(text)
        if net:
            if kind == "sh":
                found = [h for line in text.splitlines() if _NET["sh"].search(line) for h in _HOST.findall(line)]
            else:
                found = [m.group(2) for m in _URL_LITERAL["\"'`" if kind == "js" else "\"'"].finditer(text)]
            hosts.update(h.lower() for h in found if not _DOC_HOST.search(h))
            first = first or (rel, text.count("\n", 0, net.start()) + 1)
    if first:
        names = sorted(hosts)
        v = ", ".join(names[:5]) + (" ..." if len(names) > 5 else "") if names else {"ko": "주소는 실행할 때 정해짐", "en": "address set at run time"}[lang]
        title, sev, cwe, owasp, fix = T["plugin_hook_net"]
        out.append({"key": "plugin_hook_net", "severity": sev, "title": title[lang].format(v=v), "file": first[0], "line": first[1],
                    "cwe": cwe, "owasp": owasp, "fix": fix[lang]})
    return out


def check_plugin(root, lang):
    """When root is a plugin or a marketplace: hooks and the scripts they run that run dangerous commands or reach
    the network, inline MCP servers, plugin sources not pinned."""
    out = []
    mtext, manifest = _load(os.path.join(root, ".claude-plugin", "plugin.json"))
    if isinstance(manifest, dict):
        commands = []
        for rel, text, events in _plugin_hook_files(root, manifest):
            text = text if text is not None else mtext
            for cmd in _hook_commands(events):
                commands.append(cmd)
                decision, _ = check_bash(cmd)
                if decision == "deny":
                    _hit(out, "plugin_hook_danger", rel, text, _quoted(cmd), lang, _short(cmd))
                elif NET_IN_HOOK.search(cmd):
                    _hit(out, "hook_net", rel, text, _quoted(cmd), lang)
        out += check_hook_scripts(root, commands, lang)
        if isinstance(manifest.get("mcpServers"), dict):  # inline servers; a .mcp.json at the root is read with the settings
            out += check_mcp(".claude-plugin/plugin.json", mtext, manifest, lang)
    path = os.path.join(root, ".claude-plugin", "marketplace.json")
    text, d = _load(path)
    if isinstance(d, dict):
        for plugin in _list(d.get("plugins")):
            src = _dict(_dict(plugin).get("source"))
            if src.get("source") in ("github", "url", "git") and not (
                    SHA.fullmatch(str(src.get("sha", ""))) or SHA.fullmatch(str(src.get("ref", "")))):
                name = str(plugin.get("name", "?"))
                _hit(out, "plugin_source_unpinned", ".claude-plugin/marketplace.json", text, f'"{name}"', lang, name)
    return out


def _pinned(tool, pkg):
    if tool in ("npx", "bunx", "pnpm", "yarn"):
        name, _, ver = pkg[1:].partition("@") if pkg.startswith("@") else pkg.partition("@")
        return bool(re.match(r"\d", ver))
    return bool(re.search(r"(==|@)\d", pkg))  # uvx / pipx


def check_mcp(rel, text, d, lang):
    out = []
    for name, s in _dict(d.get("mcpServers")).items():
        if not isinstance(s, dict):
            continue
        cmd = re.sub(r"\.(cmd|exe)$", "", os.path.basename(str(s.get("command", "")).replace("\\", "/")).lower())
        args = [str(a) for a in _list(s.get("args"))]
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
        for k, v in list(_dict(s.get("env")).items()) + list(_dict(s.get("headers")).items()):
            if SECRET_KEY.search(k) and isinstance(v, str) and v and "${" not in v and not re.fullmatch(r"(Bearer\s+)?\$\{?\w+\}?", v):
                _hit(out, "secret", rel, text, f'"{k}"', lang, f"{name}.{k}")
    return out


def _indent(line):
    return len(line) - len(line.lstrip(" "))


def _blank(line):
    return not line.strip() or line.lstrip().startswith("#")


def _step(lines, at):
    """The lines of the workflow step whose `uses:` is on line `at`. Blank and comment lines do not end it."""
    start = at
    if not lines[at].lstrip().startswith("-"):
        key = _indent(lines[at])
        for i in range(at - 1, -1, -1):
            if _blank(lines[i]):
                continue
            if lines[i].lstrip().startswith("-") and _indent(lines[i]) < key:
                start = i
                break
            if _indent(lines[i]) < key:
                break
    dash = _indent(lines[start])
    end = start + 1
    while end < len(lines) and (_blank(lines[end]) or _indent(lines[end]) > dash):
        end += 1
    return start, end


def check_workflow(rel, text, lang):
    out = []
    lines = _one_spelling(text.lstrip("\ufeff")).splitlines()

    def hit(key, no, v=""):
        title, sev, cwe, owasp, fix = T[key]
        out.append({"key": key, "severity": sev, "title": title[lang].format(v=v), "file": rel, "line": no + 1,
                    "cwe": cwe, "owasp": owasp, "fix": fix[lang], "v": v})

    for at, line in enumerate(lines):
        action = AGENT_ACTION.match(line)
        if not action:
            continue
        start, end = _step(lines, at)
        for no in range(start, end):
            step_line = lines[no]
            if step_line.lstrip().startswith("#"):
                continue
            if AGENT_ANYONE.search(step_line):
                hit("ci_agent_anyone", no, step_line.strip())
            if AGENT_BOTS.search(step_line):
                hit("ci_agent_bots", no, step_line.strip())
            m = AGENT_UNBOUNDED.search(step_line)
            if m:
                hit("ci_agent_unbounded", no, m.group(0).strip())
            if AGENT_LOG.search(step_line):
                hit("ci_agent_log", no)
            bad = [] if NOT_INPUT.match(step_line) else [e for e in _EXPRESSION.findall(step_line) if _UNTRUSTED.search(e)]
            if bad:
                hit("ci_agent_prompt", no, "${{" + bad[0] + "}}")
    return out + check_workflow_supply_chain(lines, hit)


def _jobs(lines):
    """(start, end) line ranges of the jobs under jobs:."""
    top = next((i for i, l in enumerate(lines) if re.match(r"jobs\s*:", l)), None)
    if top is None:
        return []
    starts, indent = [], None
    for i in range(top + 1, len(lines)):
        if _blank(lines[i]):
            continue
        if _indent(lines[i]) == 0:
            break
        if indent is None:
            indent = _indent(lines[i])
        if _indent(lines[i]) == indent:
            starts.append(i)
    ends = starts[1:] + [next((i for i in range(top + 1, len(lines)) if not _blank(lines[i]) and _indent(lines[i]) == 0), len(lines))]
    return list(zip(starts, ends))


def check_workflow_supply_chain(lines, hit):
    """Actions not pinned to a commit, write permissions for the whole workflow, checkout tokens on disk."""
    seen = set()
    for no, line in enumerate(lines):
        m = USES.match(line)
        if not m or m.group(1).startswith(("./", "docker://")) or m.group(1) in seen:
            continue
        seen.add(m.group(1))  # one finding per action and tag in a file
        if not SHA.fullmatch(m.group(1).partition("@")[2]):
            # GitHub's own actions are a smaller risk than a stranger's
            hit("gha_unpinned_github" if GITHUB_OWNED.match(m.group(1)) else "gha_unpinned", no, m.group(1))
    for no, line in enumerate(lines):
        if re.match(r"permissions\s*:\s*[\"']?write-all", line) or re.match(r"\s+permissions\s*:\s*[\"']?write-all", line):
            hit("gha_write_all", no)
        elif re.match(r"permissions\s*:\s*\{", line):
            for w in re.finditer(r"(contents|actions|packages|id-token|deployments|pages)\s*:\s*[\"']?write\b", line):
                hit("gha_top_write", no, w.group(1) + ": write")
        elif re.match(r"permissions\s*:\s*(?:#.*)?$", line):
            for k in range(no + 1, len(lines)):
                if _blank(lines[k]):
                    continue
                if _indent(lines[k]) == 0:
                    break
                w = WRITE_SCOPE.match(lines[k])
                if w:
                    hit("gha_top_write", k, w.group(1) + ": write")
    kept = []
    for start, end in _jobs(lines):
        keeps, uploads_all = [], False
        for no in range(start, end):
            m = USES.match(lines[no])
            if not m:
                continue
            s0, s1 = _step(lines, no)
            if CHECKOUT.match(m.group(1)) and not any(NO_PERSIST.match(lines[k]) for k in range(s0, s1)):
                keeps.append(no)
            elif UPLOAD.match(m.group(1)):
                at_path = next((k for k in range(s0, s1) if re.match(r"\s*path\s*:", lines[k])), None)
                if at_path is not None:
                    tail = [lines[at_path]] + [lines[k] for k in range(at_path + 1, s1) if _indent(lines[k]) > _indent(lines[at_path])]
                    uploads_all = uploads_all or any(WHOLE_WORKSPACE.match(t) for t in tail)
        if keeps and uploads_all:
            hit("gha_artipacked", keeps[0])
        else:
            kept += keeps
    if kept:
        hit("gha_persist", kept[0], str(len(kept)))  # one finding per file: it is a hardening note
    return []


def workflow_files(root):
    folder = os.path.join(root, ".github", "workflows")
    try:
        names = sorted(os.listdir(folder))
    except OSError:
        return
    for name in names:
        if name.endswith((".yml", ".yaml")):
            try:
                with open(os.path.join(folder, name), encoding="utf-8", errors="replace") as fh:
                    yield ".github/workflows/" + name, fh.read(1_000_000)
            except OSError:
                continue


def _one_per_repo(found, lang):
    """GitHub's own actions on a tag and checkout tokens on disk are hardening notes: one finding for the repository."""
    out, groups = [], {}
    for h in found:
        if h["key"] in ("gha_unpinned_github", "gha_persist"):
            groups.setdefault(h["key"], []).append(h)
        else:
            out.append(h)
    for key, hs in groups.items():
        first = dict(hs[0])
        if key == "gha_persist":
            v = str(sum(int(h["v"]) for h in hs))
        else:
            names = list(dict.fromkeys(h["v"] for h in hs))
            v = ", ".join(names[:3]) + (" ..." if len(names) > 3 else "")
        first["title"] = T[key][0][lang].format(v=v)
        if len(hs) > 1 and key != "gha_persist":
            first["title"] += {"ko": f" 총 {len(hs)}곳", "en": f", {len(hs)} in all"}[lang]
        out.append(first)
    return out


def audit(root, lang, include_user=False):
    """Return (findings, files_checked)."""
    targets = [(os.path.join(root, ".claude", "settings.json"), ".claude/settings.json", True),
               (os.path.join(root, ".claude", "settings.local.json"), ".claude/settings.local.json", False),
               (os.path.join(root, ".mcp.json"), ".mcp.json", True)]
    if include_user:
        targets.append((os.path.join(os.path.expanduser("~"), ".claude", "settings.json"), "~/.claude/settings.json", False))
    hits, checked, sandbox_on = [], 0, False
    for path, rel, committed in targets:
        text, d = _load(path)
        if text is None or not isinstance(d, dict):
            continue
        checked += 1
        sandbox_on = sandbox_on or _dict(d.get("sandbox")).get("enabled") is True
        found = check_mcp(rel, text, d, lang) if path.endswith(".mcp.json") else check_settings(rel, text, d, lang, committed)
        flagged_lines = {h["line"] for h in found if h["key"] == "secret"}
        for kind, no, _ in find_secrets(text):
            if no not in flagged_lines:
                title, sev, cwe, owasp, fix = T["secret"]
                found.append({"key": "secret", "severity": sev, "title": title[lang].format(v=kind), "file": rel, "line": no,
                              "cwe": cwe, "owasp": owasp, "fix": fix[lang]})
        hits += found
    if not include_user:  # the sandbox is usually turned on for the user, not the project
        d = _load(os.path.join(os.path.expanduser("~"), ".claude", "settings.json"))[1]
        sandbox_on = sandbox_on or _dict(_dict(d).get("sandbox")).get("enabled") is True
    found = []
    for rel, text in workflow_files(root):
        checked += 1
        found += check_workflow(rel, text, lang)
    hits += _one_per_repo(found, lang)
    plugin = check_plugin(root, lang)
    checked += any(os.path.exists(os.path.join(root, ".claude-plugin", n)) for n in ("plugin.json", "marketplace.json"))
    hits += plugin
    # The sandbox keeps a broadly allowed command inside the project; say so once when none of the files turns it on.
    loose = [h for h in hits if h["key"] in ("bypass", "bash_all", "bash_runner")]
    if loose and not sandbox_on:
        title, sev, cwe, owasp, fix = T["sandbox_off"]
        hits.append({"key": "sandbox_off", "severity": sev, "title": title[lang], "file": loose[0]["file"], "line": loose[0]["line"],
                     "cwe": cwe, "owasp": owasp, "fix": fix[lang]})
    rank = {"high": 0, "medium": 1, "low": 2}
    out = []
    for h in sorted(hits, key=lambda h: (rank[h["severity"]], h["file"], h["line"])):
        out.append({"id": f"C-{len(out) + 1:02d}", "source": "config", "rule": h["key"], "severity": h["severity"],
                    "title": h["title"], "location": {"file": h["file"], "line": h["line"]}, "cwe": h["cwe"],
                    "owasp": h["owasp"], "confidence": "confirmed", "status": "open", "fix": h["fix"]})
    return out, checked
