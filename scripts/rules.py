"""Pattern rules for `haetae scan`.

Each rule finds a line that is often a vulnerability. A hit is a lead, not a verdict:
scan findings carry confidence "pattern" and `/haetae:review` decides whether they are real.

Fields
  id        stable rule id
  hint      lowercase words every match contains; a substring test skips the regex otherwise
  exts      file extensions the rule applies to
  regex     compiled pattern, matched per line
  severity  high | medium | low
  title     {"ko": ..., "en": ...}
  cwe, owasp, kisa
  fix       {"ko": ..., "en": ...}
  skip      optional regex; a line that matches it is not reported
  only_in   optional regex; the rule runs only on files whose text matches it
  not_file  optional regex; the rule does not run on file paths that match it
  need      optional regex; the line must also match it
  code_only match against the line with string literal contents blanked out
"""
import re

JAVA = (".java", ".kt", ".kts")
XML = (".xml",)
PY = (".py",)
JS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte")
WEB = JS + (".html", ".htm")
CFG = (".yml", ".yaml", ".properties", ".conf", ".toml", ".json", ".env")
ALL_CODE = JAVA + PY + JS


def R(id, hint, exts, regex, severity, title_ko, title_en, cwe, owasp, kisa, fix_ko, fix_en, skip=None, flags=0,
      only_in=None, not_file=None, need=None, code_only=False):
    return {
        "id": id,
        "hint": hint,
        "exts": exts,
        "regex": re.compile(regex, flags),
        "severity": severity,
        "title": {"ko": title_ko, "en": title_en},
        "cwe": cwe,
        "owasp": owasp,
        "kisa": kisa,
        "fix": {"ko": fix_ko, "en": fix_en},
        "skip": re.compile(skip, flags) if skip else None,
        "only_in": re.compile(only_in) if only_in else None,
        "not_file": re.compile(not_file, re.I) if not_file else None,
        "need": re.compile(need, re.I) if need else None,
        "code_only": code_only,
    }


SQL_WORDS = r"\b(?:select|insert|update|delete|drop|create|alter|truncate|where|from|into|values|order\s+by)\b"
LOCAL_CONFIG = r"(?:^|[/_.-])(?:local|dev|develop|test)[._-]|application-(?:local|dev|test)\b"
# A whole word of the name: TOKEN in GITHUB_TOKEN, not in TIKTOKEN_ENCODING or TOKENIZER.
SECRET_NAME = r"(?:[A-Za-z0-9]+_)*(?:SECRET|TOKEN|PASSW(?:OR)?D|API_?KEY|APIKEY|PRIVATE_?KEY|JWT|SIGNING_?KEY)(?:_[A-Za-z0-9]+)*"
# The arguments of a call, with one level of nested calls: torch.load(os.path.join(d, "m.pt"), weights_only=False)
ARGS = r"(?:[^()\n]|\([^()\n]*\))*"
# A literal default: not empty, not a number, a switch word, a path, a URL or another variable.
FALLBACK = r"(?!\d+\W)(?!(?:true|false|none|null|on|off|yes|no)\W)(?![/.$]|https?:)[^\"'`\s}]{3,}"
# Inside quotes the value can hold spaces: os.getenv("SECRET_KEY", "dev secret key")
QUOTED_FALLBACK = r"(?!\d+\W)(?!(?:true|false|none|null|on|off|yes|no)\W)(?![/.$\s]|https?:)[^\"'`\n]{3,}"


RULES = [
    # ---------------------------------------------------------------- injection
    R("sql-mybatis-dollar", ("${",), XML, r"\$\{(?!_parameter\b)[A-Za-z_][\w.]*\}", "high",
      "MyBatis ${} 로 SQL 에 값을 그대로 넣음", "MyBatis ${} inserts a raw value into SQL",
      "CWE-89", "A05", "K1-01",
      "#{} 로 바인딩하세요. 정렬 칼럼처럼 꼭 필요하면 <choose> 허용 목록으로 바꾸세요.",
      "Bind with #{}. For sort columns, map through an allow-list with <choose>.",
      skip=r"<property\b|\$\{(?:jdbc|db|spring)\.|<!--", only_in=r"<mapper\b|mybatis"),
    R("sql-concat-java", ("execute", "preparestatement", "createquery", "createnativequery", "addbatch"), JAVA, r"\b(?:executeQuery|executeUpdate|execute|prepareStatement|createQuery|createNativeQuery|addBatch)\s*\(\s*\"[^\"]*\"\s*\+", "high",
      "문자열을 이어 붙여 SQL 을 만듦", "SQL built by string concatenation",
      "CWE-89", "A05", "K1-01",
      "PreparedStatement 의 ? 나 JPA 파라미터로 값을 바인딩하세요.",
      "Bind values with PreparedStatement ? or JPA parameters.", need=SQL_WORDS),
    R("sql-fstring-py", (".execute", ".raw", ".extra"), PY, r"\.(?:execute|executemany|raw|extra)\s*\(\s*(?:f[\"']|[\"'][^\"']*[\"']\s*(?:%|\.format\())", "high",
      "f-string·% 포맷으로 SQL 을 만듦", "SQL built with f-string or % formatting",
      "CWE-89", "A05", "K1-01",
      "cursor.execute(sql, params) 처럼 파라미터로 넘기세요.",
      "Pass values as parameters: cursor.execute(sql, params).", need=SQL_WORDS),
    R("sql-template-js", (".query", ".execute", ".raw", "$queryrawunsafe", "$executerawunsafe"), JS, r"\.(?:query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(\s*`[^`]*\$\{", "high",
      "템플릿 문자열로 SQL 을 만듦", "SQL built with a template literal",
      "CWE-89", "A05", "K1-01",
      "placeholder($1, ?)와 값 배열을 쓰세요.",
      "Use placeholders ($1, ?) with a values array.", need=SQL_WORDS),
    R("nosql-where", ("$where",), JS + PY, r"[{,]\s*[\"']?\$where[\"']?\s*:", "medium",
      "MongoDB $where 로 조건을 코드로 실행함", "MongoDB $where runs the condition as code",
      "CWE-943", "A05", "K1-01",
      "$where 대신 일반 쿼리 연산자를 쓰고, 요청 값은 문자열·숫자인지 확인한 뒤 넣으세요.",
      "Use ordinary query operators instead of $where, and check that request values are strings or numbers."),
    R("cmd-shell-py", ("shell", "os.system", "os.popen"), PY, r"\bsubprocess\.\w+\([^)]*shell\s*=\s*True|\bos\.(?:system|popen)\s*\(", "high",
      "셸을 거쳐 명령을 실행함", "Command runs through a shell",
      "CWE-78", "A05", "K1-05",
      "shell=False 와 인자 리스트로 실행하세요. 사용자 값은 허용 목록으로 거르세요.",
      "Use shell=False with an argument list. Allow-list user values."),
    R("cmd-exec-java", (".exec", "processbuilder"), JAVA, r"Runtime\.getRuntime\(\)\.exec\s*\(|new\s+ProcessBuilder\s*\(\s*\"(?:sh|bash|cmd(?:\.exe)?)\"", "high",
      "외부 명령을 실행함", "External command execution",
      "CWE-78", "A05", "K1-05",
      "명령과 인자를 고정하고, 사용자 값은 허용 목록으로 거르세요.",
      "Fix the command and arguments; allow-list any user value."),
    R("cmd-exec-js", ("exec",), JS, r"\b(?:child_process\.)?exec(?:Sync)?\s*\(\s*(?:`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+)", "high",  # haetae:ignore
      "사용자 값이 섞인 셸 명령을 실행함", "Shell command built from values",
      "CWE-78", "A05", "K1-05",
      "execFile/spawn 에 인자 배열로 넘기세요.",
      "Use execFile or spawn with an argument array."),
    R("code-eval", ("eval", "exec"), PY, r"(?<![\w.$])(?:eval|exec)\s*\(", "high",
      "문자열을 코드로 실행함", "String evaluated as code",
      "CWE-94", "A05", "K1-02",
      "eval 을 없애고 JSON 파싱이나 명시적인 분기로 바꾸세요.",
      "Remove eval; parse JSON or use explicit branching instead.",
      skip=r"\bdef\s+(?:eval|exec)\b|literal_eval", code_only=True),
    R("code-eval-js", ("eval", "function"), JS, r"(?<![\w.$])eval\s*\(|\bnew\s+Function\s*\(", "high",
      "문자열을 코드로 실행함", "String evaluated as code",
      "CWE-94", "A05", "K1-02",
      "eval 을 없애고 JSON.parse 나 명시적인 분기로 바꾸세요.",
      "Remove eval; use JSON.parse or explicit branching instead.",
      skip=r"\bfunction\s+eval\b", code_only=True),
    R("xss-react", ("dangerouslysetinnerhtml",), JS, r"dangerouslySetInnerHTML", "medium",
      "HTML 을 그대로 렌더링함", "Raw HTML rendered",
      "CWE-79", "A05", "K1-04",
      "꼭 필요하면 DOMPurify 로 정화한 뒤 넣으세요.",
      "Sanitize with DOMPurify first if you must render HTML.", code_only=True),
    R("xss-innerhtml", ("innerhtml", "outerhtml", "v-html", "document.write", "insertadjacenthtml"), WEB, r"\.(?:innerHTML|outerHTML)\s*\+?=(?!=)|\bv-html\s*=|document\.write\s*\(|\.insertAdjacentHTML\s*\(", "medium",
      "DOM 에 HTML 을 그대로 넣음", "HTML written into the DOM",
      "CWE-79", "A05", "K1-04",
      "textContent 를 쓰거나 정화한 뒤 넣으세요.",
      "Use textContent, or sanitize before inserting.",
      skip=r"DOMPurify|sanitiz|escapeHtml|\besc(?:ape)?\(|innerHTML\s*=\s*(?:''|\"\"|``)\s*;?\s*$"),
    R("xss-angular", ("bypasssecuritytrust",), JS, r"\bbypassSecurityTrust(?:Html|Script|Style|Url|ResourceUrl)\s*\(", "medium",
      "Angular 의 HTML 정화를 끄고 값을 그대로 넣음", "Angular sanitizing turned off for a value",
      "CWE-79", "A05", "K1-04",
      "bypassSecurityTrust 를 지우세요. 꼭 HTML 이 필요하면 DomSanitizer.sanitize 나 DOMPurify 로 정화한 값만 넣으세요.",
      "Remove bypassSecurityTrust. If you need HTML, insert only what DomSanitizer.sanitize or DOMPurify returns.", code_only=True),
    R("path-traversal-java", ("new file",), JAVA, r"new\s+File(?:InputStream|OutputStream)?\s*\([^)]*(?:getParameter|@RequestParam|@PathVariable|request\.)", "medium",
      "요청 값으로 파일 경로를 만듦", "File path built from request input",
      "CWE-22", "A01", "K1-03",
      "정규화한 경로가 허용 폴더 안인지 확인하고, 경로 대신 ID 로 파일을 찾으세요.",
      "Normalize and check the path stays under the allowed root; look files up by ID."),
    R("path-traversal-py", ("request.",), PY, r"\b(?:open|send_file|send_from_directory|FileResponse)\s*\([^)]*request\.", "medium",
      "요청 값으로 파일 경로를 만듦", "File path built from request input",
      "CWE-22", "A01", "K1-03",
      "정규화한 경로가 허용 폴더 안인지 확인하세요.",
      "Check the resolved path stays under the allowed root."),
    R("open-redirect", ("redirect",), JAVA + PY + JS, r"(?:redirect|sendRedirect|res\.redirect)\s*\(\s*(?:request\.(?:args|GET|query|getParameter)|req\.query)", "medium",
      "요청 값으로 바로 리다이렉트함", "Redirect target taken from the request",
      "CWE-601", "A01", "K1-07",
      "허용된 경로·도메인 목록으로만 보내세요.",
      "Redirect only to an allow-list of paths or hosts."),
    R("ssrf-fetch", ("request.", "req.", "params["), PY + JS, r"\b(?:requests\.(?:get|post|put|request)|urllib\.request\.urlopen|httpx\.(?:get|post)|fetch|axios(?:\.get|\.post)?)\s*\(\s*(?:request\.|req\.(?:query|body|params)|params\[)", "medium",
      "사용자가 준 URL 로 서버가 요청을 보냄", "Server fetches a user-supplied URL",
      "CWE-918", "A01", "K1-12",
      "허용 호스트 목록을 쓰거나, 사설·메타데이터 IP 를 막고 리다이렉트를 따르지 마세요.",
      "Allow-list hosts, or block private and metadata IPs and disable redirects."),
    R("xxe-java", ("factory",), JAVA, r"(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory)\.new(?:Instance|Factory)\s*\(", "low",
      "XML 파서에 외부 개체 차단 설정이 있는지 확인 필요", "Check that the XML parser disables external entities",
      "CWE-611", "A02", "K1-08",
      "disallow-doctype-decl 기능을 켜세요.",
      "Enable the disallow-doctype-decl feature."),
    # ---------------------------------------------------------------- authz / config
    R("dir-listing", ("serveindex",), JS, r"\bserveIndex\s*\(", "medium",
      "폴더 안의 파일 목록을 누구나 볼 수 있게 엶", "Directory listing served to anyone",
      "CWE-548", "A01", "-",
      "목록을 끄고, 내려받게 할 파일만 따로 경로를 열어 주세요. 키·로그·백업이 든 폴더는 웹에 두지 마세요.",
      "Turn listing off and serve only the files meant for download. Keep keys, logs and backups out of the web root."),
    R("permit-all", ("permitall",), JAVA, r"anyRequest\s*\(\s*\)\s*\.\s*permitAll\s*\(", "high",
      "모든 요청을 인증 없이 허용함", "Every request is allowed without authentication",
      "CWE-306", "A01", "K2-01",
      "기본값을 authenticated() 로 두고, 공개할 경로만 permitAll 하세요.",
      "Default to authenticated(); permitAll only public paths."),
    R("cors-any", ("origin",), JAVA + PY + JS + CFG, r"Access-Control-Allow-Origin[\"']?\s*[,:=]\s*[\"']\*|allowedOrigins\s*\(\s*\"\*\"|origin\s*:\s*[\"']\*[\"']|CORS_ALLOW_ALL_ORIGINS\s*=\s*True|allow_origins\s*=\s*\[\s*[\"']\*", "medium",
      "모든 출처에서 오는 요청을 허용함(CORS *)", "CORS allows any origin",
      "CWE-942", "A02", "-",
      "필요한 출처만 허용 목록에 넣으세요.",
      "List only the origins you need."),
    R("debug-on", ("debug",), PY + CFG, r"^\s*DEBUG\s*=\s*True\b|app\.run\([^)]*debug\s*=\s*True|^\s*debug\s*:\s*true\b", "medium",
      "디버그 모드가 켜져 있음", "Debug mode is on",
      "CWE-489", "A02", "K6-02",
      "운영 설정에서는 꺼 두세요.",
      "Turn it off in production settings.", not_file=LOCAL_CONFIG),
    R("actuator-all", ("include",), CFG, r"management\.endpoints\.web\.exposure\.include\s*[:=]\s*[\"']?\*|include\s*:\s*[\"']?\*[\"']?\s*$", "medium",
      "Actuator 엔드포인트를 모두 공개함", "All actuator endpoints are exposed",
      "CWE-489", "A02", "K6-02",
      "health, info 만 공개하세요.",
      "Expose only health and info.", not_file=LOCAL_CONFIG),
    R("stacktrace", ("printstacktrace",), JAVA, r"\.printStackTrace\s*\(\s*\)", "low",
      "스택 트레이스를 그대로 출력함", "Stack trace printed",
      "CWE-209", "A10", "K4-01",
      "로거로 남기고 응답에는 일반 메시지만 주세요.",
      "Log it and return a generic message."),
    # ---------------------------------------------------------------- crypto / secrets
    R("tls-off", ("verify", "rejectunauthorized", "node_tls", "hostnameverifier", "trustall", "x509trustmanager"), PY + JS + JAVA, r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED|setHostnameVerifier\s*\(|TrustAll|X509TrustManager\s*\(\s*\)\s*\{", "high",  # haetae:ignore
      "TLS 인증서 검증을 끔", "TLS certificate verification disabled",
      "CWE-295", "A04", "K2-11",
      "검증을 켜고, 사설 인증서는 신뢰 저장소에 추가하세요.",
      "Keep verification on; add private CAs to the trust store."),
    R("weak-hash", ("md5", "sha1", "sha-1"), JAVA + PY + JS, r"MessageDigest\.getInstance\s*\(\s*\"(?:MD5|SHA-?1)\"|hashlib\.(?:md5|sha1)\s*\(|createHash\s*\(\s*[\"'](?:md5|sha1)[\"']|DigestUtils\.(?:md5|sha1)", "medium",
      "약한 해시(MD5·SHA-1)를 씀", "Weak hash (MD5 / SHA-1)",
      "CWE-327", "A04", "K2-04",
      "무결성에는 SHA-256 이상, 비밀번호에는 bcrypt·Argon2 를 쓰세요.",
      "Use SHA-256+ for integrity and bcrypt or Argon2 for passwords.",
      skip=r"usedforsecurity\s*=\s*False"),
    R("weak-cipher", ("des", "rc4", "ecb", "aes"), JAVA + PY + JS, r"Cipher\.getInstance\s*\(\s*\"(?:DES|DESede|RC4|AES/ECB|AES\")|AES\.MODE_ECB|createCipheriv\s*\(\s*[\"'](?:des|rc4|aes-\d+-ecb)", "high",
      "약한 암호 알고리즘이나 ECB 모드를 씀", "Weak cipher or ECB mode",
      "CWE-327", "A04", "K2-04",
      "AES-GCM 을 쓰세요.",
      "Use AES-GCM."),
    R("insecure-random", ("random",), JAVA + PY + JS, r"new\s+Random\s*\(|Math\.random\s*\(\s*\)|\brandom\.(?:random|randint|choice|randrange)\s*\(", "low",
      "보안용이면 예측 가능한 난수임", "Predictable random if used for security",
      "CWE-330", "A04", "K2-08",
      "토큰·비밀번호·인증 코드에는 SecureRandom, secrets, crypto.randomBytes 를 쓰세요.",
      "Use SecureRandom, secrets or crypto.randomBytes for tokens and codes.",
      need=r"token|secret|passw|pwd|otp|nonce|salt|session|api.?key|auth|verif|reset|invite|coupon"),
    R("jwt-no-verify", ("jwt", "algorithms"), PY + JS, r"jwt\.decode\s*\([^)]*verify(?:_signature)?[\"']?\s*[:=]\s*False|algorithms\s*[:=]\s*\[\s*[\"']none[\"']|\bjwt\.decode\s*\(\s*\w+\s*\)", "high",
      "JWT 서명을 확인하지 않음", "JWT signature not verified",
      "CWE-347", "A07", "K2-10",
      "verify 로 서명·만료·알고리즘을 확인하세요.",
      "Verify signature, expiry and algorithm."),
    # ---------------------------------------------------------------- deserialization
    R("deserialize", ("pickle", "yaml", "objectinputstream", "node-serialize", "unserialize", "dill", "marshal", "shelve"), PY + JAVA + JS,
      r"\b(?:c?[Pp]ickle|cloudpickle|dill|marshal)\.loads?\s*\(|\bpickle\.Unpickler\s*\(|\byaml\.unsafe_load\s*\(|\byaml\.load\s*\((?!" + ARGS + r"\bC?SafeLoader\b)|\bshelve\.open\s*\("
      r"|\bnew\s+ObjectInputStream\s*\(|\bnode-serialize\b|\bunserialize\s*\(", "high",
      "신뢰할 수 없는 데이터를 역직렬화할 수 있음", "Possible deserialization of untrusted data",
      "CWE-502", "A08", "K5-05",
      "JSON 이나 yaml.safe_load 를 쓰세요.",
      "Use JSON or yaml.safe_load."),
    # Loaders that unpickle without saying pickle. AI projects open model files from hubs and strangers.
    # A plain torch.load() is safe since torch 2.6 (weights_only defaults to True), so only the explicit opt-out counts.
    R("deserialize-model", ("weights_only", "joblib.load", "read_pickle", "allow_pickle"), PY,
      r"\btorch\.load\s*\(" + ARGS + r"weights_only\s*=\s*False|\bjoblib\.load\s*\(|\b(?:pd|pandas)\.read_pickle\s*\(|\b(?:np|numpy)\.load\s*\(" + ARGS + r"allow_pickle\s*=\s*True", "high",
      "모델이나 데이터 파일을 pickle 방식으로 읽음", "Model or data file loaded through pickle",
      "CWE-502", "A08", "K5-05",
      "모델은 safetensors 로 받거나 torch.load(..., weights_only=True) 로 읽으세요(torch 2.6 미만은 기본값이 False). 출처를 모르는 .pkl·.pt·.joblib 파일은 열지 마세요.",
      "Use safetensors, or torch.load(..., weights_only=True) (the default is False before torch 2.6). Do not open .pkl, .pt or .joblib files from unknown sources."),
    # ---------------------------------------------------------------- insecure defaults
    # The app starts with a known secret when the variable is missing, instead of refusing to start.
    R("secret-fallback", ("secret", "token", "passw", "key", "jwt", "signing"), PY + JS + JAVA + CFG,
      r"(?:\b(?:os\.getenv|os\.environ\.get|environ\.get|getenv|env\.str|config)\s*\(\s*[\"']" + SECRET_NAME + r"[\"']\s*,\s*(?:default\s*=\s*)?[\"']" + QUOTED_FALLBACK + r"[\"']"
      r"|\bprocess\.env\." + SECRET_NAME + r"\s*(?:\|\||\?\?)\s*[\"'`]" + QUOTED_FALLBACK + r"[\"'`]"
      r"|\$\{(?:[A-Za-z0-9]+[._-])*(?:secret|passw(?:or)?d|token|api-?key|apikey|private-?key|jwt|signing)(?:[._-][A-Za-z0-9]+)*:-?(?![-{?])" + FALLBACK + r"\})", "high",
      "비밀값 환경변수가 없으면 코드에 박힌 기본값으로 돌아감", "A secret falls back to a value written in code when the variable is missing",
      "CWE-798", "A07", "K2-06",
      "기본값을 지우고, 값이 없으면 시작하지 않게 하세요. 예: os.environ[\"JWT_SECRET\"], process.env.JWT_SECRET 이 없으면 throw.",
      "Remove the default and refuse to start without the value, e.g. os.environ[\"JWT_SECRET\"], or throw when process.env.JWT_SECRET is missing.",
      flags=re.I, not_file=LOCAL_CONFIG,
      # names that hold a setting about the secret, not the secret: TOKEN_URL, MAX_TOKENS, jwt.expiration
      skip=r"(?:secret|token|passw|key|jwt|signing)[\w.-]*(?:url|uri|path|file|dir|name|ttl|expir|lifetime|length|header|endpoint|algo|prefix|type|issuer|audience|cookie|field|param|time|size|limit|count|hash|policy|rounds|encoding|model)"
           r"|\b\w*(?:max|limit)_?tokens?\b|\btokens?_?(?:max|limit|budget)\w*"),
]

# Not line patterns: hooks/lib/workflow.py reads the whole workflow file. Used by scan for .github/workflows.
# WORKFLOW_RULE is text an outsider writes, or an outsider's code checked out with secrets.
# WORKFLOW_UNSURE_RULE is an earlier step's output in a run that has secrets: often the repository's own data.
WORKFLOW_RULE = {
    "id": "gha-injection", "severity": "high",
    "title": {"ko": "GitHub Actions 워크플로우가 외부인이 쓴 글이나 코드를 그대로 실행함",
              "en": "GitHub Actions workflow runs text or code an outsider controls"},
    "cwe": "CWE-78", "owasp": "A05", "kisa": "K1-05",
    "fix": {"ko": "${{ }} 값은 env: 로 넘기고 스크립트에서는 \"$TITLE\" 처럼 따옴표로 감싸 쓰세요. pull_request_target 에서는 PR 코드를 체크아웃하지 마세요.",
            "en": "Pass ${{ }} values through env: and quote them in the script, e.g. \"$TITLE\". Do not check out PR code in pull_request_target."},
}
WORKFLOW_UNSURE_RULE = {
    "id": "gha-privileged", "severity": "medium",
    "title": {"ko": "비밀값을 가진 워크플로우(pull_request_target·workflow_run 등)가 앞 단계 출력을 스크립트에 그대로 넣음",
              "en": "A workflow with secrets (pull_request_target, workflow_run, ...) pastes an earlier step's output into a script"},
    "cwe": "CWE-78", "owasp": "A05", "kisa": "K1-05",
    "fix": {"ko": "그 출력이 PR·이슈 내용에서 온 것인지 확인하세요. 그렇다면 env: 로 넘기고 따옴표로 감싸 쓰세요.",
            "en": "Check whether that output comes from PR or issue content. If it does, pass it through env: and quote it."},
}
