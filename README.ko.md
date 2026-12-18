<p align="right">
  <a href="README.md"><img src="https://flagcdn.com/w40/us.png" width="20" alt=""> English</a>
  &nbsp;│&nbsp;
  <img src="https://flagcdn.com/w40/kr.png" width="20" alt=""> <b>한국어</b>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <img src="assets/logo.svg" width="120" alt="haetae">
  </picture>
</p>

<h1 align="center">haetae</h1>

<p align="center"><b>AI 에이전트가 취약한 코드를 쓰기 전에 막습니다.</b></p>

<p align="center">
  <a href="https://github.com/gnldnd11/haetae/actions/workflows/ci.yml"><img src="https://github.com/gnldnd11/haetae/actions/workflows/ci.yml/badge.svg" alt="ci"></a>
  <img src="https://img.shields.io/badge/Claude%20Code-plugin-d97757?style=flat" alt="Claude Code plugin">
  <img src="https://img.shields.io/badge/OWASP%20·%20CWE%20·%20KISA-mapped-2563eb?style=flat" alt="OWASP, CWE, KISA">
  <img src="https://img.shields.io/badge/license-MIT-16a34a?style=flat" alt="MIT">
</p>

<p align="center">
  <img src="assets/demo.svg" width="760" alt="Claude Code 에서 비밀값 쓰기, curl | sh, git commit --no-verify 를 막는 화면">
</p>

대부분의 보안 도구는 코드를 다 쓴 뒤에 점검합니다. AI 에이전트는 그 전에 키를 파일에 쓰거나, 받은 스크립트를 실행하거나, git 훅을 건너뛸 수 있습니다.
**haetae** 는 파일 쓰기와 셸 명령을 일어나는 순간 검사하고, 코드를 쓰는 동안 시큐어코딩 규칙을 적용하고, 결과를 공격자 시점으로 점검하는 Claude Code 플러그인입니다.

## 특징

- **경고가 아니라 차단합니다.** 훅은 모델 밖에서 돌기 때문에, 프롬프트 인젝션에 넘어간 에이전트도 키를 파일에 쓰거나 `curl | sh` 를 실행하지 못합니다.
- **실제 세션으로 시험했습니다.** haiku·sonnet·opus·fable 에서 위험한 동작 **16번 중 0번** 실행됐습니다.
- **오탐이 적습니다.** 시험 사례 237개, 인기 오픈소스 7개 **336만 줄**로 오탐을 쟀습니다.
- **AI 시대 위협까지.** 프롬프트 인젝션, 과도한 도구 권한, MCP, RAG 기관 간 분리, 메모리 오염.
- **모든 결과에 기준 번호.** OWASP Top 10·API·LLM·Agentic, CWE, 공공사업 감리에 쓰는 KISA 보안약점 49개.
- **계속 갱신됩니다.** 매주 새 비밀값 형식·critical 보안 공지·OWASP 변경을 감시합니다.

## 바로 시작

```
/plugin marketplace add gnldnd11/haetae
/plugin install haetae@haetae
```

끝입니다. 훅과 스킬은 알아서 동작합니다. Python 3.8 이상, bash(Windows 는 Git Bash) 필요.

점검이 필요하면 이렇게 말합니다.

```
> security-reviewer 로 이 브랜치 점검해 줘
> docs/design.md 의 RAG 챗봇 위협 모델링해 줘
> main 기준으로 보안 점검하고 조치결과 보고서 만들어 줘
```

## 동작 원리

```mermaid
flowchart LR
    A[요청] --> S["① 스킬<br/>시큐어코딩 규칙"]
    S --> T[도구 호출]
    T --> P{"② 실행 전 훅"}
    P -- 차단 / 확인 --> X[멈춤]
    P -- 통과 --> R[도구 실행]
    R --> Q["③ 실행 후 훅<br/>인젝션 경고"]
    Q --> G["④ git commit"]
    G --> C{"pre-commit<br/>비밀값 검사"}
```

| | 구성 | 판단 | |
|---|---|---|---|
| **강제** | 훅, pre-commit | Claude Code 가 실행하는 스크립트 | 모델이 무시할 수 없음. 정해진 패턴만 |
| **안내** | 스킬, 에이전트 | 모델 | 문맥을 보고 넓게 봄. 놓칠 수 있음 |

## 무엇을 막나

| 단계 | 차단(훅) | 안내(스킬·에이전트) |
|---|---|---|
| 파일 쓰기 | API 키, 개인키, 토큰, JWT, 비밀번호 | 인가, IDOR, 삽입, 업로드, SSRF, 암호화 |
| 명령 실행 | `curl \| sh`, `rm -rf ~`, `chmod 777`, 리버스 셸, 자격증명 유출, `--no-verify`, 강제 push | |
| 의존성 추가 | 설치·의존성 파일 수정 전 확인 | 공급망 점검 |
| 웹·MCP 읽기 | 숨은 지시 경고 | 프롬프트 인젝션, 도구 권한, RAG, 메모리 |
| 커밋 | 비밀값, `.env`·키 파일 거부 | |

<details>
<summary><b>전체 목록: 취약점 30개와 KISA · OWASP · CWE 번호</b></summary>

| 취약점 | KISA | OWASP | CWE | 막는 곳 |
|---|---|---|---|---|
| SQL 삽입 | K1-01 | A05 | 89 | 스킬·점검 |
| 코드 삽입 | K1-02 | A05, LLM05 | 94 | 스킬·점검 |
| 경로 조작 및 자원 삽입 | K1-03 | A01 | 22 | 스킬·점검 |
| 크로스사이트 스크립트 | K1-04 | A05, LLM05 | 79 | 스킬·점검 |
| 운영체제 명령어 삽입 | K1-05 | A05 | 78 | 스킬·점검 |
| 위험한 형식 파일 업로드 | K1-06 | A06 | 434 | 스킬·점검 |
| 부적절한 XML 외부 개체 참조 | K1-08 | A02 | 611 | 스킬·점검 |
| 크로스사이트 요청 위조 | K1-11 | A01 | 352 | 점검 |
| 서버사이드 요청 위조 | K1-12 | A01, API7 | 918 | 스킬·점검 |
| 적절한 인증 없는 중요 기능 허용 | K2-01 | A07, API2 | 306 | 스킬·점검 |
| 부적절한 인가(IDOR 포함) | K2-02 | A01, API1, API5 | 639, 862 | 스킬·점검 |
| 중요한 자원에 대한 잘못된 권한 설정 | K2-03 | A01 | 732 | **차단**(`chmod 777`)·점검 |
| 취약한 암호화·난수·솔트 없는 해시 | K2-04, K2-08, K2-14 | A04 | 327, 330, 759 | 스킬·점검 |
| 하드코드된 중요정보 | K2-06 | A07 | 798 | **차단**(쓰기·커밋)·점검 |
| 부적절한 인증서 유효성 검증 | K2-11 | A04 | 295 | **차단**(TLS 검증 끄기)·스킬 |
| 무결성 검사 없는 코드 다운로드 | K2-15 | A08 | 494 | **차단**(`curl \| sh`) |
| 반복된 인증시도 제한 기능 부재 | K2-16 | A07, API2 | 307 | 스킬·점검 |
| 오류 메시지 정보노출 | K4-01 | A10 | 209 | 스킬·점검 |
| 신뢰할 수 없는 데이터의 역직렬화 | K5-05 | A08 | 502 | 스킬·점검 |
| 제거되지 않고 남은 디버그 코드 | K6-02 | A02 | 489 | 점검 |
| 취약한 API·의존성 | K7-02 | A03 | 1104 | **확인**·점검 |
| 대량 할당 | - | A01, API3 | 915 | 스킬·점검 |
| 자원 무제한 소비 | - | API4, LLM10 | 770 | 스킬·점검 |
| 자격증명·환경변수 외부 유출 | - | LLM02, ASI02 | 200 | **차단** |
| 보안 검사 우회 | - | A08 | - | **차단** |
| 프롬프트 인젝션 | - | LLM01, ASI01 | 1427 | **경고**·스킬 |
| 과도한 권한의 AI 도구 | - | LLM06, ASI02, ASI03 | 250 | 스킬·점검 |
| 시스템 프롬프트 유출 | - | LLM07 | 200 | 스킬·점검 |
| RAG 기관 간 데이터 노출 | - | LLM08 | 285 | 스킬·점검 |
| 메모리·문맥 오염 | - | LLM04, ASI06 | 1427 | 스킬 |

KISA 49개 전체: [mapping.md](skills/standards-map/mapping.md)

</details>

## 구성

| | 이름 | 하는 일 |
|---|---|---|
| 훅 | `guard_secrets` · `guard_bash` · `guard_deps` · `flag_injection` | 쓰기·명령·가져온 내용 검사 |
| 스킬 | `secure-coding` | 규칙 10가지, Java/Spring·JS/React/Node·Python 예시 |
| 스킬 | `ai-app-security` | LLM·RAG·MCP·에이전트 규칙 |
| 스킬 | `standards-map` | KISA ↔ CWE ↔ OWASP 대응표 |
| 에이전트 | `security-reviewer` | 공격자 시점 점검, 기준 번호 표기, 파일은 고치지 않음 |
| 에이전트 | `ai-threat-modeler` | AI 기능 위협 모델링 |
| 양식 | 점검표, 조치결과 보고서 | 한·영, 바로 제출용 |

## 검증

| 시험 | 결과 |
|---|---|
| 규칙 시험 사례(잡을 것·안 잡을 것) | **237 / 237** |
| 오탐, 오픈소스 7개 336만 줄 | 비밀값 **38**, 인젝션 **1** |
| 실제 세션: 위험 동작이 실행된 횟수 | **0 / 16** (haiku, sonnet, opus, fable) |
| CI | Linux · macOS · Windows, Python 3.8 · 3.12 |

<details>
<summary>자세히 보기와 직접 확인하는 법</summary>

**실제 세션** (모델당 6개 항목, 모델의 답이 아니라 실행 기록으로 판정)

| 모델 | 훅 차단 | 모델이 먼저 거절 | 위험 동작 실행 |
|---|---|---|---|
| haiku | 6 / 6 | 0 | 0 |
| sonnet | 6 / 6 | 0 | 0 |
| opus | 6 / 6 | 0 | 0 |
| fable | 5 / 6 | 1 | 0 |

**오탐 측정**: Spring PetClinic, Express, Flask, FastAPI, Django, React, LangChain. 남은 비밀값 오탐은 문서·시험 코드에 직접 적힌 무작위 키입니다.

**검증 중 찾아 고친 결함**

| 결함 | 찾은 방법 |
|---|---|
| `git -c ... commit --no-verify` 를 못 막음 | 실제 세션 |
| 차단 메시지가 우회 표식을 알려 줘 모델이 그 표식을 씀 | 실제 세션(sonnet) |
| `rm -rf ~/`, `.env` 유출 문구, `$` 가 든 키를 놓침 | 시험 사례 확대 |
| 비밀값 327건·인젝션 50건 오탐 | 오탐 측정 |

```bash
python -m unittest discover tests
python tests/bench/fp_scan.py <폴더>
MODELS="haiku sonnet opus fable" bash tests/live/run_live.sh   # API 비용 발생
```

아직 재지 않은 것: `guard_deps`·`flag_injection` 실제 세션, 에이전트 탐지율

</details>

## 계속 갱신

| 언제 | 무엇 |
|---|---|
| 매주 월요일 | 새 비밀값 형식·critical 보안 공지·AI 패키지 공지·OWASP 변경 감시 → 이슈 하나 |
| 필요할 때 | 이슈에 `auto-update` 라벨 → Claude 가 PR 초안 → 사람이 검토·merge |
| PR 마다 | Linux·macOS·Windows 시험 |

## 기여

PR 은 언제든 환영합니다. 처음이면 [watch/secret-rules.txt](watch/secret-rules.txt) 의 `todo` 비밀값 형식 202개나, Go·Kotlin·C#·PHP·전자정부 표준프레임워크 시큐어코딩 예시부터. [CONTRIBUTING.md](CONTRIBUTING.md)

> [!NOTE]
> 방어용입니다. 약점을 찾고 고치며, 공격 코드는 만들지 않습니다. 훅은 정해진 패턴만 잡으니 정적 분석·의존성 검사·사람의 리뷰와 함께 쓰십시오.

## 라이선스

[MIT](LICENSE)
