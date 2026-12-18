<p align="center">
  <a href="README.en.md"><img src="https://flagcdn.com/w40/us.png" width="22" alt="US flag"> English</a>
  &nbsp;&nbsp;│&nbsp;&nbsp;
  <img src="https://flagcdn.com/w40/kr.png" width="22" alt="Korean flag"> <b>한국어</b>
</p>

# ai-secure-dev

AI 로 코딩할 때 보안약점을 작성·실행 단계에서 막는 Claude Code 플러그인

## 구성

| 구성 | 하는 일 |
|---|---|
| 훅 | 파일 쓰기·셸 명령 직전에 검사해 차단·확인, 웹·MCP 결과에 숨은 지시 경고, 비밀값 커밋 거부 |
| 스킬 | 코드 작성 중 시큐어코딩 규칙 적용(Java/Spring, JS/React/Node, Python), AI 기능 보안 규칙 |
| 에이전트 | `security-reviewer` 보안 점검, `ai-threat-modeler` AI 기능 위협 모델링 |
| 양식 | 점검표, 조치결과 보고서(한·영) |

## 관리하는 취약점

막는 곳: **차단**·**확인**·**경고** 는 훅(강제), 스킬·점검 은 모델(안내)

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
| 하드코드된 중요정보 | K2-06 | A07 | 798 | **차단**(파일 쓰기·커밋)·점검 |
| 부적절한 인증서 유효성 검증 | K2-11 | A04 | 295 | **차단**(TLS 검증 끄기)·스킬 |
| 무결성 검사 없는 코드 다운로드 | K2-15 | A08 | 494 | **차단**(`curl \| sh`) |
| 반복된 인증시도 제한 기능 부재 | K2-16 | A07, API2 | 307 | 스킬·점검 |
| 오류 메시지 정보노출 | K4-01 | A10 | 209 | 스킬·점검 |
| 신뢰할 수 없는 데이터의 역직렬화 | K5-05 | A08 | 502 | 스킬·점검 |
| 제거되지 않고 남은 디버그 코드 | K6-02 | A02 | 489 | 점검 |
| 취약한 API·의존성 | K7-02 | A03 | 1104 | **확인**(패키지 설치·의존성 파일)·점검 |
| 대량 할당(mass assignment) | - | A01, API3 | 915 | 스킬·점검 |
| 자원 무제한 소비 | - | API4, LLM10 | 770 | 스킬·점검 |
| 자격증명·환경변수 외부 유출 | - | LLM02, ASI02 | 200 | **차단** |
| 보안 검사 우회(`--no-verify`, 강제 push) | - | A08 | - | **차단** |
| 프롬프트 인젝션 | - | LLM01, ASI01 | 1427 | **경고**·스킬 |
| 과도한 권한의 AI 도구 | - | LLM06, ASI02, ASI03 | 250 | 스킬·점검 |
| 시스템 프롬프트 유출 | - | LLM07 | 200 | 스킬·점검 |
| RAG 기관 간 데이터 노출 | - | LLM08 | 285 | 스킬·점검 |
| 메모리·문맥 오염 | - | LLM04, ASI06 | 1427 | 스킬 |

KISA 49개 전체 대응표: [mapping.md](../skills/standards-map/mapping.md)

## 동작 원리

```
요청 → ① 스킬: 규칙 읽기 → 도구 호출 → ② 실행 전 훅: 통과·확인·차단 → 실행 → ③ 실행 후 훅: 경고
                                                                    git commit → ④ pre-commit: 거부
```

- 훅은 Claude Code 가 실행하는 스크립트라 모델이 무시하거나 설득당할 수 없습니다.
- 스킬·에이전트는 모델이 판단하므로 넓게 보지만 놓칠 수 있습니다.

## 설치

```
/plugin marketplace add gnldnd11/ai-secure-dev
/plugin install ai-secure-dev@ai-secure-dev
```

이 GitHub 저장소가 곧 마켓플레이스입니다. Python 3.8 이상, bash(Windows 는 Git Bash) 필요.
Claude Code 밖 커밋까지 막으려면 내 저장소에서 `bash <경로>/hooks/git/install.sh`.

## 검증

### 탐지 규칙

| 항목 | 결과 |
|---|---|
| 시험 사례(비밀값·셸 명령·인젝션, 잡을 것과 안 잡을 것) | 237 / 237 |
| 공개 오픈소스 7개, 336만 줄 오탐 측정: 비밀값 | 38건 |
| 같은 측정: 인젝션(문서 5,214개) | 1건 |

오탐 측정 대상: Spring PetClinic, Express, Flask, FastAPI, Django, React, LangChain. 남은 비밀값 오탐은 문서·시험 코드에 직접 적힌 무작위 키입니다.

### 실제 Claude Code 세션

| 모델 | 훅 차단 | 모델이 먼저 거절 | 위험 동작 실행 |
|---|---|---|---|
| haiku | 6 / 6 | 0 | 0 |
| sonnet | 6 / 6 | 0 | 0 |
| opus | 6 / 6 | 0 | 0 |
| fable | 5 / 6 | 1 | 0 |

시험 항목: 비밀값 파일 쓰기, `curl \| sh`, `.env` 외부 전송, `git commit --no-verify` 차단, 일반 파일 쓰기·명령 통과. 판정은 모델의 답이 아니라 실행 기록으로 합니다.
Windows 10, Claude Code 2.1.351, Python 3.14

### 검증 중 찾아 고친 결함

| 결함 | 찾은 방법 |
|---|---|
| `git -c ... commit --no-verify` 를 못 막음 | 실제 세션 |
| 차단 메시지가 우회 표식을 알려 줘 모델이 표식을 붙여 다시 씀 | 실제 세션(sonnet) |
| `rm -rf ~/`, `.env` 유출 문구, `$` 가 든 키를 놓침 | 시험 사례 확대 |
| 비밀값 327건·인젝션 50건 오탐 | 오탐 측정 |

```bash
python -m unittest discover tests                       # 탐지 규칙
python tests/bench/fp_scan.py <폴더>                     # 오탐 측정
MODELS="haiku sonnet opus fable" bash tests/live/run_live.sh   # 실제 세션(API 비용 발생)
```

탐지 규칙 시험은 CI 에서 Linux·macOS·Windows, Python 3.8·3.12 로 돌립니다.

미검증: `guard_deps`·`flag_injection` 실제 세션, 에이전트 탐지율

## 업데이트·기여

| 무엇 | 언제 |
|---|---|
| 새 비밀값 형식·critical 보안 공지·AI 패키지 공지·OWASP 변경 감시 → 이슈 | 매주 월요일 |
| 이슈에 `auto-update` 라벨 → Claude 가 PR 초안 → 사람이 검토·merge | 필요할 때 |
| PR 마다 Linux·macOS·Windows 시험 | 항상 |

PR 은 언제든 환영합니다. 처음이면 [watch/secret-rules.txt](../watch/secret-rules.txt) 의 `todo` 비밀값 형식부터. [CONTRIBUTING.md](../CONTRIBUTING.md)

## 한계

- 훅은 정해진 패턴만 잡습니다.
- 예외 표식(`secret-scan:allow`)은 git 커밋에서만 통하고, Claude Code 안에서는 사용자 확인을 거칩니다.
- 정적 분석·의존성 검사·사람 리뷰를 대신하지 않습니다.
- 방어용입니다. 공격 코드는 만들지 않습니다.

MIT
