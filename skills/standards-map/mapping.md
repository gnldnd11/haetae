# Mapping: KISA 49 ↔ CWE ↔ OWASP

KISA IDs below (`K1-01` ..) are positional numbers for citation: type number, then item number in the order of the 2021 guide.
Reports for Korean audits should cite the Korean item name, e.g. `K1-01 SQL 삽입`.

Checked line by line against KISA 「소프트웨어 보안약점 진단가이드(2021)」 and the 「Python·JavaScript 시큐어코딩 가이드(2023 개정본)」.
The CWE column holds every CWE those guides cite for the item, plus related entries haetae also files there (broader, narrower or newer CWEs).
- The 2023 language guides leave out the items that do not apply to the language (Python 3, JavaScript 7) and number the rest again, so cite an item by its name, not its number.
- Some names are worded two ways across the guides; both are official: K1-07 신뢰되지 않은/않는, K2-09 비밀번호/패스워드, K2-14 해쉬/해시, K6-03 메소드로부터/메소드부터. The 2023 guides add (XSS) and (CSRF) to K1-04 and K1-11; the names here leave them out.
- The 2021 guide's references for K5-05 repeat K1-12's word for word (CWE-918, SSRF) by a copy error: the item is about deserialization, CWE-502, which the 2023 guides cite. CWE-918 stays under K1-12.

## 1. 입력데이터 검증 및 표현 (Input validation and representation)

| KISA | 항목 | Item | CWE | OWASP 2025 | Also |
|---|---|---|---|---|---|
| K1-01 | SQL 삽입 | SQL injection | 89, 564, 943 | A05 | |
| K1-02 | 코드 삽입 | Code injection | 94, 95, 1336 | A05 | LLM05, ASI05 |
| K1-03 | 경로 조작 및 자원 삽입 | Path traversal / resource injection | 22, 23, 36, 73, 99 | A01 | |
| K1-04 | 크로스사이트 스크립트 | Cross-site scripting | 79 | A05 | LLM05 |
| K1-05 | 운영체제 명령어 삽입 | OS command injection | 77, 78 | A05 | LLM05, ASI05 |
| K1-06 | 위험한 형식 파일 업로드 | Unrestricted file upload | 434 | A06 | |
| K1-07 | 신뢰되지 않은 URL 주소로 자동접속 연결 | Open redirect | 601 | A01 | |
| K1-08 | 부적절한 XML 외부 개체 참조 | XML external entity (XXE) | 611 | A02 | |
| K1-09 | XML 삽입 | XML / XPath / XQuery injection | 91, 643, 652 | A05 | |
| K1-10 | LDAP 삽입 | LDAP injection | 90 | A05 | |
| K1-11 | 크로스사이트 요청 위조 | Cross-site request forgery | 352 | A01 | |
| K1-12 | 서버사이드 요청 위조 | Server-side request forgery | 918 | A01 | API7, LLM06, ASI02 |
| K1-13 | HTTP 응답분할 | HTTP response splitting | 113 | A05 | |
| K1-14 | 정수형 오버플로우 | Integer overflow | 190 | A10 | |
| K1-15 | 보안기능 결정에 사용되는 부적절한 입력값 | Untrusted input in security decision | 807 | A06 | API3 |
| K1-16 | 메모리 버퍼 오버플로우 | Buffer overflow | 119, 120 | A10 | |
| K1-17 | 포맷 스트링 삽입 | Format string | 134 | A05 | |

## 2. 보안기능 (Security features)

| KISA | 항목 | Item | CWE | OWASP 2025 | Also |
|---|---|---|---|---|---|
| K2-01 | 적절한 인증 없는 중요 기능 허용 | Missing authentication for critical function | 287, 288, 306 | A07 | API2, API5 |
| K2-02 | 부적절한 인가 | Improper authorization (incl. IDOR) | 284, 285, 639, 862, 863 | A01 | API1, API5, ASI03 |
| K2-03 | 중요한 자원에 대한 잘못된 권한 설정 | Incorrect permission assignment | 732 | A01 | ASI03 |
| K2-04 | 취약한 암호화 알고리즘 사용 | Broken or risky crypto algorithm | 327, 328 | A04 | |
| K2-05 | 암호화되지 않은 중요정보 | Cleartext storage / transmission | 256, 311, 312, 319, 522 | A04 | LLM02 |
| K2-06 | 하드코드된 중요정보 | Hard-coded credentials / keys | 259, 321, 798 | A07 | |
| K2-07 | 충분하지 않은 키 길이 사용 | Inadequate key size | 326 | A04 | |
| K2-08 | 적절하지 않은 난수 값 사용 | Insufficiently random values | 330, 338 | A04 | |
| K2-09 | 취약한 비밀번호 허용 | Weak password requirements | 521 | A07 | |
| K2-10 | 부적절한 전자서명 확인 | Improper signature verification | 345, 347 | A08 | |
| K2-11 | 부적절한 인증서 유효성 검증 | Improper certificate validation | 295 | A04 | |
| K2-12 | 사용자 하드디스크에 저장되는 쿠키를 통한 정보노출 | Sensitive data in persistent cookie | 539, 614, 1004 | A02 | |
| K2-13 | 주석문 안에 포함된 시스템 주요정보 | Sensitive info in comments | 615 | A02 | |
| K2-14 | 솔트 없이 일방향 해쉬 함수 사용 | One-way hash without salt | 759, 916 | A04 | |
| K2-15 | 무결성 검사 없는 코드 다운로드 | Download of code without integrity check | 494 | A08 | A03, LLM03, ASI04 |
| K2-16 | 반복된 인증시도 제한 기능 부재 | Missing brute-force protection | 307 | A07 | API2, API4 |

## 3. 시간 및 상태 (Time and state)

| KISA | 항목 | Item | CWE | OWASP 2025 | Also |
|---|---|---|---|---|---|
| K3-01 | 경쟁조건: 검사 시점과 사용 시점(TOCTOU) | Race condition (TOCTOU) | 362, 367 | A06 | API6 |
| K3-02 | 종료되지 않는 반복문 또는 재귀 함수 | Uncontrolled recursion / infinite loop | 674, 835 | A10 | API4, LLM10 |

## 4. 에러처리 (Error handling)

| KISA | 항목 | Item | CWE | OWASP 2025 | Also |
|---|---|---|---|---|---|
| K4-01 | 오류 메시지 정보노출 | Information exposure through error message | 209 | A10 | LLM02, LLM07 |
| K4-02 | 오류상황 대응 부재 | Unchecked error condition | 390, 391 | A10 | |
| K4-03 | 부적절한 예외 처리 | Improper exception handling | 396, 397, 754, 755 | A10 | ASI08 |

## 5. 코드오류 (Code errors)

| KISA | 항목 | Item | CWE | OWASP 2025 | Also |
|---|---|---|---|---|---|
| K5-01 | Null Pointer 역참조 | NULL pointer dereference | 476 | A10 | |
| K5-02 | 부적절한 자원 해제 | Improper resource release | 404, 772 | A10 | API4 |
| K5-03 | 해제된 자원 사용 | Use after free | 416 | A10 | |
| K5-04 | 초기화되지 않은 변수 사용 | Uninitialized variable | 457 | A10 | |
| K5-05 | 신뢰할 수 없는 데이터의 역직렬화 | Deserialization of untrusted data | 502 | A08 | ASI05 |

## 6. 캡슐화 (Encapsulation)

| KISA | 항목 | Item | CWE | OWASP 2025 | Also |
|---|---|---|---|---|---|
| K6-01 | 잘못된 세션에 의한 데이터 정보노출 | Data leak between sessions | 488, 543 | A01 | LLM02, ASI06 |
| K6-02 | 제거되지 않고 남은 디버그 코드 | Leftover debug code | 489 | A02 | |
| K6-03 | Public 메소드로부터 반환된 Private 배열 | Private array returned from public method | 495 | A06 | |
| K6-04 | Private 배열에 Public 데이터 할당 | Public data assigned to private array | 496 | A06 | |

## 7. API 오용 (API misuse)

| KISA | 항목 | Item | CWE | OWASP 2025 | Also |
|---|---|---|---|---|---|
| K7-01 | DNS lookup에 의존한 보안결정 | Reliance on reverse DNS for security | 247, 350 | A06 | |
| K7-02 | 취약한 API 사용 | Use of dangerous / vulnerable API | 242, 246, 382, 676, 1104, 1395 | A03 | LLM03 |

## Items with no KISA counterpart

These come up often in modern code and AI features. Cite OWASP and CWE only.

| Topic | CWE | OWASP |
|---|---|---|
| Mass assignment | 915 | A01, API3 |
| Missing rate limit / resource exhaustion | 770 | API4, LLM10 |
| Abuse of business flow (bulk purchase, coupon farming) | 837 | API6 |
| Missing security logging / alerting | 778 | A09 |
| Prompt injection (direct or indirect) | 77, 1427 | LLM01, ASI01 |
| System prompt leakage | 200 | LLM07 |
| Excessive agency / over-privileged tools | 250, 269 | LLM06, ASI02, ASI03 |
| Vector store / RAG data leaks across tenants | 285, 488 | LLM08 |
| Memory or context poisoning | 1427 | LLM04, ASI06 |
| Unverified inter-agent messages | 345 | ASI07 |
| Over-trust in agent output by humans | 1021 | LLM09, ASI09 |

## OWASP reference lists

**Top 10 (2025)**: A01 Broken Access Control · A02 Security Misconfiguration · A03 Software Supply Chain Failures · A04 Cryptographic Failures · A05 Injection · A06 Insecure Design · A07 Authentication Failures · A08 Software or Data Integrity Failures · A09 Security Logging and Alerting Failures · A10 Mishandling of Exceptional Conditions

**API (2023)**: API1 Broken Object Level Authorization · API2 Broken Authentication · API3 Broken Object Property Level Authorization · API4 Unrestricted Resource Consumption · API5 Broken Function Level Authorization · API6 Unrestricted Access to Sensitive Business Flows · API7 Server Side Request Forgery · API8 Security Misconfiguration · API9 Improper Inventory Management · API10 Unsafe Consumption of APIs

**LLM (2025)**: LLM01 Prompt Injection · LLM02 Sensitive Information Disclosure · LLM03 Supply Chain · LLM04 Data and Model Poisoning · LLM05 Improper Output Handling · LLM06 Excessive Agency · LLM07 System Prompt Leakage · LLM08 Vector and Embedding Weaknesses · LLM09 Misinformation · LLM10 Unbounded Consumption

**Agentic (2026)**: ASI01 Agent Goal Hijack · ASI02 Tool Misuse and Exploitation · ASI03 Identity and Privilege Abuse · ASI04 Agentic Supply Chain Vulnerabilities · ASI05 Unexpected Code Execution · ASI06 Memory and Context Poisoning · ASI07 Insecure Inter-Agent Communication · ASI08 Cascading Failures · ASI09 Human-Agent Trust Exploitation · ASI10 Rogue Agents
