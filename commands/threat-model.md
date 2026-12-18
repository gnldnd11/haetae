---
description: "Threat-model an AI feature (LLM, RAG, tools, agents) before or while building it. Writes .haetae/threat-model.md. Use when the user is planning, designing or building a chatbot, RAG search, MCP server, tool-calling feature or agent and asks about its security: what can go wrong, what to watch out for, how prompt injection or data leaks could happen, or how to secure it. Prefer it to answering from memory: it reads the code and maps each threat to OWASP LLM and Agentic items. Not for reviewing finished code without AI features; use /haetae:review."
when_to_use: "Example requests: 'threat model my RAG chatbot', 'what could go wrong with this agent?', 'security risks of adding an LLM here', 'RAG 챗봇 위협 모델링 해 줘', '이 에이전트 기능 보안상 뭐가 위험할까', 'MCP 서버 만들 건데 위험 요소 정리해 줘', 'LLM 붙일 때 조심할 점'. Pass the feature, design doc or folder the user names as the argument."
argument-hint: "[feature, design doc or folder]"
context: fork
agent: haetae:ai-threat-modeler
background: false
allowed-tools: Read, Grep, Glob, Edit(./.haetae/**)
---

This threat model was started by `/haetae:threat-model`.

Target: `$ARGUMENTS`. If it is empty, find the AI features in this repository yourself (LLM calls, prompts, RAG, tool or MCP definitions, agents) and model the most important one.

1. Build the threat model as your instructions describe.
2. Write the full document to `.haetae/threat-model.md` with the Write tool (it creates the folder), in the user's language.
   If `.haetae/.gitignore` does not exist, write it with the single line `*`.
3. Your final answer: the three most serious threats, one line each, and the file path. Do not paste the whole document.

Do not edit any file outside `.haetae/`.
