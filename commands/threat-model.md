---
description: Threat-model an AI feature (LLM, RAG, tools, agents) before or while building it. Writes .haetae/threat-model.md.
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
