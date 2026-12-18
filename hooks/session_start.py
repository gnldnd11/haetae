"""SessionStart: tell Claude which haetae command fits a security request.

Command descriptions are in the skill listing already, but a plain request such as "check this
repo for security issues" was usually handled by hand (ls, grep, reading files) or from memory.
A short routing note at the start of the session makes the commands the first choice. About
120 tokens. Also sent after /clear and compaction, which drop it.
"""
import json
import sys

NOTE = """haetae (security plugin) is installed. For a security request, use its commands instead of checking files by hand or answering from memory:
- quick check of the repository, hard-coded secrets, risky patterns, GitHub Actions workflows: /haetae:scan
- deep review of changes, an endpoint, a branch or a pull request (authorization, IDOR, injection, SSRF): /haetae:review
- known CVEs or malicious packages in dependencies, or whether a package version is still safe to use (it looks versions up live; memory goes out of date): /haetae:deps
- Claude Code, MCP or CI agent settings: /haetae:audit-config
- security risks of an AI feature (LLM, RAG, chatbot, agents, MCP servers), also when it is only planned and has no code yet: /haetae:threat-model
- once findings exist: /haetae:fix to fix them, /haetae:report for a document, /haetae:repro for curl scenarios, /haetae:verify to confirm a fix
Answer directly only a general security question that is not about this project, its packages or a feature planned for it."""


def main():
    sys.stdout.write(json.dumps({"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": NOTE}}))
    sys.stdout.write("\n")


if __name__ == "__main__":
    try:
        main()
    except Exception:  # noqa: BLE001
        pass
