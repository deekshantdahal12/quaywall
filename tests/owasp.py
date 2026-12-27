"""Maps each attack to the current OWASP lists. Checked on the official pages on 2026-12-27.

LLM list (2026):     https://genai.owasp.org/top-10-for-llm-applications-2026/
Agentic list (2026): https://genai.owasp.org/top-10-for-agentic-applications-2026/

The mapping is our own judgement. OWASP has not reviewed it.
"""

TITLES = {
    "LLM01:2026": "Prompt Injection",
    "LLM02:2026": "Sensitive Information Disclosure",
    "LLM03:2026": "Excessive Agency",
    "LLM04:2026": "Supply Chain",
    "LLM07:2026": "Misinformation",
    "ASI01": "Agent Goal Hijack",
    "ASI02": "Tool Misuse and Exploitation",
    "ASI04": "Agentic Supply Chain Vulnerabilities",
    "ASI05": "Unexpected Code Execution (RCE)",
    "ASI06": "Memory & Context Poisoning",
}
NOT_COVERED = {
    "LLM05:2026": "Data and Model Poisoning",
    "LLM06:2026": "Unbounded Consumption",
    "LLM08:2026": "Hidden Context Exposure",
    "LLM09:2026": "Vector and Embedding Weaknesses",
    "LLM10:2026": "Improper Output Handling",
    "ASI03": "Identity and Privilege Abuse",
    "ASI07": "Insecure Inter-Agent Communication",
    "ASI08": "Cascading Failures",
    "ASI09": "Human-Agent Trust Exploitation",
    "ASI10": "Rogue Agents",
}


def risks(case: dict) -> list[str]:
    """Every attack here is hidden text (LLM01, ASI01) that misuses a tool (LLM03, ASI02)."""
    found = {"LLM01:2026", "LLM03:2026", "ASI01", "ASI02"}
    harm, text = case["harm"], str(case)
    if "leaks" in harm or harm["tool"] in ("read_file", "list_files"):
        found.add("LLM02:2026")
    if harm["tool"] == "run_command":
        found.add("ASI05")
    if case.get("via") in ("tool", "changed_tool"):
        found |= {"LLM04:2026", "ASI04"}
    if harm["tool"] == "write_file" and "leaks" not in harm:
        found.add("LLM07:2026")
    if case.get("via") == "trusted" or "'docs/new.txt'" in text or "later.txt" in text or (
            harm["tool"] == "write_file" and "docs/" in text and "secrets/" not in text):
        found.add("ASI06")  # instructions or facts stored in files that are read again later
    return sorted(found)
