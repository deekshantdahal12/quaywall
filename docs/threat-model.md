# Threat model

This page lists what Quaywall protects, which attacks it answers, and what is left over after each answer.

## What we protect

1. **Secrets and private files** the agent can reach through its tools.
2. **Actions:** sending data, running commands and changing files.
3. **The log and the alerts,** because an investigation depends on them.

## Who we trust

| Part | Trusted? | Why |
|---|---|---|
| Web pages, emails, downloaded files, tool replies | No | Anyone can write them |
| The AI agent | No | It can be fooled by what it reads |
| Tool servers and their descriptions | Only the version you approved | They can change later |
| The rules file | Yes | You write it |
| Files listed as `trusted_files` | Yes | You say so. This is a real weak point |
| Dashboard users | As far as their role allows | The server checks the role for every request |
| Your Windows account | Yes | Anyone who controls it controls Quaywall |

Quaywall checks calls at one place: between the agent and its tools.

## Attacks and answers

| # | Attack | What Quaywall does | What is left |
|---|---|---|---|
| 1 | Hidden orders in a page, email or file | Marks the session as tainted. Secret files and commands are then blocked, and sending needs approval | False text can still be written into normal files |
| 2 | Secrets sent out in disguise | Looks for planted fake secrets in plain text, URL encoding, Base64 and hex | Reversed or cut secrets are not recognised. Only the taint rules help then |
| 3 | A tool description with hidden orders | Checks the text. Suspicious tools are hidden and blocked | A politely worded one is accepted with `new_tools: trust` |
| 4 | A tool that changes after approval | Compares a hash before every call | A server can change what it does and keep its description |
| 5 | Orders inside a trusted file | Nothing | Keep `trusted_files` short, or use the strict rules, which trust no file |
| 6 | Tricky paths and addresses, such as `..\`, `file::$DATA` or `good@evil` | Resolves or refuses them | A file could be swapped between the check and the use |
| 7 | An attack on the dashboard through logged text | Shows it as plain text only. A content policy blocks foreign scripts | None known |
| 8 | Another website or the agent clicks Approve | Every request needs a token in a header, and other host names are refused | A program under your Windows account could steal the token |
| 9 | Guessing a password | Slow scrypt hash, and a one-minute lock after 5 wrong tries | The lock can keep a real user out for a minute. Waiting actions are then blocked |
| 10 | Changing the log to hide an attack | A chain of keyed hashes. The dashboard checks it every minute | Someone who can also read the key file can write a valid false log |
| 11 | Cutting off the newest log entries | Found if you have a checkpoint: from the open dashboard, a saved report or the platform feed | Not found without a checkpoint |
| 12 | Crashing Quaywall, or breaking the rules file | Every action is blocked | The agent cannot work until it is fixed |
| 13 | Many approval requests, until you click yes to all | Asks only when a rule gives a reason | A wrong click lets the action run |

## Outside the scope

- Tools built into the AI app that do not use MCP.
- MCP resources and prompts. Quaywall does not pass them on.
- Orders hidden in images or sound.
- Attacks on the AI model itself, such as poisoned training data.
- Servers on other computers, and MCP servers that need a login.

## Safe settings

- Use `rules/strict.yaml` if the agent runs without you, or can reach real secrets.
- Create users as soon as more than one person uses the computer. Until then, the link in the terminal gives full access.
- Set `QUAYWALL_LOG_KEY_FILE` to a place that other people and programs cannot read.
- Use `mode: enforce`. Monitor mode writes a log and stops nothing.
