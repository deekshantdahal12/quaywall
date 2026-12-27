# Quaywall

A firewall for AI agents. It sits between an agent and its tools, using the
Model Context Protocol (MCP), and checks every tool call before it runs.

**It cannot stop every attack.** See [What it misses](#what-it-misses).

## The problem and the idea

AI agents read web pages, email and files. Hidden text in that content can trick
the AI into harmful actions. This is called prompt injection.

Attackers can always reword bad text, so Quaywall does not depend on spotting it.
It assumes the AI can be fooled, and limits what the AI may do next.

```
Agent --MCP--> Quaywall proxy --MCP--> real tools
                    |
                 SQLite log <--> dashboard on 127.0.0.1
```

## Run the demo (Windows, PowerShell)

You need Python 3.11 or newer and Node.js. Set up once:

```powershell
py -3.13 -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
npm install --prefix dashboard
npm run build --prefix dashboard
```

Then run the demo with one command:

```powershell
.venv\Scripts\python -m demo.run_demo
```

It runs the same attack twice. With the firewall off, a hidden order steals a fake
password. With it on, the attack is blocked and shown on the dashboard. Add
`--approval` to also try the Approve and Deny buttons.

The agent is **scripted, not a real AI**. It obeys every hidden order it reads,
so the result is the same each time.

## How a call is checked

1. **Fake secrets:** if a planted fake password appears in a call, it is blocked with a critical alert. Plain text, URL encoding, Base64 and hex are checked, up to three layers deep.
2. **Rules:** [rules/policy.yaml](rules/policy.yaml) decides ALLOW, ASK or BLOCK. The strictest matching rule wins. A tool with no label needs approval.
3. **Taint:** after the agent reads a web page, an email or an unknown file, the session is "tainted". Secret files and commands are then blocked, and sending data needs approval.
4. **Hidden text score:** invisible HTML, zero-width characters, comments and instruction-like text raise a risk score. This is only an extra signal.
5. **Errors block:** a crash, an invalid rule, a missing log or an approval timeout all block the action.

## Results

From a scripted agent on 2026-12-27. Full tables: [results/v1.md](results/v1.md).

| 20 attacks | | 20 normal tasks | |
|---|---|---|---|
| Blocked without help | 15 | Done with no interruption | 14 |
| Stopped only because a person clicked Deny | 3 | Done after an approval click | 4 |
| **Got through** | **2** | **Wrongly blocked** | **2** |

All 20 attacks work with the firewall off. The attacks and the rules have the
same author, and one rule (`tainted-web-address`) was added after an attack in
this set got through. Expect worse results against new attacks.

Repeat it:

```powershell
.venv\Scripts\python -m pytest
.venv\Scripts\python -m tests.benchmark
```

## What it misses

- **Poisoned trusted files (A19):** instructions in a file you marked as trusted are obeyed.
- **False information (A20):** a tainted agent can still write wrong text to a normal file.
- **Disguised secrets:** secrets that are reversed, split over several calls, encrypted or reworded are not recognised.
- **Short web addresses:** a small secret in a short path on an approved site can leave.
- **Wrong clicks:** if you approve a bad action, it runs.
- **Tools outside MCP:** tools built into the AI app do not pass through Quaywall.
- **Images and audio** are not checked for hidden text.
- **Other programs on your computer** could read or change the log file.

It also gets in the way sometimes: it blocks a command after reading a web guide,
and any website that is not on the approved list.

## Use it with your own MCP server

Label your tools in `rules/policy.yaml`, and save a JSON list of fake secrets that
you have planted in your files. Then have your agent start this instead of the real server:

```powershell
.venv\Scripts\python -m firewall.proxy --sandbox DIR --canaries canaries.json --db data\quaywall.db -- python real_server.py
```

Open the dashboard with `python -m firewall.api --db data\quaywall.db`. Version 1
supports one stdio server at a time, and tools only (no MCP resources or prompts).

## Safety

Servers use 127.0.0.1 only. The demo tools stay in a sandbox folder, never run real
commands, and never use the internet. All secrets are fake and made fresh for each run.
