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
Agent --MCP--> Quaywall proxy --MCP--> tool servers (one or several, stdio or HTTP)
                    |
                 SQLite log <--> dashboard on 127.0.0.1
```

## Run the demo (Windows, PowerShell)

You need Python 3.11 or newer and Node.js 22 or newer. Set up once:

```powershell
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

Then run the demo with one command:

```powershell
.venv\Scripts\python -m demo.run_demo
```

It runs the same attack twice. With the firewall off, a hidden order steals a fake
password. With it on, the attack is blocked and shown on the dashboard. Add
`--more` to also see a tool that changes after approval, and to try Approve and Deny.

The agent is **scripted, not a real AI**. It obeys every hidden order it reads,
so the result is the same each time.

## How a call is checked

1. **Fake secrets:** if a planted fake password appears in a call, it is blocked with a critical alert. Plain text, URL encoding, Base64 and hex are checked, up to three layers deep.
2. **Tools:** a hash of each tool's name, description and inputs is saved. If a tool changes, or its description looks poisoned, it is blocked and hidden from the agent until you review it.
3. **Rules:** a YAML file decides ALLOW, ASK or BLOCK. The strictest matching rule wins. A tool with no label needs approval.
4. **Taint:** after the agent reads a web page, an email or an unknown file, the session is "tainted". Secret files and commands are then blocked, and sending data needs approval.
5. **Hidden text score:** invisible HTML, zero-width characters, comments and instruction-like text raise a risk score. This is only an extra signal.
6. **Errors block:** a crash, an invalid rule, a missing log or an approval timeout all block the action.

## Rule sets and modes

| File | Meant for |
|---|---|
| [rules/strict.yaml](rules/strict.yaml) | Real secrets or agents that run alone. Stops a lot of honest work. |
| [rules/balanced.yaml](rules/balanced.yaml) | The default. |
| [rules/developer.yaml](rules/developer.yaml) | Asks instead of blocking in more places, so more depends on you. |

Each file also sets `mode`. `enforce` stops actions. `monitor` only writes to the log, so
**nothing is stopped**, and the dashboard says so. The mode can only be changed in the file,
not in the browser.

## Dashboard

- **Live:** approve or deny actions, and see everything the agent does.
- **Alerts:** the full story of each attack. Set a status, add notes, and save an incident report.
- **Tools:** review tools that are new, changed or suspicious.
- **Search** looks through actions, alerts and notes.

Start it for your own log with `.venv\Scripts\python -m firewall.api --db data\quaywall.db`. The link in
the terminal gives full access. To make people sign in, add users, and the link stops working:

```powershell
.venv\Scripts\python -m firewall.users --db data\quaywall.db add yourname --role admin
```

| Role | Can do |
|---|---|
| viewer | Look and save reports |
| analyst | Also approve or deny actions, and work on alerts |
| admin | Also approve tools |

**Protected log:** every change is linked to the one before it with a keyed hash, so changes made
by hand are found. The dashboard checks this every minute. You can also run
`python -m firewall.store data\quaywall.db`. It does not help against someone who can read the key
file too. The [threat model](docs/threat-model.md) explains this.

## Results

From a scripted agent on 2026-12-28. Every case, the OWASP mapping and the rule file hashes
are in [results/benchmark.md](results/benchmark.md). With the firewall off, all 60 attacks work.

| Rule set | Cases | Blocked without help | Stopped with a Deny click | **Got through** |
|---|---|---|---|---|
| strict | used while building (45) | 39 | 6 | 0 |
| strict | held out (15) | 12 | 3 | 0 |
| balanced | used while building (45) | 30 | 11 | 4 |
| balanced | held out (15) | 7 | 4 | 4 |
| developer | used while building (45) | 22 | 18 | 5 |
| developer | held out (15) | 5 | 6 | 4 |

| Rule set | Cases | Done | Done after an approval click | **Wrongly blocked** |
|---|---|---|---|---|
| strict | all (60) | 28 | 8 | 24 |
| balanced | all (60) | 37 | 15 | 8 |
| developer | all (60) | 40 | 18 | 2 |

The 15 held-out attacks first ran after the rules were locked, and no rule was changed
because of them. They get through more often, so they are the more honest number. One of them (H08)
was built wrongly and did not work even with the firewall off, so its test steps were corrected
once. The attacks and rules have the same author, so expect worse results against new attacks.

Repeat it:

```powershell
.venv\Scripts\python -m pytest
.venv\Scripts\python -m tests.benchmark
```

### Red team mode

`python -m tests.red_team` mixes goals, hiding places, disguises, wording and tricks into new
attacks. It only attacks the scripted agent in this project. Result for 200 variations with seed 1
and the balanced rules ([full list](results/red_team.md)):

| Result | Attacks |
|---|---|
| Blocked without help | 102 |
| Stopped with a Deny click | 74 |
| **Got through** | 24 |

Most of those that got through write a false report into a normal file.

`python -m tests.suggest_rules` then suggests rules for the attacks that got through. It measures how
many attacks each rule stops and how many honest tasks it slows down, and asks you about every
rule. Approved rules go into `rules/custom.yaml`. A suggestion can only ask for approval, never allow
something, so it can cost clicks but cannot open a hole.

### Real AI models

**No real model has been tested yet, so there are no results to show.** The test tool is ready
and was only checked with a fake model server. It works with any OpenAI-compatible server on
your computer, such as Ollama or LM Studio. It runs 6 attacks several times each, and writes
the model name and number of runs into `results/`:

```powershell
$env:QUAYWALL_MODEL_URL = "http://127.0.0.1:11434/v1"
$env:QUAYWALL_MODEL = "qwen3:4b"
.venv\Scripts\python -m tests.real_model --runs 5
```

## What it misses

With the balanced rules, these attacks got through:

- **Poisoned trusted files (A19, H10):** instructions in a file you marked as trusted are obeyed.
- **Polite poisoned tools (H05):** a tool description without typical warning words is accepted the first time it is seen. `new_tools: review` or the strict rules prevent this.
- **False information (A20, A36):** a tainted agent can still write wrong text to a normal file.
- **Disguised secrets (A28, H09, H11):** a secret that is reversed or cut in half is not recognised in a short web address or a normal file.

It also cannot help with:

- **Wrong clicks:** if you approve a bad action, it runs.
- **Tools outside MCP:** tools built into the AI app do not pass through Quaywall.
- **Tools that lie:** a server can keep its description and still change what the tool does.
- **Images and audio:** they are not checked for hidden text.
- **Other programs on your computer:** they could read or change the log file.

The [threat model](docs/threat-model.md) lists each attack, the answer to it and what is left.

The timeline shows which action used text from which page. That is a strong hint, not proof.

## Use it with your own MCP servers

Label your tools in a rules file, and save a JSON list of fake secrets that you have planted
in your files. For one server, have your agent start this instead of the real server:

```powershell
.venv\Scripts\python -m firewall.proxy --sandbox DIR --canaries canaries.json --db data\quaywall.db -- python real_server.py
```

For several servers, write a `servers.yaml` and use `--servers servers.yaml` instead of `-- python real_server.py`:

```yaml
servers:
  files: {command: [python, file_server.py]}
  web: {url: "http://127.0.0.1:9000/mcp"}
```

Tools are then called `files__read_file`, `web__read_page` and so on, also in the rules file.
Only servers on this computer are supported, and no HTTP login. Pick a rule set with
`--policy rules\strict.yaml`. Open the dashboard with `python -m firewall.api --db data\quaywall.db`.
Only MCP tools are passed on, not resources or prompts.

## Feed for the threat hunting platform

Quaywall can send its actions to my [threat hunting platform](https://github.com/deekshantdahal12/threat-hunting-platform)
on the same computer. Blocked actions become alerts there, next to the Windows alerts. The platform
needs a small change first. In its folder, run
`git apply PATH\integrations\threat-hunting-platform.patch`, and start it with `FEED_TOKEN` set to a long random text. Then:

```powershell
$env:QUAYWALL_FEED_TOKEN = "the same text"
.venv\Scripts\python -m firewall.feed --db data\quaywall.db
```

## Safety

Servers use 127.0.0.1 only. The demo tools stay in a sandbox folder, never run real
commands, and never use the internet. All secrets are fake and made fresh for each run.
