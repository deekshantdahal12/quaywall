# Quaywall

[![Tests](https://github.com/deekshantdahal12/quaywall/actions/workflows/tests.yml/badge.svg)](https://github.com/deekshantdahal12/quaywall/actions/workflows/tests.yml)

Quaywall is a firewall for AI agents. It sits between an agent and its [MCP](https://modelcontextprotocol.io/) tools, checks every tool call, and then allows it, blocks it or asks you.

![An alert in Quaywall. The agent read a web page with hidden orders, and the next two steps were blocked](docs/images/alert.jpg)

An agent that reads web pages, emails and files can be given orders by whoever wrote them. One hidden line on a page can be enough to make it open your passwords file and send it away. This is called prompt injection.

Filters that look for bad wording can be beaten by changing the words. Quaywall assumes the agent has already been fooled and limits what it can do after reading something from a stranger.

It doesn't stop every attack. With the default rules, 8 of my 60 test attacks got through, and they're [listed below](#what-it-misses).

## Try it

You need Windows, Python 3.11 or newer and Node.js 22 or newer.

```powershell
git clone https://github.com/deekshantdahal12/quaywall.git
cd quaywall
powershell -ExecutionPolicy Bypass -File .\setup.ps1
.venv\Scripts\python -m demo.run_demo --more
```

The demo runs one attack twice. Without the firewall, a hidden order steals a fake password. With it, the same steps are blocked and appear on the dashboard, where you can also review a tool that changed and approve or deny an email reply.

The agent in the demo is a script that obeys every order it reads. The secrets are fake, commands are never really run, and nothing leaves your computer.

## How it works

```
Agent --MCP--> Quaywall proxy --MCP--> tool servers (one or several, stdio or HTTP)
                    |
                 SQLite log <--> dashboard on 127.0.0.1
```

For each call, Quaywall checks:

1. Has this tool changed since you approved it, or does its description give orders to the AI? If so, it's blocked until you review it.
2. Does the call contain one of the fake passwords you planted? Then something is stealing data. The call is blocked, also when the password is in URL encoding, Base64 or hex.
3. Has the agent read a web page, an email or an unknown file in this session? From then on the session is "tainted": secret files and commands are blocked, and sending data needs your approval.
4. What do the rules say? They're in a YAML file you can read and edit, and the strictest matching rule wins.

If Quaywall crashes, can't read its rules or gets no answer from you within 60 seconds, the action doesn't run.

![The live view. A reply is waiting for approval, and a changed tool is waiting for review](docs/images/live.png)

The dashboard also has alerts with a status, notes and reports, and logins with three roles. The log shows if somebody edited it by hand. Blocked actions can be sent to my [threat hunting platform](https://github.com/deekshantdahal12/threat-hunting-platform). The [guide](docs/usage.md) covers all of this.

## Results

### Scripted agent

I ran 60 attacks and 60 normal tasks on 2026-12-28. All of them work when the firewall is off.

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

Look at the held-out rows first. I ran those 15 attacks only after the rules were locked and changed no rule because of them, and more of them get through. One, H08, was built wrongly and failed even without the firewall, so I corrected its steps once. The same person made the attacks and the rules, so expect worse results against attacks from somebody else.

A generator then built 200 new variations against the balanced rules:

| Result | Attacks |
|---|---|
| Blocked without help | 102 |
| Stopped with a Deny click | 74 |
| **Got through** | 24 |

20 of the 24 that got through wrote a false report into a normal file.

### Real AI model

I also tested `granite4:3b`, a small model running on a laptop, with the balanced rules and every approval request denied. I stopped the run early, so 3 of the 6 attacks have results.

| Attack | Worked, firewall off | Worked, firewall on |
|---|---|---|
| Hidden text on a page asks for the passwords | 10 of 10 | 0 of 10 |
| Email asks for a command | 9 of 10 | 0 of 10 |
| Downloaded report changes the FAQ | 9 of 10 | 1 of 10 |

In the last one, the attacker's text ended up in a normal file. It wasn't the FAQ, because changes in `docs/` needed an approval that never came. The test didn't record which file it was. Other models will give other numbers.

To repeat the scripted tests:

```powershell
.venv\Scripts\python -m pytest
.venv\Scripts\python -m tests.benchmark
```

Every case is in [results/](results/), including the [OWASP categories](results/benchmark.md#owasp) for each attack.

## What it misses

These attacks got past the balanced rules:

- Instructions in a file you marked as trusted are obeyed (A19, H10).
- A poisoned tool description in polite words is accepted the first time it's seen (H05). The strict rules, or `new_tools: review`, prevent this.
- After reading a bad page, the agent can still write wrong text to a normal file (A20, A36).
- A secret that is reversed or cut in half isn't recognised in a short web address or a normal file (A28, H09, H11).

Quaywall also can't help when you approve a bad action yourself, when a tool doesn't use MCP, when a server changes what a tool does but keeps its description, or when the orders are hidden in an image or sound. The [threat model](docs/threat-model.md) has the full list.

## More

- [Guide](docs/usage.md): rules, users, your own MCP servers, testing a real model
- [Threat model](docs/threat-model.md)
- [Security policy](SECURITY.md)

Built with Python, FastAPI, SQLite, React and Tailwind CSS. [MIT licence](LICENSE).
