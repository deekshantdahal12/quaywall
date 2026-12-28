# Using Quaywall

## Rule sets and modes

| File | Meant for |
|---|---|
| [rules/strict.yaml](../rules/strict.yaml) | Real secrets or agents that run alone. Stops a lot of honest work. |
| [rules/balanced.yaml](../rules/balanced.yaml) | The default. |
| [rules/developer.yaml](../rules/developer.yaml) | Asks instead of blocking in more places, so more depends on you. |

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
file too. The [threat model](threat-model.md) explains this.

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

## Red team mode and rule suggestions

`python -m tests.red_team` mixes goals, hiding places, disguises, wording and tricks into new
attacks. It only attacks the scripted agent in this project. Another `--seed` gives other attacks.

`python -m tests.suggest_rules` suggests rules for the attacks that got through. It measures how many
attacks each rule stops and how many honest tasks it slows down, and asks you about every rule.
Approved rules go into `rules/custom.yaml`. A suggestion can only ask for approval, never allow
something, so it can cost clicks but cannot open a hole.

## Test a real AI model

Any OpenAI-compatible server on your computer works, such as Ollama or LM Studio. The tools stay fake.

```powershell
$env:QUAYWALL_MODEL_URL = "http://127.0.0.1:11434/v1"
$env:QUAYWALL_MODEL = "granite4:3b"
.venv\Scripts\python -m tests.real_model --runs 10
```
