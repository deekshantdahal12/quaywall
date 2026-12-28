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

Start it for your own log:

```powershell
.venv\Scripts\python -m firewall.api --db data\quaywall.db
```

### Live

Approve or deny waiting actions, and follow everything the agent does.

![The live view with one waiting action, the activity list and a tool to review](images/live.png)

### Alerts

Each alert shows what the agent read, what it tried next and which rule decided. You can set a status, add notes and save an incident report.

![Two alerts. The open one shows a tool that was blocked because it changed after approval](images/alerts.png)

### Tools

New, changed or suspicious tools wait here. For a changed tool you see the approved and the new description next to each other.

![A changed tool with both descriptions, above the list of approved tools](images/tools.png)

The search box looks through actions, alerts and notes.

### Users

The link in the terminal gives full access. Once you add the first user, the link stops working and everyone has to sign in:

```powershell
.venv\Scripts\python -m firewall.users --db data\quaywall.db add yourname --role admin
```

| Role | Can do |
|---|---|
| viewer | Look and save reports |
| analyst | Also approve or deny actions, and work on alerts |
| admin | Also approve tools |

### Log check

Every log entry is linked to the one before it with a keyed hash, so a change made by hand breaks the chain. The dashboard checks the chain once a minute, so the number of entries it shows can be behind the activity list. To check it in the terminal:

```powershell
.venv\Scripts\python -m firewall.store data\quaywall.db
```

Someone who can also read the key file can write a valid false log. The [threat model](threat-model.md) covers this.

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

```powershell
.venv\Scripts\python -m tests.red_team
```

This combines goals, hiding places, disguises and wording into new attacks, and runs them against the scripted agent in this project. Use another `--seed` to get other attacks.

```powershell
.venv\Scripts\python -m tests.suggest_rules
```

This suggests rules for the attacks that got through. For each one it shows how many attacks it stops and how many normal tasks it slows down, and then asks you. Rules you approve go into `rules/custom.yaml`. A suggested rule can only ask for approval. It can cost you clicks, but it can't allow something that was blocked before.

## Test a real AI model

Any OpenAI-compatible server on your computer works, such as Ollama or LM Studio. The model only gets the fake demo tools. Its name and the number of runs are saved in `results/`.

```powershell
$env:QUAYWALL_MODEL_URL = "http://127.0.0.1:11434/v1"
$env:QUAYWALL_MODEL = "granite4:3b"
.venv\Scripts\python -m tests.real_model --runs 10
```
