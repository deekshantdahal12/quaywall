# Security policy

Quaywall is a portfolio project maintained by one person. Don't make it the only thing protecting real secrets.

## Reporting a problem

Please report privately. Open the **Security** tab of this repository, choose **Report a vulnerability**, and include:

- the rule file and mode you used
- the tool calls, in order, that got past it
- what you expected to happen

Test with fake secrets, on your own computer. Please don't open a public issue for a bypass that isn't already listed.

Only the latest version on `main` gets fixes.

## What counts

I want to hear about a tool call that runs when the rules say it should be blocked, a way to approve an action without a valid login, a secret that shows up in the log or dashboard, a change to the log that the check doesn't find, or text from a web page that runs as code in the dashboard.

Some gaps are already known, such as instructions inside a trusted file or a secret written backwards. They're listed in the [README](README.md#what-it-misses) and the [threat model](docs/threat-model.md), so you don't need to report them. An idea for closing one is welcome as a normal issue.
