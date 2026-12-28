# Article outline

**Working title:** I built a firewall for AI agents, and here is what it misses

**Reader:** SOC analysts and developers who have heard of prompt injection but have not seen it work.

1. **The attack in one minute.** An agent is asked to read a page. It sends away a password. Show the terminal output from the demo.
2. **Why I do not try to spot bad text.** Attackers can reword it forever. The question that helps is: what may the agent do after it has read something from a stranger?
3. **How it works.** One picture: agent, Quaywall, tools. Then the three ideas that do most of the work: tainted sessions, planted fake secrets, and rules where the strictest one wins.
4. **One attack from start to end.** A screenshot of an alert with its timeline. Explain it the way you would explain a normal SOC alert.
5. **The numbers, with the bad ones first.** Use the tables from the results page. Explain why the attacks that were kept separate give the more honest number, and what strict rules cost in blocked honest work.
6. **Mistakes I found in my own tests.** This is the part other people can learn from:
   - An attack that needed a Deny click on an early step was first counted as "blocked without help".
   - The first red team mix held mostly password attacks, which Quaywall is good at, so the result looked too good.
   - A test for a threading bug passed even without the fix, so it had to be rewritten.
7. **What it cannot do.** Trusted files, false information, tools outside MCP, wrong clicks. Say that the agent was scripted. Add real model results only if you have run them.
8. **What I learned as an analyst.** Write this part yourself: what surprised you, and what you would do next.
9. **Links.** Code, results page and threat model.

Check before you publish: every number matches the results page, and every screenshot shows only fake data.
