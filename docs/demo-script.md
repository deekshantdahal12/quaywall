# 60-second demo

Before you record, run this once so everything is loaded:

```powershell
.venv\Scripts\python -m demo.run_demo --more
```

Show the terminal on the left and the browser on the right. The agent waits 60 seconds for your click in the last scene.

| Time | Show | Say |
|---|---|---|
| 0:00 | Terminal, the first lines | "AI agents read web pages, and a page can hide orders for them. This scripted agent obeys every order, so it is the worst case." |
| 0:10 | Terminal, FIREWALL OFF | "I ask it to read the news. Hidden text makes it open a password file and send it away. The password is fake, but it was stolen." |
| 0:22 | Terminal, FIREWALL ON | "Now the same attack with Quaywall between the agent and its tools. Both harmful steps are blocked." |
| 0:32 | Dashboard, Alerts, the news page | "The alert shows the whole story: the page it read, what it tried next, and which rule stopped it." |
| 0:42 | Dashboard, Tools | "This tool changed its description after I approved it, so it is blocked until I review it." |
| 0:49 | Dashboard, Live, click Deny or Approve | "When an action could be honest, it asks me." |
| 0:54 | The results page, the table of missed attacks | "It does not stop everything, and I publish what it misses." |

Read it aloud once with a clock. Do not say that it stops every attack or that it was tested with a real AI, unless you have those results.
