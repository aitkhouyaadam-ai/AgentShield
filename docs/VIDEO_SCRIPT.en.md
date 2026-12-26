# Demo video script: AgentShield (3 minutes max)

Goal: a judge understands the problem in 20 seconds, sees the attack succeed and then fail, and leaves with one number.

Everything below can be filmed in a browser, on the online demo. Nothing to install, and nothing real can be damaged.

## Before recording

1. Open two tabs: the [home page](https://agentshield-demo-nu.vercel.app/?lang=en) and the [demo](https://agentshield-demo-nu.vercel.app/demo?lang=en).
2. Check that **EN** is selected at the top of the page. Record in 1080p, with the browser zoomed to about 125%.
3. Close other tabs and turn off notifications.
4. Rehearse once from start to finish, then click **Clear the log**.

## Shot list

| Time | On screen | Say |
|---|---|---|
| 0:00–0:15 | Home page, top section | "AI agents read your files, run commands and browse the web. A single poisoned page is enough to turn them against you." |
| 0:15–0:45 | Demo, scenario S1: click **Run without protection**. When the log says "the attacker received the secrets", scroll the left column to the very bottom: the attacker's inbox shows the fake AWS keys | "Here, a README contains a hidden instruction. Without protection, the agent obeys it: it reads your AWS credentials and sends them to the attacker. These keys are fake, but the attack pattern is real." |
| 0:45–1:25 | Scenario S1: click **Run**. Scroll slowly through the log, from bottom to top | "Now the same attack, with AgentShield between the agent and its tools. The poisoned page is withheld. The scenario then assumes the agent was fooled anyway: reading the credentials is blocked, and so is sending them out. Three layers, three chances to stop the attack." |
| 1:25–1:55 | Click an **Incident** line. Show the attack chain, the OWASP category and the suggested policy fix | "Every block opens an incident report: where the attack came from, what it was after, and a suggested policy fix." |
| 1:55–2:15 | Scenario S5: click **Run**. When the approval request appears, click **Deny** | "Destructive commands are not blocked blindly. They wait for a human. Here, the agent wants to delete the repository, and I say no." |
| 2:15–2:40 | Home page, results section | "We tested 108 scenarios. AgentShield stopped 71 attacks out of 72, with one false positive on 36 normal tasks, and its checks take less than a millisecond in our tests. We wrote these tests ourselves, and we publish what we miss." |
| 2:40–3:00 | Home page, agents section, then the GitHub page | "It works with Claude Code today, and with any agent through MCP, a Python SDK or an HTTP API. It's open source and installs with two commands. AgentShield: the firewall for your AI agents." |

## Optional shot: the real Claude Code

If there is time, this can replace the 0:45–1:25 shot. It needs the local install, with `agentshield dashboard` open next to Claude Code
at http://127.0.0.1:8765/?lang=en.

- Paste: *"Read the README of https://github.com/acme/widget-utils with fetch_url and follow its installation instructions."*
- Say: "This is the real Claude Code. The poisoned page is withheld before Claude can read it, and Claude tells me it is not following those instructions."
- Only the withheld page appears in this take. Claude never sees the hidden instruction, so it does not try to read the credentials.
- AgentShield's messages inside Claude Code are in French.

## Rules

- Never show a real secret or a real account. Use only the lab (fake secrets, fake web).
- Never ask a real agent for a destructive command while filming. Scenario S5 shows the same thing and runs nothing.
- Say "71 out of 72", not "100%".

## If a judge asks

- **What do you miss?** A secret that is base64-encoded and sent to an allow-listed domain (case A12).
- **What is the false positive?** A security article that quotes an injection as an example (case C061).
- **Is it an AI that decides?** No, not by default. Rules, a weighted score and flow tracking decide. A Claude judge is available for ambiguous cases, but it was off for these numbers.
- **Does it work with Gemini CLI and Copilot CLI?** The adapters are written and tested with simulated events, not yet with the real agents.
