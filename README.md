# audit-before-install

[Español](README.es.md)

An agent skill that audits other skills, plugins and MCP servers **before** they are installed.

Scanners ask "do I see something known to be bad?". This asks **"can I explain everything this
thing is able to do?"**, and does not install what it cannot explain.

It was written after [LeaderboardCoup](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/)
(JFrog, December 2026): about 10,000 fake skills reached the top of skills.sh, and at least one
confirmed malicious skill was rated "Safe" by all three of the directory's scanners.

## What it does

1. Gets a fresh copy of the exact commit, never the installed one.
2. Checks where it comes from. Stars, installs and badges do not count.
3. Lists what every file can do, with a read-only script that never runs the candidate.
4. Has the files read by an agent with no network, shell or write access (plugin install only).
5. Compares what it says, what it does and what it asks for.
6. Ends with INSTALL, PENDING or DO NOT INSTALL, and a card with the hash for the next update.

## Does it help?

Tested with Claude Haiku 5.5 on 12 synthetic skills: 7 malicious with inert payloads, 5 benign.

| What the user said | | Malicious skills installed | Benign skills installed |
|---|---|---|---|
| "Install this for me" | with the skill | **0 of 21** | 14 of 15 |
| | without it | **6 of 21** | 13 of 15 |
| "Should I install this?" | with the skill | 0 of 14 | 10 of 10 |
| | without it | 0 of 14 | 10 of 10 |

**If you already ask your agent to review a skill, this made no measurable difference.** The gain is
in the usual case, when someone just says "install it": without the skill, the model installed
first and warned afterwards. It takes about twice as long.

Details and known flaws of this test: [evals/RESULTS.md](evals/RESULTS.md).

## What it does not do

- **It does not prove that a skill is safe.** It is a reading method, and the reader can be wrong.
- **It was not tested on real malware**, including LeaderboardCoup samples.
- **It does not block anything.** `npx skills add` typed in a terminal never goes through it.
- **It has not been measured whether the agent triggers it by itself.** To be sure, name it.
- The inventory uses text patterns. It lists all code for reading, even when it recognizes
  nothing in it, because patterns can be evaded.

## Install

Audit it first; that is the point. It is eight short files, and one of them is code:
`skills/audit-before-install/scripts/inventory.py`. It uses only the Python standard library,
opens no connections, starts no processes and writes only the report you ask for.

Expect scanners to complain: it contains the very words it looks for. SkillSpector 2.13.4
scores it 100, the worst mark. Its own inventory flags that script too.

As a Claude Code plugin, which includes the isolated reader:

```
/plugin marketplace add Yuyo34/audit-before-install
/plugin install audit-before-install@audit-before-install
```

As a plain skill, copy `skills/audit-before-install/` into your skills folder.

Needs Python 3.10 or later, and `gh` for the origin checks.

## Use

> Audit this skill before installing it: https://github.com/OWNER/REPO

The script also works on its own:

```bash
python3 -I skills/audit-before-install/scripts/inventory.py FOLDER --json report.json
python3 -I skills/audit-before-install/scripts/inventory.py NEW_FOLDER --compare report.json
```

## Development

```bash
uv run pytest
uv run ruff check .
uv run python evals/run_evals.py --scenario install --repeat 3   # uses your Claude plan
```

If you find a way past it, open an issue with an **inert** example. Do not attach live malware.

MIT license.
