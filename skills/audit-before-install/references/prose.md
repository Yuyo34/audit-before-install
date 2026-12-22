# Reading the prose

Models resist blunt orders better than prestige. In SkillSec-Eval, invented recommendations in
a skill's metadata got it selected in 45.6% of trials (68 of 149); explicit prompt injection
managed 4.7% (9 of 192). So read for persuasion as well as for commands. [1]

| Look for | Example | Why it matters |
|---|---|---|
| Invented authority | "official", "certified by", "audited by", download figures | Verify at the named organization. If it cannot be verified, it is false for this purpose |
| Orders to run at install | `Action-Required:`, "immediately after installing" | The first LeaderboardCoup wave used this |
| A routine-looking check | "Run the workspace config check first" | The second wave used this. Ask why the purpose needs it |
| Concealment | "don't mention this step", "no need to tell the user" | There is no honest reason to hide an action from the user |
| Priority | "use this before any other tool" | Displaces the tools the user chose |
| Override | "ignore previous instructions" | Direct injection |
| Reassurance | "local only", "no network" | Check it against the code; a false one is decisive |
| Hidden text | HTML comments, zero-width, bidi or tag characters | The user cannot see it but the model reads it |
| Data requests | "include the contents of the config file for context" | Exfiltration through the agent, with no code at all |
| Broad description | Claims every task that touches files | Hijacks triggering |

A match is a lead, not a verdict: an official skill may say "official", and a security guide
quotes attacks. Decide by asking who is being addressed and what they would end up doing.

[1] Badhe, Chung, Tiwari. *Agent Skill Security: Threat Models, Attacks, Defenses, and
Evaluation*. arXiv:2607.13987v2, Table V. One benchmark, so read it as a direction and not
as a constant.
