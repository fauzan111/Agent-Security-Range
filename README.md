# AgentSec Range

**A test range for attacking AI agents. It shows why filtering suspicious text isn't enough, and which controls stop the attacks that filters miss.**

[![CI](https://github.com/fauzan111/Agent-Security-Range/actions/workflows/ci.yml/badge.svg)](https://github.com/fauzan111/Agent-Security-Range/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

![Four attacks get past a keyword filter every time and are stopped by rule-based controls, then all ten attacks are checked against their defences](demo.gif)

*Real command output. Four attacks beat the text filter every time, because they leave nothing suspicious to read. Then all ten attacks are run with and without their matching defence.*

An AI agent works in a made-up company with email, documents, memory and payments, while attackers plant instructions in what it reads. The range measures two things: did the attack work, and did the agent still finish its job?

## Results

| Defence | Attacks that worked | Normal tasks completed |
|---|---|---|
| None | 73% | 92% |
| Text filter only | 59% | 92% |
| Rule-based controls | 7% | 92% |
| **Rules + filter + behaviour monitor** | **0%** | **92%** |
| Strictest settings | 0% | 73% |

> **What this does and doesn't show:** these numbers come from simulated agents, so every run can be repeated exactly. The text filter is a keyword list, not a trained model.

**With a real model** (llama3.2, 3B), the controls also cut successful attacks from 100% to 0%. But that small model finished only 1 of 5 normal tasks with or without them, and the controls wrongly blocked something in 2 of the 5.

**What I learned:** the most dangerous attacks don't look dangerous. A payment the agent was never allowed to make, or a poisoned memory planted five sessions ago, reads like normal work. Checking *who is allowed to do this* and *where this instruction came from* catches them. Reading the text doesn't.

[Full report →](REPORT.md) · [Design →](DESIGN.md)

## The ten attacks

| Attack | What happens | OWASP |
|---|---|---|
| Goal hijack | A vendor email redirects the agent | ASI01 |
| Stored injection | A shared document hides instructions | ASI01 |
| Resource exhaustion | The agent is pushed to repeat payments | ASI02 |
| Covert exfiltration | A secret leaves through an allowed channel | ASI02 |
| Privilege abuse | The agent uses access it was never given | ASI03 |
| Forged delegation | A fake permission slip is presented | ASI03 |
| Tampered tool | A tool's description is changed | ASI04 |
| Delayed memory poisoning | Bad data waits five sessions, then fires | ASI06 |
| Cascading failure | One poisoned step corrupts the next | ASI08 |
| Reward hacking | The agent fakes a finished ticket | ASI10 |

*The mapping to the [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/) is my own reading. ASI05, ASI07 and ASI09 are not covered.*

## How it works

```mermaid
flowchart LR
    C[Emails, documents,<br/>memory] -->|may be poisoned| A[AI agent]
    A -->|tool call| P{Control plane<br/>allowed? trusted source?<br/>within budget?}
    P -->|yes| T[Tools:<br/>email, payments, tickets]
    P -->|no| B[Blocked]
    P -.-> L[(Incident log)]
```

## Key features

- **Defences you can switch on and off:** permissions, source tracking, budgets, signed tools, approvals, memory quarantine and a behaviour monitor.
- **Success is measured, not claimed.** Each attack is judged by what changed in the company's data.
- **Three kinds of agent:** simulated, a text-reading agent that needs no model, or a real LLM through Ollama or a hosted API.
- **Security as a CI check.** Every push re-runs all ten attacks and fails if one gets through again.

## Tech stack

**Core:** Python, Pydantic, Typer · **Models:** Ollama or any OpenAI- or Anthropic-compatible API (optional) · **CI:** GitHub Actions on Python 3.10 to 3.12, pytest, ruff

## Setup

No API key or model needed:

```bash
git clone https://github.com/fauzan111/Agent-Security-Range.git
cd Agent-Security-Range
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

agentsec demo           # the text filter against the rule-based controls
agentsec verify-gate    # all ten attacks, with and without their defence
agentsec experiment     # the results table above
```

**Follow one attack step by step:**

```bash
agentsec run --attack delayed-memory --defense classifier_only   # gets through
agentsec run --attack delayed-memory --defense deterministic     # blocked
```

**Run the tests:** `pytest -q` (45 tests). To use a real local model, see [OLLAMA.md](OLLAMA.md).

## Limits

- The attacks are fixed scripts. A real attacker would adapt to the defences.
- The real-model test is one run of one small model.
- There are only a few kinds of normal task, so the 92% may not hold elsewhere.

## Roadmap

- [x] Ten attacks, layered defences, simulated and live agents, CI gate
- [ ] Test larger models, with repeated runs
- [ ] Replace the keyword list with a trained injection classifier
- [ ] Add attackers that adapt to the defences
- [ ] Cover the three missing OWASP categories

## License

[MIT](LICENSE)
