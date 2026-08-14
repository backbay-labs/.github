Backbay Industries builds infrastructure for autonomous systems.

We are interested in agent swarms, decentralized software, runtime control, security, and trust.

We make autonomous systems more reliable, governable, and real.

---

## Projects

### [Clawdstrike](https://github.com/backbay-labs/clawdstrike) — EDR for the age of the swarm

[![stars](https://img.shields.io/github/stars/backbay-labs/clawdstrike?style=flat-square&label=stars)](https://github.com/backbay-labs/clawdstrike/stargazers)
[![npm](https://img.shields.io/npm/v/@clawdstrike/sdk?style=flat-square&logo=npm&label=npm)](https://www.npmjs.com/package/@clawdstrike/sdk)
[![PyPI](https://img.shields.io/pypi/v/clawdstrike?style=flat-square&logo=python&logoColor=white&label=PyPI)](https://pypi.org/project/clawdstrike/)

A policy engine, an EDR, and a signed audit chain in one binary. An agent's `tool_call` sits in the
same event taxonomy as a kernel-level `file_access`, `process_exec`, or `network_flow` — one policy
engine evaluates them all, and defaults fail closed. Every verdict ships an Ed25519 receipt,
content-hashed into a per-session causal graph that threads agent identity through downstream OS
events.

Ships as a Rust crate, TypeScript SDK, Python package, Go module, CLI, macOS and Linux desktop
agents, and an enterprise control plane. Plugins for **Claude Code**, **Cursor**, and **OpenClaw**.

### [Chio](https://github.com/backbay-labs/chio) — the clearinghouse for agentic commerce

[![stars](https://img.shields.io/github/stars/backbay-labs/chio?style=flat-square&label=stars)](https://github.com/backbay-labs/chio/stargazers)

MCP tells an agent *how* to call a tool. Chio proves *what it was allowed to do, what it cost, and
what happened.* A capability kernel where authority arrives as a signed, expiring, budgeted grant
that can be narrowed on delegation but never widened, every call is metered against that budget, and
every decision settles into a forgery-resistant receipt.

Security-critical semantics are mechanically verified across six proof lanes — Lean 4, Aeneas,
Creusot, Kani, TLA+/Apalache, and differential tests — against a published assumption boundary.

### [HushSpec](https://hushspec.org) — portable security rules for the agent action boundary

[![stars](https://img.shields.io/github/stars/backbay-labs/hush?style=flat-square&label=stars)](https://github.com/backbay-labs/hush/stargazers)

An open specification for what an agent may do at runtime — filesystem access, network egress, tool
usage, secret detection — without prescribing how those controls are enforced. That separation makes
policy portable across runtimes, frameworks, and languages. Core spec, four conformant SDKs (Rust,
TypeScript, Python, Go), JSON Schemas, and the `h2h` CLI.

### [Ambush](https://github.com/backbay-labs/ambush) — stigmergic swarm intelligence at kernel speed

Autonomous detection and live response in one Rust runtime. Twelve detector families evaluate kernel,
cloud, and infrastructure telemetry on a hot path measured in microseconds. Findings are deposited as
signed, decaying pheromones: weak signals from unrelated detectors accumulate on a shared target,
evaporate when nothing reinforces them, and escalate only once independent sources agree. The swarm
is the runtime, not a training-time optimizer wrapped around a static classifier.

Destructive response routes through a deterministic policy gate requiring a signed governance
receipt, and fails closed.

---

## Also here

| | |
|---|---|
| [**thrunt-god**](https://github.com/backbay-labs/thrunt-god) | Threat-hunting command system for agentic IDEs |
| [**reverend**](https://github.com/backbay-labs/reverend) | Autonomous reverse engineering with evidence, receipts, and control |
| [**viva**](https://github.com/backbay-labs/viva) | Voice-first study companion — a Rust realtime voice agent |
| [**homebrew-tap**](https://github.com/backbay-labs/homebrew-tap) | `brew install backbay-labs/tap/clawdstrike` |

**Chio integrations** — [Claude Code](https://github.com/backbay-labs/chio-claude-code-plugin) ·
[Cursor](https://github.com/backbay-labs/chio-cursor-plugin) ·
[Codex](https://github.com/backbay-labs/chio-codex-plugin) ·
[OpenCode](https://github.com/backbay-labs/chio-open-code-plugin) ·
[OpenClaw](https://github.com/backbay-labs/chio-open-claw-plugin) ·
[bridge](https://github.com/backbay-labs/chio-bridge) ·
[conformance](https://github.com/backbay-labs/chio-conformance) ·
[examples](https://github.com/backbay-labs/chio-examples)

---

Apache-2.0 across the board. [backbay.io](https://backbay.io) · connor@backbay.io
