Backbay Industries builds infrastructure for autonomous systems.

We are interested in agent swarms, decentralized software, runtime control, security, and trust.

We make autonomous systems more reliable, governable, and real.

---

## Projects

### [Clawdstrike](https://github.com/backbay-labs/clawdstrike) — EDR for the age of the swarm

[![stars](https://img.shields.io/github/stars/backbay-labs/clawdstrike?style=flat-square&label=stars)](https://github.com/backbay-labs/clawdstrike/stargazers)
[![npm](https://img.shields.io/npm/v/@clawdstrike/sdk?style=flat-square&logo=npm&label=npm)](https://www.npmjs.com/package/@clawdstrike/sdk)
[![PyPI](https://img.shields.io/pypi/v/clawdstrike?style=flat-square&logo=python&logoColor=white&label=PyPI)](https://pypi.org/project/clawdstrike/)

A policy engine, an EDR, and a signed audit chain in one binary (pre-1.0 beta). An agent's `tool_call` sits in the
same event taxonomy as a kernel-level `file_access`, `process_exec`, or `network_flow` — one policy
engine evaluates them all, and defaults fail closed. Every verdict ships an Ed25519 receipt,
content-hashed into a per-session causal graph that threads agent identity through downstream OS
events.

Ships as a Rust crate, TypeScript SDK, Python package, Go module, CLI, macOS and Linux desktop
agents, and an enterprise control plane. Plugins for **Claude Code**, **Cursor**, and **OpenClaw**.

### [Chio](https://github.com/backbay-labs/chio) — a kernel for agentic operating systems

[![stars](https://img.shields.io/github/stars/backbay-labs/chio?style=flat-square&label=stars)](https://github.com/backbay-labs/chio/stargazers)

Build swarms. Exchange work. Keep control. Chio puts a Rust kernel at the point of action: agents
reach their tools only through calls the kernel admits. Authority travels as a signed capability
that can only narrow as it passes from agent to agent, budgets are reserved before dispatch, and
decision models inside the kernel evaluate each governed call before it runs. Every decision,
allowed or refused, leaves a signed receipt another company can verify for itself.

Independent kernels cooperate through **treaties**: signed agreements on what work they permit and
what evidence they require. Each side keeps its own kernel, keys, and policy.
[chio.computer](https://chio.computer) · [whitepaper](https://www.chio.computer/whitepaper)

### [HushSpec](https://www.hushspec.org) — agentic compliance as code

[![stars](https://img.shields.io/github/stars/backbay-labs/hush?style=flat-square&label=stars)](https://github.com/backbay-labs/hush/stargazers)

An open specification for the security controls an agent operates under: files, networks, shells,
tools, browsers, and code execution. Write a policy in YAML, evaluate it in Rust, TypeScript,
Python, or Go, and produce receipts that tie each decision to the policy behind it. The spec
defines the rules and their meaning; your runtime enforces the boundary. **Spec 1.0.0 is stable.**

### [Ambush](https://github.com/backbay-labs/ambush) — a cyber swarm that hunts like a colony

Autonomous detection and live response in one Rust runtime. Fourteen detector families covering 32
ATT&CK techniques evaluate kernel, cloud, and infrastructure telemetry on a sub-millisecond hot
path. Findings are deposited as signed, decaying pheromones: weak signals from unrelated detectors
accumulate on a shared target, evaporate when nothing reinforces them, and escalate only once
independent sources agree. The swarm evolves too, with Z3 and Lean 4 gates on the promotion path.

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
[Pi](https://github.com/backbay-labs/chio-pi-plugin) ·
[OpenCode](https://github.com/backbay-labs/chio-open-code-plugin) ·
[OpenClaw](https://github.com/backbay-labs/chio-open-claw-plugin) ·
[bridge](https://github.com/backbay-labs/chio-bridge) ·
[conformance](https://github.com/backbay-labs/chio-conformance) ·
[examples](https://github.com/backbay-labs/chio-examples) ·
[showcase](https://github.com/backbay-labs/chio-showcase)

---

Apache-2.0 across the board. [backbay.io](https://backbay.io) · connor@backbay.io
