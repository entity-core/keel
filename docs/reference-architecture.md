# Keel Reference Architecture

`Status: seed draft v0.1 (2026-07-10)` `Implements: EIOS 1.0 (spec v1.2)` `License: docs CC BY 4.0 / code Apache-2.0`

Keel is the reference implementation of [EIOS](https://github.com/entity-core/eios). This document describes *how* a compliant Entity Keel is built: its layers, agent topology, communication surfaces, and deployment model. The [EIOS specification](https://github.com/entity-core/eios/blob/main/spec/eios-1.0-master-documentation.md) defines *what* the system must do and always wins on any divergence.

Several patterns here were validated hands-on in PIOS-side (personal) deployments before being generalized. Vendor and product names appear as **validated examples**, never as requirements — the spec is vendor-neutral and so is the architecture; only the example stacks are concrete.

---

## 1. Architectural principles

Inherited directly from the spec and binding for every Keel:

1. **Five zones, one core.** Originals (policy-immutable), Events (append-only), Knowledge (mutable but traceable), Derived (rebuildable), System (controlled/versioned) — implemented as storage conventions, not five products.
2. **Universal inbox.** All information enters through one intake path with triage, preservation, event creation, and routing (spec §17).
3. **Provider-neutral service contract.** Agents talk to a Keel through the same interface regardless of profile or host.
4. **Start small.** A first Keel runs on object storage, Markdown knowledge objects, JSON event logs, and a handful of agents. Databases, queues, vector stores, and orchestration platforms are added only when volume or retrieval needs justify them (spec §34.5).
5. **Secret-free templates.** Credentials never live in templates or export bundles; the entity supplies them at provisioning (spec §35.2).
6. **Agents recommend; authorized humans decide** (spec Principle 27). Every layer below enforces this: agents produce proposals, recommendations, and prioritizations — decision and approval events require the authorized role.

## 2. Layer model

```
┌──────────────────────────────────────────────────────────┐
│ Interaction surfaces                                     │
│  channels · meetings · web · intake surfaces             │
├──────────────────────────────────────────────────────────┤
│ Agent runtime                                            │
│  communication orchestrator · action executors           │
├──────────────────────────────────────────────────────────┤
│ Service contract (provider-neutral API)                  │
│  ingest · retrieve · propose · record · govern           │
├──────────────────────────────────────────────────────────┤
│ Information core                                         │
│  originals · events · knowledge · derived · system       │
├──────────────────────────────────────────────────────────┤
│ Infrastructure profile                                   │
│  Keel Managed  |  Keel Self-Hosted (VM/server image)     │
└──────────────────────────────────────────────────────────┘
```

### 2.1 Information core

| Zone | Reference implementation |
| --- | --- |
| Originals | Object storage (or filesystem on small instances), content-addressed or date-partitioned, write-once conventions |
| Events | Append-only JSON event log (`events/year=/month=/day=` partitioning), envelope per spec §18.2 |
| Knowledge | Markdown knowledge objects with YAML frontmatter — human-readable, agent-writable, version-controlled |
| Derived | Regenerable indexes, summaries, graph and vector projections; excluded from backup where rebuild instructions exist |
| System | Agent definitions, permissions, boundary rules, connector states — versioned configuration files |

A wiki-style knowledge layer (validated example: an LLM-wiki pattern with Obsidian for human visual inspection and a graph view such as Graphify) satisfies the Knowledge zone for small instances: plain files, linkable, diffable, retrievable.

### 2.2 Agent runtime and topology

Validated finding: **one agent handling all channels plus task execution is not a workable model.** The reference topology separates:

- **Communication orchestrator** — owns the channels: receives inbound on every surface, resolves counterpart identity, maintains conversational continuity, routes work inward, delivers results outward, and applies channel/circle boundaries.
- **Action executors** — perform the work: ingestion, enrichment, retrieval, drafting, loop processing. They never talk to the outside world directly.

Both layers share the same information core — **shared memory matters more than agent count**. A further split (one agent per channel over shared memory) is a later optimization, adopted only when channel volume demands it.

The runtime itself can be CLI-based coding/ops agents on a VM (validated example: Claude Code, Codex, and Gemini CLIs driven through terminal sessions), orchestrated agent frameworks, or hosted agent platforms — the topology and the service contract are what the architecture fixes.

## 3. Communication layer

Implements spec §24.5–24.8 (participation modes, channels, identity, agent-initiated contact).

### 3.1 Channel matrix

| Channel class | Purpose | Validated example stack | Notes |
| --- | --- | --- | --- |
| Universal — email | Zero-install reach for anyone; document exchange | Agent mailbox service with the entity's custom domain (e.g. agentmail-style) | Attachments flow into the universal inbox |
| Universal — voice | Synchronous reach for anyone with a phone | Telephony API number (e.g. Twilio) | Also the cross-platform way into meetings (dial-in) |
| Universal — SMS | Low-friction notifications and confirmations | Same telephony provider | |
| Platform | Team-internal convenience | Team chat integrations as needed | Platform-controlled; capabilities can change externally |
| Private owner channel | Authenticated line to the operational owner | Messaging app private channel (e.g. Telegram) | **Known limitation:** Telegram's bot API cannot do interactive voice; a native client (user-API level) is required for agent-side calls — otherwise use the message-then-call pattern |

### 3.2 Identity resolution

The communication orchestrator maintains the actor-channel-identity records from spec §24.7: phone numbers, email addresses, and chat identities mapped to actors with roles, circles, and interest areas. Every inbound contact is resolved **before** boundary rules apply; unknown counterparts get the guarded default (polite, generic, no sensitive context, no guarded actions).

### 3.3 Agent-initiated contact

Per spec §24.8: structured record → asynchronous message → human-initiated call → (authorized cases only) agent-initiated call. The validated pattern for the owner channel: the agent messages "I need your input on X — call me when convenient", and the human places the call. Outbound calls to external parties go through the telephony channel with its own authorization rules.

### 3.4 Voice model routing

Interactive voice (meetings, calls) and asynchronous work have different model requirements. The reference approach: route interactive voice sessions to the best available real-time voice model, and asynchronous processing to the strongest reasoning models — evaluate per deployment rather than hardcoding. Existing open-source communication-agent layers (build-vs-adopt) should be evaluated before building custom orchestration.

## 4. Meeting connectivity

Implements spec §24.5 participation modes:

| Mode | Method | Cost profile |
| --- | --- | --- |
| Asynchronous | Recording/transcript dropped into the inbox after the meeting | Cheapest; no live infrastructure |
| Live listener | Dial-in via the telephony number (works across Zoom/Meet/Teams — anything with phone bridging), or a platform-specific bot participant | Per-minute telephony cost; queryable mid-meeting |
| Interactive participant | Platform integration or dial-in with a real-time voice model | Highest integration and model cost |

Reference rule: default to asynchronous; upgrade to listener when mid-meeting recall is wanted; interactive only where the meeting is designed around agent contribution. Platform integrations are added by demand (one at a time), since dial-in already covers baseline presence everywhere.

## 5. Intake surfaces

All surfaces feed the same universal inbox (spec §17):

- **Email forwarding** — forward anything, attachments included
- **Web interface** — upload files, trigger/stop recordings, view dashboards and processing status
- **Drop folder** — a shared folder on the user's machine synced accountlessly (validated example: Syncthing-style peer sync or SFTP); processed outputs can be returned to the same folder
- **Passive recording layer** — background capture per spec §17, gated by sensitivity/consent review before promotion
- **Direct desktop/terminal access** — the VM's own desktop as the traditional path for hands-on work
- **Connected systems** — connectors per spec §17.2, each with a source-promotion state

## 6. Deployment model

### 6.1 Golden image (Keel Template)

A duplicable machine image per entity/project containing everything **except** entity data and credentials:

- Agent CLI/runtime environment
- Knowledge-layer skeleton (wiki structure, folder conventions, empty zones)
- Agent behavior files and role definitions
- Communication orchestrator (unconfigured)
- Starter documentation: the configuration reference

### 6.2 Configuration reference

One document, per spec §35.2, that is both human onboarding material and executable guidance for a provisioning agent:

- **Required configuration** — the minimum to run (core credentials, storage location, owner identity)
- **Optional configuration** — each channel, connector, and capability, with where to obtain each credential and what enabling it does
- Secrets supplied at provisioning; never in the image, never in export bundles

### 6.3 Instance lifecycle

```
template → provision (entity supplies config) → pre-load context → operate → export bundle (continuous capability) → rebuild/migrate/hand over
```

Pre-loading context before first stakeholder contact follows the spec §36 adoption path: the instance should already recognize key stakeholders and speak to the entity's actual context at the first engagement.

## 7. Minimum Viable Keel

The smallest workshop-ready instance (realizing spec §36 concretely):

- [ ] VM (or equivalent) from the golden image
- [ ] Knowledge layer initialized (wiki structure + visual inspection tool)
- [ ] Universal inbox operating (email forwarding at minimum)
- [ ] Entity foundation pre-loaded: purpose, strategy materials, stakeholder list
- [ ] Actor-channel-identity records for key stakeholders
- [ ] Email channel live on the entity's domain
- [ ] Telephony number provisioned (voice + SMS + meeting dial-in)
- [ ] Private owner channel established
- [ ] Meeting capture path (recording drop at minimum)
- [ ] Recording/upload web surface or drop folder
- [ ] Guarded-action rules and unknown-party posture configured
- [ ] Export path verified (a bundle can be produced from day one)

## 8. Roadmap

1. **Seed draft (this document)** — layers, topology, channel model, deployment shape
2. **Reference architecture v1** — service contract definition (API surface), event/knowledge storage conventions as schemas, connector model
3. **Keel Template v0** — first publishable golden image + configuration reference
4. **Keel Self-Hosted alpha** — installable distribution
5. **Keel Managed** — service profile on the same contract

---

© 2026 Valto Loikkanen. Documentation licensed CC BY 4.0 with attribution to Valto Loikkanen / Entity Core.
