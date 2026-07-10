# Keel

**Keel** is the reference implementation of [EIOS](https://github.com/entity-core/eios), the Entity Information Operating System: a durable information spine that preserves originals, records events, maintains living knowledge, and serves governed views to humans and AI agents.

Part of the [Entity Core](https://entitycore.org) open initiative.

## Status

**Reference architecture — seed draft.** No runnable distribution exists yet. This repository currently holds the [reference architecture](docs/reference-architecture.md), which precedes any implementation work. The architecture is being derived from the [EIOS 1.0 specification](https://github.com/entity-core/eios/blob/main/spec/eios-1.0-master-documentation.md) and from validated experiments on the PIOS (personal) side.

## What Keel will be

| Profile | Description |
| --- | --- |
| **Keel Managed** | Entity information management as a service: infrastructure, backups, updates, connectors, security, and operations managed for the entity, with mandatory export, deletion, and takeover rights. |
| **Keel Self-Hosted** | A portable VM/server distribution runnable on any cloud provider, a company server, or on-premise hardware. Same information model, same agent-facing service contract. |

The service interface is provider-neutral before it is implementation-specific: switching profiles or providers changes base URLs and credentials, not the architecture.

## Documents

- [Reference architecture](docs/reference-architecture.md) — layers, agent topology, communication, meeting connectivity, intake surfaces, deployment model, Minimum Viable Keel

## License

© 2026 Valto Loikkanen. Code, schemas, and tooling in this repository: [Apache License 2.0](LICENSE). Documentation: [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) with attribution to Valto Loikkanen / Entity Core.

Contact: valto@valtoai.com
