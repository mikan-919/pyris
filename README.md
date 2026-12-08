# Homura

**Hono-compatible, ahead-of-time compiled web framework powered by a Rust transpiler.**

Homura lets you write standard [Hono](https://hono.dev/)-compatible TypeScript/JavaScript applications and compiles routing tables, middleware chains, and context helpers ahead of time into minimal, zero-overhead `fetch(req)` handlers.

## Concept

- **Full Hono API Compatibility**: Write routes, middleware, `Context`, and sub-apps using the Hono API.
- **Ahead-of-Time Compilation in Rust**: Statically analyzes route registrations (`app.get`, `app.post`, `app.use`, `app.route`, etc.) and compiles them into flat, specialized dispatch logic (radix/trie switch trees, inlined middleware pipelines) at build time.
- **Zero Runtime Routing Overhead**: Eliminates dynamic route registration and runtime router initialization on cold starts (ideal for Cloudflare Workers, Deno, Bun, and edge runtimes).

## Repository Layout

```text
homura/
├── crates/
│   ├── homura-compiler/   # Core Rust static analyzer, route compiler & JS/TS emitter
│   └── homura-cli/        # `homura` CLI binary
├── packages/
│   └── homura/            # Hono-compatible TypeScript API types & minimal runtime helpers
└── examples/
    └── basic/             # Sample Hono-compatible application
```

## Quick Start

### Rust Compiler & CLI

```bash
cargo test
cargo run -p homura-cli -- --help
```

### TypeScript Workspace

```bash
bun install
```

## License

MIT
