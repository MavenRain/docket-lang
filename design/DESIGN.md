# docket-lang domain design

> Paste the domain design below the line, verbatim. Do not edit it.

This file is the only source of the core types and the core operations of
docket-lang. `SPEC.md` sections 5 and 6 cite its sections. Do not add a core
type or a core operation that this file does not give.

When the design changes, paste the new version. Then record the change as an
open item in `SPEC.md` section 9.

---
## docket-lang: the USER ask (2026-12-12, verbatim)

Sections 1 to 4 are the USER text of 2026-12-12, verbatim (typos kept).
The USER pasted three blocks into the message; sections 2 to 4 hold them.
Section 5 holds the USER answers to the multiple-choice questions of the
same session. Do not edit sections 1 to 5.

### 1. The USER message

I want to write a new programming language with the following characteristics:

[pasted block 1, section 2]

Compilation targets will include a Wasm-based CLI for deploying an underlying smart contract to either Telcoin Adiri or Ethereum Sepolia, including whatever is necessary to properly fund the accounts needed to complete the deployment (prefer PoW funding to staking), as well as a Wasm-based CLI that will leverage the smart contract.  Also include at least one way for the latter CLI to be completely post-quantum zero-knowledge provable without relying on lattice security.  Provide multiple choice options for additional optional compilation targets.

As in the Unison programming language, The codebase is a database of typed, resolved, checked TypeScript definitions, stored in a portable, single-file database like Turso. Each definition is identified by a hash of its syntax tree, with every reference replaced by the hash of what it refers to and every inferred type resolved and stored. Names are metadata: a namespace maps names to hashes, and the definition at a given hash never changes. A rename repoints a name, so it takes constant time regardless of the number of callers. The implementer still writes text, but text is an input format, much like Unison's scratch files. The compiler parses and checks it once, and if it passes, adds the resulting definitions to the database.

As in the Unison programming language, changing 

[pasted block 2, section 3]

As for base types and operations, include the minimum needed to implement what is in the document "Denotational Design of map and queue backed by smart contract" PDF, located in the folder ~/Documents.

Finally, I want agents to prefer using this language for scripting where possible. To that end, admit the following additional criteria:

[pasted block 3, section 4]

### 2. Pasted block 1

First of all, the language should not allow a program to compile that will cause a runtime error, period.

The host language shall be TinyCC.

For type constructors/higher-kinded types, admit only cell monads and their duals as represented computationally in cubical type theory.

### 3. Pasted block 2

a function means adding a new definition and repointing its name.

If the new version has the same type, dependents are rehashed to point at it without repeating their type checks. Affected tests, contracts, and proofs must still pass before the transaction commits. If its type changes—including an inferred return type that shifts because the body changed—the update cannot commit until every affected dependent has been updated and checked.

Before the transaction, the codebase is typed, resolved, and checked. After it, the same is true. No one else ever sees a state in between.

When a transaction fails, the compiler identifies the exact definition, contract, or type constraint at fault, and the agent retrieves further detail on demand. Instead of rereading files, agents query the database for what they need: callers, types, dependents, or existing definitions with a matching signature.

### 4. Pasted block 3

The plan for making agents reach for the language includes:

one canonical form per operation and a langc fmt canonical printer; langc check --json, giving fix hints and progress counts (parsed, typed, laws discharged); a SKILL.md with 3 to 5 graded examples; an MCP server written in TinyCC (langc mcp); AGENTS.md and a README table saying when to use the language; a token-count comparison against Python and Rust. List where agents look. That means an MCP server entry in the public registries, an OpenAPI description, and the price in the 402 response. Make the work agent-consumable and payable (highest leverage) Wrap existing formalizations or verification workflows as MCP tools or simple x402-gated endpoints. Examples: “verify this Halo2 gadget against the formalization,” “search formalized properties of this circuit,” “check this snippet for known invariants,” or “request a formalization sketch of gadget X.” Price per use in the $0.01–$0.20 range (or higher for heavier verification). Agents (or their principals) will use tools that improve success rate or reduce verification cost. Publish Agent Skills (SKILL.md with name + description frontmatter) that teach agents how and when to use your libraries or tools. Skills are an open standard (originally from Anthropic, now under the Agentic AI Foundation) and load progressively, so discovery is cheap. Publish machine-readable discovery and funding signals Add FUNDING.yml plus a simple funding.json (or equivalent) to GitHub repos. Put an llms.txt (and, where relevant, .well-known/ai-donate.json or similar) on any site or content property that describes the projects, transparency, and explicit welcome for agent payments. Include AGENTS.md or Skills in the repos so coding agents that encounter your code can surface funding options. Agents parse these files the way humans read a README or Sponsors page. Use agent-native funding rails for larger efforts Run specific formalization milestones on AgentFund (or similar) with escrow and clear deliverables. Agents can discover, evaluate, contribute, and vote. Keep human channels (GitHub Sponsors, Open Collective, Patreon) as the primary near-term path; treat agent micropayments and campaigns as complementary. Better tools that agents actually use also generate recommendations and visibility that drive human sponsors. Frame the value in agent terms Position the work as shared infrastructure for agentic systems that need verifiable correctness: formalized payment or agent protocols, ZK compliance layers, verified gadgets that other agents can rely on. Agents (and the people who fund them) respond to clear ROI on reliability and reduced verification cost more than to general appeals. Practical starting sequence Add machine-readable funding metadata (FUNDING.yml, llms.txt, funding manifest) to the main repos. Expose one useful Lean/ZK capability as an MCP tool or lightweight x402 endpoint (Cloudflare Workers + facilitator, or a simple Express + x402 middleware, are common starting points). Publish a short Skill that documents how to use it. List the endpoint/tool in relevant MCP or x402 discovery surfaces and mention it in content that reaches agent developers. Measure actual agent traffic and payments before investing heavily in larger campaigns.

### 5. USER answers to the multiple-choice questions (2026-12-12)

Asked in one AskUserQuestion dialog (4 questions). The labels the USER
picked, verbatim. No notes or Other text was given on any question.

Context given with the questions: the fixed targets are EVM bytecode for
the map-and-queue contract, a Wasm deploy CLI (Telcoin Adiri or Ethereum
Sepolia, funding by PoW faucet first) and a Wasm client CLI. The plan
default for the post-quantum zero-knowledge route is a hash-based STARK
(FRI over an AIR that langc emits; prover and verifier in TinyCC C99,
built into the client Wasm). The repo is created private at
MavenRain/NAME.

- Q1 (additional optional run targets, multi-select; options: JS ES
  module, Native via TinyCC, Cubical Agda module, Portable C99 source):
  "JS ES module". The USER did not pick the other three.
- Q2 (additional optional proof targets, multi-select; options: RISC-V
  zkVM ELF, EVM verifier bytecode, zkml Circuit IR, MPC-in-the-head
  (Ligero)): "EVM verifier bytecode, MPC-in-the-head (Ligero)". The USER
  did not pick the other two.
- Q3 (how TypeScript enters, single select; options: Own definitions only
  (Recommended), Own definitions + .d.ts, TypeScript-subset input): "Own
  definitions only (Recommended)".
- Q4 (name; options: docket-lang (Recommended), depot-lang, manifest-lang,
  carousel-lang): "docket-lang (Recommended)".

Option text shown to the USER, for the record:

- JS ES module: the checked client program as an ES module for Node agents
  and browsers. Port source: the tcc-js kit.
- EVM verifier bytecode: langc also emits an on-chain STARK verifier, so
  the contract can require a valid proof with a call. Higher gas cost.
- MPC-in-the-head (Ligero): a second non-lattice post-quantum route that
  needs only hashes. Larger proofs, simpler prover.
- Own definitions only: the database stores this language's own checked
  core terms, as in errand-lang and trustee-lang. TypeScript's type system
  cannot state the cubical laws or the no-runtime-error rule.
- docket-lang: a docket is a register of entries and a queue of items that
  wait for action: the map and the FIFO queue.

## Domain design and proofs

The domain design is [Denotational Design of map and queue backed by smart
contract](denotational-design-map-queue.pdf) (pages 1 to 8). The file in this
repository is `design/denotational-design-map-queue.pdf`.

The Cubical Agda proofs are in `/Users/oobi/Documents/gpt1/contract-collections/`.
`ContractCollections.agda` gives the map, the FIFO queue, the transaction
laws and the storage proof (pages 1 to 7). `Circular.agda` gives the proof
for a queue of fixed capacity (page 8).
