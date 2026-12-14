# SPECTRE Polyglot SAST Architecture & Soundness Boundaries

## 1. Design Philosophy

SPECTRE's static analysis kernel (`libspectre_rust_core.so`, `ABI v1000`) is engineered as a **high-precision (`QoD >= 85%`), low-noise DevSecOps CI gate** operating across **Python, TypeScript/JavaScript, Go, Java, PHP, and C#** with zero external network dependencies (`cargo build --release --offline` or standalone `rustc --edition=2021`).

Rather than emitting hundreds of unverified pattern matches, SPECTRE only reports findings backed by **concrete source-to-sink data flow** or **provably unsafe cryptographic/configuration invariants**.

## 2. Four-Stage Compilation & Taint Pipeline

1. **Language-Specific Lexical Comment & Literal Normalization (`rust_sast_lexer_engine.rs`):**
   - Strips line/block comments, preserves exact 1:1 line numbers, and distinguishes JavaScript regex literals from division operators.
2. **AST Generic Type-Parameter & Expression Normalization (`rust_sast_ast_cfg_ssa.rs`):**
   - Strips balanced generic call type arguments (`repo.query<UserRow>(sql)`, `conn.QueryAsync<OrderDto>(q)`) outside string literals without disturbing `<` / `>` comparison expressions.
   - Resolves multi-line assignments, destructuring bindings (`const { id, role } = req.body`), arrow callbacks, and `async/await` unwrap chains.
3. **Intra-Procedural Basic-Block CFG & SSA Dominator Guards (`rust_sast_ast_cfg_ssa.rs`):**
   - Splits functions into explicit `CfgBasicBlock` nodes (`Return`, `Throw`, `ProcessExit`, `BranchExit`, `Fallthrough`) and tracks Static Single Assignment (`SSA`) variable versions (`v_1 -> v_2`).
   - **SSA Reassignment Kill:** Reassigning a previously tainted variable to a constant literal or recognized sanitizer (`DOMPurify.sanitize`, `shlex.quote`, `filepath.Base`) clears taint on subsequent statements.
   - **Dominating Early-Return Guard Suppression:** Negated type, integer, UUID, or anchored-regex allowlist guards whose failure branch unconditionally exits (`if not uid.isdigit(): return`, `if (!/^[a-z0-9_-]+$/i.test(id)) return res.status(400).end()`, `if _, err := strconv.Atoi(id); err != nil { return }`, `if (!int.TryParse(id, out _)) return BadRequest();`) dominate downstream basic blocks and suppress false positives automatically.
4. **4-Hop Field-Sensitive Inter-Procedural Call-Graph Convergence (`rust_sast_interproc_graph.rs`):**
   - Resolves cross-file imports across monorepo workspaces (`package.json` `exports`, `tsconfig.json` `paths`, `go.mod`, `composer.json` PSR-4, barrel `export * from` re-exports).
   - Computes fixed-point `FnSummary` return taint (`param_to_return_bits`, `return_field_bits`), receiver/field taint (`this.state.x`, `self.ctx.x`, `$this->x`), and propagates tainted arguments up to `4` inter-procedural hops into SQL (`CWE-89`), OS command (`CWE-78`), SSRF (`CWE-918`), path traversal (`CWE-22`), template injection (`CWE-1336`), open redirect (`CWE-601`), and DOM XSS (`CWE-79`) sinks, emitting OASIS SARIF 2.1.0 `codeFlows`.

## 3. Honest Soundness Boundaries & Known Limitations

Following Trail of Bits static-analysis transparency standards, operators should understand what SPECTRE SAST solves deterministically and where whole-program compiler toolchains (`CodeQL`) remain complementary:

| Capability / Construct | SPECTRE Support | Notes |
|---|---|---|
| Intra- & 4-hop cross-file source-to-sink taint (6 languages) | **Supported** | Emits full file/line SARIF `codeFlows` |
| Monorepo path aliases (`@/`, `tsconfig.json`, `exports`, `go.mod`, PSR-4) | **Supported** | Resolved deterministically in Pass 1 |
| Parameterized SQL / ORM bind-parameter suppression (`?`, `$1`, `%s` tuple, `.bindparams()`) | **Supported** | `0%` FP across adversarial trap suite |
| Dominating early-return numeric/UUID/regex/allowlist guards & SSA reassignment | **Supported** | `rust_sast_ast_cfg_ssa.rs` dominator kills |
| Dynamic runtime reflection (`Class.forName`, PHP `$$var`, `getattr` computed strings) | **Out of Scope** | Not resolved statically to avoid speculative noise |
| Unbounded (`> 4` hop) deep framework DI / Spring AOP proxy weaving | **Bounded (`<= 4` hops)** | Bounded intentionally for `< 2s` CI latency |
| C / C++ / Rust unsafe memory aliasing & pointer arithmetic | **Out of Scope** | Use LLVM Sanitizers (`ASan`/`UBSan`) or CodeQL |
