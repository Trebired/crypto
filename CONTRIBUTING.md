# Contributing

Runtime: Bun 1.4+.

```sh
bun i
bunx @trebired/code-discipline check
bun run typecheck
bun run build
bun run verify:sealed
bun run verify:keys
bun run verify:files
bun run verify:cli
bun run verify:vectors
bun run verify:pack
```

A change to a byte format updates `SPEC.md` and `scripts/verify/vectors.mjs` in the same commit.

Generated output (`dist/`, tarballs, `.tmp/`) stays out of Git. Code Discipline owns alias consistency; run `bunx @trebired/code-discipline fix imports` after adding or moving files.
