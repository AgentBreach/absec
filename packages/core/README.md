# @agentbreach/absec-core

Engine orchestration and rules behind the `absec` CLI and `absec-mcp`: built-in rules, route-aware proof candidates, adapters for gitleaks, osv-scanner and opengrep/semgrep, the bundled SAST rule pack (`rules/sast`), redaction and SARIF.

```ts
import { scan } from "@agentbreach/absec-core";

const { findings, coverage } = await scan({ root: process.cwd() });
```

See the root [README](../../README.md). Apache-2.0 © Agent Breach.
