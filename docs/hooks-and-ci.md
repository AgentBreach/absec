# Lefthook (optional)

```yaml
# lefthook.yml
pre-commit:
  commands:
    absec:
      run: npx absec check {staged_files} --fail-on medium
pre-push:
  commands:
    absec:
      run: npx absec check --fail-on medium
```

# Husky

```sh
npx husky add .husky/pre-commit "npx absec check --fail-on medium"
```

# GitHub Action (composite from this repo)

```yaml
- uses: AgentBreach/absec/.github/actions/absec@main
  with:
    fail-on: medium
    openapi-path: openapi.json
    baseline: .absec-baseline.json
```
