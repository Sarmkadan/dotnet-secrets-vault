# Contributing

## Build and test

```bash
dotnet build
dotnet test
```

Warnings are errors; the build must be clean.

## Pull requests

1. Branch from `main`: `git checkout -b feat/short-description`
2. Keep changes focused - one concern per PR
3. Add or update tests for behaviour you change
4. Follow `.editorconfig` (file-scoped namespaces, braces always, 4 spaces)
5. Public members need XML docs
6. Commit messages: Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `refactor:`)
7. Open the PR against `main` with a short description of what and why

## Security

Never include real secrets or vault files in tests or fixtures. Use generated
throwaway values. Report suspected vulnerabilities privately rather than in a public issue.
