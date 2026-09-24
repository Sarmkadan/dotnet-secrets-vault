# dotnet-secrets-vault

Local encrypted secrets store for development (.NET 8 class library).

## Commands

```bash
dotnet build                       # build solution
dotnet test                        # run xunit tests
dotnet pack src/dotnet-secrets-vault -c Release   # produce NuGet package
```

## Layout

- `src/dotnet-secrets-vault/` - library, namespace `DotnetSecretsVault`, package `DotnetSecretsVault`
- `tests/dotnet-secrets-vault.Tests/` - xunit tests

## Architecture

- `ISecretsVault` - public API: Get/Set/Remove/ListKeys/Rotate, async, `IAsyncDisposable`
- `FileSecretsVault` - single-file JSON-backed implementation; `OpenAsync` factory unlocks the vault
- `ISecretCipher` - AEAD cipher abstraction (default AES-256-GCM); key name is passed as associated data
- `IKeyDerivation` - passphrase -> master key (default PBKDF2-SHA256); salt and algorithm id live in the file header
- `SecretsVaultOptions` - file path, passphrase (or env var), KDF/cipher overrides, atomic writes
- `VaultException` - wrong passphrase, corrupt file, IO failures

## Conventions

- File-scoped namespaces, 4-space indent, braces always (see `.editorconfig`)
- Nullable enabled, warnings are errors (`Directory.Build.props`)
- Every public member has XML docs (`GenerateDocumentationFile` is on)
- Never log or throw with plaintext secret values in messages
- Zero master-key buffers after use (`CryptographicOperations.ZeroMemory`)
- Tests: one class per unit under test, `Method_Scenario_Expected` naming
