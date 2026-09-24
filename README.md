# dotnet-secrets-vault

Local encrypted secrets store for development - like `age`/`sops`, but .NET-native.

Keep API keys, connection strings and tokens in a single encrypted file that is safe to
commit next to your code. No external binaries, no cloud dependency, no plaintext
`appsettings.Development.json` lying around.

## Features

- Single-file vault, safe to check into git
- AEAD encryption (AES-256-GCM) per value, key name bound as associated data
- Passphrase-derived master key (PBKDF2-SHA256 by default, pluggable KDF)
- Atomic writes - a crash never leaves a half-written vault
- Key rotation without re-entering every secret
- Passphrase from code or from an environment variable (CI-friendly)
- Zero dependencies beyond the BCL

## Quick start

```csharp
using DotnetSecretsVault;

var options = new SecretsVaultOptions
{
    FilePath = ".secrets.vault",
    Passphrase = Environment.GetEnvironmentVariable("SECRETS_VAULT_PASSPHRASE"),
};

await using var vault = await FileSecretsVault.OpenAsync(options);

await vault.SetAsync("Stripe:ApiKey", "sk_test_...");

var apiKey = await vault.GetAsync("Stripe:ApiKey");

foreach (var key in await vault.ListKeysAsync())
{
    Console.WriteLine(key);
}

await vault.RotateAsync(newPassphrase: "a-longer-better-passphrase");
```

## Installation

```bash
dotnet add package DotnetSecretsVault
```

Or from source:

```bash
git clone <repo-url>
cd dotnet-secrets-vault
dotnet build
```

## Status

Early scaffold. Public API is defined; implementation is in progress.

## License

MIT - see [LICENSE](LICENSE).
