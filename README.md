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

## Passphrase from the environment

When `Passphrase` is `null` or empty, the vault reads the passphrase from the environment variable
named by `PassphraseEnvironmentVariable` (default `SECRETS_VAULT_PASSPHRASE`). This keeps the secret
out of source code and lets CI supply it as a secret variable.

```bash
export SECRETS_VAULT_PASSPHRASE='...'
dotnet test
```

```csharp
using DotnetSecretsVault;

// Passphrase is left null, so it is read from SECRETS_VAULT_PASSPHRASE.
var options = new SecretsVaultOptions
{
    FilePath = "secrets/ci.vault",
};

await using var vault = await FileSecretsVault.OpenAsync(options);

var connectionString = await vault.GetAsync("Database:ConnectionString");
```

To use a different variable name, override `PassphraseEnvironmentVariable`:

```csharp
var options = new SecretsVaultOptions
{
    FilePath = "secrets/ci.vault",
    PassphraseEnvironmentVariable = "MYAPP_VAULT_PASSPHRASE",
};
```

If neither `Passphrase` nor the environment variable provides a value, `OpenAsync` throws a
`VaultException` that names the variable to set.

## Handling a wrong passphrase

A wrong passphrase is reported as a `VaultException` from `OpenAsync`, before any secret is read.
The exception message never contains the passphrase or any secret value.

```csharp
using DotnetSecretsVault;

var options = new SecretsVaultOptions
{
    FilePath = ".secrets.vault",
    Passphrase = Environment.GetEnvironmentVariable("SECRETS_VAULT_PASSPHRASE"),
};

FileSecretsVault vault;
try
{
    vault = await FileSecretsVault.OpenAsync(options);
}
catch (VaultException ex)
{
    Console.Error.WriteLine($"Could not open the vault: {ex.Message}");
    return;
}

await using (vault)
{
    // Use the vault here.
}
```

## Rotating the passphrase

`RotateAsync` re-encrypts every secret under a key derived from the new passphrase, using a fresh
salt, and writes the file. The old passphrase stops working as soon as `RotateAsync` returns. If the
rotation fails, the file keeps the old passphrase and the vault stays usable with it.

```csharp
using DotnetSecretsVault;

var options = new SecretsVaultOptions
{
    FilePath = ".secrets.vault",
    Passphrase = "current-passphrase-here-1",
};

await using (var vault = await FileSecretsVault.OpenAsync(options))
{
    await vault.RotateAsync("new-passphrase-here-2");
}

// The old passphrase is now rejected.
var oldOptions = new SecretsVaultOptions
{
    FilePath = ".secrets.vault",
    Passphrase = "current-passphrase-here-1",
};

try
{
    await FileSecretsVault.OpenAsync(oldOptions);
}
catch (VaultException)
{
    Console.WriteLine("Old passphrase rejected, as expected.");
}

// Reopen with the new passphrase.
var newOptions = new SecretsVaultOptions
{
    FilePath = ".secrets.vault",
    Passphrase = "new-passphrase-here-2",
};

await using var reopened = await FileSecretsVault.OpenAsync(newOptions);
var apiKey = await reopened.GetAsync("Stripe:ApiKey");
```

Remember to update `SECRETS_VAULT_PASSPHRASE` (or your CI secret) to the new value before the next
run, or the next `OpenAsync` will fail.

## Fail if the vault is missing

By default, `OpenAsync` creates an empty vault when the file does not exist. Set
`CreateIfMissing = false` to fail instead, which is useful in CI or production-like runs where a
missing file means a misconfigured checkout.

```csharp
using DotnetSecretsVault;

var options = new SecretsVaultOptions
{
    FilePath = "secrets/ci.vault",
    CreateIfMissing = false,
};

try
{
    await using var vault = await FileSecretsVault.OpenAsync(options);
    var apiKey = await vault.GetAsync("Stripe:ApiKey");
}
catch (VaultException ex)
{
    Console.Error.WriteLine(ex.Message);
    Environment.Exit(1);
}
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

## Security notes

- Each value is encrypted with AES-256-GCM, and its key name is bound as associated data, so a
  ciphertext cannot be moved to another key without detection
- The master key is derived from the passphrase with PBKDF2-SHA256 at 600,000 iterations
- The master key is zeroed when the vault is disposed
- Exception messages name keys and file paths, but never contain plaintext secret values or the passphrase

## License

MIT - see [LICENSE](LICENSE).
