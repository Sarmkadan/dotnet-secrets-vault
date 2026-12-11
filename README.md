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

## Extending

The cipher and the key derivation function are both pluggable. Set them on `SecretsVaultOptions`.
When they are left `null`, the defaults are AES-256-GCM (`AesGcmSecretCipher`) and PBKDF2-SHA256 at
600,000 iterations (`Pbkdf2KeyDerivation`). Both record their `AlgorithmId` in the vault header, so a
vault can only be opened with the cipher and KDF it was created with.

### Custom cipher

Implement `ISecretCipher`. `Encrypt` receives the master key, the plaintext and associated data (the
secret's key name, or `__check__` for the header check value) and returns one opaque blob. The blob
layout is yours to choose. The example below uses the same `nonce || ciphertext || tag` layout as
`AesGcmSecretCipher`.

```csharp
using System.Security.Cryptography;
using DotnetSecretsVault;

public sealed class ChaCha20Poly1305SecretCipher : ISecretCipher
{
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const int KeySize = 32;

    public string AlgorithmId => "chacha20-poly1305";

    public byte[] Encrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData = default)
    {
        ValidateKey(key);

        var blob = new byte[NonceSize + plaintext.Length + TagSize];
        var nonce = blob.AsSpan(0, NonceSize);
        var ciphertext = blob.AsSpan(NonceSize, plaintext.Length);
        var tag = blob.AsSpan(NonceSize + plaintext.Length, TagSize);

        RandomNumberGenerator.Fill(nonce);

        using var chacha = new ChaCha20Poly1305(key);
        chacha.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);

        return blob;
    }

    public byte[] Decrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> blob, ReadOnlySpan<byte> associatedData = default)
    {
        ValidateKey(key);

        if (blob.Length < NonceSize + TagSize)
        {
            throw new CryptographicException("Blob is shorter than nonce and tag.");
        }

        var nonce = blob[..NonceSize];
        var ciphertext = blob.Slice(NonceSize, blob.Length - NonceSize - TagSize);
        var tag = blob[^TagSize..];
        var plaintext = new byte[ciphertext.Length];

        using var chacha = new ChaCha20Poly1305(key);
        chacha.Decrypt(nonce, ciphertext, tag, plaintext, associatedData);

        return plaintext;
    }

    private static void ValidateKey(ReadOnlySpan<byte> key)
    {
        if (key.Length != KeySize)
        {
            throw new ArgumentException("ChaCha20-Poly1305 needs a 32-byte key. Set KeyLength = 32.", nameof(key));
        }
    }
}
```

Wire it in through `SecretsVaultOptions.Cipher`:

```csharp
using DotnetSecretsVault;

var options = new SecretsVaultOptions
{
    FilePath = ".secrets.vault",
    Passphrase = Environment.GetEnvironmentVariable("SECRETS_VAULT_PASSPHRASE"),
    Cipher = new ChaCha20Poly1305SecretCipher(),
    KeyLength = 32,
};

await using var vault = await FileSecretsVault.OpenAsync(options);
```

- ChaCha20-Poly1305 takes a 32-byte key, so set `KeyLength = 32`. The options validator also accepts
  16 and 24, but the cipher rejects any length other than 32.
- `Decrypt` must throw `CryptographicException` when authentication fails. The vault turns that into a
  `VaultException` for the affected secret.
- Not every platform provides ChaCha20-Poly1305. Check `ChaCha20Poly1305.IsSupported` before you rely on it.
- Opening an existing vault with a different cipher is refused before any key is derived. For example,
  an AES vault opened with the cipher above throws a `VaultException` with the message
  `Vault was created with cipher 'aes-256-gcm' but the configured cipher is 'chacha20-poly1305'`.
- A vault cannot change its cipher in place. To switch, open the old vault with its original settings,
  create a new vault file with the new settings, and copy the secrets across with `GetAsync` and `SetAsync`.

### Custom KDF

Implement `IKeyDerivation` to replace PBKDF2. It has three members:

- `AlgorithmId` - stored in the header as `kdf`. It is checked on every open.
- `GenerateSalt()` - returns a fresh random salt. Called when a vault is created and on every
  `RotateAsync`. The salt is stored base64-encoded in the header.
- `DeriveKey(ReadOnlySpan<char> passphrase, ReadOnlySpan<byte> salt, int keyLength)` - returns a master
  key of `keyLength` bytes. The vault zeroes it when the vault is disposed.

`Pbkdf2KeyDerivation` takes its iteration count in the constructor. To raise it above the default,
assign a configured instance to `SecretsVaultOptions.KeyDerivation`:

```csharp
using DotnetSecretsVault;

var options = new SecretsVaultOptions
{
    FilePath = ".secrets.vault",
    Passphrase = Environment.GetEnvironmentVariable("SECRETS_VAULT_PASSPHRASE"),
    KeyDerivation = new Pbkdf2KeyDerivation(iterations: 1_000_000),
};
```

The header records the KDF's `AlgorithmId`. When the vault is opened, the configured KDF must report the same
`AlgorithmId`, or `OpenAsync` throws a `VaultException` before it derives a key. For example, a vault created
with PBKDF2 and opened with a KDF whose `AlgorithmId` is `fake-kdf` throws with the message
`Vault was created with KDF 'pbkdf2-sha256' but the configured KDF is 'fake-kdf'`.

The iteration count is not part of that check. For a `Pbkdf2KeyDerivation`, the header's `kdfIterations` is
used on open when it differs from the configured count, so a vault created with one count opens with a
`Pbkdf2KeyDerivation` configured with another. The key is derived with the header's count, and
`RotateAsync` keeps that count in the rewritten header. If the header's count is below 1,000, `OpenAsync`
throws a `VaultException` with the message `Vault header has an invalid KDF iteration count {n}`. Other KDFs
still derive the key with their own configured settings.

### File format

A vault file is one JSON document with two top-level properties: `header` and `secrets`. The example below
is the output of a vault with one secret, created with the default AES-256-GCM and PBKDF2-SHA256 settings.
The comments are annotations for this README; the file itself contains none.

```jsonc
{
  "header": {
    // Format version. Only 1 is read; any other value is rejected.
    "version": 1,
    // AlgorithmId of the KDF. Must match KeyDerivation.AlgorithmId on open.
    "kdf": "pbkdf2-sha256",
    // AlgorithmId of the cipher. Must match Cipher.AlgorithmId on open.
    "cipher": "aes-256-gcm",
    // Base64 salt, 16 bytes for Pbkdf2KeyDerivation. Regenerated on create and on RotateAsync.
    "salt": "a7mFfGdbqzC64+eQv7nvBg==",
    // Master key length in bytes (16, 24 or 32).
    "keyLength": 32,
    // PBKDF2 iteration count. null for a KDF without an iteration parameter.
    "kdfIterations": 600000,
    // Base64 cipher blob of a constant plaintext under the master key. Decrypting it proves the passphrase.
    "checkValue": "k42sY8Stos7cIWPyHIrCfhbnx4/x4WGS5YSKQDExOLSzzqxLtIp4SNdGCH3RyadagNZfedGd"
  },
  "secrets": {
    // Secret name -> base64 of nonce || ciphertext || tag. The name is the associated data,
    // so the blob fails to decrypt if it is moved under another name.
    "Stripe:ApiKey": "ucd+Z18ayTST/G4Y45bEV4jfOMmvHO8r9NLdvvvc/7sHQr25PZ76nEiBcA=="
  }
}
```

Only the values are encrypted. Secret names are stored in clear, so anyone with the file can see
which keys exist.

### Dependency injection

`ServiceCollectionExtensions.AddSecretsVault` registers `ISecretsVault` as a singleton and takes the same
`SecretsVaultOptions` as `OpenAsync`:

```csharp
using DotnetSecretsVault;
using Microsoft.Extensions.DependencyInjection;

var services = new ServiceCollection();

services.AddSecretsVault(o =>
{
    o.FilePath = "secrets/app.vault";
    o.Passphrase = Environment.GetEnvironmentVariable("SECRETS_VAULT_PASSPHRASE");
    o.Cipher = new ChaCha20Poly1305SecretCipher();
    o.KeyLength = 32;
    o.KeyDerivation = new Pbkdf2KeyDerivation(iterations: 1_000_000);
});

await using var provider = services.BuildServiceProvider();
var vault = provider.GetRequiredService<ISecretsVault>();
```

On the .NET generic host the options are also validated at startup (the registration uses
`ValidateOnStart`). The vault itself is opened the first time `ISecretsVault` is resolved, and that open
blocks on `OpenAsync`, so resolve it off any thread with a synchronization context.

## License

MIT - see [LICENSE](LICENSE).
