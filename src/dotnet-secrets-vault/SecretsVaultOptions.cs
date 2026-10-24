namespace DotnetSecretsVault;

/// <summary>
/// Configuration for <see cref="FileSecretsVault"/>.
/// </summary>
public sealed class SecretsVaultOptions
{
    /// <summary>
    /// Gets or sets the path of the encrypted vault file. Defaults to <c>.secrets.vault</c> in the current directory.
    /// </summary>
    public string FilePath { get; set; } = ".secrets.vault";

    /// <summary>
    /// Gets or sets the passphrase used to derive the master key.
    /// When <c>null</c>, the value of the environment variable named by <see cref="PassphraseEnvironmentVariable"/> is used.
    /// </summary>
    public string? Passphrase { get; set; }

    /// <summary>
    /// Gets or sets the environment variable consulted when <see cref="Passphrase"/> is not set.
    /// </summary>
    public string PassphraseEnvironmentVariable { get; set; } = "SECRETS_VAULT_PASSPHRASE";

    /// <summary>
    /// Gets or sets whether the vault file is created automatically when it does not exist.
    /// </summary>
    public bool CreateIfMissing { get; set; } = true;

    /// <summary>
    /// Gets or sets the master key length in bytes. Defaults to 32 (AES-256).
    /// </summary>
    public int KeyLength { get; set; } = 32;

    /// <summary>
    /// Gets or sets the cipher used to protect secret values. Defaults to AES-256-GCM.
    /// </summary>
    public ISecretCipher? Cipher { get; set; }

    /// <summary>
    /// Gets or sets the key derivation function. Defaults to PBKDF2-SHA256 with a high iteration count.
    /// </summary>
    public IKeyDerivation? KeyDerivation { get; set; }

    /// <summary>
    /// Gets or sets whether writes are performed atomically (write to temp file, then rename).
    /// </summary>
    public bool AtomicWrites { get; set; } = true;

    /// <summary>
    /// Validates this configuration.
    /// </summary>
    /// <exception cref="ArgumentException">
    /// <see cref="FilePath"/> or <see cref="PassphraseEnvironmentVariable"/> is null or whitespace,
    /// or <see cref="KeyLength"/> is not 16, 24 or 32.
    /// </exception>
    public void Validate()
    {
        SecretsVaultOptionsValidator.Validate(this);
    }
}
