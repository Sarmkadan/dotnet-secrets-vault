namespace DotnetSecretsVault;

/// <summary>
/// File-backed implementation of <see cref="ISecretsVault"/>.
/// Secrets are stored in a single JSON document whose values are individually encrypted
/// with an AEAD cipher under a master key derived from a passphrase.
/// </summary>
public sealed class FileSecretsVault : ISecretsVault
{
    private readonly SecretsVaultOptions _options;

    /// <summary>
    /// Initializes a new instance of the <see cref="FileSecretsVault"/> class.
    /// </summary>
    /// <param name="options">Vault configuration.</param>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="options"/> is <c>null</c>.</exception>
    public FileSecretsVault(SecretsVaultOptions options)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
    }

    /// <summary>
    /// Opens (or creates, depending on <see cref="SecretsVaultOptions.CreateIfMissing"/>) a vault and unlocks it.
    /// </summary>
    /// <param name="options">Vault configuration.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>An unlocked vault instance.</returns>
    /// <exception cref="VaultException">Thrown when the file is corrupt or the passphrase is wrong.</exception>
    public static Task<FileSecretsVault> OpenAsync(SecretsVaultOptions options, CancellationToken cancellationToken = default)
    {
        throw new NotImplementedException();
    }

    /// <inheritdoc />
    public Task<string?> GetAsync(string key, CancellationToken cancellationToken = default)
    {
        throw new NotImplementedException();
    }

    /// <inheritdoc />
    public Task SetAsync(string key, string value, CancellationToken cancellationToken = default)
    {
        throw new NotImplementedException();
    }

    /// <inheritdoc />
    public Task<bool> RemoveAsync(string key, CancellationToken cancellationToken = default)
    {
        throw new NotImplementedException();
    }

    /// <inheritdoc />
    public Task<IReadOnlyCollection<string>> ListKeysAsync(CancellationToken cancellationToken = default)
    {
        throw new NotImplementedException();
    }

    /// <inheritdoc />
    public Task RotateAsync(string newPassphrase, CancellationToken cancellationToken = default)
    {
        throw new NotImplementedException();
    }

    /// <inheritdoc />
    public ValueTask DisposeAsync()
    {
        throw new NotImplementedException();
    }
}
