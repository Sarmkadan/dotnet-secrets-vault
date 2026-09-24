namespace DotnetSecretsVault;

/// <summary>
/// An encrypted key-value store for development secrets, persisted as a single file on disk.
/// </summary>
public interface ISecretsVault : IAsyncDisposable
{
    /// <summary>
    /// Retrieves a decrypted secret by key.
    /// </summary>
    /// <param name="key">Secret key (case-sensitive).</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>The plaintext value, or <c>null</c> when the key is absent.</returns>
    Task<string?> GetAsync(string key, CancellationToken cancellationToken = default);

    /// <summary>
    /// Encrypts and stores a secret, replacing any existing value for the key.
    /// </summary>
    /// <param name="key">Secret key (case-sensitive).</param>
    /// <param name="value">Plaintext value to protect.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    Task SetAsync(string key, string value, CancellationToken cancellationToken = default);

    /// <summary>
    /// Removes a secret from the vault.
    /// </summary>
    /// <param name="key">Secret key to remove.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns><c>true</c> when a secret was removed; <c>false</c> when the key was absent.</returns>
    Task<bool> RemoveAsync(string key, CancellationToken cancellationToken = default);

    /// <summary>
    /// Lists all secret keys without decrypting their values.
    /// </summary>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>The keys present in the vault.</returns>
    Task<IReadOnlyCollection<string>> ListKeysAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Re-encrypts all secrets with a new master key derived from <paramref name="newPassphrase"/>.
    /// </summary>
    /// <param name="newPassphrase">The new passphrase.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    Task RotateAsync(string newPassphrase, CancellationToken cancellationToken = default);
}
