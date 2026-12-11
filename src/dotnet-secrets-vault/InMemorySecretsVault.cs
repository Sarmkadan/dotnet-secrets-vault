namespace DotnetSecretsVault;

/// <summary>
/// In-memory implementation of <see cref="ISecretsVault"/> for unit tests and local prototyping.
/// </summary>
/// <remarks>
/// <para>
/// <b>This is NOT secure storage.</b> Secrets are held as plaintext in process memory, are never
/// encrypted, are never written to disk, and are discarded when the instance is disposed or the
/// process exits. Do not use this class to protect real credentials.
/// </para>
/// <para>
/// <see cref="RotateAsync"/> is a no-op because there is no master key to rotate.
/// </para>
/// </remarks>
public sealed class InMemorySecretsVault : ISecretsVault
{
    private readonly Dictionary<string, string> _secrets = new(StringComparer.Ordinal);
    private readonly object _gate = new();
    private bool _disposed;

    /// <summary>
    /// Retrieves a secret by key.
    /// </summary>
    /// <param name="key">Secret key (case-sensitive).</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>The plaintext value, or <c>null</c> when the key is absent.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="key"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> is empty or whitespace.</exception>
    /// <exception cref="ObjectDisposedException">Thrown when the vault has been disposed.</exception>
    public Task<string?> GetAsync(string key, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        Utf16Guard.ThrowIfInvalid(key, nameof(key));
        cancellationToken.ThrowIfCancellationRequested();

        lock (_gate)
        {
            ThrowIfDisposed();

            return Task.FromResult(_secrets.TryGetValue(key, out var value) ? value : null);
        }
    }

    /// <summary>
    /// Stores a secret, replacing any existing value for the key.
    /// </summary>
    /// <param name="key">Secret key (case-sensitive).</param>
    /// <param name="value">Plaintext value to store.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="key"/> or <paramref name="value"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> is empty or whitespace.</exception>
    /// <exception cref="ObjectDisposedException">Thrown when the vault has been disposed.</exception>
    public Task SetAsync(string key, string value, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        Utf16Guard.ThrowIfInvalid(key, nameof(key));
        ArgumentNullException.ThrowIfNull(value);
        Utf16Guard.ThrowIfInvalid(value, nameof(value));
        cancellationToken.ThrowIfCancellationRequested();

        lock (_gate)
        {
            ThrowIfDisposed();

            _secrets[key] = value;
            return Task.CompletedTask;
        }
    }

    /// <summary>
    /// Removes a secret from the vault.
    /// </summary>
    /// <param name="key">Secret key to remove.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns><c>true</c> when a secret was removed; <c>false</c> when the key was absent.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="key"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> is empty or whitespace.</exception>
    /// <exception cref="ObjectDisposedException">Thrown when the vault has been disposed.</exception>
    public Task<bool> RemoveAsync(string key, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        Utf16Guard.ThrowIfInvalid(key, nameof(key));
        cancellationToken.ThrowIfCancellationRequested();

        lock (_gate)
        {
            ThrowIfDisposed();

            return Task.FromResult(_secrets.Remove(key));
        }
    }

    /// <summary>
    /// Lists all secret keys in ordinal sort order.
    /// </summary>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>A snapshot of the keys present in the vault at the time of the call.</returns>
    /// <exception cref="ObjectDisposedException">Thrown when the vault has been disposed.</exception>
    public Task<IReadOnlyCollection<string>> ListKeysAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        lock (_gate)
        {
            ThrowIfDisposed();

            var keys = _secrets.Keys.ToArray();
            Array.Sort(keys, StringComparer.Ordinal);
            return Task.FromResult<IReadOnlyCollection<string>>(keys);
        }
    }

    /// <summary>
    /// No-op: there is no master key or encrypted data to re-protect.
    /// </summary>
    /// <param name="newPassphrase">The new passphrase; accepted for interface compatibility and ignored.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="newPassphrase"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="newPassphrase"/> is empty.</exception>
    /// <exception cref="ObjectDisposedException">Thrown when the vault has been disposed.</exception>
    public Task RotateAsync(string newPassphrase, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(newPassphrase);
        cancellationToken.ThrowIfCancellationRequested();

        lock (_gate)
        {
            ThrowIfDisposed();

            return Task.CompletedTask;
        }
    }

    /// <summary>
    /// Clears all in-memory secrets and marks the instance as disposed. Subsequent calls to any
    /// other member throw <see cref="ObjectDisposedException"/>. Calling this method more than once is safe.
    /// </summary>
    /// <returns>A completed <see cref="ValueTask"/>.</returns>
    public ValueTask DisposeAsync()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return ValueTask.CompletedTask;
            }

            _disposed = true;
            _secrets.Clear();
        }

        return ValueTask.CompletedTask;
    }

    private void ThrowIfDisposed()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
    }
}
