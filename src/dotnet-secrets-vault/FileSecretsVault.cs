using System.Security.Cryptography;
using System.Text;

namespace DotnetSecretsVault;

/// <summary>
/// File-backed implementation of <see cref="ISecretsVault"/>.
/// Secrets are stored in a single JSON document whose values are individually encrypted
/// with an AEAD cipher under a master key derived from a passphrase.
/// </summary>
public sealed class FileSecretsVault : ISecretsVault
{
    private readonly SecretsVaultOptions _options;
    private byte[]? _masterKey;
    private VaultDocument? _document;
    private readonly VaultFileStore? _store;
    private readonly ISecretCipher? _cipher;
    private readonly IKeyDerivation? _kdf;
    private readonly SemaphoreSlim? _gate;
    private int _disposed;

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
    /// Initializes an unlocked vault from state already produced by <see cref="OpenAsync"/>.
    /// </summary>
    private FileSecretsVault(
        SecretsVaultOptions options,
        byte[] masterKey,
        VaultDocument document,
        VaultFileStore store,
        ISecretCipher cipher,
        IKeyDerivation kdf)
    {
        _options = options;
        _masterKey = masterKey;
        _document = document;
        _store = store;
        _cipher = cipher;
        _kdf = kdf;
        _gate = new SemaphoreSlim(1, 1);
    }

    /// <summary>
    /// Opens (or creates, depending on <see cref="SecretsVaultOptions.CreateIfMissing"/>) a vault and unlocks it.
    /// </summary>
    /// <param name="options">Vault configuration.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>An unlocked vault instance.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="options"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="options"/> fails validation.</exception>
    /// <exception cref="VaultException">Thrown when the file is corrupt or the passphrase is wrong.</exception>
    public static Task<FileSecretsVault> OpenAsync(SecretsVaultOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        SecretsVaultOptionsValidator.Validate(options);

        return OpenCoreAsync(options, cancellationToken);
    }

    /// <summary>
    /// Performs the file I/O and key verification for <see cref="OpenAsync"/> once the options have been validated.
    /// </summary>
    private static async Task<FileSecretsVault> OpenCoreAsync(SecretsVaultOptions options, CancellationToken cancellationToken)
    {
        var passphrase = PassphraseResolver.Resolve(options);
        var cipher = options.Cipher ?? new AesGcmSecretCipher();
        var kdf = options.KeyDerivation ?? new Pbkdf2KeyDerivation();
        var store = new VaultFileStore(options.FilePath, options.AtomicWrites);

        var fileBytes = await store.ReadAsync(cancellationToken);
        if (fileBytes is null)
        {
            if (!options.CreateIfMissing)
            {
                throw new VaultException($"Vault file '{options.FilePath}' does not exist");
            }

            return await CreateAsync(options, passphrase, cipher, kdf, store, cancellationToken);
        }

        return Unlock(options, passphrase, fileBytes, cipher, kdf, store);
    }

    /// <summary>
    /// Creates a new empty vault file protected by a master key derived from <paramref name="passphrase"/>.
    /// </summary>
    private static async Task<FileSecretsVault> CreateAsync(
        SecretsVaultOptions options,
        string passphrase,
        ISecretCipher cipher,
        IKeyDerivation kdf,
        VaultFileStore store,
        CancellationToken cancellationToken)
    {
        var salt = kdf.GenerateSalt();
        var masterKey = kdf.DeriveKey(passphrase, salt, options.KeyLength);

        try
        {
            var checkValue = KeyVerifier.CreateCheckValue(cipher, masterKey);
            var header = VaultHeader.Create(
                kdf,
                cipher,
                salt,
                options.KeyLength,
                checkValue,
                (kdf as Pbkdf2KeyDerivation)?.Iterations);

            var document = new VaultDocument
            {
                Header = header,
                Secrets = new Dictionary<string, string>(StringComparer.Ordinal),
            };

            await store.WriteAsync(document.Serialize(), cancellationToken);

            return new FileSecretsVault(options, masterKey, document, store, cipher, kdf);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(masterKey);
            throw;
        }
    }

    /// <summary>
    /// Parses an existing vault file, checks that it was written with the configured algorithms and
    /// verifies that <paramref name="passphrase"/> derives the correct master key.
    /// </summary>
    private static FileSecretsVault Unlock(
        SecretsVaultOptions options,
        string passphrase,
        byte[] fileBytes,
        ISecretCipher cipher,
        IKeyDerivation kdf,
        VaultFileStore store)
    {
        var document = VaultDocument.Deserialize(fileBytes);
        var header = document.Header;

        if (header.KdfAlgorithmId != kdf.AlgorithmId)
        {
            throw new VaultException(
                $"Vault was created with KDF '{header.KdfAlgorithmId}' but the configured KDF is '{kdf.AlgorithmId}'");
        }

        if (header.CipherAlgorithmId != cipher.AlgorithmId)
        {
            throw new VaultException(
                $"Vault was created with cipher '{header.CipherAlgorithmId}' but the configured cipher is '{cipher.AlgorithmId}'");
        }

        if (header.KeyLength <= 0)
        {
            throw new VaultException($"Vault header has an invalid key length {header.KeyLength}");
        }

        kdf = ApplyHeaderIterations(kdf, header);

        var salt = DecodeHeaderField(header.Salt, "salt");
        var checkValue = DecodeHeaderField(header.CheckValue, "check value");

        var masterKey = kdf.DeriveKey(passphrase, salt, header.KeyLength);

        try
        {
            KeyVerifier.Verify(cipher, masterKey, checkValue);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(masterKey);
            throw;
        }

        return new FileSecretsVault(options, masterKey, document, store, cipher, kdf);
    }

    /// <summary>
    /// Returns the KDF that must be used to open a vault with the given header. For a
    /// <see cref="Pbkdf2KeyDerivation"/> whose iteration count differs from the header's <c>kdfIterations</c>,
    /// a new instance using the header's count is returned so the key is derived as it was when the file was written.
    /// Other KDFs, and headers without an iteration count, return <paramref name="kdf"/> unchanged.
    /// </summary>
    /// <exception cref="VaultException">Thrown when the header's iteration count is below the PBKDF2 minimum.</exception>
    private static IKeyDerivation ApplyHeaderIterations(IKeyDerivation kdf, VaultHeader header)
    {
        if (kdf is not Pbkdf2KeyDerivation pbkdf2 || header.KdfIterations is not { } iterations || iterations == pbkdf2.Iterations)
        {
            return kdf;
        }

        try
        {
            return new Pbkdf2KeyDerivation(iterations);
        }
        catch (ArgumentOutOfRangeException ex)
        {
            throw new VaultException($"Vault header has an invalid KDF iteration count {iterations}", ex);
        }
    }

    /// <summary>
    /// Decodes a base64 field of the vault header, reporting a <see cref="VaultException"/> for corrupt values.
    /// </summary>
    private static byte[] DecodeHeaderField(string value, string fieldName)
    {
        try
        {
            return Convert.FromBase64String(value);
        }
        catch (FormatException ex)
        {
            throw new VaultException($"Vault header {fieldName} is not valid base64", ex);
        }
    }

    /// <inheritdoc />
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="key"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> is empty or whitespace.</exception>
    /// <exception cref="ObjectDisposedException">Thrown when the vault has been disposed.</exception>
    /// <exception cref="InvalidOperationException">Thrown when the vault was not opened with <see cref="OpenAsync"/>.</exception>
    /// <exception cref="VaultException">Thrown when the stored value is corrupt or was encrypted under a different key.</exception>
    public Task<string?> GetAsync(string key, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        Utf16Guard.ThrowIfInvalid(key, nameof(key));

        return GetCoreAsync(key, cancellationToken);
    }

    /// <summary>
    /// Decrypts the secret stored under <paramref name="key"/> once its arguments have been validated.
    /// </summary>
    private async Task<string?> GetCoreAsync(string key, CancellationToken cancellationToken)
    {
        ThrowIfDisposed();

        if (_gate is null || _document is null || _cipher is null || _masterKey is null)
        {
            throw new InvalidOperationException("The vault is not open. Use FileSecretsVault.OpenAsync to create one.");
        }

        await _gate.WaitAsync(cancellationToken);
        try
        {
            ThrowIfDisposed();
            if (!_document.Secrets.TryGetValue(key, out var encoded))
            {
                return null;
            }

            byte[] plaintext;
            try
            {
                var blob = Convert.FromBase64String(encoded);
                plaintext = _cipher.Decrypt(_masterKey, blob, Encoding.UTF8.GetBytes(key));
            }
            catch (Exception ex) when (ex is CryptographicException or FormatException or ArgumentException)
            {
                throw new VaultException($"Secret '{key}' is corrupt or was encrypted under a different key", ex);
            }

            try
            {
                return Encoding.UTF8.GetString(plaintext);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <inheritdoc />
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="key"/> or <paramref name="value"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> is empty or whitespace.</exception>
    /// <exception cref="ObjectDisposedException">Thrown when the vault has been disposed.</exception>
    /// <exception cref="InvalidOperationException">Thrown when the vault was not opened with <see cref="OpenAsync"/>.</exception>
    /// <exception cref="VaultException">Thrown when the vault file cannot be written.</exception>
    public Task SetAsync(string key, string value, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        Utf16Guard.ThrowIfInvalid(key, nameof(key));
        ArgumentNullException.ThrowIfNull(value);
        Utf16Guard.ThrowIfInvalid(value, nameof(value));

        return SetCoreAsync(key, value, cancellationToken);
    }

    /// <summary>
    /// Encrypts and persists the secret once its arguments have been validated.
    /// </summary>
    private async Task SetCoreAsync(string key, string value, CancellationToken cancellationToken)
    {
        ThrowIfDisposed();

        if (_gate is null || _document is null || _cipher is null || _masterKey is null || _store is null)
        {
            throw new InvalidOperationException("The vault is not open. Use FileSecretsVault.OpenAsync to create one.");
        }

        await _gate.WaitAsync(cancellationToken);
        try
        {
            ThrowIfDisposed();
            var plaintext = Encoding.UTF8.GetBytes(value);
            byte[] blob;
            try
            {
                blob = _cipher.Encrypt(_masterKey, plaintext, Encoding.UTF8.GetBytes(key));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }

            var hadPrevious = _document.Secrets.TryGetValue(key, out var previous);
            _document.Secrets[key] = Convert.ToBase64String(blob);

            try
            {
                await SaveAsync(cancellationToken);
            }
            catch
            {
                if (hadPrevious)
                {
                    _document.Secrets[key] = previous!;
                }
                else
                {
                    _document.Secrets.Remove(key);
                }

                throw;
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <inheritdoc />
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="key"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> is empty or whitespace.</exception>
    /// <exception cref="ObjectDisposedException">Thrown when the vault has been disposed.</exception>
    /// <exception cref="InvalidOperationException">Thrown when the vault was not opened with <see cref="OpenAsync"/>.</exception>
    /// <exception cref="VaultException">Thrown when the vault file cannot be written.</exception>
    public Task<bool> RemoveAsync(string key, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        Utf16Guard.ThrowIfInvalid(key, nameof(key));

        return RemoveCoreAsync(key, cancellationToken);
    }

    /// <summary>
    /// Deletes the secret once its arguments have been validated.
    /// </summary>
    private async Task<bool> RemoveCoreAsync(string key, CancellationToken cancellationToken)
    {
        ThrowIfDisposed();

        if (_gate is null || _document is null || _store is null)
        {
            throw new InvalidOperationException("The vault is not open. Use FileSecretsVault.OpenAsync to create one.");
        }

        await _gate.WaitAsync(cancellationToken);
        try
        {
            ThrowIfDisposed();
            if (!_document.Secrets.Remove(key, out var removed))
            {
                return false;
            }

            try
            {
                await SaveAsync(cancellationToken);
            }
            catch
            {
                _document.Secrets[key] = removed!;
                throw;
            }

            return true;
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <inheritdoc />
    /// <remarks>
    /// Keys are returned in ordinal order (<see cref="StringComparer.Ordinal"/>).
    /// No secret values are decrypted; the result is a snapshot taken under the vault lock.
    /// </remarks>
    /// <exception cref="ObjectDisposedException">Thrown when the vault has been disposed.</exception>
    /// <exception cref="InvalidOperationException">Thrown when the vault was not opened with <see cref="OpenAsync"/>.</exception>
    public async Task<IReadOnlyCollection<string>> ListKeysAsync(CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();

        if (_gate is null || _document is null)
        {
            throw new InvalidOperationException("The vault is not open. Use FileSecretsVault.OpenAsync to create one.");
        }

        await _gate.WaitAsync(cancellationToken);
        try
        {
            ThrowIfDisposed();
            return _document.Secrets.Keys.OrderBy(k => k, StringComparer.Ordinal).ToArray();
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <inheritdoc />
    /// <remarks>
    /// Every secret is decrypted with the current master key and re-encrypted under a key derived from
    /// <paramref name="newPassphrase"/> and a fresh salt. The vault file is written before the in-memory
    /// state switches to the new key, so a failed write leaves the vault usable with the old passphrase.
    /// </remarks>
    /// <exception cref="ObjectDisposedException">Thrown when the vault has been disposed.</exception>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="newPassphrase"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="newPassphrase"/> is empty.</exception>
    /// <exception cref="ObjectDisposedException">Thrown when the vault has been disposed.</exception>
    /// <exception cref="InvalidOperationException">Thrown when the vault was not opened with <see cref="OpenAsync"/>.</exception>
    /// <exception cref="VaultException">Thrown when an existing secret cannot be decrypted or the vault file cannot be written.</exception>
    public Task RotateAsync(string newPassphrase, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(newPassphrase);

        return RotateCoreAsync(newPassphrase, cancellationToken);
    }

    /// <summary>
    /// Re-encrypts the vault under a key derived from <paramref name="newPassphrase"/> once its arguments have been validated.
    /// </summary>
    private async Task RotateCoreAsync(string newPassphrase, CancellationToken cancellationToken)
    {
        ThrowIfDisposed();

        if (_gate is null || _document is null || _cipher is null || _kdf is null || _masterKey is null || _store is null)
        {
            throw new InvalidOperationException("The vault is not open. Use FileSecretsVault.OpenAsync to create one.");
        }

        await _gate.WaitAsync(cancellationToken);
        try
        {
            ThrowIfDisposed();
            var salt = _kdf.GenerateSalt();
            var newKey = _kdf.DeriveKey(newPassphrase, salt, _document.Header.KeyLength);
            var committed = false;

            try
            {
                var rotatedSecrets = new Dictionary<string, string>(_document.Secrets.Count, StringComparer.Ordinal);
                foreach (var (key, encoded) in _document.Secrets)
                {
                    var associatedData = Encoding.UTF8.GetBytes(key);
                    byte[] plaintext;
                    try
                    {
                        plaintext = _cipher.Decrypt(_masterKey, Convert.FromBase64String(encoded), associatedData);
                    }
                    catch (Exception ex) when (ex is CryptographicException or FormatException or ArgumentException)
                    {
                        throw new VaultException("Rotation failed: an existing secret could not be decrypted", ex);
                    }

                    try
                    {
                        rotatedSecrets[key] = Convert.ToBase64String(_cipher.Encrypt(newKey, plaintext, associatedData));
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(plaintext);
                    }
                }

                var checkValue = KeyVerifier.CreateCheckValue(_cipher, newKey);
                var header = VaultHeader.Create(
                    _kdf,
                    _cipher,
                    salt,
                    _document.Header.KeyLength,
                    checkValue,
                    (_kdf as Pbkdf2KeyDerivation)?.Iterations);

                var previousDocument = _document;
                _document = new VaultDocument
                {
                    Header = header,
                    Secrets = rotatedSecrets,
                };

                try
                {
                    await SaveAsync(cancellationToken);
                }
                catch
                {
                    _document = previousDocument;
                    throw;
                }

                CryptographicOperations.ZeroMemory(_masterKey);
                _masterKey = newKey;
                committed = true;
            }
            finally
            {
                if (!committed)
                {
                    CryptographicOperations.ZeroMemory(newKey);
                }
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>
    /// Serializes the in-memory document and writes it to the vault file.
    /// Must be called while holding <see cref="_gate"/>.
    /// </summary>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>A task that completes once the vault file has been written.</returns>
    private Task SaveAsync(CancellationToken cancellationToken)
    {
        return _store!.WriteAsync(_document!.Serialize(), cancellationToken);
    }

    /// <summary>
    /// Waits for the operation in progress, if any, to finish, then zeroes the master key and clears the
    /// decrypted in-memory document. Operations that start afterwards, or that are waiting for the lock,
    /// throw <see cref="ObjectDisposedException"/>. Calling this method more than once has no further effect
    /// and returns without waiting.
    /// </summary>
    /// <returns>A task that completes once the key and secrets have been cleared.</returns>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        // The gate is not disposed: waiting operations must still be able to acquire it and observe the disposed state.
        if (_gate is not null)
        {
            await _gate.WaitAsync();
        }

        try
        {
            if (_masterKey is not null)
            {
                CryptographicOperations.ZeroMemory(_masterKey);
            }

            _document?.Secrets.Clear();
        }
        finally
        {
            _gate?.Release();
        }
    }

    /// <summary>
    /// Throws <see cref="ObjectDisposedException"/> if the vault has been disposed.
    /// </summary>
    private void ThrowIfDisposed()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
    }
}
