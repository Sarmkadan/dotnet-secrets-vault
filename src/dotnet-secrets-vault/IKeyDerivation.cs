namespace DotnetSecretsVault;

/// <summary>
/// Derives a fixed-length master key from a user passphrase using a memory-hard or iterated KDF.
/// </summary>
public interface IKeyDerivation
{
    /// <summary>
    /// Gets the identifier of the KDF (for example <c>argon2id</c> or <c>pbkdf2-sha256</c>), stored in the vault header.
    /// </summary>
    string AlgorithmId { get; }

    /// <summary>
    /// Generates a fresh random salt of the length this KDF expects.
    /// </summary>
    /// <returns>A cryptographically random salt.</returns>
    byte[] GenerateSalt();

    /// <summary>
    /// Derives a key of <paramref name="keyLength"/> bytes from <paramref name="passphrase"/> and <paramref name="salt"/>.
    /// </summary>
    /// <param name="passphrase">User passphrase.</param>
    /// <param name="salt">Salt previously produced by <see cref="GenerateSalt"/>.</param>
    /// <param name="keyLength">Desired key length in bytes.</param>
    /// <returns>The derived key. Callers should zero it when done.</returns>
    byte[] DeriveKey(ReadOnlySpan<char> passphrase, ReadOnlySpan<byte> salt, int keyLength);
}
