namespace DotnetSecretsVault;

/// <summary>
/// Authenticated symmetric cipher used to protect individual secret values.
/// Implementations must provide confidentiality and integrity (AEAD).
/// </summary>
public interface ISecretCipher
{
    /// <summary>
    /// Gets the identifier of the algorithm (for example <c>aes-256-gcm</c>), stored in the vault header.
    /// </summary>
    string AlgorithmId { get; }

    /// <summary>
    /// Encrypts <paramref name="plaintext"/> under <paramref name="key"/>.
    /// </summary>
    /// <param name="key">Master key bytes.</param>
    /// <param name="plaintext">Data to encrypt.</param>
    /// <param name="associatedData">Optional data bound to the ciphertext but not encrypted (for example the secret key name).</param>
    /// <returns>Nonce, ciphertext and authentication tag as a single opaque blob.</returns>
    byte[] Encrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData = default);

    /// <summary>
    /// Decrypts and authenticates a blob produced by <see cref="Encrypt"/>.
    /// </summary>
    /// <param name="key">Master key bytes.</param>
    /// <param name="blob">Nonce, ciphertext and authentication tag.</param>
    /// <param name="associatedData">The same associated data passed to <see cref="Encrypt"/>.</param>
    /// <returns>The recovered plaintext.</returns>
    /// <exception cref="System.Security.Cryptography.CryptographicException">Thrown when authentication fails.</exception>
    byte[] Decrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> blob, ReadOnlySpan<byte> associatedData = default);
}
