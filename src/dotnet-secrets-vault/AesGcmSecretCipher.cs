using System.Security.Cryptography;

namespace DotnetSecretsVault;

/// <summary>
/// AES-256-GCM implementation of <see cref="ISecretCipher"/>.
/// Each call to <see cref="Encrypt"/> uses a fresh random 12-byte nonce.
/// The output blob is laid out as <c>nonce || ciphertext || tag</c>.
/// </summary>
public sealed class AesGcmSecretCipher : ISecretCipher
{
    /// <summary>
    /// Size of the random nonce prepended to each blob, in bytes.
    /// </summary>
    public const int NonceSize = 12;

    /// <summary>
    /// Size of the GCM authentication tag appended to each blob, in bytes.
    /// </summary>
    public const int TagSize = 16;

    /// <inheritdoc />
    public string AlgorithmId => "aes-256-gcm";

    /// <inheritdoc />
    public byte[] Encrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData = default)
    {
        var nonce = new byte[NonceSize];
        RandomNumberGenerator.Fill(nonce);

        var blob = new byte[NonceSize + plaintext.Length + TagSize];
        var ciphertext = blob.AsSpan(NonceSize, plaintext.Length);
        var tag = blob.AsSpan(NonceSize + plaintext.Length, TagSize);

        using var aes = new AesGcm(key, TagSize);
        aes.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);

        nonce.CopyTo(blob, 0);
        return blob;
    }

    /// <inheritdoc />
    /// <exception cref="CryptographicException">
    /// Thrown when the blob is too short to contain a nonce and tag, or when authentication fails.
    /// </exception>
    public byte[] Decrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> blob, ReadOnlySpan<byte> associatedData = default)
    {
        if (blob.Length < NonceSize + TagSize)
        {
            throw new CryptographicException("Encrypted blob is too short to contain a nonce and authentication tag.");
        }

        var nonce = blob[..NonceSize];
        var ciphertext = blob.Slice(NonceSize, blob.Length - NonceSize - TagSize);
        var tag = blob[^TagSize..];

        var plaintext = new byte[ciphertext.Length];

        using var aes = new AesGcm(key, TagSize);
        aes.Decrypt(nonce, ciphertext, tag, plaintext, associatedData);
        return plaintext;
    }
}
