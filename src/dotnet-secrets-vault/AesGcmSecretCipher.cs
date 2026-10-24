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
    /// <exception cref="ArgumentException">
    /// Thrown when <paramref name="key"/> is not 16, 24 or 32 bytes long.
    /// </exception>
    public byte[] Encrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData = default)
    {
        ValidateKey(key);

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

    private static void ValidateKey(ReadOnlySpan<byte> key)
    {
        if (key.Length is not (16 or 24 or 32))
        {
            throw new ArgumentException("Key must be 16, 24 or 32 bytes (AES-128, AES-192 or AES-256).", nameof(key));
        }
    }

    /// <inheritdoc />
    /// <exception cref="ArgumentException">
    /// Thrown when <paramref name="key"/> is not 16, 24 or 32 bytes long, or when <paramref name="blob"/>
    /// is shorter than <see cref="NonceSize"/> + <see cref="TagSize"/>.
    /// </exception>
    /// <exception cref="CryptographicException">Thrown when authentication fails.</exception>
    public byte[] Decrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> blob, ReadOnlySpan<byte> associatedData = default)
    {
        ValidateKey(key);

        if (blob.Length < NonceSize + TagSize)
        {
            throw new ArgumentException("blob is too short to contain nonce and tag", nameof(blob));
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
