using System.Security.Cryptography;

namespace DotnetSecretsVault.Tests;

/// <summary>
/// Verifies the round-trip, nonce and binding behaviour of <see cref="AesGcmSecretCipher"/>.
/// </summary>
public sealed class AesGcmSecretCipherTests
{
    private const int KeySize = 32;

    private static readonly byte[] Plaintext = "test-plaintext-not-a-secret"u8.ToArray();

    private static readonly byte[] AssociatedData = "secret-name"u8.ToArray();

    [Fact]
    public void AlgorithmId_ReturnsAesGcm()
    {
        var cipher = new AesGcmSecretCipher();

        Assert.Equal("aes-256-gcm", cipher.AlgorithmId);
    }

    [Fact]
    public void Encrypt_ThenDecrypt_RoundTripsPlaintext()
    {
        var cipher = new AesGcmSecretCipher();
        var key = RandomNumberGenerator.GetBytes(KeySize);

        var blob = cipher.Encrypt(key, Plaintext, AssociatedData);
        var recovered = cipher.Decrypt(key, blob, AssociatedData);

        Assert.Equal(Plaintext, recovered);
    }

    [Fact]
    public void Encrypt_SameInputTwice_ProducesDifferentBlobs()
    {
        var cipher = new AesGcmSecretCipher();
        var key = RandomNumberGenerator.GetBytes(KeySize);

        var first = cipher.Encrypt(key, Plaintext, AssociatedData);
        var second = cipher.Encrypt(key, Plaintext, AssociatedData);

        Assert.NotEqual(first, second);
    }

    [Fact]
    public void Encrypt_OutputLength_IsPlaintextPlusNonceAndTag()
    {
        var cipher = new AesGcmSecretCipher();
        var key = RandomNumberGenerator.GetBytes(KeySize);

        var blob = cipher.Encrypt(key, Plaintext, AssociatedData);

        Assert.Equal(Plaintext.Length + AesGcmSecretCipher.NonceSize + AesGcmSecretCipher.TagSize, blob.Length);
    }

    [Fact]
    public void Decrypt_WrongKey_ThrowsCryptographicException()
    {
        var cipher = new AesGcmSecretCipher();
        var key = RandomNumberGenerator.GetBytes(KeySize);
        var wrongKey = RandomNumberGenerator.GetBytes(KeySize);
        var blob = cipher.Encrypt(key, Plaintext, AssociatedData);

        Assert.ThrowsAny<CryptographicException>(() => cipher.Decrypt(wrongKey, blob, AssociatedData));
    }

    [Fact]
    public void Decrypt_WrongAssociatedData_ThrowsCryptographicException()
    {
        var cipher = new AesGcmSecretCipher();
        var key = RandomNumberGenerator.GetBytes(KeySize);
        var blob = cipher.Encrypt(key, Plaintext, "secret-name"u8);

        Assert.ThrowsAny<CryptographicException>(() => cipher.Decrypt(key, blob, "other-name"u8));
    }

    [Fact]
    public void Decrypt_EmptyPlaintextRoundTrip_ReturnsEmpty()
    {
        var cipher = new AesGcmSecretCipher();
        var key = RandomNumberGenerator.GetBytes(KeySize);

        var blob = cipher.Encrypt(key, ReadOnlySpan<byte>.Empty, AssociatedData);
        var recovered = cipher.Decrypt(key, blob, AssociatedData);

        Assert.Equal(AesGcmSecretCipher.NonceSize + AesGcmSecretCipher.TagSize, blob.Length);
        Assert.Empty(recovered);
    }
}
