using System.Security.Cryptography;

namespace DotnetSecretsVault.Tests;

/// <summary>
/// Verifies argument validation and tamper detection of <see cref="AesGcmSecretCipher"/>.
/// </summary>
public sealed class AesGcmSecretCipherGuardTests
{
    private const int ValidKeySize = 32;

    private static readonly byte[] Plaintext = "test-plaintext-not-a-secret"u8.ToArray();

    [Theory]
    [InlineData(0)]
    [InlineData(15)]
    [InlineData(33)]
    public void Encrypt_InvalidKeyLength_Throws(int keyLength)
    {
        var cipher = new AesGcmSecretCipher();
        var key = new byte[keyLength];

        Assert.Throws<ArgumentException>(() => cipher.Encrypt(key, Plaintext));
    }

    [Fact]
    public void Decrypt_ShortBlob_Throws()
    {
        var cipher = new AesGcmSecretCipher();
        var key = new byte[ValidKeySize];
        var blob = new byte[AesGcmSecretCipher.NonceSize + AesGcmSecretCipher.TagSize - 1];

        Assert.Throws<ArgumentException>(() => cipher.Decrypt(key, blob));
    }

    [Fact]
    public void Decrypt_TamperedTag_ThrowsCryptographicException()
    {
        var cipher = new AesGcmSecretCipher();
        var key = new byte[ValidKeySize];
        var blob = cipher.Encrypt(key, Plaintext);

        blob[^1] ^= 0x01;

        Assert.ThrowsAny<CryptographicException>(() => cipher.Decrypt(key, blob));
    }
}
