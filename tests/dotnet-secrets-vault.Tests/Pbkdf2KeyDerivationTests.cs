using System.Security.Cryptography;

namespace DotnetSecretsVault.Tests;

/// <summary>
/// Verifies the salt, determinism and output behaviour of <see cref="Pbkdf2KeyDerivation"/>.
/// </summary>
public sealed class Pbkdf2KeyDerivationTests
{
    private const int TestIterations = 1_000;

    private const int DefaultKeyLength = 32;

    private const string Passphrase = "test-passphrase-not-a-secret";

    private static readonly byte[] Salt = "test-salt-16-bytes"u8.ToArray();

    [Fact]
    public void AlgorithmId_ReturnsPbkdf2Sha256()
    {
        var kdf = new Pbkdf2KeyDerivation(TestIterations);

        Assert.Equal("pbkdf2-sha256", kdf.AlgorithmId);
    }

    [Fact]
    public void GenerateSalt_Returns16Bytes()
    {
        var kdf = new Pbkdf2KeyDerivation(TestIterations);

        var salt = kdf.GenerateSalt();

        Assert.Equal(16, salt.Length);
    }

    [Fact]
    public void GenerateSalt_TwoCalls_Differ()
    {
        var kdf = new Pbkdf2KeyDerivation(TestIterations);

        var first = kdf.GenerateSalt();
        var second = kdf.GenerateSalt();

        Assert.NotEqual(first, second);
    }

    [Fact]
    public void DeriveKey_SameInputs_IsDeterministic()
    {
        var kdf = new Pbkdf2KeyDerivation(TestIterations);

        var first = kdf.DeriveKey(Passphrase.AsSpan(), Salt, DefaultKeyLength);
        var second = kdf.DeriveKey(Passphrase.AsSpan(), Salt, DefaultKeyLength);

        Assert.Equal(first, second);
    }

    [Fact]
    public void DeriveKey_DifferentSalt_DifferentKey()
    {
        var kdf = new Pbkdf2KeyDerivation(TestIterations);
        var otherSalt = "other-salt-16-by"u8.ToArray();

        var first = kdf.DeriveKey(Passphrase.AsSpan(), Salt, DefaultKeyLength);
        var second = kdf.DeriveKey(Passphrase.AsSpan(), otherSalt, DefaultKeyLength);

        Assert.NotEqual(first, second);
    }

    [Fact]
    public void DeriveKey_DifferentPassphrase_DifferentKey()
    {
        var kdf = new Pbkdf2KeyDerivation(TestIterations);

        var first = kdf.DeriveKey(Passphrase.AsSpan(), Salt, DefaultKeyLength);
        var second = kdf.DeriveKey("another-passphrase".AsSpan(), Salt, DefaultKeyLength);

        Assert.NotEqual(first, second);
    }

    [Theory]
    [InlineData(16)]
    [InlineData(24)]
    [InlineData(32)]
    public void DeriveKey_RespectsKeyLength(int keyLength)
    {
        var kdf = new Pbkdf2KeyDerivation(TestIterations);

        var key = kdf.DeriveKey(Passphrase.AsSpan(), Salt, keyLength);

        Assert.Equal(keyLength, key.Length);
    }

    [Fact]
    public void DeriveKey_MatchesRfc2898DeriveBytesPbkdf2()
    {
        var kdf = new Pbkdf2KeyDerivation(TestIterations);
        var passwordBytes = System.Text.Encoding.UTF8.GetBytes(Passphrase);

        var expected = Rfc2898DeriveBytes.Pbkdf2(passwordBytes, Salt, TestIterations, HashAlgorithmName.SHA256, DefaultKeyLength);
        var actual = kdf.DeriveKey(Passphrase.AsSpan(), Salt, DefaultKeyLength);

        Assert.Equal(expected, actual);
    }
}
