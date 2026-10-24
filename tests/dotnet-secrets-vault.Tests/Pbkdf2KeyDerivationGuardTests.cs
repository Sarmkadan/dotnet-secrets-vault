namespace DotnetSecretsVault.Tests;

/// <summary>
/// Verifies argument validation of <see cref="Pbkdf2KeyDerivation"/>.
/// </summary>
public sealed class Pbkdf2KeyDerivationGuardTests
{
    private const int TestIterations = 1_000;

    private const int ValidKeyLength = 32;

    private static readonly byte[] ValidSalt = new byte[Pbkdf2KeyDerivation.SaltSize];

    [Theory]
    [InlineData(0)]
    [InlineData(999)]
    public void Ctor_LowIterations_Throws(int iterations)
    {
        var exception = Assert.Throws<ArgumentOutOfRangeException>(() => new Pbkdf2KeyDerivation(iterations));

        Assert.Equal("iterations", exception.ParamName);
    }

    [Fact]
    public void DeriveKey_EmptyPassphrase_Throws()
    {
        var kdf = new Pbkdf2KeyDerivation(TestIterations);

        var exception = Assert.Throws<ArgumentException>(() => kdf.DeriveKey(string.Empty.AsSpan(), ValidSalt, ValidKeyLength));

        Assert.Equal("passphrase", exception.ParamName);
    }

    [Fact]
    public void DeriveKey_ShortSalt_Throws()
    {
        var kdf = new Pbkdf2KeyDerivation(TestIterations);
        var shortSalt = new byte[7];

        var exception = Assert.Throws<ArgumentException>(() => kdf.DeriveKey("test-passphrase".AsSpan(), shortSalt, ValidKeyLength));

        Assert.Equal("salt", exception.ParamName);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void DeriveKey_ZeroKeyLength_Throws(int keyLength)
    {
        var kdf = new Pbkdf2KeyDerivation(TestIterations);

        var exception = Assert.Throws<ArgumentOutOfRangeException>(() => kdf.DeriveKey("test-passphrase".AsSpan(), ValidSalt, keyLength));

        Assert.Equal("keyLength", exception.ParamName);
    }
}
