namespace DotnetSecretsVault.Tests;

public class SecretsVaultOptionsTests
{
    [Fact]
    public void Defaults_AreSane()
    {
        var options = new SecretsVaultOptions();

        Assert.Equal(".secrets.vault", options.FilePath);
        Assert.Equal(32, options.KeyLength);
        Assert.True(options.CreateIfMissing);
        Assert.True(options.AtomicWrites);
    }

    [Fact]
    public void Constructor_NullOptions_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => new FileSecretsVault(null!));
    }

    [Fact]
    public void Validate_InvalidKeyLength_Throws()
    {
        var options = new SecretsVaultOptions { KeyLength = 20 };

        var ex = Assert.Throws<ArgumentException>(() => options.Validate());

        Assert.Contains("16, 24, 32", ex.Message);
    }

    [Fact]
    public void Validate_EmptyFilePath_Throws()
    {
        var options = new SecretsVaultOptions { FilePath = "   " };

        Assert.Throws<ArgumentException>(() => options.Validate());
    }
}
