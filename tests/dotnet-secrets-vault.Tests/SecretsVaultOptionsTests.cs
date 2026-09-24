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
}
