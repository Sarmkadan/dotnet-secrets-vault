using Microsoft.Extensions.DependencyInjection;

namespace DotnetSecretsVault.Tests;

public sealed class ServiceCollectionExtensionsTests : IDisposable
{
    private const string Passphrase = "test-passphrase-not-a-secret";

    private readonly string _directory = Path.Combine(Path.GetTempPath(), $"vault-tests-{Guid.NewGuid():N}");

    public void Dispose()
    {
        if (Directory.Exists(_directory))
        {
            Directory.Delete(_directory, recursive: true);
        }
    }

    [Fact]
    public async Task AddSecretsVault_ResolvesISecretsVault()
    {
        var filePath = Path.Combine(_directory, "di.vault");
        var services = new ServiceCollection();

        services.AddSecretsVault(filePath, Passphrase);

        // The factory blocks on OpenAsync, so resolve off the test's synchronization context.
        await using var provider = services.BuildServiceProvider();
        var vault = await Task.Run(() => provider.GetRequiredService<ISecretsVault>());

        Assert.IsType<FileSecretsVault>(vault);
        Assert.True(File.Exists(filePath));
    }

    [Fact]
    public void AddSecretsVault_NullConfigure_Throws()
    {
        var services = new ServiceCollection();

        var ex = Assert.Throws<ArgumentNullException>(() => services.AddSecretsVault((Action<SecretsVaultOptions>)null!));

        Assert.Equal("configure", ex.ParamName);
    }
}
