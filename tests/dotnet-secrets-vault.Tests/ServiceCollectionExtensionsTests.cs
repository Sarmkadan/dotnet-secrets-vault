using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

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

    [Fact]
    public void AddSecretsVault_InvalidKeyLength_OptionsValidationExceptionContainsReason()
    {
        var services = new ServiceCollection();
        services.AddSecretsVault(options =>
        {
            options.FilePath = Path.Combine(_directory, "invalid-key.vault");
            options.KeyLength = 64;
        });

        using var provider = services.BuildServiceProvider();

        var ex = Assert.Throws<OptionsValidationException>(() => provider.GetRequiredService<IOptions<SecretsVaultOptions>>().Value);
        Assert.Contains("KeyLength", ex.Message);
        Assert.Contains("64", ex.Message);
    }

    [Fact]
    public void AddSecretsVault_EmptyFilePath_MessageMentionsFilePath()
    {
        var services = new ServiceCollection();
        services.AddSecretsVault(options => options.FilePath = " ");

        using var provider = services.BuildServiceProvider();

        var ex = Assert.Throws<OptionsValidationException>(() => provider.GetRequiredService<IOptions<SecretsVaultOptions>>().Value);
        Assert.Contains("FilePath", ex.Message);
    }

    [Fact]
    public void AddSecretsVault_CalledTwice_RegistersValidatorOnce()
    {
        var services = new ServiceCollection();

        services.AddSecretsVault(options => options.FilePath = Path.Combine(_directory, "twice.vault"));
        services.AddSecretsVault(options => options.KeyLength = 32);

        var count = services.Count(d => d.ServiceType == typeof(IValidateOptions<SecretsVaultOptions>));
        Assert.Equal(1, count);
    }
}
