using System.Text;

namespace DotnetSecretsVault.Tests;

public sealed class FileSecretsVaultTests : IAsyncLifetime
{
    private const string Passphrase = "test-passphrase";

    private readonly string _filePath = Path.Combine(Path.GetTempPath(), $"vault-e2e-{Guid.NewGuid():N}.vault");

    public Task InitializeAsync() => Task.CompletedTask;

    public Task DisposeAsync()
    {
        if (File.Exists(_filePath))
        {
            File.Delete(_filePath);
        }

        return Task.CompletedTask;
    }

    [Fact]
    public async Task OpenAsync_MissingFileWithCreateIfMissing_CreatesFile()
    {
        var options = CreateOptions();

        await using var vault = await FileSecretsVault.OpenAsync(options);

        Assert.True(File.Exists(_filePath));
    }

    [Fact]
    public async Task OpenAsync_MissingFileWithoutCreateIfMissing_ThrowsVaultException()
    {
        var options = CreateOptions();
        options.CreateIfMissing = false;

        await Assert.ThrowsAsync<VaultException>(() => FileSecretsVault.OpenAsync(options));

        Assert.False(File.Exists(_filePath));
    }

    [Fact]
    public async Task SetAsync_ThenGetAsync_ReturnsPlaintext()
    {
        await using var vault = await FileSecretsVault.OpenAsync(CreateOptions());

        await vault.SetAsync("api-key", "plain-value-123");

        Assert.Equal("plain-value-123", await vault.GetAsync("api-key"));
    }

    [Fact]
    public async Task GetAsync_UnknownKey_ReturnsNull()
    {
        await using var vault = await FileSecretsVault.OpenAsync(CreateOptions());

        Assert.Null(await vault.GetAsync("does-not-exist"));
    }

    [Fact]
    public async Task SetAsync_ExistingKey_Overwrites()
    {
        await using var vault = await FileSecretsVault.OpenAsync(CreateOptions());
        await vault.SetAsync("db-password", "first-value");

        await vault.SetAsync("db-password", "second-value");

        Assert.Equal("second-value", await vault.GetAsync("db-password"));
    }

    [Fact]
    public async Task RemoveAsync_ExistingKey_ReturnsTrueAndGetReturnsNull()
    {
        await using var vault = await FileSecretsVault.OpenAsync(CreateOptions());
        await vault.SetAsync("temp-token", "value");

        var removed = await vault.RemoveAsync("temp-token");

        Assert.True(removed);
        Assert.Null(await vault.GetAsync("temp-token"));
    }

    [Fact]
    public async Task RemoveAsync_MissingKey_ReturnsFalse()
    {
        await using var vault = await FileSecretsVault.OpenAsync(CreateOptions());

        var removed = await vault.RemoveAsync("never-set");

        Assert.False(removed);
    }

    [Fact]
    public async Task ListKeysAsync_ReturnsOrdinalSortedKeys()
    {
        await using var vault = await FileSecretsVault.OpenAsync(CreateOptions());
        await vault.SetAsync("beta", "1");
        await vault.SetAsync("Beta", "2");
        await vault.SetAsync("alpha", "3");
        await vault.SetAsync("Alpha", "4");

        var keys = await vault.ListKeysAsync();

        Assert.Equal(["Alpha", "Beta", "alpha", "beta"], keys);
    }

    [Fact]
    public async Task SetAsync_PersistsAcrossReopen()
    {
        var options = CreateOptions();
        await using (var first = await FileSecretsVault.OpenAsync(options))
        {
            await first.SetAsync("persisted", "survives-reopen");
        }

        await using var reopened = await FileSecretsVault.OpenAsync(options);

        Assert.Equal("survives-reopen", await reopened.GetAsync("persisted"));
    }

    [Fact]
    public async Task VaultFile_DoesNotContainPlaintext()
    {
        const string secret = "plaintext-secret-9c1e4b7a-do-not-leak";
        await using (var vault = await FileSecretsVault.OpenAsync(CreateOptions()))
        {
            await vault.SetAsync("leak-check", secret);
        }

        var fileContent = Encoding.UTF8.GetString(await File.ReadAllBytesAsync(_filePath));

        Assert.DoesNotContain(secret, fileContent);
    }

    [Fact]
    public async Task Get_KeysAreCaseSensitive()
    {
        await using var vault = await FileSecretsVault.OpenAsync(CreateOptions());
        await vault.SetAsync("Token", "upper-value");
        await vault.SetAsync("token", "lower-value");

        Assert.Equal("upper-value", await vault.GetAsync("Token"));
        Assert.Equal("lower-value", await vault.GetAsync("token"));
        Assert.Null(await vault.GetAsync("TOKEN"));
    }

    private SecretsVaultOptions CreateOptions() => new()
    {
        FilePath = _filePath,
        Passphrase = Passphrase,
        KeyDerivation = new Pbkdf2KeyDerivation(1000),
    };
}
