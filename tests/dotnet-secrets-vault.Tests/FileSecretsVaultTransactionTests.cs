namespace DotnetSecretsVault.Tests;

public sealed class FileSecretsVaultTransactionTests : IDisposable
{
    private const string Passphrase = "test-transaction-passphrase-not-a-secret";

    private readonly string _directory = Path.Combine(Path.GetTempPath(), $"vault-transaction-tests-{Guid.NewGuid():N}");

    public void Dispose()
    {
        if (File.Exists(_directory))
        {
            File.Delete(_directory);
        }
        else if (Directory.Exists(_directory))
        {
            Directory.Delete(_directory, recursive: true);
        }
    }

    [Fact]
    public async Task SetAsync_CancelledToken_DoesNotChangeInMemoryValue()
    {
        await using var vault = await FileSecretsVault.OpenAsync(CreateOptions());
        await vault.SetAsync("A", "v1");
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => vault.SetAsync("A", "v2", cancelled.Token));

        Assert.Equal("v1", await vault.GetAsync("A"));
    }

    [Fact]
    public async Task SetAsync_SaveFails_NewKeyNotVisible()
    {
        await using var vault = await FileSecretsVault.OpenAsync(CreateOptions());
        BreakVaultDirectory();

        await Assert.ThrowsAsync<VaultException>(() => vault.SetAsync("B", "value"));

        Assert.Null(await vault.GetAsync("B"));
        Assert.DoesNotContain("B", await vault.ListKeysAsync());
    }

    [Fact]
    public async Task SetAsync_SaveFailsOnExistingKey_PreviousValueRestored()
    {
        await using var vault = await FileSecretsVault.OpenAsync(CreateOptions());
        await vault.SetAsync("A", "v1");
        BreakVaultDirectory();

        await Assert.ThrowsAsync<VaultException>(() => vault.SetAsync("A", "v2"));

        Assert.Equal("v1", await vault.GetAsync("A"));
    }

    [Fact]
    public async Task RemoveAsync_SaveFails_KeyStillPresent()
    {
        await using var vault = await FileSecretsVault.OpenAsync(CreateOptions());
        await vault.SetAsync("A", "v1");
        BreakVaultDirectory();

        await Assert.ThrowsAsync<VaultException>(() => vault.RemoveAsync("A"));

        Assert.Equal("v1", await vault.GetAsync("A"));
        Assert.Contains("A", await vault.ListKeysAsync());
    }

    private SecretsVaultOptions CreateOptions() => new()
    {
        FilePath = Path.Combine(_directory, "vault.json"),
        Passphrase = Passphrase,
        KeyDerivation = new Pbkdf2KeyDerivation(iterations: 1_000),
    };

    /// <summary>
    /// Replaces the vault directory with a regular file of the same name so that the next write
    /// fails when the store tries to create the directory, without relying on file permissions.
    /// </summary>
    private void BreakVaultDirectory()
    {
        Directory.Delete(_directory, recursive: true);
        File.WriteAllText(_directory, "blocker");
    }
}
