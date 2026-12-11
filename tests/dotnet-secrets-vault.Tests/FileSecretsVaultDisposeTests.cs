namespace DotnetSecretsVault.Tests;

public sealed class FileSecretsVaultDisposeTests : IDisposable
{
    private const string Passphrase = "test-dispose-passphrase-not-a-secret";

    private readonly string _directory = Path.Combine(Path.GetTempPath(), $"vault-dispose-tests-{Guid.NewGuid():N}");

    public void Dispose()
    {
        if (Directory.Exists(_directory))
        {
            Directory.Delete(_directory, recursive: true);
        }
    }

    [Fact]
    public async Task DisposeAsync_DuringManyConcurrentSets_FileIsNeverEmptied()
    {
        var options = CreateOptions();
        var vault = await FileSecretsVault.OpenAsync(options);
        for (var i = 0; i < 50; i++)
        {
            await vault.SetAsync($"original-{i}", $"value-{i}");
        }

        var sets = Enumerable.Range(0, 200)
            .Select(i => vault.SetAsync($"concurrent-{i}", $"value-{i}"))
            .ToArray();
        var dispose = vault.DisposeAsync().AsTask();

        foreach (var set in sets)
        {
            try
            {
                await set;
            }
            catch (ObjectDisposedException)
            {
            }
        }

        await dispose;

        await using var reopened = await FileSecretsVault.OpenAsync(options);
        for (var i = 0; i < 50; i++)
        {
            Assert.Equal($"value-{i}", await reopened.GetAsync($"original-{i}"));
        }
    }

    [Fact]
    public async Task DisposeAsync_ConcurrentCalls_Idempotent()
    {
        var vault = await FileSecretsVault.OpenAsync(CreateOptions());
        await vault.SetAsync("A", "value");

        var disposals = Enumerable.Range(0, 10)
            .Select(_ => vault.DisposeAsync().AsTask())
            .ToArray();

        await Task.WhenAll(disposals);
    }

    [Fact]
    public async Task GetAsync_AfterDispose_ThrowsObjectDisposedException()
    {
        var vault = await FileSecretsVault.OpenAsync(CreateOptions());
        await vault.SetAsync("A", "value");
        await vault.DisposeAsync();

        await Assert.ThrowsAsync<ObjectDisposedException>(() => vault.GetAsync("A"));
    }

    private SecretsVaultOptions CreateOptions() => new()
    {
        FilePath = Path.Combine(_directory, "vault.json"),
        Passphrase = Passphrase,
        KeyDerivation = new Pbkdf2KeyDerivation(iterations: 1_000),
    };
}
