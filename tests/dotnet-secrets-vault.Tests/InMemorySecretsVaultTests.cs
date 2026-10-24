namespace DotnetSecretsVault.Tests;

public sealed class InMemorySecretsVaultTests
{
    private const string NewPassphrase = "test-new-passphrase-not-a-secret";
    private static readonly string[] SortedKeys = new[] { "alpha", "beta", "gamma" };

    [Fact]
    public async Task SetAsync_ThenGetAsync_ReturnsValue()
    {
        await using var vault = new InMemorySecretsVault();

        await vault.SetAsync("alpha", "one");

        Assert.Equal("one", await vault.GetAsync("alpha"));
    }

    [Fact]
    public async Task GetAsync_MissingKey_ReturnsNull()
    {
        await using var vault = new InMemorySecretsVault();

        Assert.Null(await vault.GetAsync("missing"));
    }

    [Fact]
    public async Task RemoveAsync_ExistingKey_ReturnsTrue()
    {
        await using var vault = new InMemorySecretsVault();
        await vault.SetAsync("alpha", "one");

        var removed = await vault.RemoveAsync("alpha");

        Assert.True(removed);
        Assert.Null(await vault.GetAsync("alpha"));
    }

    [Fact]
    public async Task RemoveAsync_MissingKey_ReturnsFalse()
    {
        await using var vault = new InMemorySecretsVault();

        Assert.False(await vault.RemoveAsync("missing"));
    }

    [Fact]
    public async Task ListKeysAsync_ReturnsSortedSnapshot()
    {
        await using var vault = new InMemorySecretsVault();
        await vault.SetAsync("gamma", "3");
        await vault.SetAsync("alpha", "1");
        await vault.SetAsync("beta", "2");

        var keys = await vault.ListKeysAsync();

        Assert.Equal(SortedKeys, keys);

        await vault.SetAsync("delta", "4");
        await vault.RemoveAsync("alpha");

        Assert.Equal(SortedKeys, keys);
    }

    [Fact]
    public async Task RotateAsync_KeepsValuesReadable()
    {
        await using var vault = new InMemorySecretsVault();
        await vault.SetAsync("alpha", "one");
        await vault.SetAsync("beta", "two");

        await vault.RotateAsync(NewPassphrase);

        Assert.Equal("one", await vault.GetAsync("alpha"));
        Assert.Equal("two", await vault.GetAsync("beta"));
    }

    [Fact]
    public async Task DisposeAsync_ThenAnyCall_ThrowsObjectDisposedException()
    {
        var vault = new InMemorySecretsVault();
        await vault.SetAsync("alpha", "one");
        await vault.DisposeAsync();

        await Assert.ThrowsAsync<ObjectDisposedException>(() => vault.GetAsync("alpha"));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => vault.SetAsync("alpha", "two"));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => vault.RemoveAsync("alpha"));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => vault.ListKeysAsync());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => vault.RotateAsync(NewPassphrase));
    }

    [Fact]
    public async Task ConcurrentSetAsync_AllKeysPresent()
    {
        await using var vault = new InMemorySecretsVault();

        await Parallel.ForEachAsync(Enumerable.Range(0, 100), async (i, ct) =>
        {
            await vault.SetAsync($"key-{i:D3}", $"value-{i}", ct);
        });

        var keys = await vault.ListKeysAsync();

        Assert.Equal(100, keys.Count);
    }
}
