namespace DotnetSecretsVault.Tests;

/// <summary>
/// Verifies that <see cref="InMemorySecretsVault"/> enforces the same argument, cancellation and
/// snapshot contract as <see cref="FileSecretsVault"/>, so test doubles behave like the real vault.
/// </summary>
public sealed class InMemorySecretsVaultGuardTests : IDisposable
{
    private const string Passphrase = "test-passphrase-not-a-secret";
    private static readonly string[] AlphaOnly = new[] { "alpha" };

    private readonly string _directory = Path.Combine(Path.GetTempPath(), $"inmemory-guard-tests-{Guid.NewGuid():N}");

    public void Dispose()
    {
        if (Directory.Exists(_directory))
        {
            Directory.Delete(_directory, recursive: true);
        }
    }

    [Fact]
    public async Task GetAsync_NullKey_ThrowsArgumentNullException()
    {
        await using var vault = new InMemorySecretsVault();

        Assert.Throws<ArgumentNullException>(() => { _ = vault.GetAsync(null!); });
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("\t")]
    public async Task GetAsync_EmptyOrWhitespaceKey_ThrowsArgumentException(string key)
    {
        await using var vault = new InMemorySecretsVault();

        Assert.Throws<ArgumentException>(() => { _ = vault.GetAsync(key); });
    }

    [Fact]
    public async Task RemoveAsync_NullKey_ThrowsArgumentNullException()
    {
        await using var vault = new InMemorySecretsVault();

        Assert.Throws<ArgumentNullException>(() => { _ = vault.RemoveAsync(null!); });
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("\t")]
    public async Task RemoveAsync_EmptyOrWhitespaceKey_ThrowsArgumentException(string key)
    {
        await using var vault = new InMemorySecretsVault();

        Assert.Throws<ArgumentException>(() => { _ = vault.RemoveAsync(key); });
    }

    [Fact]
    public async Task SetAsync_NullKey_ThrowsArgumentNullException()
    {
        await using var vault = new InMemorySecretsVault();

        Assert.Throws<ArgumentNullException>(() => { _ = vault.SetAsync(null!, "value"); });
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("\t")]
    public async Task SetAsync_EmptyOrWhitespaceKey_ThrowsArgumentException(string key)
    {
        await using var vault = new InMemorySecretsVault();

        Assert.Throws<ArgumentException>(() => { _ = vault.SetAsync(key, "value"); });
    }

    [Fact]
    public async Task SetAsync_NullValue_ThrowsArgumentNullException_AndDoesNotStoreKey()
    {
        await using var vault = new InMemorySecretsVault();

        Assert.Throws<ArgumentNullException>(() => { _ = vault.SetAsync("key", null!); });

        Assert.Empty(await vault.ListKeysAsync());
    }

    [Fact]
    public async Task RotateAsync_NullPassphrase_ThrowsArgumentNullException()
    {
        await using var vault = new InMemorySecretsVault();

        Assert.Throws<ArgumentNullException>(() => { _ = vault.RotateAsync(null!); });
    }

    [Fact]
    public async Task RotateAsync_EmptyPassphrase_ThrowsArgumentException()
    {
        await using var vault = new InMemorySecretsVault();

        Assert.Throws<ArgumentException>(() => { _ = vault.RotateAsync(string.Empty); });
    }

    [Theory]
    [InlineData(nameof(InMemorySecretsVault.GetAsync))]
    [InlineData(nameof(InMemorySecretsVault.SetAsync))]
    [InlineData(nameof(InMemorySecretsVault.RemoveAsync))]
    [InlineData(nameof(InMemorySecretsVault.ListKeysAsync))]
    [InlineData(nameof(InMemorySecretsVault.RotateAsync))]
    public async Task Operation_CancelledToken_ThrowsOperationCanceledException(string operation)
    {
        await using var vault = new InMemorySecretsVault();
        var cancelled = new CancellationToken(canceled: true);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Invoke(vault, operation, cancelled));
    }

    [Fact]
    public async Task SetAsync_CancelledToken_DoesNotStore()
    {
        await using var vault = new InMemorySecretsVault();
        var cancelled = new CancellationToken(canceled: true);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => vault.SetAsync("key", "value", cancelled));

        Assert.Empty(await vault.ListKeysAsync());
    }

    [Fact]
    public async Task ListKeysAsync_ReturnsSnapshot_NotLiveView()
    {
        await using var vault = new InMemorySecretsVault();
        await vault.SetAsync("alpha", "one");

        var keys = await vault.ListKeysAsync();

        await vault.SetAsync("beta", "two");
        await vault.RemoveAsync("alpha");

        Assert.Equal(AlphaOnly, keys);
    }

    [Fact]
    public async Task SetAsync_EmptyStringValue_Allowed()
    {
        await using var vault = new InMemorySecretsVault();

        await vault.SetAsync("key", string.Empty);

        Assert.Equal(string.Empty, await vault.GetAsync("key"));
    }

    [Fact]
    public async Task GetAsync_KeyDifferingOnlyByCase_ReturnsNull()
    {
        await using var vault = new InMemorySecretsVault();
        await vault.SetAsync("Alpha", "one");

        Assert.Null(await vault.GetAsync("alpha"));
        Assert.Equal("one", await vault.GetAsync("Alpha"));
    }

    [Fact]
    public async Task Parity_SameSequence_MatchesFileSecretsVault()
    {
        await using var inMemory = new InMemorySecretsVault();
        await using var file = await OpenFileVaultAsync();

        var inMemoryResults = await RunSequenceAsync(inMemory);
        var fileResults = await RunSequenceAsync(file);

        Assert.Equal(fileResults, inMemoryResults);
    }

    private static Task Invoke(InMemorySecretsVault vault, string operation, CancellationToken cancellationToken)
    {
        return operation switch
        {
            nameof(InMemorySecretsVault.GetAsync) => vault.GetAsync("key", cancellationToken),
            nameof(InMemorySecretsVault.SetAsync) => vault.SetAsync("key", "value", cancellationToken),
            nameof(InMemorySecretsVault.RemoveAsync) => vault.RemoveAsync("key", cancellationToken),
            nameof(InMemorySecretsVault.ListKeysAsync) => vault.ListKeysAsync(cancellationToken),
            nameof(InMemorySecretsVault.RotateAsync) => vault.RotateAsync(Passphrase, cancellationToken),
            _ => throw new ArgumentOutOfRangeException(nameof(operation), operation, null),
        };
    }

    private static async Task<List<object?>> RunSequenceAsync(ISecretsVault vault)
    {
        var results = new List<object?>();

        await vault.SetAsync("beta", "2");
        await vault.SetAsync("alpha", "1");
        await vault.SetAsync("alpha", "one");
        await vault.SetAsync("empty", string.Empty);

        results.Add(await vault.GetAsync("alpha"));
        results.Add(await vault.GetAsync("missing"));
        results.Add(await vault.GetAsync("empty"));
        results.Add(await vault.GetAsync("Alpha"));
        results.Add((await vault.ListKeysAsync()).ToArray());

        results.Add(await vault.RemoveAsync("alpha"));
        results.Add(await vault.RemoveAsync("alpha"));
        results.Add(await vault.RemoveAsync("missing"));

        results.Add(await vault.GetAsync("alpha"));
        results.Add((await vault.ListKeysAsync()).ToArray());

        return results;
    }

    private async Task<FileSecretsVault> OpenFileVaultAsync()
    {
        var options = new SecretsVaultOptions
        {
            FilePath = Path.Combine(_directory, "vault.json"),
            Passphrase = Passphrase,
            KeyDerivation = new Pbkdf2KeyDerivation(iterations: 1_000),
        };

        return await FileSecretsVault.OpenAsync(options);
    }
}
