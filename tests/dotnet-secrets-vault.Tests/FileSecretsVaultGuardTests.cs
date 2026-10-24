namespace DotnetSecretsVault.Tests;

/// <summary>
/// Verifies that invalid arguments are rejected synchronously, before any work is started,
/// so the exception is thrown directly rather than wrapped in the returned <see cref="Task"/>.
/// </summary>
public sealed class FileSecretsVaultGuardTests : IDisposable
{
    private const string Passphrase = "test-passphrase-not-a-secret";

    private readonly string _directory = Path.Combine(Path.GetTempPath(), $"vault-guard-tests-{Guid.NewGuid():N}");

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
        await using var vault = await OpenVaultAsync();

        Assert.Throws<ArgumentNullException>(() => { _ = vault.GetAsync(null!); });
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("\t")]
    public async Task GetAsync_EmptyOrWhitespaceKey_ThrowsArgumentException(string key)
    {
        await using var vault = await OpenVaultAsync();

        Assert.Throws<ArgumentException>(() => { _ = vault.GetAsync(key); });
    }

    [Fact]
    public async Task RemoveAsync_NullKey_ThrowsArgumentNullException()
    {
        await using var vault = await OpenVaultAsync();

        Assert.Throws<ArgumentNullException>(() => { _ = vault.RemoveAsync(null!); });
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("\t")]
    public async Task RemoveAsync_EmptyOrWhitespaceKey_ThrowsArgumentException(string key)
    {
        await using var vault = await OpenVaultAsync();

        Assert.Throws<ArgumentException>(() => { _ = vault.RemoveAsync(key); });
    }

    [Fact]
    public async Task SetAsync_NullKey_ThrowsArgumentNullException()
    {
        await using var vault = await OpenVaultAsync();

        Assert.Throws<ArgumentNullException>(() => { _ = vault.SetAsync(null!, "value"); });
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("\t")]
    public async Task SetAsync_EmptyOrWhitespaceKey_ThrowsArgumentException(string key)
    {
        await using var vault = await OpenVaultAsync();

        Assert.Throws<ArgumentException>(() => { _ = vault.SetAsync(key, "value"); });
    }

    [Fact]
    public async Task SetAsync_NullValue_ThrowsArgumentNullException()
    {
        await using var vault = await OpenVaultAsync();

        Assert.Throws<ArgumentNullException>(() => { _ = vault.SetAsync("key", null!); });
    }

    [Fact]
    public async Task SetAsync_NullValue_DoesNotPersistKey()
    {
        await using var vault = await OpenVaultAsync();

        Assert.Throws<ArgumentNullException>(() => { _ = vault.SetAsync("key", null!); });

        Assert.Empty(await vault.ListKeysAsync());
    }

    [Fact]
    public async Task RotateAsync_NullPassphrase_ThrowsArgumentNullException()
    {
        await using var vault = await OpenVaultAsync();

        Assert.Throws<ArgumentNullException>(() => { _ = vault.RotateAsync(null!); });
    }

    [Fact]
    public async Task RotateAsync_EmptyPassphrase_ThrowsArgumentException()
    {
        await using var vault = await OpenVaultAsync();

        Assert.Throws<ArgumentException>(() => { _ = vault.RotateAsync(string.Empty); });
    }

    [Fact]
    public void OpenAsync_NullOptions_ThrowsArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>(() => { _ = FileSecretsVault.OpenAsync(null!); });
    }

    private async Task<FileSecretsVault> OpenVaultAsync()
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
