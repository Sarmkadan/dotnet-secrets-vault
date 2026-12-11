namespace DotnetSecretsVault.Tests;

public sealed class Utf16GuardTests : IDisposable
{
    private const string Passphrase = "test-passphrase-not-a-secret";
    private const string LoneHighSurrogate = "\uD800";
    private const string LoneLowSurrogate = "\uDC00";

    private readonly string _directory = Path.Combine(Path.GetTempPath(), $"vault-utf16-tests-{Guid.NewGuid():N}");

    public void Dispose()
    {
        if (Directory.Exists(_directory))
        {
            Directory.Delete(_directory, recursive: true);
        }
    }

    [Fact]
    public async Task SetAsync_ValueWithLoneHighSurrogate_ThrowsArgumentException()
    {
        await using var vault = await OpenFileVaultAsync();

        var ex = Assert.Throws<ArgumentException>(() => { _ = vault.SetAsync("key", "abc" + LoneHighSurrogate); });

        Assert.Equal("value", ex.ParamName);
        Assert.DoesNotContain("abc", ex.Message);
        Assert.DoesNotContain(LoneHighSurrogate, ex.Message);
    }

    [Fact]
    public async Task SetAsync_KeyWithLoneLowSurrogate_Throws()
    {
        await using var vault = await OpenFileVaultAsync();

        var ex = Assert.Throws<ArgumentException>(() => { _ = vault.SetAsync("a" + LoneLowSurrogate, "value"); });

        Assert.Equal("key", ex.ParamName);
        Assert.DoesNotContain(LoneLowSurrogate, ex.Message);
    }

    [Fact]
    public async Task SetAsync_ValidSurrogatePair_RoundTrips()
    {
        await using var vault = await OpenFileVaultAsync();

        await vault.SetAsync("emoji😀", "😀");

        Assert.Equal("😀", await vault.GetAsync("emoji😀"));
    }

    [Fact]
    public async Task GetAsync_KeyWithLoneHighSurrogate_ThrowsArgumentException()
    {
        await using var vault = await OpenFileVaultAsync();

        var ex = Assert.Throws<ArgumentException>(() => { _ = vault.GetAsync("a" + LoneHighSurrogate); });

        Assert.Equal("key", ex.ParamName);
    }

    [Fact]
    public async Task RemoveAsync_KeyWithLoneHighSurrogate_ThrowsArgumentException()
    {
        await using var vault = await OpenFileVaultAsync();

        var ex = Assert.Throws<ArgumentException>(() => { _ = vault.RemoveAsync("a" + LoneHighSurrogate); });

        Assert.Equal("key", ex.ParamName);
    }

    [Fact]
    public async Task InMemory_SetAsync_ValueWithLoneHighSurrogate_ThrowsArgumentException()
    {
        await using var vault = new InMemorySecretsVault();

        var ex = Assert.Throws<ArgumentException>(() => { _ = vault.SetAsync("key", "abc" + LoneHighSurrogate); });

        Assert.Equal("value", ex.ParamName);
        Assert.DoesNotContain("abc", ex.Message);
        Assert.DoesNotContain(LoneHighSurrogate, ex.Message);
    }

    [Fact]
    public async Task InMemory_SetAsync_KeyWithLoneLowSurrogate_ThrowsArgumentException()
    {
        await using var vault = new InMemorySecretsVault();

        var ex = Assert.Throws<ArgumentException>(() => { _ = vault.SetAsync("a" + LoneLowSurrogate, "value"); });

        Assert.Equal("key", ex.ParamName);
    }

    [Fact]
    public async Task InMemory_SetAsync_ValidSurrogatePair_RoundTrips()
    {
        await using var vault = new InMemorySecretsVault();

        await vault.SetAsync("emoji😀", "😀");

        Assert.Equal("😀", await vault.GetAsync("emoji😀"));
    }

    [Fact]
    public async Task InMemory_GetAsync_KeyWithLoneLowSurrogate_ThrowsArgumentException()
    {
        await using var vault = new InMemorySecretsVault();

        var ex = Assert.Throws<ArgumentException>(() => { _ = vault.GetAsync("a" + LoneLowSurrogate); });

        Assert.Equal("key", ex.ParamName);
    }

    [Fact]
    public async Task InMemory_RemoveAsync_KeyWithLoneLowSurrogate_ThrowsArgumentException()
    {
        await using var vault = new InMemorySecretsVault();

        var ex = Assert.Throws<ArgumentException>(() => { _ = vault.RemoveAsync("a" + LoneLowSurrogate); });

        Assert.Equal("key", ex.ParamName);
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
