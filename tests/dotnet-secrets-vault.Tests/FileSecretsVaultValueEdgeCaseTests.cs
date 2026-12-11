using System.Text;

namespace DotnetSecretsVault.Tests;

public sealed class FileSecretsVaultValueEdgeCaseTests : IAsyncLifetime
{
    private const string Passphrase = "test-passphrase";

    private readonly string _filePath = Path.Combine(Path.GetTempPath(), $"vault-edge-{Guid.NewGuid():N}.vault");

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
    public async Task SetAsync_EmptyValue_RoundTripsAsEmptyNotNull()
    {
        await using (var vault = await FileSecretsVault.OpenAsync(CreateOptions()))
        {
            await vault.SetAsync("empty", string.Empty);
        }

        await using var reopened = await FileSecretsVault.OpenAsync(CreateOptions());

        var actual = await reopened.GetAsync("empty");

        Assert.NotNull(actual);
        Assert.Equal(string.Empty, actual);
    }

    [Fact]
    public async Task SetAsync_OneMebibyteValue_RoundTrips()
    {
        var value = string.Concat(Enumerable.Repeat("0123456789abcdef", 1024 * 1024 / 16));
        Assert.Equal(1024 * 1024, value.Length);

        await using (var vault = await FileSecretsVault.OpenAsync(CreateOptions()))
        {
            await vault.SetAsync("large", value);
        }

        await using var reopened = await FileSecretsVault.OpenAsync(CreateOptions());

        var actual = await reopened.GetAsync("large");

        Assert.NotNull(actual);
        Assert.True(string.Equals(value, actual, StringComparison.Ordinal), "1 MiB value did not round-trip intact");
    }

    [Fact]
    public async Task SetAsync_UnicodeValue_RoundTrips()
    {
        const string value = "Пароль密码😀";

        await using (var vault = await FileSecretsVault.OpenAsync(CreateOptions()))
        {
            await vault.SetAsync("unicode-value", value);
        }

        await using var reopened = await FileSecretsVault.OpenAsync(CreateOptions());

        Assert.Equal(value, await reopened.GetAsync("unicode-value"));
    }

    [Fact]
    public async Task SetAsync_UnicodeKey_RoundTrips()
    {
        const string key = "пароль-密钥-😀";

        await using (var vault = await FileSecretsVault.OpenAsync(CreateOptions()))
        {
            await vault.SetAsync(key, "value-under-unicode-key");
        }

        await using var reopened = await FileSecretsVault.OpenAsync(CreateOptions());

        Assert.Equal("value-under-unicode-key", await reopened.GetAsync(key));
        Assert.Equal([key], await reopened.ListKeysAsync());
    }

    [Theory]
    [InlineData("a:b")]
    [InlineData("a/b")]
    [InlineData("a\\b")]
    [InlineData("a.b")]
    [InlineData("a\"b")]
    public async Task SetAsync_KeysWithSeparatorsAndQuotes_RoundTrip(string key)
    {
        await using (var vault = await FileSecretsVault.OpenAsync(CreateOptions()))
        {
            await vault.SetAsync(key, "value-for-special-key");
        }

        await using var reopened = await FileSecretsVault.OpenAsync(CreateOptions());

        Assert.Equal("value-for-special-key", await reopened.GetAsync(key));
    }

    [Fact]
    public async Task SetAsync_KeysDifferingByPadding_AreDistinct()
    {
        await using (var vault = await FileSecretsVault.OpenAsync(CreateOptions()))
        {
            await vault.SetAsync(" a", "leading");
            await vault.SetAsync("a", "plain");
            await vault.SetAsync("a ", "trailing");
        }

        await using var reopened = await FileSecretsVault.OpenAsync(CreateOptions());

        Assert.Equal("leading", await reopened.GetAsync(" a"));
        Assert.Equal("plain", await reopened.GetAsync("a"));
        Assert.Equal("trailing", await reopened.GetAsync("a "));
        Assert.Equal([" a", "a", "a "], await reopened.ListKeysAsync());
    }

    [Fact]
    public async Task SetAsync_ValueWithNulAndNewlines_RoundTrips()
    {
        const string value = "line1\nline2\r\nnul:\0:end\t\u0001";

        await using (var vault = await FileSecretsVault.OpenAsync(CreateOptions()))
        {
            await vault.SetAsync("multiline", value);
        }

        await using var reopened = await FileSecretsVault.OpenAsync(CreateOptions());

        Assert.Equal(value, await reopened.GetAsync("multiline"));
    }

    [Fact]
    public async Task ListKeysAsync_UsesOrdinalOrder()
    {
        await using var vault = await FileSecretsVault.OpenAsync(CreateOptions());
        await vault.SetAsync("á", "1");
        await vault.SetAsync("a", "2");
        await vault.SetAsync("B", "3");

        var keys = await vault.ListKeysAsync();

        Assert.Equal(["B", "a", "á"], keys);
    }

    [Fact]
    public async Task VaultFile_DoesNotContainUnicodeValueUtf8Bytes()
    {
        const string value = "Пароль密码😀";
        var valueBytes = Encoding.UTF8.GetBytes(value);

        await using (var vault = await FileSecretsVault.OpenAsync(CreateOptions()))
        {
            await vault.SetAsync("unicode-leak-check", value);
        }

        var fileBytes = await File.ReadAllBytesAsync(_filePath);

        Assert.NotEmpty(fileBytes);
        Assert.Equal(-1, fileBytes.AsSpan().IndexOf(valueBytes));
    }

    private SecretsVaultOptions CreateOptions() => new()
    {
        FilePath = _filePath,
        Passphrase = Passphrase,
        KeyDerivation = new Pbkdf2KeyDerivation(1_000),
    };
}
