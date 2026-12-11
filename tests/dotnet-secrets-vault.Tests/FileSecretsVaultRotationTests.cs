namespace DotnetSecretsVault.Tests;

public sealed class FileSecretsVaultRotationTests : IDisposable
{
    private const string OldPassphrase = "test-old-passphrase-not-a-secret";
    private const string NewPassphrase = "test-new-passphrase-not-a-secret";
    private const string WrongPassphrase = "definitely-the-wrong-passphrase";

    private readonly string _directory = Path.Combine(Path.GetTempPath(), $"vault-rotation-tests-{Guid.NewGuid():N}");

    public void Dispose()
    {
        if (Directory.Exists(_directory))
        {
            Directory.Delete(_directory, recursive: true);
        }
    }

    [Fact]
    public async Task RotateAsync_ThenReopenWithNewPassphrase_ReadsAllSecrets()
    {
        var options = CreateOptions(OldPassphrase);
        await SeedAsync(options);
        await RotateVaultAsync(options, NewPassphrase);

        await using var reopened = await FileSecretsVault.OpenAsync(CreateOptions(NewPassphrase));

        Assert.Equal("one", await reopened.GetAsync("alpha"));
        Assert.Equal("two", await reopened.GetAsync("beta"));
        Assert.Equal("three", await reopened.GetAsync("gamma"));
    }

    [Fact]
    public async Task RotateAsync_ThenReopenWithOldPassphrase_ThrowsVaultException()
    {
        var options = CreateOptions(OldPassphrase);
        await SeedAsync(options);
        await RotateVaultAsync(options, NewPassphrase);

        await Assert.ThrowsAsync<VaultException>(() => FileSecretsVault.OpenAsync(CreateOptions(OldPassphrase)));
    }

    [Fact]
    public async Task OpenAsync_WrongPassphrase_ThrowsVaultException()
    {
        var options = CreateOptions(OldPassphrase);
        await SeedAsync(options);

        var ex = await Assert.ThrowsAsync<VaultException>(() => FileSecretsVault.OpenAsync(CreateOptions(WrongPassphrase)));

        Assert.DoesNotContain(WrongPassphrase, ex.Message);
    }

    [Fact]
    public async Task OpenAsync_CorruptedFile_ThrowsVaultException()
    {
        var options = CreateOptions(OldPassphrase);
        await SeedAsync(options);
        await File.WriteAllTextAsync(options.FilePath, "{not json");

        await Assert.ThrowsAsync<VaultException>(() => FileSecretsVault.OpenAsync(options));
    }

    [Fact]
    public async Task OpenAsync_TamperedSecretBlob_GetThrowsVaultException()
    {
        var options = CreateOptions(OldPassphrase);
        await SeedAsync(options);
        await TamperWithSecretAsync(options.FilePath, "alpha");

        await using var vault = await FileSecretsVault.OpenAsync(options);

        await Assert.ThrowsAsync<VaultException>(() => vault.GetAsync("alpha"));
    }

    [Fact]
    public async Task RotateAsync_ChangesSaltInHeader()
    {
        var options = CreateOptions(OldPassphrase);
        await SeedAsync(options);
        var before = VaultDocument.Deserialize(await File.ReadAllBytesAsync(options.FilePath));

        await RotateVaultAsync(options, NewPassphrase);
        var after = VaultDocument.Deserialize(await File.ReadAllBytesAsync(options.FilePath));

        Assert.NotEqual(before.Header.Salt, after.Header.Salt);
    }

    [Fact]
    public async Task RotateAsync_OpenedWithDifferentKeyLength_KeepsFileKeyLength()
    {
        var options = CreateOptions(OldPassphrase);
        options.KeyLength = 16;
        await using (var vault = await FileSecretsVault.OpenAsync(options))
        {
            await vault.SetAsync("A", "x");
        }

        var reopenOptions = CreateOptions(OldPassphrase);
        reopenOptions.KeyLength = 32;
        await RotateVaultAsync(reopenOptions, NewPassphrase);

        var document = VaultDocument.Deserialize(await File.ReadAllBytesAsync(options.FilePath));
        Assert.Equal(16, document.Header.KeyLength);

        await using var reopened = await FileSecretsVault.OpenAsync(CreateOptions(NewPassphrase));
        Assert.Equal("x", await reopened.GetAsync("A"));
    }

    [Fact]
    public async Task RotateAsync_DefaultKeyLength_Stays32()
    {
        var options = CreateOptions(OldPassphrase);
        await SeedAsync(options);

        await RotateVaultAsync(options, NewPassphrase);

        var document = VaultDocument.Deserialize(await File.ReadAllBytesAsync(options.FilePath));
        Assert.Equal(32, document.Header.KeyLength);
    }

    [Fact]
    public async Task DisposeAsync_ThenGetAsync_ThrowsObjectDisposedException()
    {
        var options = CreateOptions(OldPassphrase);
        await SeedAsync(options);
        var vault = await FileSecretsVault.OpenAsync(options);

        await vault.DisposeAsync();

        await Assert.ThrowsAsync<ObjectDisposedException>(() => vault.GetAsync("alpha"));
    }

    [Fact]
    public async Task DisposeAsync_Twice_DoesNotThrow()
    {
        var options = CreateOptions(OldPassphrase);
        await SeedAsync(options);
        var vault = await FileSecretsVault.OpenAsync(options);

        await vault.DisposeAsync();
        var ex = await Record.ExceptionAsync(() => vault.DisposeAsync().AsTask());

        Assert.Null(ex);
    }

    private SecretsVaultOptions CreateOptions(string passphrase) => new()
    {
        FilePath = Path.Combine(_directory, "vault.json"),
        Passphrase = passphrase,
        KeyDerivation = new Pbkdf2KeyDerivation(iterations: 1_000),
    };

    /// <summary>
    /// Creates the vault file and stores three known secrets, then closes it.
    /// </summary>
    private static async Task SeedAsync(SecretsVaultOptions options)
    {
        await using var vault = await FileSecretsVault.OpenAsync(options);

        await vault.SetAsync("alpha", "one");
        await vault.SetAsync("beta", "two");
        await vault.SetAsync("gamma", "three");
    }

    /// <summary>
    /// Opens the vault with <paramref name="options"/>, rotates it to <paramref name="newPassphrase"/> and closes it.
    /// </summary>
    private static async Task RotateVaultAsync(SecretsVaultOptions options, string newPassphrase)
    {
        await using var vault = await FileSecretsVault.OpenAsync(options);

        await vault.RotateAsync(newPassphrase);
    }

    /// <summary>
    /// Flips a bit in the authentication tag of one secret blob so that decryption fails authentication,
    /// while the file itself still parses as a valid vault document.
    /// </summary>
    private static async Task TamperWithSecretAsync(string filePath, string key)
    {
        var document = VaultDocument.Deserialize(await File.ReadAllBytesAsync(filePath));
        var blob = Convert.FromBase64String(document.Secrets[key]);
        blob[^1] ^= 0x01;

        var secrets = new Dictionary<string, string>(document.Secrets, StringComparer.Ordinal)
        {
            [key] = Convert.ToBase64String(blob),
        };
        var tampered = new VaultDocument { Header = document.Header, Secrets = secrets };

        await File.WriteAllBytesAsync(filePath, tampered.Serialize());
    }
}
