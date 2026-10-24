namespace DotnetSecretsVault.Tests;

public sealed class FileSecretsVaultOpenAsyncTests : IDisposable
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
    public async Task OpenAsync_MissingFileAndCreateIfMissing_CreatesVaultFile()
    {
        var options = CreateOptions();

        _ = await FileSecretsVault.OpenAsync(options);

        Assert.True(File.Exists(options.FilePath));
    }

    [Fact]
    public async Task OpenAsync_MissingFileAndCreateDisabled_ThrowsVaultException()
    {
        var options = CreateOptions();
        options.CreateIfMissing = false;

        var ex = await Assert.ThrowsAsync<VaultException>(() => FileSecretsVault.OpenAsync(options));

        Assert.Contains(options.FilePath, ex.Message);
        Assert.False(File.Exists(options.FilePath));
    }

    [Fact]
    public async Task OpenAsync_ExistingFileWithCorrectPassphrase_Succeeds()
    {
        var options = CreateOptions();
        _ = await FileSecretsVault.OpenAsync(options);

        var reopened = await FileSecretsVault.OpenAsync(options);

        Assert.NotNull(reopened);
    }

    [Fact]
    public async Task OpenAsync_ExistingFileWithWrongPassphrase_ThrowsVaultException()
    {
        var options = CreateOptions();
        _ = await FileSecretsVault.OpenAsync(options);

        options.Passphrase = "definitely-the-wrong-passphrase";

        var ex = await Assert.ThrowsAsync<VaultException>(() => FileSecretsVault.OpenAsync(options));

        Assert.DoesNotContain(options.Passphrase, ex.Message);
    }

    [Fact]
    public async Task OpenAsync_KdfMismatch_ThrowsVaultExceptionNamingBothIds()
    {
        var options = CreateOptions();
        _ = await FileSecretsVault.OpenAsync(options);

        var mismatched = CreateOptions();
        mismatched.KeyDerivation = new OtherKeyDerivation();

        var ex = await Assert.ThrowsAsync<VaultException>(() => FileSecretsVault.OpenAsync(mismatched));

        Assert.Contains("pbkdf2-sha256", ex.Message);
        Assert.Contains("other-kdf", ex.Message);
    }

    [Fact]
    public async Task OpenAsync_NoPassphrase_ThrowsVaultException()
    {
        var options = new SecretsVaultOptions
        {
            FilePath = Path.Combine(_directory, "vault.json"),
            PassphraseEnvironmentVariable = "DOTNET_SECRETS_VAULT_TEST_UNSET_VARIABLE",
        };

        await Assert.ThrowsAsync<VaultException>(() => FileSecretsVault.OpenAsync(options));
    }

    [Fact]
    public async Task OpenAsync_NullOptions_ThrowsArgumentNullException()
    {
        await Assert.ThrowsAsync<ArgumentNullException>(() => FileSecretsVault.OpenAsync(null!));
    }

    private SecretsVaultOptions CreateOptions() => new()
    {
        FilePath = Path.Combine(_directory, "vault.json"),
        Passphrase = Passphrase,
        KeyDerivation = new Pbkdf2KeyDerivation(iterations: 1_000),
    };

    /// <summary>
    /// A KDF whose identifier differs from the one the vault was created with.
    /// </summary>
    private sealed class OtherKeyDerivation : IKeyDerivation
    {
        public string AlgorithmId => "other-kdf";

        public byte[] GenerateSalt() => new byte[16];

        public byte[] DeriveKey(ReadOnlySpan<char> passphrase, ReadOnlySpan<byte> salt, int keyLength) => new byte[keyLength];
    }
}
