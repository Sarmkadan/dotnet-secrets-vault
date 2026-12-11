namespace DotnetSecretsVault.Tests;

public sealed class FileSecretsVaultKdfIterationsTests : IDisposable
{
    private const string Passphrase = "test-kdf-iterations-passphrase-not-a-secret";

    private readonly string _directory = Path.Combine(Path.GetTempPath(), $"vault-kdf-iterations-tests-{Guid.NewGuid():N}");

    public void Dispose()
    {
        if (Directory.Exists(_directory))
        {
            Directory.Delete(_directory, recursive: true);
        }
    }

    [Fact]
    public async Task OpenAsync_HeaderIterationsDifferFromConfigured_UsesHeaderIterations()
    {
        var created = CreateOptions(new Pbkdf2KeyDerivation(2_000));
        await using (var vault = await FileSecretsVault.OpenAsync(created))
        {
            await vault.SetAsync("A", "x");
        }

        await using var reopened = await FileSecretsVault.OpenAsync(CreateOptions(new Pbkdf2KeyDerivation(5_000)));

        Assert.Equal("x", await reopened.GetAsync("A"));
    }

    [Fact]
    public async Task RotateAsync_AfterOpenWithDifferentIterations_KeepsHeaderIterations()
    {
        var created = CreateOptions(new Pbkdf2KeyDerivation(2_000));
        await using (var vault = await FileSecretsVault.OpenAsync(created))
        {
            await vault.SetAsync("A", "x");
        }

        await using (var vault = await FileSecretsVault.OpenAsync(CreateOptions(new Pbkdf2KeyDerivation(5_000))))
        {
            await vault.RotateAsync(Passphrase + "-rotated");
        }

        var document = VaultDocument.Deserialize(await File.ReadAllBytesAsync(created.FilePath));
        Assert.Equal(2_000, document.Header.KdfIterations);
    }

    [Fact]
    public async Task OpenAsync_HeaderIterationsBelowMinimum_ThrowsVaultException()
    {
        var options = CreateOptions(new Pbkdf2KeyDerivation(2_000));
        await using (var vault = await FileSecretsVault.OpenAsync(options))
        {
            await vault.SetAsync("A", "x");
        }

        await SetHeaderIterationsAsync(options.FilePath, 10);

        var ex = await Assert.ThrowsAsync<VaultException>(() => FileSecretsVault.OpenAsync(CreateOptions(new Pbkdf2KeyDerivation(2_000))));

        Assert.Equal("Vault header has an invalid KDF iteration count 10", ex.Message);
    }

    private SecretsVaultOptions CreateOptions(Pbkdf2KeyDerivation kdf) => new()
    {
        FilePath = Path.Combine(_directory, "vault.json"),
        Passphrase = Passphrase,
        KeyDerivation = kdf,
    };

    /// <summary>
    /// Rewrites the header's <c>kdfIterations</c> in the vault file, leaving the rest of the document unchanged.
    /// </summary>
    private static async Task SetHeaderIterationsAsync(string filePath, int iterations)
    {
        var document = VaultDocument.Deserialize(await File.ReadAllBytesAsync(filePath));
        var tampered = new VaultDocument
        {
            Header = document.Header with { KdfIterations = iterations },
            Secrets = document.Secrets,
        };

        await File.WriteAllBytesAsync(filePath, tampered.Serialize());
    }
}
