namespace DotnetSecretsVault.Tests;

public sealed class VaultFileStoreTests : IDisposable
{
    private static readonly byte[] InitialContent = "initial-vault-contents"u8.ToArray();
    private static readonly byte[] UpdatedContent = "updated-vault-contents"u8.ToArray();

    private readonly string _directory = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"));

    private string VaultPath => Path.Combine(_directory, "vault.json");

    public void Dispose()
    {
        if (Directory.Exists(_directory))
        {
            Directory.Delete(_directory, recursive: true);
        }
    }

    [Fact]
    public async Task ReadAsync_MissingFile_ReturnsNull()
    {
        var store = new VaultFileStore(VaultPath, atomicWrites: true);

        var content = await store.ReadAsync(CancellationToken.None);

        Assert.Null(content);
    }

    [Fact]
    public async Task ReadAsync_FileLargerThanLimit_ThrowsVaultException()
    {
        Directory.CreateDirectory(_directory);
        await File.WriteAllBytesAsync(VaultPath, new byte[2048]);
        var store = new VaultFileStore(VaultPath, atomicWrites: true, maxBytes: 1024);

        await Assert.ThrowsAsync<VaultException>(() => store.ReadAsync(CancellationToken.None));
    }

    [Fact]
    public async Task ReadAsync_FileExactlyAtLimit_ReturnsBytes()
    {
        Directory.CreateDirectory(_directory);
        var contents = new byte[1024];
        Random.Shared.NextBytes(contents);
        await File.WriteAllBytesAsync(VaultPath, contents);
        var store = new VaultFileStore(VaultPath, atomicWrites: true, maxBytes: 1024);

        var content = await store.ReadAsync(CancellationToken.None);

        Assert.Equal(contents, content);
    }

    [Fact]
    public async Task ReadAsync_EmptyFile_ReturnsEmptyArray()
    {
        Directory.CreateDirectory(_directory);
        await File.WriteAllBytesAsync(VaultPath, []);
        var store = new VaultFileStore(VaultPath, atomicWrites: true);

        var content = await store.ReadAsync(CancellationToken.None);

        Assert.Empty(content!);
    }

    [Fact]
    public async Task WriteAsync_ThenReadAsync_RoundTrips()
    {
        var store = new VaultFileStore(VaultPath, atomicWrites: true);

        await store.WriteAsync(InitialContent, CancellationToken.None);
        var content = await store.ReadAsync(CancellationToken.None);

        Assert.Equal(InitialContent, content);
    }

    [Fact]
    public async Task WriteAsync_Atomic_LeavesNoTempFiles()
    {
        var store = new VaultFileStore(VaultPath, atomicWrites: true);

        await store.WriteAsync(InitialContent, CancellationToken.None);

        var files = Directory.GetFiles(_directory);
        var remaining = Assert.Single(files);
        Assert.Equal(VaultPath, remaining);
    }

    [Fact]
    public async Task WriteAsync_Atomic_OverwritesExisting()
    {
        var store = new VaultFileStore(VaultPath, atomicWrites: true);
        await store.WriteAsync(InitialContent, CancellationToken.None);

        await store.WriteAsync(UpdatedContent, CancellationToken.None);

        Assert.Equal(UpdatedContent, await File.ReadAllBytesAsync(VaultPath));
        Assert.Equal(UpdatedContent, await store.ReadAsync(CancellationToken.None));
    }

    [Fact]
    public async Task WriteAsync_NonAtomic_WritesFile()
    {
        var store = new VaultFileStore(VaultPath, atomicWrites: false);

        await store.WriteAsync(InitialContent, CancellationToken.None);

        Assert.True(File.Exists(VaultPath));
        Assert.Equal(InitialContent, await File.ReadAllBytesAsync(VaultPath));
        Assert.Single(Directory.GetFiles(_directory));
    }

    [Fact]
    public async Task WriteAsync_CreatesMissingParentDirectory()
    {
        var nestedPath = Path.Combine(_directory, "nested", "deeper", "vault.json");
        var store = new VaultFileStore(nestedPath, atomicWrites: true);

        await store.WriteAsync(InitialContent, CancellationToken.None);

        Assert.True(File.Exists(nestedPath));
        Assert.Equal(InitialContent, await File.ReadAllBytesAsync(nestedPath));
    }

    [Fact]
    public async Task Exists_ReflectsFileState()
    {
        var store = new VaultFileStore(VaultPath, atomicWrites: true);
        Assert.False(store.Exists);

        await store.WriteAsync(InitialContent, CancellationToken.None);
        Assert.True(store.Exists);

        File.Delete(VaultPath);
        Assert.False(store.Exists);
    }
}
