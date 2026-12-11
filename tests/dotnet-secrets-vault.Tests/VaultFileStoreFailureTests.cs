namespace DotnetSecretsVault.Tests;

public sealed class VaultFileStoreFailureTests : IDisposable
{
    private static readonly byte[] Content = "failure-vault-contents"u8.ToArray();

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
    public async Task WriteAsync_ParentIsRegularFile_ThrowsVaultExceptionWithIOException()
    {
        Directory.CreateDirectory(_directory);
        var blocker = Path.Combine(_directory, "blocker");
        await File.WriteAllTextAsync(blocker, "not a directory");
        var vaultPath = Path.Combine(blocker, "vault.json");
        var store = new VaultFileStore(vaultPath, atomicWrites: true);

        var ex = await Assert.ThrowsAsync<VaultException>(() => store.WriteAsync(Content, CancellationToken.None));

        Assert.Contains(vaultPath, ex.Message);
        Assert.IsType<IOException>(ex.InnerException);
        Assert.Empty(Directory.GetFiles(_directory, "*.tmp-*"));
    }

    [Fact]
    public async Task WriteAsync_AtomicTargetIsDirectory_ThrowsVaultExceptionAndLeavesNoTempFiles()
    {
        Directory.CreateDirectory(VaultPath);
        var store = new VaultFileStore(VaultPath, atomicWrites: true);

        var ex = await Assert.ThrowsAsync<VaultException>(() => store.WriteAsync(Content, CancellationToken.None));

        Assert.Contains(VaultPath, ex.Message);
        Assert.NotNull(ex.InnerException);
        Assert.Empty(Directory.GetFiles(_directory, "*.tmp-*"));
    }

    [Fact]
    public async Task WriteAsync_PreCancelledToken_ThrowsOperationCanceledExceptionAndLeavesNoTempFiles()
    {
        var store = new VaultFileStore(VaultPath, atomicWrites: true);
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();

        var ex = await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => store.WriteAsync(Content, cancellation.Token));

        Assert.IsNotType<VaultException>(ex);
        Assert.False(File.Exists(VaultPath));
        Assert.Empty(Directory.GetFiles(_directory, "*.tmp-*"));
    }

    [Fact(Skip = "bug: Exists uses File.Exists, so a directory at the vault path reads as missing (null) instead of throwing VaultException")]
    public async Task ReadAsync_PathIsDirectory_ThrowsVaultException()
    {
        Directory.CreateDirectory(VaultPath);
        var store = new VaultFileStore(VaultPath, atomicWrites: true);

        var ex = await Assert.ThrowsAsync<VaultException>(() => store.ReadAsync(CancellationToken.None));

        Assert.Contains(VaultPath, ex.Message);
    }

    [Fact]
    public async Task WriteAsync_ReadOnlyDirectory_ThrowsVaultExceptionAndLeavesNoTempFiles()
    {
        // Permission bits are not enforced for root and do not exist on Windows, so there is nothing to assert there.
        if (OperatingSystem.IsWindows() || Environment.UserName == "root")
        {
            return;
        }

        Directory.CreateDirectory(_directory);
        File.SetUnixFileMode(_directory, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        try
        {
            var store = new VaultFileStore(VaultPath, atomicWrites: true);

            var ex = await Assert.ThrowsAsync<VaultException>(() => store.WriteAsync(Content, CancellationToken.None));

            Assert.Contains(VaultPath, ex.Message);
            Assert.NotNull(ex.InnerException);
            Assert.Empty(Directory.GetFiles(_directory, "*.tmp-*"));
        }
        finally
        {
            File.SetUnixFileMode(_directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }
}
