namespace DotnetSecretsVault;

/// <summary>
/// Owns all file-system access for <see cref="FileSecretsVault"/>: reading the vault file and
/// replacing it on write, optionally through a temporary file so a crash never leaves a half-written vault.
/// </summary>
/// <param name="path">Path to the vault file.</param>
/// <param name="atomicWrites">
/// When <c>true</c>, writes go to a sibling temporary file that is then moved over <paramref name="path"/>.
/// When <c>false</c>, the vault file is written in place.
/// </param>
/// <param name="maxBytes">
/// Largest vault file, in bytes, that <see cref="ReadAsync"/> will load. Larger files are rejected with a
/// <see cref="VaultException"/> before their contents are buffered.
/// </param>
internal sealed class VaultFileStore(string path, bool atomicWrites, long maxBytes = VaultFileStore.MaxVaultFileBytes)
{
    /// <summary>
    /// Default upper bound, in bytes, on the vault file size that is read into memory (64 MiB).
    /// </summary>
    internal const long MaxVaultFileBytes = 64L * 1024 * 1024;

    /// <summary>
    /// Gets a value indicating whether the vault file currently exists on disk.
    /// </summary>
    public bool Exists => File.Exists(path);

    /// <summary>
    /// Reads the raw bytes of the vault file.
    /// </summary>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>The file contents, or <c>null</c> when the vault file does not exist.</returns>
    /// <exception cref="VaultException">
    /// Thrown when the file exists but cannot be read, or is larger than the configured maximum size.
    /// </exception>
    public async Task<byte[]?> ReadAsync(CancellationToken cancellationToken)
    {
        if (!Exists)
        {
            return null;
        }

        try
        {
            await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 4096, FileOptions.Asynchronous | FileOptions.SequentialScan);
            if (stream.CanSeek && stream.Length > maxBytes)
            {
                throw new VaultException($"Vault file '{path}' is larger than {maxBytes} bytes");
            }

            using var buffer = new MemoryStream(stream.CanSeek ? (int)Math.Min(stream.Length, maxBytes) : 0);
            var chunk = new byte[81920];
            int read;
            while ((read = await stream.ReadAsync(chunk, cancellationToken)) > 0)
            {
                if (buffer.Length + read > maxBytes)
                {
                    throw new VaultException($"Vault file '{path}' is larger than {maxBytes} bytes");
                }

                buffer.Write(chunk, 0, read);
            }

            return buffer.ToArray();
        }
        catch (FileNotFoundException)
        {
            // The file was removed after the existence check; treat it as missing.
            return null;
        }
        catch (DirectoryNotFoundException)
        {
            return null;
        }
        catch (IOException ex)
        {
            throw new VaultException($"Cannot read vault file '{path}'", ex);
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new VaultException($"Cannot read vault file '{path}'", ex);
        }
    }

    /// <summary>
    /// Writes the vault file, creating its parent directory if needed.
    /// </summary>
    /// <param name="content">The complete vault file contents to write.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>A task that completes once the contents are flushed to disk and in place.</returns>
    /// <exception cref="VaultException">Thrown when the file or its directory cannot be written.</exception>
    public async Task WriteAsync(byte[] content, CancellationToken cancellationToken)
    {
        try
        {
            var fullPath = Path.GetFullPath(path);
            var directory = Path.GetDirectoryName(fullPath);
            if (!string.IsNullOrEmpty(directory))
            {
                Directory.CreateDirectory(directory);
            }

            if (atomicWrites)
            {
                await WriteAtomicAsync(fullPath, content, cancellationToken);
            }
            else
            {
                await WriteContentAsync(fullPath, FileMode.Create, content, cancellationToken);
            }
        }
        catch (IOException ex)
        {
            throw new VaultException($"Cannot write vault file '{path}'", ex);
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new VaultException($"Cannot write vault file '{path}'", ex);
        }
    }

    /// <summary>
    /// Writes <paramref name="content"/> to a uniquely named temporary file beside <paramref name="fullPath"/>
    /// and moves it over the target. The temporary file is removed if anything fails before the move succeeds.
    /// </summary>
    private static async Task WriteAtomicAsync(string fullPath, byte[] content, CancellationToken cancellationToken)
    {
        var tempPath = $"{fullPath}.tmp-{Guid.NewGuid()}";

        try
        {
            await WriteContentAsync(tempPath, FileMode.CreateNew, content, cancellationToken);
            File.Move(tempPath, fullPath, overwrite: true);
        }
        finally
        {
            DeleteIfExists(tempPath);
        }
    }

    /// <summary>
    /// Writes <paramref name="content"/> to <paramref name="fullPath"/> and flushes it through to the storage device.
    /// </summary>
    private static async Task WriteContentAsync(string fullPath, FileMode mode, byte[] content, CancellationToken cancellationToken)
    {
        await using var stream = new FileStream(fullPath, mode, FileAccess.Write, FileShare.None, bufferSize: 4096, FileOptions.Asynchronous);
        await stream.WriteAsync(content, cancellationToken);
        await stream.FlushAsync(cancellationToken);
        stream.Flush(flushToDisk: true);
    }

    /// <summary>
    /// Deletes a leftover temporary file. Failures are ignored so that cleanup never hides the original error.
    /// </summary>
    private static void DeleteIfExists(string tempPath)
    {
        try
        {
            if (File.Exists(tempPath))
            {
                File.Delete(tempPath);
            }
        }
        catch (IOException)
        {
            // Best effort: the original failure is more useful to the caller than a cleanup failure.
        }
        catch (UnauthorizedAccessException)
        {
            // Best effort: see above.
        }
    }
}
