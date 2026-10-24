using System.Buffers;
using System.Security.Cryptography;
using System.Text;

namespace DotnetSecretsVault;

/// <summary>
/// PBKDF2-SHA256 implementation of <see cref="IKeyDerivation"/> and the default KDF of the vault.
/// The passphrase is encoded as UTF-8; the temporary byte copy is zeroed before returning.
/// </summary>
public sealed class Pbkdf2KeyDerivation : IKeyDerivation
{
    /// <summary>
    /// Default PBKDF2 iteration count.
    /// </summary>
    public const int DefaultIterations = 600_000;

    /// <summary>
    /// Size of the random salt produced by <see cref="GenerateSalt"/>, in bytes.
    /// </summary>
    public const int SaltSize = 16;

    /// <summary>
    /// Initializes a new instance of the <see cref="Pbkdf2KeyDerivation"/> class.
    /// </summary>
    /// <param name="iterations">PBKDF2 iteration count. Must be at least 1.</param>
    /// <exception cref="ArgumentOutOfRangeException">
    /// Thrown when <paramref name="iterations"/> is less than 1.
    /// </exception>
    public Pbkdf2KeyDerivation(int iterations = DefaultIterations)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(iterations, 1);

        Iterations = iterations;
    }

    /// <summary>
    /// Gets the number of PBKDF2 iterations used by <see cref="DeriveKey"/>.
    /// </summary>
    public int Iterations { get; }

    /// <inheritdoc />
    public string AlgorithmId => "pbkdf2-sha256";

    /// <inheritdoc />
    public byte[] GenerateSalt() => RandomNumberGenerator.GetBytes(SaltSize);

    /// <inheritdoc />
    /// <exception cref="ArgumentOutOfRangeException">
    /// Thrown when <paramref name="keyLength"/> is not a positive value supported by PBKDF2.
    /// </exception>
    public byte[] DeriveKey(ReadOnlySpan<char> passphrase, ReadOnlySpan<byte> salt, int keyLength)
    {
        var byteCount = Encoding.UTF8.GetByteCount(passphrase);
        var passwordBuffer = ArrayPool<byte>.Shared.Rent(byteCount);

        try
        {
            var passwordBytes = passwordBuffer.AsSpan(0, byteCount);
            Encoding.UTF8.GetBytes(passphrase, passwordBytes);

            return Rfc2898DeriveBytes.Pbkdf2(passwordBytes, salt, Iterations, HashAlgorithmName.SHA256, keyLength);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBuffer.AsSpan(0, byteCount));
            ArrayPool<byte>.Shared.Return(passwordBuffer);
        }
    }
}
