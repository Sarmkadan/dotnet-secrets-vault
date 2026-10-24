using System.Text.Json.Serialization;

namespace DotnetSecretsVault;

/// <summary>
/// Metadata block at the start of a vault file. It records which KDF and cipher were used, the salt,
/// the derived key length and a check value that proves the passphrase is correct before any secret is read.
/// </summary>
public sealed record VaultHeader
{
    /// <summary>
    /// The vault file format version written by this library.
    /// </summary>
    public const int CurrentVersion = 1;

    /// <summary>
    /// Gets the vault file format version. Readers must reject versions they do not understand.
    /// </summary>
    [JsonPropertyName("version")]
    public int Version { get; init; }

    /// <summary>
    /// Gets the identifier of the key derivation function (for example <c>pbkdf2-sha256</c>).
    /// </summary>
    [JsonPropertyName("kdf")]
    public string KdfAlgorithmId { get; init; } = string.Empty;

    /// <summary>
    /// Gets the identifier of the secret cipher (for example <c>aes-256-gcm</c>).
    /// </summary>
    [JsonPropertyName("cipher")]
    public string CipherAlgorithmId { get; init; } = string.Empty;

    /// <summary>
    /// Gets the base64-encoded salt passed to the key derivation function.
    /// </summary>
    [JsonPropertyName("salt")]
    public string Salt { get; init; } = string.Empty;

    /// <summary>
    /// Gets the length, in bytes, of the master key produced by the key derivation function.
    /// </summary>
    [JsonPropertyName("keyLength")]
    public int KeyLength { get; init; }

    /// <summary>
    /// Gets the iteration count used by the key derivation function, or <c>null</c> when the KDF has no iteration parameter.
    /// </summary>
    [JsonPropertyName("kdfIterations")]
    public int? KdfIterations { get; init; }

    /// <summary>
    /// Gets the base64-encoded AEAD blob that encrypts a known value under the master key.
    /// Decrypting it successfully verifies the passphrase.
    /// </summary>
    [JsonPropertyName("checkValue")]
    public string CheckValue { get; init; } = string.Empty;

    /// <summary>
    /// Creates a header for a new vault, taking the algorithm identifiers from the KDF and the cipher.
    /// </summary>
    /// <param name="kdf">The key derivation function that produced the master key.</param>
    /// <param name="cipher">The cipher that encrypted the check value and the secrets.</param>
    /// <param name="salt">The salt passed to <paramref name="kdf"/>. It is stored base64-encoded.</param>
    /// <param name="keyLength">The length, in bytes, of the derived master key.</param>
    /// <param name="checkValue">The AEAD blob that proves the passphrase. It is stored base64-encoded.</param>
    /// <param name="kdfIterations">The iteration count used by <paramref name="kdf"/>, or <c>null</c> if it has none.</param>
    /// <returns>A header with <see cref="Version"/> set to <see cref="CurrentVersion"/>.</returns>
    public static VaultHeader Create(
        IKeyDerivation kdf,
        ISecretCipher cipher,
        byte[] salt,
        int keyLength,
        byte[] checkValue,
        int? kdfIterations)
    {
        ArgumentNullException.ThrowIfNull(kdf);
        ArgumentNullException.ThrowIfNull(cipher);
        ArgumentNullException.ThrowIfNull(salt);
        ArgumentNullException.ThrowIfNull(checkValue);

        return new VaultHeader
        {
            Version = CurrentVersion,
            KdfAlgorithmId = kdf.AlgorithmId,
            CipherAlgorithmId = cipher.AlgorithmId,
            Salt = Convert.ToBase64String(salt),
            KeyLength = keyLength,
            KdfIterations = kdfIterations,
            CheckValue = Convert.ToBase64String(checkValue),
        };
    }
}
