namespace DotnetSecretsVault;

/// <summary>
/// Validates <see cref="SecretsVaultOptions"/> before a vault is opened or created.
/// </summary>
public static class SecretsVaultOptionsValidator
{
    private static readonly int[] AllowedKeyLengths = [16, 24, 32];

    /// <summary>
    /// Checks that <paramref name="options"/> describes a usable vault configuration.
    /// </summary>
    /// <remarks>
    /// The cipher and key derivation are not checked against each other: either may be overridden independently.
    /// </remarks>
    /// <param name="options">The vault options to validate.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">
    /// <see cref="SecretsVaultOptions.FilePath"/> or <see cref="SecretsVaultOptions.PassphraseEnvironmentVariable"/>
    /// is null or whitespace, or <see cref="SecretsVaultOptions.KeyLength"/> is not 16, 24 or 32.
    /// </exception>
    internal static void Validate(SecretsVaultOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        if (string.IsNullOrWhiteSpace(options.FilePath))
        {
            throw new ArgumentException("FilePath must not be null or whitespace.");
        }

        if (string.IsNullOrWhiteSpace(options.PassphraseEnvironmentVariable))
        {
            throw new ArgumentException("PassphraseEnvironmentVariable must not be null or whitespace.");
        }

        if (Array.IndexOf(AllowedKeyLengths, options.KeyLength) < 0)
        {
            throw new ArgumentException(
                $"KeyLength must be one of {string.Join(", ", AllowedKeyLengths)} (AES key sizes in bytes), but was {options.KeyLength}.");
        }
    }
}
