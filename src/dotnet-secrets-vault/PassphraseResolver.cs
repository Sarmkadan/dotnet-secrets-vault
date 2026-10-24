namespace DotnetSecretsVault;

/// <summary>
/// Resolves the vault passphrase from <see cref="SecretsVaultOptions"/>, falling back to an environment variable.
/// </summary>
public static class PassphraseResolver
{
    /// <summary>
    /// Returns the passphrase to use for the vault described by <paramref name="options"/>.
    /// </summary>
    /// <remarks>
    /// <see cref="SecretsVaultOptions.Passphrase"/> wins when it is non-empty. Otherwise the value of the environment
    /// variable named by <see cref="SecretsVaultOptions.PassphraseEnvironmentVariable"/> is used. The passphrase value
    /// is never included in exception messages.
    /// </remarks>
    /// <param name="options">The vault options to resolve the passphrase from.</param>
    /// <returns>The resolved, non-empty passphrase.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is <c>null</c>.</exception>
    /// <exception cref="VaultException">Neither the option nor the environment variable provides a non-empty passphrase.</exception>
    public static string Resolve(SecretsVaultOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        if (!string.IsNullOrEmpty(options.Passphrase))
        {
            return options.Passphrase;
        }

        string? fromEnvironment = Environment.GetEnvironmentVariable(options.PassphraseEnvironmentVariable);
        if (string.IsNullOrEmpty(fromEnvironment))
        {
            throw new VaultException(
                $"No passphrase configured. Set SecretsVaultOptions.Passphrase or the '{options.PassphraseEnvironmentVariable}' environment variable.");
        }

        return fromEnvironment;
    }
}
