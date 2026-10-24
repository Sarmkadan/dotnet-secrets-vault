using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace DotnetSecretsVault;

/// <summary>
/// Registers <see cref="ISecretsVault"/> with an <see cref="IServiceCollection"/>.
/// </summary>
public static class ServiceCollectionExtensions
{
    /// <summary>
    /// Registers a singleton <see cref="ISecretsVault"/> configured by <paramref name="configure"/>.
    /// </summary>
    /// <remarks>
    /// The vault is opened the first time <see cref="ISecretsVault"/> is resolved, and the options are validated at that point.
    /// </remarks>
    /// <param name="services">The service collection to add the registration to.</param>
    /// <param name="configure">Configures the <see cref="SecretsVaultOptions"/> for the vault.</param>
    /// <returns>The same <paramref name="services"/> instance, for chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> or <paramref name="configure"/> is <c>null</c>.</exception>
    public static IServiceCollection AddSecretsVault(this IServiceCollection services, Action<SecretsVaultOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);

        services.AddOptions<SecretsVaultOptions>()
            .Configure(configure)
            .Validate(
                o =>
                {
                    try
                    {
                        SecretsVaultOptionsValidator.Validate(o);
                        return true;
                    }
                    catch (ArgumentException)
                    {
                        return false;
                    }
                },
                "SecretsVaultOptions is invalid")
            .ValidateOnStart();

        services.AddSingleton<ISecretsVault>(sp =>
        {
            var options = sp.GetRequiredService<IOptions<SecretsVaultOptions>>().Value;

            return FileSecretsVault.OpenAsync(options).GetAwaiter().GetResult();
        });

        return services;
    }

    /// <summary>
    /// Registers a singleton <see cref="ISecretsVault"/> backed by the vault file at <paramref name="filePath"/>.
    /// </summary>
    /// <param name="services">The service collection to add the registration to.</param>
    /// <param name="filePath">Path of the encrypted vault file.</param>
    /// <param name="passphrase">
    /// Passphrase used to derive the master key. When <c>null</c>, the <c>SECRETS_VAULT_PASSPHRASE</c> environment variable is used.
    /// </param>
    /// <returns>The same <paramref name="services"/> instance, for chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> or <paramref name="filePath"/> is <c>null</c>.</exception>
    public static IServiceCollection AddSecretsVault(this IServiceCollection services, string filePath, string? passphrase = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(filePath);

        return services.AddSecretsVault(options =>
        {
            options.FilePath = filePath;
            options.Passphrase = passphrase;
        });
    }
}
