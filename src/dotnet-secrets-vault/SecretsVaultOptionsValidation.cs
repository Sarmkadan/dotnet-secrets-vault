using Microsoft.Extensions.Options;

namespace DotnetSecretsVault;

/// <summary>
/// Reports the reason a <see cref="SecretsVaultOptions"/> instance is invalid, so options validation failures name the offending setting.
/// </summary>
internal sealed class SecretsVaultOptionsValidation : IValidateOptions<SecretsVaultOptions>
{
    /// <inheritdoc />
    public ValidateOptionsResult Validate(string? name, SecretsVaultOptions options)
    {
        try
        {
            SecretsVaultOptionsValidator.Validate(options);
            return ValidateOptionsResult.Success;
        }
        catch (ArgumentException ex)
        {
            return ValidateOptionsResult.Fail(ex.Message);
        }
    }
}
