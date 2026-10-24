namespace DotnetSecretsVault.Tests;

/// <summary>
/// Defines the collection that serializes tests touching process-global environment variables.
/// </summary>
[CollectionDefinition("Environment", DisableParallelization = true)]
public sealed class EnvironmentTestGroup
{
}

[Collection("Environment")]
public class PassphraseResolverTests
{
    private static string NewVariableName() => "SVTEST_" + Guid.NewGuid().ToString("N");

    [Fact]
    public void Resolve_ExplicitPassphrase_ReturnsIt()
    {
        var options = new SecretsVaultOptions { Passphrase = "explicit-" + Guid.NewGuid().ToString("N") };

        string result = PassphraseResolver.Resolve(options);

        Assert.Equal(options.Passphrase, result);
    }

    [Fact]
    public void Resolve_ExplicitPassphraseWins_OverEnvironment()
    {
        string variable = NewVariableName();
        string explicitPassphrase = "explicit-" + Guid.NewGuid().ToString("N");
        try
        {
            Environment.SetEnvironmentVariable(variable, "from-env-" + Guid.NewGuid().ToString("N"));
            var options = new SecretsVaultOptions
            {
                Passphrase = explicitPassphrase,
                PassphraseEnvironmentVariable = variable,
            };

            string result = PassphraseResolver.Resolve(options);

            Assert.Equal(explicitPassphrase, result);
        }
        finally
        {
            Environment.SetEnvironmentVariable(variable, null);
        }
    }

    [Fact]
    public void Resolve_NoPassphrase_ReadsEnvironmentVariable()
    {
        string variable = NewVariableName();
        string fromEnvironment = "from-env-" + Guid.NewGuid().ToString("N");
        try
        {
            Environment.SetEnvironmentVariable(variable, fromEnvironment);
            var options = new SecretsVaultOptions
            {
                Passphrase = null,
                PassphraseEnvironmentVariable = variable,
            };

            string result = PassphraseResolver.Resolve(options);

            Assert.Equal(fromEnvironment, result);
        }
        finally
        {
            Environment.SetEnvironmentVariable(variable, null);
        }
    }

    [Fact]
    public void Resolve_NothingConfigured_ThrowsVaultException()
    {
        string variable = NewVariableName();
        Environment.SetEnvironmentVariable(variable, null);
        var options = new SecretsVaultOptions
        {
            Passphrase = null,
            PassphraseEnvironmentVariable = variable,
        };

        var ex = Assert.Throws<VaultException>(() => PassphraseResolver.Resolve(options));

        Assert.Contains(variable, ex.Message);
    }

    [Fact]
    public void Resolve_EmptyPassphraseString_FallsBackToEnvironment()
    {
        string variable = NewVariableName();
        string fromEnvironment = "from-env-" + Guid.NewGuid().ToString("N");
        try
        {
            Environment.SetEnvironmentVariable(variable, fromEnvironment);
            var options = new SecretsVaultOptions
            {
                Passphrase = string.Empty,
                PassphraseEnvironmentVariable = variable,
            };

            string result = PassphraseResolver.Resolve(options);

            Assert.Equal(fromEnvironment, result);
        }
        finally
        {
            Environment.SetEnvironmentVariable(variable, null);
        }
    }

    [Fact]
    public void Resolve_NullOptions_ThrowsArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>(() => PassphraseResolver.Resolve(null!));
    }

    [Fact]
    public void Resolve_ExceptionMessage_NeverContainsPassphrase()
    {
        // The lookup fails here, so the resolver must not echo any environment value it read elsewhere.
        string decoyVariable = NewVariableName();
        string secret = "secret-" + Guid.NewGuid().ToString("N");
        string unsetVariable = NewVariableName();
        try
        {
            Environment.SetEnvironmentVariable(decoyVariable, secret);
            var options = new SecretsVaultOptions
            {
                Passphrase = null,
                PassphraseEnvironmentVariable = unsetVariable,
            };

            var ex = Assert.Throws<VaultException>(() => PassphraseResolver.Resolve(options));

            Assert.DoesNotContain(secret, ex.Message);
        }
        finally
        {
            Environment.SetEnvironmentVariable(decoyVariable, null);
        }
    }
}
