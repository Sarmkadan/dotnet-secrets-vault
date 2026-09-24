namespace DotnetSecretsVault;

/// <summary>
/// Raised when a vault cannot be opened, decrypted or written.
/// </summary>
public sealed class VaultException : Exception
{
    /// <summary>
    /// Initializes a new instance of the <see cref="VaultException"/> class.
    /// </summary>
    /// <param name="message">Human-readable description.</param>
    public VaultException(string message)
        : base(message)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="VaultException"/> class with an inner exception.
    /// </summary>
    /// <param name="message">Human-readable description.</param>
    /// <param name="innerException">The underlying cause.</param>
    public VaultException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
