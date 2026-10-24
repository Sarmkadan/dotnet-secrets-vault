using System.Security.Cryptography;

namespace DotnetSecretsVault;

/// <summary>
/// Produces and checks the header check value that detects a wrong passphrase before any secret is read.
/// The check value is the constant plaintext encrypted under the master key, so decrypting it with a
/// different key fails authentication.
/// </summary>
internal static class KeyVerifier
{
    /// <summary>
    /// Associated data binding the check value to its purpose, so it cannot be swapped with a secret blob.
    /// </summary>
    private static ReadOnlySpan<byte> AssociatedData => "__check__"u8;

    /// <summary>
    /// Constant plaintext that the decrypted check value must equal.
    /// </summary>
    private static ReadOnlySpan<byte> Expected => "dotnet-secrets-vault:check"u8;

    /// <summary>
    /// Encrypts the constant check plaintext under <paramref name="masterKey"/> for storage in the vault header.
    /// </summary>
    /// <param name="cipher">Cipher used to encrypt the check value.</param>
    /// <param name="masterKey">Master key derived from the passphrase.</param>
    /// <returns>The encrypted check value blob.</returns>
    public static byte[] CreateCheckValue(ISecretCipher cipher, ReadOnlySpan<byte> masterKey)
    {
        ArgumentNullException.ThrowIfNull(cipher);

        return cipher.Encrypt(masterKey, Expected, AssociatedData);
    }

    /// <summary>
    /// Decrypts the header check value and compares it with the expected constant in constant time.
    /// </summary>
    /// <param name="cipher">Cipher used to decrypt the check value.</param>
    /// <param name="masterKey">Master key derived from the passphrase being tested.</param>
    /// <param name="checkValue">The check value blob read from the vault header.</param>
    /// <exception cref="VaultException">
    /// Thrown when the passphrase is wrong, or the header check value is corrupt or does not match.
    /// </exception>
    public static void Verify(ISecretCipher cipher, ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> checkValue)
    {
        ArgumentNullException.ThrowIfNull(cipher);

        byte[]? decrypted = null;
        try
        {
            decrypted = cipher.Decrypt(masterKey, checkValue, AssociatedData);

            if (!CryptographicOperations.FixedTimeEquals(decrypted, Expected))
            {
                throw new VaultException(WrongPassphraseMessage);
            }
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            throw new VaultException(WrongPassphraseMessage, ex);
        }
        finally
        {
            if (decrypted is not null)
            {
                CryptographicOperations.ZeroMemory(decrypted);
            }
        }
    }

    /// <summary>
    /// Message used when the check value cannot be authenticated or does not match.
    /// </summary>
    private const string WrongPassphraseMessage = "Wrong passphrase or corrupt vault header";
}
