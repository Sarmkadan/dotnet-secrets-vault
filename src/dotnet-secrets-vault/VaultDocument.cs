using System.Text.Json;
using System.Text.Json.Serialization;

namespace DotnetSecretsVault;

/// <summary>
/// The on-disk JSON shape of a vault file: a <see cref="VaultHeader"/> plus a map of secret names to
/// base64-encoded encrypted blobs. The document holds no plaintext; each value is produced by an
/// <see cref="ISecretCipher"/> under the master key.
/// </summary>
public sealed class VaultDocument
{
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    /// <summary>
    /// Gets the metadata block that describes how the master key was derived and verified.
    /// </summary>
    /// <remarks>
    /// Never <c>null</c> on a document returned by <see cref="Deserialize"/>. A document built in code
    /// must set it before <see cref="Serialize"/> is called.
    /// </remarks>
    [JsonPropertyName("header")]
    public VaultHeader Header { get; init; } = null!;

    /// <summary>
    /// Gets the secrets, keyed by secret name. Keys are compared case-sensitively. Each value is a
    /// base64-encoded AEAD blob.
    /// </summary>
    /// <remarks>
    /// Never <c>null</c> on a document returned by <see cref="Deserialize"/>. A document built in code
    /// must set it before <see cref="Serialize"/> is called.
    /// </remarks>
    [JsonPropertyName("secrets")]
    public Dictionary<string, string> Secrets { get; init; } = null!;

    /// <summary>
    /// Serializes the document to indented, camelCase UTF-8 JSON.
    /// </summary>
    /// <returns>The UTF-8 encoded JSON bytes of the vault file.</returns>
    /// <exception cref="InvalidOperationException">Thrown when <see cref="Header"/> or <see cref="Secrets"/> has not been set.</exception>
    public byte[] Serialize()
    {
        if (Header is null)
        {
            throw new InvalidOperationException("Vault document has no header.");
        }

        if (Secrets is null)
        {
            throw new InvalidOperationException("Vault document has no secrets map.");
        }

        return JsonSerializer.SerializeToUtf8Bytes(this, SerializerOptions);
    }

    /// <summary>
    /// Parses and validates a vault file's JSON.
    /// </summary>
    /// <param name="json">The raw UTF-8 bytes of the vault file.</param>
    /// <returns>The parsed document. <see cref="Secrets"/> uses a case-sensitive comparer.</returns>
    /// <exception cref="VaultException">
    /// Thrown when the bytes are not valid JSON, when the header is missing, when the header version is not
    /// <see cref="VaultHeader.CurrentVersion"/>, or when the secrets map is missing.
    /// The exception message never includes file contents.
    /// </exception>
    public static VaultDocument Deserialize(ReadOnlySpan<byte> json)
    {
        VaultDocument? document;

        try
        {
            document = JsonSerializer.Deserialize<VaultDocument>(json, SerializerOptions);
        }
        catch (JsonException ex)
        {
            throw new VaultException("Vault file is not valid JSON", ex);
        }

        if (document is null)
        {
            throw new VaultException("Vault file is not valid JSON");
        }

        if (document.Header is null)
        {
            throw new VaultException("Vault file has no header");
        }

        if (document.Header.Version != VaultHeader.CurrentVersion)
        {
            throw new VaultException(
                $"Unsupported vault file version {document.Header.Version}; expected {VaultHeader.CurrentVersion}");
        }

        if (document.Secrets is null)
        {
            throw new VaultException("Vault file has no secrets map");
        }

        return new VaultDocument
        {
            Header = document.Header,
            Secrets = new Dictionary<string, string>(document.Secrets, StringComparer.Ordinal),
        };
    }
}
