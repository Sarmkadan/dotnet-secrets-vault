using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace DotnetSecretsVault.Tests;

/// <summary>
/// Verifies the JSON shape, round-trip fidelity and validation of <see cref="VaultDocument"/> and its <see cref="VaultHeader"/>.
/// </summary>
public sealed class VaultDocumentTests
{
    private const string SampleSalt = "c2FsdC1ub3QtYS1zZWNyZXQ=";

    private const string SampleCheckValue = "Y2hlY2stbm90LWEtc2VjcmV0";

    [Fact]
    public void Serialize_ThenDeserialize_RoundTripsHeaderAndSecrets()
    {
        var document = new VaultDocument
        {
            Header = CreateHeader(),
            Secrets = new Dictionary<string, string>
            {
                ["ApiKey"] = "c2VjcmV0LWJsb2ItMQ==",
                ["ConnectionString"] = "c2VjcmV0LWJsb2ItMg==",
            },
        };

        var bytes = document.Serialize();
        var roundTripped = VaultDocument.Deserialize(bytes);

        Assert.Equal(document.Header, roundTripped.Header);
        Assert.Equal(document.Secrets, roundTripped.Secrets);
    }

    [Fact]
    public void Serialize_UsesCamelCaseAndIsIndented()
    {
        var document = new VaultDocument
        {
            Header = CreateHeader(),
            Secrets = new Dictionary<string, string> { ["ApiKey"] = "c2VjcmV0LWJsb2I=" },
        };

        var text = Encoding.UTF8.GetString(document.Serialize());

        Assert.Contains("\"header\"", text);
        Assert.Contains("\n", text);
    }

    [Fact]
    public void Deserialize_InvalidJson_ThrowsVaultExceptionWithJsonExceptionInner()
    {
        var bytes = "{ this is not json"u8.ToArray();

        var ex = Assert.Throws<VaultException>(() => VaultDocument.Deserialize(bytes));

        Assert.IsType<JsonException>(ex.InnerException);
    }

    [Fact]
    public void Deserialize_MissingHeader_ThrowsVaultException()
    {
        var bytes = "{\"secrets\":{}}"u8.ToArray();

        var ex = Assert.Throws<VaultException>(() => VaultDocument.Deserialize(bytes));

        Assert.Contains("no header", ex.Message);
    }

    [Fact]
    public void Deserialize_UnsupportedVersion_ThrowsVaultException()
    {
        var unsupported = VaultHeader.CurrentVersion + 1;
        var bytes = Encoding.UTF8.GetBytes(
            "{\"header\":{\"version\":" + unsupported + ",\"kdf\":\"pbkdf2-sha256\",\"cipher\":\"aes-256-gcm\"},\"secrets\":{}}");

        var ex = Assert.Throws<VaultException>(() => VaultDocument.Deserialize(bytes));

        Assert.Contains($"Unsupported vault file version {unsupported}", ex.Message);
    }

    [Fact]
    public void Deserialize_SecretsAreCaseSensitive_KeepsBothKeys()
    {
        var bytes = new VaultDocument
        {
            Header = CreateHeader(),
            Secrets = new Dictionary<string, string> { ["A"] = "first", ["a"] = "second" },
        }.Serialize();

        var document = VaultDocument.Deserialize(bytes);

        Assert.Equal(2, document.Secrets.Count);
        Assert.Equal("first", document.Secrets["A"]);
        Assert.Equal("second", document.Secrets["a"]);
    }

    [Theory]
    [InlineData("salt", "\"\"")]
    [InlineData("checkValue", "\"\"")]
    [InlineData("keyLength", "0")]
    [InlineData("keyLength", "4096")]
    [InlineData("kdf", "\"\"")]
    [InlineData("cipher", "\"\"")]
    [InlineData("kdfIterations", "-1")]
    public void Deserialize_InvalidHeaderField_ThrowsVaultException(string field, string jsonValue)
    {
        var bytes = MutateValidDocument(root => root["header"]!.AsObject()[field] = JsonNode.Parse(jsonValue));

        var ex = Assert.Throws<VaultException>(() => VaultDocument.Deserialize(bytes));

        Assert.Contains($"'{field}'", ex.Message);
    }

    [Fact]
    public void Deserialize_NullSecretValue_ThrowsVaultException()
    {
        var bytes = MutateValidDocument(root => root["secrets"]!.AsObject()["A"] = null);

        var ex = Assert.Throws<VaultException>(() => VaultDocument.Deserialize(bytes));

        Assert.Contains("secret 'A' has no value", ex.Message);
    }

    [Fact]
    public void Deserialize_ValidDocument_StillRoundTrips()
    {
        var document = new VaultDocument
        {
            Header = CreateHeader(),
            Secrets = new Dictionary<string, string> { ["ApiKey"] = "c2VjcmV0LWJsb2I=" },
        };

        var roundTripped = VaultDocument.Deserialize(document.Serialize());

        Assert.Equal(document.Header, roundTripped.Header);
        Assert.Equal(document.Secrets, roundTripped.Secrets);
    }

    private static byte[] MutateValidDocument(Action<JsonNode> mutate)
    {
        var header = VaultHeader.Create(
            new Pbkdf2KeyDerivation(),
            new AesGcmSecretCipher(),
            RandomNumberGenerator.GetBytes(16),
            32,
            RandomNumberGenerator.GetBytes(16),
            100_000);

        var root = JsonNode.Parse(new VaultDocument
        {
            Header = header,
            Secrets = new Dictionary<string, string> { ["ApiKey"] = "c2VjcmV0LWJsb2I=" },
        }.Serialize())!;

        mutate(root);

        return Encoding.UTF8.GetBytes(root.ToJsonString());
    }

    private static VaultHeader CreateHeader()
    {
        return new VaultHeader
        {
            Version = VaultHeader.CurrentVersion,
            KdfAlgorithmId = "pbkdf2-sha256",
            CipherAlgorithmId = "aes-256-gcm",
            Salt = SampleSalt,
            KeyLength = 32,
            KdfIterations = 100_000,
            CheckValue = SampleCheckValue,
        };
    }
}
