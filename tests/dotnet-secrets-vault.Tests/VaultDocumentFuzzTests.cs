using System.Security.Cryptography;
using System.Text;

namespace DotnetSecretsVault.Tests;

/// <summary>
/// Property-style checks that <see cref="VaultDocument.Deserialize"/> treats every byte sequence as untrusted input:
/// it either returns a document or throws <see cref="VaultException"/>, never a framework exception.
/// </summary>
public sealed class VaultDocumentFuzzTests
{
    private const int Seed = 20261211;

    private const string ValidHeaderJson =
        "{\"version\":1,\"kdf\":\"pbkdf2-sha256\",\"cipher\":\"aes-256-gcm\",\"salt\":\"c2FsdA==\"," +
        "\"keyLength\":32,\"kdfIterations\":100000,\"checkValue\":\"Y2hlY2s=\"}";

    private const string ValidDocumentJson = "{\"header\":" + ValidHeaderJson + ",\"secrets\":{\"A\":\"c2VjcmV0\"}}";

    [Fact]
    public void Deserialize_RandomBytes_OnlyVaultException()
    {
        var random = new Random(Seed);
        var failures = new List<(string Hex, string Type)>();

        for (var i = 0; i < 2_000; i++)
        {
            var bytes = new byte[random.Next(0, 513)];
            random.NextBytes(bytes);

            RecordIfNotVaultException(bytes, failures);
        }

        AssertNoFailures(failures, $"seed={Seed}, random byte arrays of length 0..512");
    }

    [Fact]
    public void Deserialize_MutatedValidDocument_OnlyVaultException()
    {
        var random = new Random(Seed);
        var baseline = CreateValidDocumentBytes(random);
        var failures = new List<(string Hex, string Type)>();

        for (var i = 0; i < 5_000; i++)
        {
            var mutated = new List<byte>(baseline);
            var position = random.Next(mutated.Count);

            switch (random.Next(3))
            {
                case 0:
                    mutated[position] ^= (byte)random.Next(1, 256);
                    break;
                case 1:
                    mutated.Insert(random.Next(mutated.Count + 1), (byte)random.Next(256));
                    break;
                default:
                    mutated.RemoveAt(position);
                    break;
            }

            RecordIfNotVaultException(mutated.ToArray(), failures);
        }

        AssertNoFailures(failures, $"seed={Seed}, 5000 single-byte mutations of a valid document");
    }

    [Theory]
    [MemberData(nameof(TypeConfusionDocuments))]
    public void Deserialize_TypeConfusion_OnlyVaultException(string json)
    {
        var failures = new List<(string Hex, string Type)>();

        RecordIfNotVaultException(Encoding.UTF8.GetBytes(json), failures);

        AssertNoFailures(failures, $"seed={Seed}, handcrafted JSON");
    }

    [Fact]
    public void Serialize_ThenDeserialize_RandomKeysAndValues_RoundTrips()
    {
        var random = new Random(Seed);

        for (var i = 0; i < 500; i++)
        {
            var secrets = new Dictionary<string, string>(StringComparer.Ordinal);
            var count = random.Next(0, 9);

            for (var j = 0; j < count; j++)
            {
                secrets[RandomName(random)] = RandomText(random, maxLength: 64);
            }

            var document = new VaultDocument { Header = CreateHeader(random), Secrets = secrets };

            var roundTripped = VaultDocument.Deserialize(document.Serialize());

            Assert.True(
                document.Header == roundTripped.Header,
                $"seed={Seed}, iteration={i}: header changed on round trip");
            Assert.True(
                secrets.Count == roundTripped.Secrets.Count && secrets.All(
                    pair => roundTripped.Secrets.TryGetValue(pair.Key, out var value) && value == pair.Value),
                $"seed={Seed}, iteration={i}: secrets changed on round trip");
        }
    }

    public static TheoryData<string> TypeConfusionDocuments()
    {
        var data = new TheoryData<string>
        {
            "{\"header\":[1,2,3],\"secrets\":{}}",
            "{\"header\":" + ValidHeaderJson.Replace("\"version\":1", "\"version\":\"1\"") + ",\"secrets\":{}}",
            "{\"header\":" + ValidHeaderJson.Replace("\"version\":1", "\"version\":1e999") + ",\"secrets\":{}}",
            "{\"header\":" + ValidHeaderJson.Replace("\"keyLength\":32", "\"keyLength\":9999999999") + ",\"secrets\":{}}",
            "{\"header\":" + ValidHeaderJson + ",\"secrets\":[\"A\"]}",
            "{\"header\":" + ValidHeaderJson + ",\"secrets\":{\"A\":1}}",
            "{\"header\":" + ValidHeaderJson + ",\"header\":{\"version\":1}, \"secrets\":{}}",
            "{\"header\":" + ValidHeaderJson + ",\"secrets\":{}," + "\"x\":" + Nested(1_000) + "}",
            "\uFEFF" + ValidDocumentJson,
            ValidDocumentJson + " trailing garbage",
            "{\"header\":null,\"secrets\":{}}",
            "{\"header\":" + ValidHeaderJson.Replace("\"kdfIterations\":100000", "\"kdfIterations\":\"100000\"") + ",\"secrets\":{}}",
        };

        return data;
    }

    private static string Nested(int depth)
    {
        return new string('[', depth) + new string(']', depth);
    }

    private static byte[] CreateValidDocumentBytes(Random random)
    {
        var salt = new byte[16];
        random.NextBytes(salt);

        var checkValue = new byte[32];
        random.NextBytes(checkValue);

        var header = VaultHeader.Create(
            new Pbkdf2KeyDerivation(),
            new AesGcmSecretCipher(),
            salt,
            32,
            checkValue,
            100_000);

        return new VaultDocument
        {
            Header = header,
            Secrets = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["ApiKey"] = "c2VjcmV0LWJsb2ItMQ==",
                ["ConnectionString"] = "c2VjcmV0LWJsb2ItMg==",
            },
        }.Serialize();
    }

    private static VaultHeader CreateHeader(Random random)
    {
        var salt = new byte[16];
        random.NextBytes(salt);

        var checkValue = new byte[32];
        random.NextBytes(checkValue);

        return VaultHeader.Create(
            new Pbkdf2KeyDerivation(),
            new AesGcmSecretCipher(),
            salt,
            32,
            checkValue,
            100_000);
    }

    private static void RecordIfNotVaultException(byte[] input, List<(string Hex, string Type)> failures)
    {
        try
        {
            VaultDocument.Deserialize(input);
        }
        catch (VaultException)
        {
            // Expected outcome for corrupt input.
        }
        catch (Exception ex)
        {
            failures.Add((Convert.ToHexString(input), ex.GetType().FullName ?? ex.GetType().Name));
        }
    }

    private static void AssertNoFailures(List<(string Hex, string Type)> failures, string context)
    {
        var first = failures.Count > 0 ? failures[0] : default;

        Assert.True(
            failures.Count == 0,
            $"{context}: {failures.Count} input(s) threw a non-VaultException. " +
            $"First: {first.Type} for input hex {first.Hex}");
    }

    private static string RandomName(Random random)
    {
        var length = random.Next(1, 13);
        var builder = new StringBuilder();

        while (builder.Length < length)
        {
            var codePoint = RandomPrintableCodePoint(random);

            // Blank names are rejected by design, so keep at least one non-whitespace code point.
            if (builder.Length == 0 && codePoint == ' ')
            {
                continue;
            }

            builder.Append(char.ConvertFromUtf32(codePoint));
        }

        return builder.ToString();
    }

    private static string RandomText(Random random, int maxLength)
    {
        var length = random.Next(0, maxLength + 1);
        var builder = new StringBuilder();

        for (var i = 0; i < length; i++)
        {
            builder.Append(char.ConvertFromUtf32(RandomPrintableCodePoint(random)));
        }

        return builder.ToString();
    }

    private static int RandomPrintableCodePoint(Random random)
    {
        return random.Next(4) switch
        {
            0 => random.Next(0x20, 0x7F),       // printable ASCII, including quotes and backslash
            1 => random.Next(0xA1, 0x100),      // Latin-1 supplement
            2 => random.Next(0x4E00, 0x9FFF),   // CJK unified ideographs
            _ => random.Next(0x1F600, 0x1F650), // emoji (encoded as surrogate pairs)
        };
    }
}
