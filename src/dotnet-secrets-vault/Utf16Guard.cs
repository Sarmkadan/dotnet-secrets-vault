namespace DotnetSecretsVault;

/// <summary>
/// Rejects strings that are not well-formed UTF-16 before they reach UTF-8 encoding,
/// which would otherwise silently replace unpaired surrogates with U+FFFD.
/// </summary>
internal static class Utf16Guard
{
    /// <summary>
    /// Throws when <paramref name="s"/> contains an unpaired high or low surrogate.
    /// </summary>
    /// <param name="s">The string to check.</param>
    /// <param name="paramName">Name of the argument, used in the exception.</param>
    /// <exception cref="ArgumentException">Thrown when <paramref name="s"/> contains an unpaired surrogate.</exception>
    public static void ThrowIfInvalid(string s, string paramName)
    {
        for (var i = 0; i < s.Length; i++)
        {
            var c = s[i];
            if (char.IsHighSurrogate(c))
            {
                if (i + 1 < s.Length && char.IsLowSurrogate(s[i + 1]))
                {
                    i++;
                    continue;
                }

                throw new ArgumentException($"{paramName} contains an unpaired surrogate", paramName);
            }

            if (char.IsLowSurrogate(c))
            {
                throw new ArgumentException($"{paramName} contains an unpaired surrogate", paramName);
            }
        }
    }
}
