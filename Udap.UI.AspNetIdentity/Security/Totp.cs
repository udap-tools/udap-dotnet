#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Udap.UI.AspNetIdentity.Security;

/// <summary>
/// Time-based one-time passwords as authenticator apps compute them: RFC 6238 with HMAC-SHA1, a 30 second
/// step and 6 digits. ASP.NET Core Identity has the same calculation but does not say which time step a code
/// matched, and that is what stops a code from being used twice.
/// </summary>
public static class Totp
{
    public const int StepSeconds = 30;
    public const int Digits = 6;

    public static long StepAt(DateTimeOffset time) => time.ToUnixTimeSeconds() / StepSeconds;

    /// <summary>The code for one time step.</summary>
    public static string Compute(ReadOnlySpan<byte> key, long step)
    {
        Span<byte> counter = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(counter, step);

        Span<byte> hash = stackalloc byte[HMACSHA1.HashSizeInBytes];
        HMACSHA1.HashData(key, counter, hash);

        // RFC 4226 dynamic truncation.
        var offset = hash[^1] & 0x0F;
        var binary = ((hash[offset] & 0x7F) << 24) | (hash[offset + 1] << 16) | (hash[offset + 2] << 8) | hash[offset + 3];

        return (binary % 1_000_000).ToString("D6");
    }

    /// <summary>
    /// Returns the time step <paramref name="code"/> is valid for, looking one step either side of now to allow
    /// for clock difference, or null when it matches none. Every candidate is compared, in constant time.
    /// </summary>
    public static long? Match(ReadOnlySpan<byte> key, string? code, DateTimeOffset now, int window = 1)
    {
        if (code == null || code.Length != Digits || !code.All(char.IsAsciiDigit))
        {
            return null;
        }

        var given = Encoding.ASCII.GetBytes(code);
        var current = StepAt(now);
        long? matched = null;

        for (var step = current - window; step <= current + window; step++)
        {
            if (CryptographicOperations.FixedTimeEquals(given, Encoding.ASCII.GetBytes(Compute(key, step))))
            {
                matched = step;
            }
        }

        return matched;
    }

    private const string Base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    /// <summary>Decodes the base32 (RFC 4648) form authenticator keys are stored and typed in. Null when it is not base32.</summary>
    public static byte[]? DecodeKey(string? base32)
    {
        if (string.IsNullOrWhiteSpace(base32))
        {
            return null;
        }

        var text = base32.Replace(" ", string.Empty).TrimEnd('=').ToUpperInvariant();
        var bytes = new byte[text.Length * 5 / 8];
        var buffer = 0;
        var bits = 0;
        var index = 0;

        foreach (var character in text)
        {
            var value = Base32Alphabet.IndexOf(character);
            if (value < 0)
            {
                return null;
            }

            buffer = (buffer << 5) | value;
            bits += 5;

            if (bits >= 8)
            {
                bits -= 8;
                bytes[index++] = (byte)(buffer >> bits);
                buffer &= (1 << bits) - 1;
            }
        }

        return bytes;
    }
}
