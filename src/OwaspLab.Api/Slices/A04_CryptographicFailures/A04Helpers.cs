using System.Security.Cryptography;
using System.Text;

namespace OwaspLab.Api.Slices.A04_CryptographicFailures;

public static class A04Helpers
{
    public const string ProtectorPurpose = "OwaspLab.A04.TaxId";

    /// <summary>Masks all but the last four letters/digits, preserving separators: 123-45-6789 -> ***-**-6789.</summary>
    public static string MaskTaxId(string taxId)
    {
        var keep = 4;
        var chars = taxId.ToCharArray();
        for (var i = chars.Length - 1; i >= 0; i--)
        {
            if (!char.IsLetterOrDigit(chars[i]))
            {
                continue;
            }

            if (keep > 0)
            {
                keep--;
            }
            else
            {
                chars[i] = '*';
            }
        }

        return new string(chars);
    }

    public static string UnsaltedSha256Hex(string password) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(password))).ToLowerInvariant();
}
