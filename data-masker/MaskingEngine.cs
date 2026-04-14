using System.Text;
using System.Text.RegularExpressions;

namespace DataMasker;

public enum MaskStyle
{
    Redact,    // Replace with [REDACTED]
    Star,      // Replace with ****
    Partial,   // Show first/last N chars
    Hash,      // Show hash token
    Token      // Replace with type token e.g. [EMAIL_1]
}

public class MaskResult
{
    public string Original { get; set; } = "";
    public string Masked { get; set; } = "";
    public List<DetectedItem> Detections { get; set; } = new();
    public int TotalMatches => Detections.Count;
}

public class DetectedItem
{
    public string Type { get; set; } = "";
    public string Value { get; set; } = "";
    public string Replacement { get; set; } = "";
    public int StartIndex { get; set; }
    public int EndIndex { get; set; }
}

public class MaskingEngine
{
    private readonly MaskStyle _style;

    // ── Patterns ──────────────────────────────────────────────────────────────

    // Credit / Debit cards  (Visa, MC, Amex, Discover, Diners, JCB)
    private static readonly Regex CreditCardRegex = new(
        @"\b(?:4[0-9]{12}(?:[0-9]{3})?|" +          // Visa
        @"5[1-5][0-9]{14}|" +                         // MasterCard
        @"3[47][0-9]{13}|" +                          // Amex
        @"6(?:011|5[0-9]{2})[0-9]{12}|" +            // Discover
        @"3(?:0[0-5]|[68][0-9])[0-9]{11}|" +         // Diners
        @"(?:2131|1800|35\d{3})\d{11})" +            // JCB
        @"(?:[-\s]?[0-9]{4})*\b",
        RegexOptions.Compiled);

    // Email
    private static readonly Regex EmailRegex = new(
        @"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    // Phone (Indian + International formats)
    private static readonly Regex PhoneRegex = new(
        @"(?:\+?(?:91|1|44|61|81|86|49|33|55|7)\s?)?(?:\(?\d{2,4}\)?[\s.\-]?)?\d{3,5}[\s.\-]?\d{4,5}\b",
        RegexOptions.Compiled);

    // SSN (US)
    private static readonly Regex SsnRegex = new(
        @"\b\d{3}[-\s]?\d{2}[-\s]?\d{4}\b",
        RegexOptions.Compiled);

    // Aadhaar (India)
    private static readonly Regex AadhaarRegex = new(
        @"\b[2-9]\d{3}[\s\-]?\d{4}[\s\-]?\d{4}\b",
        RegexOptions.Compiled);

    // PAN (India)
    private static readonly Regex PanRegex = new(
        @"\b[A-Z]{5}[0-9]{4}[A-Z]\b",
        RegexOptions.Compiled);

    // Passport (generic)
    private static readonly Regex PassportRegex = new(
        @"\b[A-Z]{1,2}[0-9]{6,9}\b",
        RegexOptions.Compiled);

    // IPv4
    private static readonly Regex IpRegex = new(
        @"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b",
        RegexOptions.Compiled);

    // API Keys / Tokens (generic long hex/base64 strings)
    private static readonly Regex ApiKeyRegex = new(
        @"\b(?:sk|pk|api|key|token|secret)[-_]?[A-Za-z0-9]{16,}\b",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    // JWT
    private static readonly Regex JwtRegex = new(
        @"\beyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\b",
        RegexOptions.Compiled);

    // URL with credentials
    private static readonly Regex UrlCredentialsRegex = new(
        @"\b\w+://[^:]+:[^@]+@[^\s]+",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    // Bank account (generic 9–18 digit)
    private static readonly Regex BankAccountRegex = new(
        @"\b\d{9,18}\b",
        RegexOptions.Compiled);

    // IFSC (India)
    private static readonly Regex IfscRegex = new(
        @"\b[A-Z]{4}0[A-Z0-9]{6}\b",
        RegexOptions.Compiled);

    // SWIFT / BIC
    private static readonly Regex SwiftRegex = new(
        @"\b[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?\b",
        RegexOptions.Compiled);

    // CVV / CVC
    private static readonly Regex CvvRegex = new(
        @"\bcv[cv2][\s:=]+\d{3,4}\b",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    // Expiry date (MM/YY or MM/YYYY)
    private static readonly Regex ExpiryRegex = new(
        @"\b(0[1-9]|1[0-2])\/?([0-9]{2}|[0-9]{4})\b",
        RegexOptions.Compiled);

    // ── Ordered patterns (most specific first) ────────────────────────────────
    private static readonly (string Type, Regex Regex, int Priority)[] Patterns =
    {
        ("JWT_TOKEN",       JwtRegex,            1),
        ("URL_CREDENTIALS", UrlCredentialsRegex, 2),
        ("CREDIT_CARD",     CreditCardRegex,     3),
        ("API_KEY",         ApiKeyRegex,         4),
        ("AADHAAR",         AadhaarRegex,        5),
        ("PAN",             PanRegex,            6),
        ("IFSC",            IfscRegex,           7),
        ("SSN",             SsnRegex,            8),
        ("SWIFT_BIC",       SwiftRegex,          9),
        ("CVV",             CvvRegex,            10),
        ("EMAIL",           EmailRegex,          11),
        ("PHONE",           PhoneRegex,          12),
        ("IP_ADDRESS",      IpRegex,             13),
        ("PASSPORT",        PassportRegex,       14),
        ("EXPIRY_DATE",     ExpiryRegex,         15),
        ("BANK_ACCOUNT",    BankAccountRegex,    16),
    };

    private readonly Dictionary<string, int> _tokenCounters = new();

    public MaskingEngine(MaskStyle style = MaskStyle.Partial)
    {
        _style = style;
    }

    public MaskResult Mask(string input)
    {
        var result = new MaskResult { Original = input };
        var detections = FindAllDetections(input);

        // Build masked string without overlapping replacements
        detections = RemoveOverlaps(detections);
        result.Detections = detections;

        var sb = new StringBuilder(input);
        // Replace from end to preserve indices
        foreach (var d in detections.OrderByDescending(x => x.StartIndex))
        {
            sb.Remove(d.StartIndex, d.EndIndex - d.StartIndex);
            sb.Insert(d.StartIndex, d.Replacement);
        }

        result.Masked = sb.ToString();
        return result;
    }

    private List<DetectedItem> FindAllDetections(string input)
    {
        var all = new List<DetectedItem>();

        foreach (var (type, regex, _) in Patterns)
        {
            foreach (Match m in regex.Matches(input))
            {
                if (m.Length < 3) continue; // ignore tiny noise matches
                all.Add(new DetectedItem
                {
                    Type        = type,
                    Value       = m.Value,
                    Replacement = BuildReplacement(type, m.Value),
                    StartIndex  = m.Index,
                    EndIndex    = m.Index + m.Length
                });
            }
        }

        return all;
    }

    private static List<DetectedItem> RemoveOverlaps(List<DetectedItem> items)
    {
        // Sort by priority of type (earlier in Patterns = higher priority)
        var priorityMap = Patterns.ToDictionary(p => p.Type, p => p.Priority);
        var sorted = items.OrderBy(i => i.StartIndex)
                          .ThenBy(i => priorityMap.GetValueOrDefault(i.Type, 99))
                          .ToList();

        var kept = new List<DetectedItem>();
        int lastEnd = -1;

        foreach (var item in sorted)
        {
            if (item.StartIndex >= lastEnd)
            {
                kept.Add(item);
                lastEnd = item.EndIndex;
            }
        }

        return kept;
    }

    private string BuildReplacement(string type, string value)
    {
        return _style switch
        {
            MaskStyle.Redact  => $"[REDACTED_{type}]",
            MaskStyle.Star    => new string('*', value.Length),
            MaskStyle.Hash    => $"[{type}:{HashValue(value)}]",
            MaskStyle.Token   => BuildTokenReplacement(type),
            MaskStyle.Partial => BuildPartial(type, value),
            _                 => "[MASKED]"
        };
    }

    private string BuildPartial(string type, string value)
    {
        return type switch
        {
            "CREDIT_CARD" => MaskCard(value),
            "EMAIL"       => MaskEmail(value),
            "PHONE"       => MaskPhone(value),
            "SSN"         => MaskSsn(value),
            "AADHAAR"     => MaskAadhaar(value),
            "PAN"         => MaskPan(value),
            _             => MaskGeneric(value)
        };
    }

    private static string MaskCard(string v)
    {
        var digits = new string(v.Where(char.IsDigit).ToArray());
        if (digits.Length < 8) return new string('*', v.Length);
        return $"{'*'.Repeat(digits.Length - 4)}{digits[^4..]}";
    }

    private static string MaskEmail(string v)
    {
        var at = v.IndexOf('@');
        if (at <= 1) return v[0] + "****" + v[at..];
        var show = Math.Min(2, at);
        return v[..show] + new string('*', at - show) + v[at..];
    }

    private static string MaskPhone(string v)
    {
        var digits = new string(v.Where(char.IsDigit).ToArray());
        if (digits.Length < 4) return new string('*', v.Length);
        return new string('*', digits.Length - 4) + digits[^4..];
    }

    private static string MaskSsn(string v)
    {
        var digits = new string(v.Where(char.IsDigit).ToArray());
        return $"***-**-{digits[^4..]}";
    }

    private static string MaskAadhaar(string v)
    {
        var digits = new string(v.Where(char.IsDigit).ToArray());
        return $"XXXX XXXX {digits[^4..]}";
    }

    private static string MaskPan(string v)
    {
        if (v.Length < 5) return new string('*', v.Length);
        return v[..2] + new string('*', v.Length - 4) + v[^2..];
    }

    private static string MaskGeneric(string v)
    {
        if (v.Length <= 4) return new string('*', v.Length);
        int show = Math.Max(1, v.Length / 5);
        return v[..show] + new string('*', v.Length - show * 2) + v[^show..];
    }

    private string BuildTokenReplacement(string type)
    {
        _tokenCounters.TryGetValue(type, out int n);
        _tokenCounters[type] = n + 1;
        return $"[{type}_{n + 1}]";
    }

    private static string HashValue(string v)
    {
        var bytes = System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(v));
        return Convert.ToHexString(bytes)[..8];
    }
}

// Extension helper
internal static class CharExtensions
{
    public static string Repeat(this char c, int n) => n <= 0 ? "" : new string(c, n);
}