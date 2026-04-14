namespace DataMasker;

/// <summary>
/// Simple self-contained test runner (no NUnit/xUnit needed).
/// Run with: dotnet run -- --test
/// </summary>
public class MaskerTests
{
    private int _passed;
    private int _failed;

    public void Run()
    {
        Console.WriteLine("\n  ┌─── RUNNING TESTS ─────────────────────────────────┐");

        Test_CreditCard_Partial();
        Test_CreditCard_Star();
        Test_CreditCard_Redact();
        Test_CreditCard_Token();
        Test_Email_Partial();
        Test_Email_Star();
        Test_Phone_Partial();
        Test_Aadhaar_Partial();
        Test_Pan_Partial();
        Test_Ssn_Partial();
        Test_ApiKey_Redact();
        Test_Jwt_Redact();
        Test_IpAddress_Partial();
        Test_Mixed_Text();
        Test_NoSensitiveData();
        Test_Empty_String();

        Console.WriteLine($"  └─── {_passed} passed · {_failed} failed ─────────────────────┘\n");
    }

    private void Test_CreditCard_Partial()
    {
        var e = new MaskingEngine(MaskStyle.Partial);
        var r = e.Mask("Card: 4532123456789012");
        Assert("CC partial contains last 4", r.Masked.Contains("9012"));
        Assert("CC partial hides full number", !r.Masked.Contains("453212345678"));
        Assert("CC detected", r.Detections.Any(d => d.Type == "CREDIT_CARD"));
    }

    private void Test_CreditCard_Star()
    {
        var e = new MaskingEngine(MaskStyle.Star);
        var r = e.Mask("4532123456789012");
        Assert("CC star contains only stars", r.Masked.All(c => c == '*'));
    }

    private void Test_CreditCard_Redact()
    {
        var e = new MaskingEngine(MaskStyle.Redact);
        var r = e.Mask("Card: 4532123456789012");
        Assert("CC redact uses REDACTED", r.Masked.Contains("REDACTED"));
    }

    private void Test_CreditCard_Token()
    {
        var e = new MaskingEngine(MaskStyle.Token);
        var r = e.Mask("4111111111111111 and 5500000000000004");
        Assert("Token 1 present", r.Masked.Contains("CREDIT_CARD_1"));
        Assert("Token 2 present", r.Masked.Contains("CREDIT_CARD_2"));
    }

    private void Test_Email_Partial()
    {
        var e = new MaskingEngine(MaskStyle.Partial);
        var r = e.Mask("Email: prasad@example.com");
        Assert("Email keeps domain", r.Masked.Contains("@example.com"));
        Assert("Email detected", r.Detections.Any(d => d.Type == "EMAIL"));
    }

    private void Test_Email_Star()
    {
        var e = new MaskingEngine(MaskStyle.Star);
        var r = e.Mask("test@test.com");
        Assert("Email star replaces all", r.Masked.All(c => c == '*'));
    }

    private void Test_Phone_Partial()
    {
        var e = new MaskingEngine(MaskStyle.Partial);
        var r = e.Mask("Call 9876543210");
        Assert("Phone keeps last 4", r.Masked.Contains("3210"));
        Assert("Phone detected", r.Detections.Any(d => d.Type == "PHONE"));
    }

    private void Test_Aadhaar_Partial()
    {
        var e = new MaskingEngine(MaskStyle.Partial);
        var r = e.Mask("Aadhaar: 2345 6789 0123");
        Assert("Aadhaar keeps last 4", r.Masked.Contains("0123"));
        Assert("Aadhaar detected", r.Detections.Any(d => d.Type == "AADHAAR"));
    }

    private void Test_Pan_Partial()
    {
        var e = new MaskingEngine(MaskStyle.Partial);
        var r = e.Mask("PAN: ABCDE1234F");
        Assert("PAN detected", r.Detections.Any(d => d.Type == "PAN"));
    }

    private void Test_Ssn_Partial()
    {
        var e = new MaskingEngine(MaskStyle.Partial);
        var r = e.Mask("SSN: 123-45-6789");
        Assert("SSN keeps last 4", r.Masked.Contains("6789"));
        Assert("SSN detected", r.Detections.Any(d => d.Type == "SSN"));
    }

    private void Test_ApiKey_Redact()
    {
        var e = new MaskingEngine(MaskStyle.Redact);
        var r = e.Mask("Authorization: Bearer sk_live_abcdefghij1234567890");
        Assert("API key redacted", r.Masked.Contains("REDACTED"));
        Assert("API key detected", r.Detections.Any(d => d.Type == "API_KEY"));
    }

    private void Test_Jwt_Redact()
    {
        var e = new MaskingEngine(MaskStyle.Redact);
        var r = e.Mask("token: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMSJ9.abc123def456");
        Assert("JWT detected", r.Detections.Any(d => d.Type == "JWT_TOKEN"));
    }

    private void Test_IpAddress_Partial()
    {
        var e = new MaskingEngine(MaskStyle.Partial);
        var r = e.Mask("Server: 192.168.1.100");
        Assert("IP detected", r.Detections.Any(d => d.Type == "IP_ADDRESS"));
    }

    private void Test_Mixed_Text()
    {
        var e = new MaskingEngine(MaskStyle.Partial);
        var text = "Name: Prasad | Email: prasad@example.com | CC: 4532123456789012 | Phone: 9876543210";
        var r = e.Mask(text);
        Assert("Mixed: at least 3 detections", r.Detections.Count >= 3);
        Assert("Mixed: email domain kept", r.Masked.Contains("@example.com"));
        Assert("Mixed: CC last4 shown", r.Masked.Contains("9012"));
    }

    private void Test_NoSensitiveData()
    {
        var e = new MaskingEngine(MaskStyle.Partial);
        var text = "Hello, world! This is a safe sentence with no PII.";
        var r = e.Mask(text);
        Assert("No detections on safe text", r.TotalMatches == 0);
        Assert("Output equals input when safe", r.Masked == r.Original);
    }

    private void Test_Empty_String()
    {
        var e = new MaskingEngine(MaskStyle.Partial);
        var r = e.Mask("");
        Assert("Empty input = empty output", r.Masked == "");
        Assert("Empty has no detections", r.TotalMatches == 0);
    }

    private void Assert(string label, bool condition)
    {
        if (condition)
        {
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine($"  │  ✓ {label}");
            _passed++;
        }
        else
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine($"  │  ✗ FAIL: {label}");
            _failed++;
        }
        Console.ResetColor();
    }
}