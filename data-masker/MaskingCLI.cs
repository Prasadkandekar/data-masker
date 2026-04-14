using System.Text;

namespace DataMasker;

public class MaskerCLI
{
    private static readonly string Banner = """

      ██████╗  █████╗ ████████╗ █████╗     ███╗   ███╗ █████╗ ███████╗██╗  ██╗███████╗██████╗
      ██╔══██╗██╔══██╗╚══██╔══╝██╔══██╗    ████╗ ████║██╔══██╗██╔════╝██║ ██╔╝██╔════╝██╔══██╗
      ██║  ██║███████║   ██║   ███████║    ██╔████╔██║███████║███████╗█████╔╝ █████╗  ██████╔╝
      ██║  ██║██╔══██║   ██║   ██╔══██║    ██║╚██╔╝██║██╔══██║╚════██║██╔═██╗ ██╔══╝  ██╔══██╗
      ██████╔╝██║  ██║   ██║   ██║  ██║    ██║ ╚═╝ ██║██║  ██║███████║██║  ██╗███████╗██║  ██║
      ╚═════╝ ╚═╝  ╚═╝   ╚═╝   ╚═╝  ╚═╝    ╚═╝     ╚═╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝
      
      Sensitive Data Masker  ·  v1.0  ·  by Prasad
    """;

    public void Run(string[] args)
    {
        SetConsoleEncoding();

        if (args.Length == 0)
        {
            // Check if stdin has piped data
            if (!Console.IsInputRedirected)
            {
                RunInteractive();
            }
            else
            {
                RunPipeMode(MaskStyle.Partial);
            }
            return;
        }

        var parsedArgs = ParseArgs(args);

        if (parsedArgs.ShowHelp)
        {
            PrintHelp();
            return;
        }

        if (parsedArgs.InputFile != null)
        {
            RunFileMode(parsedArgs);
        }
        else if (parsedArgs.InlineText != null)
        {
            RunInlineMode(parsedArgs);
        }
        else if (Console.IsInputRedirected)
        {
            RunPipeMode(parsedArgs.Style);
        }
        else
        {
            RunInteractive();
        }
    }

    // ── INTERACTIVE MODE ───────────────────────────────────────────────────────

    private void RunInteractive()
    {
        Console.Clear();
        WriteColored(Banner, ConsoleColor.Cyan);
        Console.WriteLine();

        var style = PromptStyle();
        var engine = new MaskingEngine(style);

        Console.WriteLine();
        WriteColored("  ┌─────────────────────────────────────────────────────┐", ConsoleColor.DarkCyan);
        WriteColored("  │  Interactive Mode  ·  type 'exit' to quit           │", ConsoleColor.DarkCyan);
        WriteColored("  │  Commands: :style  :stats  :demo  :clear  :help     │", ConsoleColor.DarkCyan);
        WriteColored("  └─────────────────────────────────────────────────────┘", ConsoleColor.DarkCyan);
        Console.WriteLine();

        var sessionStats = new Dictionary<string, int>();

        while (true)
        {
            WriteColored("  ► ", ConsoleColor.Yellow);
            var input = Console.ReadLine();
            if (input == null) break;

            switch (input.Trim().ToLower())
            {
                case "exit":
                case "quit":
                case "q":
                    PrintSessionStats(sessionStats);
                    WriteColored("\n  Goodbye! Stay secure.\n", ConsoleColor.Green);
                    return;

                case ":style":
                    style = PromptStyle();
                    engine = new MaskingEngine(style);
                    continue;

                case ":stats":
                    PrintSessionStats(sessionStats);
                    continue;

                case ":demo":
                    RunDemo(engine);
                    continue;

                case ":clear":
                    Console.Clear();
                    WriteColored(Banner, ConsoleColor.Cyan);
                    continue;

                case ":help":
                    PrintInteractiveHelp();
                    continue;

                case "":
                    continue;
            }

            var result = engine.Mask(input);
            PrintResult(result, showOriginal: true);

            foreach (var d in result.Detections)
                sessionStats[d.Type] = sessionStats.GetValueOrDefault(d.Type, 0) + 1;
        }
    }

    private MaskStyle PromptStyle()
    {
        Console.WriteLine();
        WriteColored("  Select masking style:\n", ConsoleColor.White);
        Console.WriteLine("    [1] Partial   — show first/last chars  (default)");
        Console.WriteLine("    [2] Star      — replace with ***");
        Console.WriteLine("    [3] Redact    — replace with [REDACTED_TYPE]");
        Console.WriteLine("    [4] Token     — replace with [TYPE_1], [TYPE_2]");
        Console.WriteLine("    [5] Hash      — replace with [TYPE:ABCD1234]");
        Console.WriteLine();
        WriteColored("  Choice [1-5, Enter=1]: ", ConsoleColor.Yellow);
        var choice = Console.ReadLine()?.Trim();
        var style = choice switch
        {
            "2" => MaskStyle.Star,
            "3" => MaskStyle.Redact,
            "4" => MaskStyle.Token,
            "5" => MaskStyle.Hash,
            _   => MaskStyle.Partial
        };
        WriteColored($"  ✓ Style set to: {style}\n", ConsoleColor.Green);
        return style;
    }

    // ── FILE MODE ─────────────────────────────────────────────────────────────

    private void RunFileMode(ParsedArgs args)
    {
        if (!File.Exists(args.InputFile!))
        {
            WriteColored($"\n  ✗ File not found: {args.InputFile}\n", ConsoleColor.Red);
            return;
        }

        var engine = new MaskingEngine(args.Style);
        var lines = File.ReadAllLines(args.InputFile!);
        var output = new List<string>();
        var allDetections = new List<DetectedItem>();
        int lineNum = 0;

        WriteColored(Banner, ConsoleColor.Cyan);
        WriteColored($"\n  Processing: {args.InputFile}\n", ConsoleColor.White);

        foreach (var line in lines)
        {
            lineNum++;
            var result = engine.Mask(line);
            output.Add(result.Masked);
            allDetections.AddRange(result.Detections);

            if (result.TotalMatches > 0 && args.Verbose)
            {
                WriteColored($"\n  Line {lineNum}: ", ConsoleColor.DarkYellow);
                PrintResult(result, showOriginal: false);
            }
        }

        var outPath = args.OutputFile ?? BuildOutputPath(args.InputFile!);
        File.WriteAllLines(outPath, output);

        PrintSummary(allDetections, args.InputFile!, outPath);
    }

    // ── INLINE MODE ───────────────────────────────────────────────────────────

    private void RunInlineMode(ParsedArgs args)
    {
        var engine = new MaskingEngine(args.Style);
        var result = engine.Mask(args.InlineText!);

        if (!args.Quiet)
            WriteColored(Banner, ConsoleColor.Cyan);

        PrintResult(result, showOriginal: !args.Quiet);

        if (args.OutputFile != null)
            File.WriteAllText(args.OutputFile, result.Masked);
    }

    // ── PIPE MODE ─────────────────────────────────────────────────────────────

    private void RunPipeMode(MaskStyle style)
    {
        var engine = new MaskingEngine(style);
        string? line;
        while ((line = Console.ReadLine()) != null)
        {
            var result = engine.Mask(line);
            Console.WriteLine(result.Masked);
        }
    }

    // ── DEMO ──────────────────────────────────────────────────────────────────

    private void RunDemo(MaskingEngine engine)
    {
        Console.WriteLine();
        WriteColored("  ┌─── DEMO DATA ───────────────────────────────────────┐\n", ConsoleColor.DarkGray);

        var samples = new[]
        {
            ("Credit Card",   "Customer CC: 4532 1234 5678 9012 expires 05/26 CVV: 123"),
            ("Email",         "Contact us at support@company.com or admin@internal.org"),
            ("Phone",         "Call +91 98765 43210 or our US line +1 212-555-0147"),
            ("Aadhaar",       "Aadhaar: 2345 6789 0123 | PAN: ABCDE1234F"),
            ("SSN",           "US SSN for John Doe: 123-45-6789"),
            ("API Key",       "Authorization: Bearer sk_live_abcdefghijklmnop1234567"),
            ("JWT",           "Token: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMSJ9.abc123def456"),
            ("URL+Creds",     "DB: postgresql://admin:p@ssword123@db.prod.company.com:5432"),
            ("IP Address",    "Server IP: 192.168.1.100 and public IP 203.0.113.42"),
            ("Mixed",         "Name: Prasad | Email: prasad@example.com | Phone: 9876543210 | CC: 5500 0000 0000 0004"),
        };

        foreach (var (label, text) in samples)
        {
            WriteColored($"  ▶ {label}\n", ConsoleColor.Cyan);
            var result = engine.Mask(text);
            PrintResult(result, showOriginal: true);
        }

        WriteColored("  └─────────────────────────────────────────────────────┘\n", ConsoleColor.DarkGray);
    }

    // ── DISPLAY HELPERS ───────────────────────────────────────────────────────

    private void PrintResult(MaskResult result, bool showOriginal)
    {
        if (showOriginal && result.TotalMatches > 0)
        {
            WriteColored("    Input:  ", ConsoleColor.DarkGray);
            Console.WriteLine(result.Original);
        }

        WriteColored("    Output: ", ConsoleColor.Green);
        Console.WriteLine(result.Masked);

        if (result.TotalMatches == 0)
        {
            WriteColored("    ✓ No sensitive data detected.\n", ConsoleColor.DarkGray);
            return;
        }

        WriteColored($"    Detected {result.TotalMatches} item(s):\n", ConsoleColor.Yellow);
        foreach (var d in result.Detections)
        {
            var typeColor = GetTypeColor(d.Type);
            WriteColored($"      • [{d.Type}]", typeColor);
            WriteColored($" → {d.Replacement}\n", ConsoleColor.DarkGray);
        }
        Console.WriteLine();
    }

    private void PrintSummary(List<DetectedItem> detections, string input, string output)
    {
        Console.WriteLine();
        WriteColored("  ┌─── SUMMARY ──────────────────────────────────────────┐\n", ConsoleColor.DarkCyan);
        WriteColored($"  │  Input:      {input}\n", ConsoleColor.White);
        WriteColored($"  │  Output:     {output}\n", ConsoleColor.White);
        WriteColored($"  │  Total hits: {detections.Count}\n", ConsoleColor.Yellow);

        if (detections.Count > 0)
        {
            var grouped = detections.GroupBy(d => d.Type).OrderByDescending(g => g.Count());
            Console.WriteLine("  │");
            foreach (var g in grouped)
            {
                var color = GetTypeColor(g.Key);
                WriteColored($"  │  ", ConsoleColor.DarkCyan);
                WriteColored($"[{g.Key}]", color);
                Console.WriteLine($" — {g.Count()} occurrence(s)");
            }
        }

        WriteColored("  └──────────────────────────────────────────────────────┘\n", ConsoleColor.DarkCyan);
        WriteColored("  ✓ Masking complete!\n\n", ConsoleColor.Green);
    }

    private void PrintSessionStats(Dictionary<string, int> stats)
    {
        if (stats.Count == 0)
        {
            WriteColored("\n  No detections this session.\n", ConsoleColor.DarkGray);
            return;
        }

        Console.WriteLine();
        WriteColored("  Session statistics:\n", ConsoleColor.White);
        foreach (var kv in stats.OrderByDescending(x => x.Value))
        {
            WriteColored($"    {kv.Key,-20}", GetTypeColor(kv.Key));
            Console.WriteLine($" {kv.Value} detection(s)");
        }
        Console.WriteLine();
    }

    private static ConsoleColor GetTypeColor(string type) => type switch
    {
        "CREDIT_CARD"     => ConsoleColor.Red,
        "EMAIL"           => ConsoleColor.Cyan,
        "PHONE"           => ConsoleColor.Green,
        "SSN"             => ConsoleColor.Magenta,
        "AADHAAR"         => ConsoleColor.Blue,
        "PAN"             => ConsoleColor.Blue,
        "API_KEY"         => ConsoleColor.Yellow,
        "JWT_TOKEN"       => ConsoleColor.DarkYellow,
        "URL_CREDENTIALS" => ConsoleColor.DarkRed,
        "IP_ADDRESS"      => ConsoleColor.DarkCyan,
        "BANK_ACCOUNT"    => ConsoleColor.DarkMagenta,
        "IFSC"            => ConsoleColor.DarkBlue,
        _                 => ConsoleColor.Gray
    };

    // ── HELP ──────────────────────────────────────────────────────────────────

    private void PrintHelp()
    {
        WriteColored(Banner, ConsoleColor.Cyan);
        Console.WriteLine("""

  USAGE:
    DataMasker                          Interactive mode
    DataMasker -t "text to mask"        Mask inline text
    DataMasker -f input.txt             Mask a file
    DataMasker -f input.txt -o out.txt  Mask file to output
    cat file.txt | DataMasker           Pipe mode (stdout)

  OPTIONS:
    -t, --text <text>     Inline text to mask
    -f, --file <path>     Input file to process
    -o, --output <path>   Output file (default: input.masked.txt)
    -s, --style <name>    Mask style: partial|star|redact|token|hash
    -v, --verbose         Show per-line detection details (file mode)
    -q, --quiet           Suppress banner and original text
    -h, --help            Show this help

  STYLES:
    partial   4***1234 / su****@example.com   (default)
    star      ****************
    redact    [REDACTED_CREDIT_CARD]
    token     [CREDIT_CARD_1], [EMAIL_1]
    hash      [CREDIT_CARD:A1B2C3D4]

  DETECTED TYPES:
    CREDIT_CARD   EMAIL         PHONE         SSN
    AADHAAR       PAN           IFSC          SWIFT_BIC
    API_KEY       JWT_TOKEN     URL_CREDS     IP_ADDRESS
    BANK_ACCOUNT  PASSPORT      EXPIRY_DATE   CVV

  EXAMPLES:
    DataMasker -t "My card is 4532-1234-5678-9012"
    DataMasker -f customers.csv -s redact -v
    DataMasker -t "prasad@example.com" -s star -q
    echo "token: sk_live_abc123" | DataMasker

""");
    }

    private void PrintInteractiveHelp()
    {
        Console.WriteLine();
        WriteColored("  Commands:\n", ConsoleColor.White);
        Console.WriteLine("    :style    Change masking style");
        Console.WriteLine("    :stats    Show session statistics");
        Console.WriteLine("    :demo     Run demo with sample data");
        Console.WriteLine("    :clear    Clear screen");
        Console.WriteLine("    :help     Show this help");
        Console.WriteLine("    exit/q    Quit");
        Console.WriteLine();
        Console.WriteLine("  Just type or paste any text to mask it.");
        Console.WriteLine();
    }

    // ── ARG PARSING ───────────────────────────────────────────────────────────

    private ParsedArgs ParseArgs(string[] args)
    {
        var p = new ParsedArgs();

        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i].ToLower())
            {
                case "-h": case "--help":    p.ShowHelp = true;           break;
                case "-v": case "--verbose": p.Verbose  = true;           break;
                case "-q": case "--quiet":   p.Quiet    = true;           break;
                case "-t": case "--text":    p.InlineText = NextArg(args, ref i); break;
                case "-f": case "--file":    p.InputFile  = NextArg(args, ref i); break;
                case "-o": case "--output":  p.OutputFile = NextArg(args, ref i); break;
                case "-s": case "--style":
                    var s = NextArg(args, ref i);
                    p.Style = s?.ToLower() switch
                    {
                        "star"   => MaskStyle.Star,
                        "redact" => MaskStyle.Redact,
                        "token"  => MaskStyle.Token,
                        "hash"   => MaskStyle.Hash,
                        _        => MaskStyle.Partial
                    };
                    break;
            }
        }

        return p;
    }

    private static string? NextArg(string[] args, ref int i) =>
        i + 1 < args.Length ? args[++i] : null;

    private static string BuildOutputPath(string input)
    {
        var dir  = Path.GetDirectoryName(input) ?? ".";
        var name = Path.GetFileNameWithoutExtension(input);
        var ext  = Path.GetExtension(input);
        return Path.Combine(dir, $"{name}.masked{ext}");
    }

    // ── UTILITIES ─────────────────────────────────────────────────────────────

    private static void WriteColored(string text, ConsoleColor color)
    {
        Console.ForegroundColor = color;
        Console.Write(text);
        Console.ResetColor();
    }

    private static void SetConsoleEncoding()
    {
        try { Console.OutputEncoding = Encoding.UTF8; } catch { /* ignore */ }
    }
}

internal class ParsedArgs
{
    public bool ShowHelp    { get; set; }
    public bool Verbose     { get; set; }
    public bool Quiet       { get; set; }
    public string? InlineText { get; set; }
    public string? InputFile  { get; set; }
    public string? OutputFile { get; set; }
    public MaskStyle Style  { get; set; } = MaskStyle.Partial;
}