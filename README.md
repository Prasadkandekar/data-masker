# Data Masker

A command-line tool for detecting and masking sensitive personally identifiable information (PII) and secrets in text, files, and data streams. Built with .NET 10.

![Data Masker Banner](screenshots/image-1.png)

---

## Motivation

Sensitive data leaks through logs, CSV exports, debug outputs, and developer tooling every day. Data Masker was built to provide a fast, zero-dependency CLI that can be dropped into any workflow — whether that is sanitizing a file before sharing, scrubbing logs in a pipeline, or interactively testing what gets detected in a block of text.

The goal is to make PII redaction effortless, configurable, and composable with existing shell tooling.

---

## Features

- **16 detection types** covering financial, identity, authentication, and network data
- **5 masking styles** — Partial, Star, Redact, Token, and Hash
- **Interactive REPL mode** with session statistics, live style switching, and a built-in demo
- **File mode** — process any text file and write a masked copy automatically
- **Pipe mode** — composable with standard Unix/Windows shell pipelines
- **Inline mode** — mask a single string directly from the command line
- **Overlap resolution** — higher-priority patterns win when detections overlap
- **Self-contained test suite** — no external test framework required

---

## Detected Data Types

| Type | Description |
|---|---|
| `CREDIT_CARD` | Visa, MasterCard, Amex, Discover, Diners, JCB |
| `EMAIL` | Standard email addresses |
| `PHONE` | Indian and international phone formats |
| `SSN` | US Social Security Numbers |
| `AADHAAR` | Indian Aadhaar numbers |
| `PAN` | Indian Permanent Account Numbers |
| `IFSC` | Indian Financial System Codes |
| `SWIFT_BIC` | SWIFT / BIC bank codes |
| `API_KEY` | Generic API keys and secret tokens |
| `JWT_TOKEN` | JSON Web Tokens |
| `URL_CREDENTIALS` | Credentials embedded in URLs |
| `IP_ADDRESS` | IPv4 addresses |
| `BANK_ACCOUNT` | Generic 9–18 digit account numbers |
| `PASSPORT` | Generic passport numbers |
| `EXPIRY_DATE` | Card expiry dates (MM/YY, MM/YYYY) |
| `CVV` | Card verification values |

---

## Masking Styles

| Style | Example Output |
|---|---|
| `partial` | `su****@example.com`, `************9012` |
| `star` | `**********************` |
| `redact` | `[REDACTED_CREDIT_CARD]` |
| `token` | `[EMAIL_1]`, `[CREDIT_CARD_2]` |
| `hash` | `[EMAIL:A1B2C3D4]` |

---

## Screenshots

![Interactive Mode](screenshots/image-1.png)

![File Processing Summary](screenshots/image-2.png)

---

## Tech Stack

| Component | Technology |
|---|---|
| Language | C# 13 |
| Runtime | .NET 10 |
| Pattern Matching | `System.Text.RegularExpressions` (compiled) |
| Hashing | `System.Security.Cryptography.SHA256` |
| Project Type | Console Application |
| Test Runner | Self-contained (no NUnit / xUnit) |

---

## Installation

```bash
git clone <repository-url>
cd data-masker
dotnet build
```

---

## Usage

```
DataMasker                          Interactive mode
DataMasker -t "text to mask"        Mask inline text
DataMasker -f input.txt             Mask a file
DataMasker -f input.txt -o out.txt  Mask file to specific output
cat file.txt | DataMasker           Pipe mode (stdout)
DataMasker --test                   Run the built-in test suite
```

### Options

| Flag | Description |
|---|---|
| `-t`, `--text` | Inline text to mask |
| `-f`, `--file` | Input file to process |
| `-o`, `--output` | Output file path (default: `input.masked.txt`) |
| `-s`, `--style` | Masking style: `partial` \| `star` \| `redact` \| `token` \| `hash` |
| `-v`, `--verbose` | Show per-line detection details in file mode |
| `-q`, `--quiet` | Suppress banner and original text |
| `-h`, `--help` | Show help |

### Examples

```bash
# Mask a credit card number inline
DataMasker -t "My card is 4532-1234-5678-9012"

# Process a CSV file using redact style with verbose output
DataMasker -f customers.csv -s redact -v

# Quiet inline masking with star style
DataMasker -t "prasad@example.com" -s star -q

# Pipe from another command
echo "token: sk_live_abc123" | DataMasker
```

### Interactive Mode Commands

| Command | Description |
|---|---|
| `:style` | Change the active masking style |
| `:stats` | Display session detection statistics |
| `:demo` | Run built-in demo with sample PII data |
| `:clear` | Clear the screen |
| `:help` | Show available commands |
| `exit` / `q` | Quit |

---

## Running Tests

```bash
dotnet run -- --test
```

The test suite covers all major detection types, all masking styles, mixed-content inputs, safe text (no false positives), and edge cases such as empty strings.

---

## License

This project is provided as-is for educational and internal tooling purposes.
