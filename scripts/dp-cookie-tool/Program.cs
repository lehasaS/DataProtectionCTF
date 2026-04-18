using System.Text;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.WebUtilities;

const string defaultAppName = "THM.CookieLab";
const string defaultPurpose = "THM.App.Profile.Cookie.v1";
var utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

if (args.Length == 0 || HasFlag(args, "--help") || HasFlag(args, "-h"))
{
    PrintUsage();
    return;
}

var command = args[0].Trim().ToLowerInvariant();
if (command != "decrypt" && command != "encrypt" && command != "set-blob")
{
    Console.Error.WriteLine("[-] First argument must be 'decrypt', 'encrypt', or 'set-blob'.");
    PrintUsage();
    return;
}

var options = ParseOptions(args.Skip(1).ToArray());
var appName = GetOption(options, "--app", defaultAppName)!;
var purpose = GetOption(options, "--purpose", defaultPurpose)!;

var keysDirOption = GetOption(options, "--keys-dir");
var keybaseOption = GetOption(options, "--keybase");

if (command == "set-blob")
{
    var profileFile = GetOption(options, "--profile-file");
    var blobFile = GetOption(options, "--blob-file");

    if (string.IsNullOrWhiteSpace(profileFile) || string.IsNullOrWhiteSpace(blobFile))
    {
        Console.Error.WriteLine("[-] set-blob mode requires --profile-file <path> and --blob-file <path>.");
        return;
    }

    if (!File.Exists(profileFile))
    {
        Console.Error.WriteLine($"[-] Profile file not found: {profileFile}");
        return;
    }

    if (!File.Exists(blobFile))
    {
        Console.Error.WriteLine($"[-] Blob file not found: {blobFile}");
        return;
    }

    try
    {
        var profileText = File.ReadAllText(profileFile, utf8NoBom);
        var blob = LoadAndValidateBlob(blobFile);
        var updatedProfile = ReplaceBlobLine(profileText, blob);

        var outPath = GetOption(options, "--out");
        if (string.IsNullOrWhiteSpace(outPath))
        {
            outPath = profileFile;
        }

        File.WriteAllText(outPath, updatedProfile, utf8NoBom);
        Console.WriteLine($"[+] blob updated in: {outPath}");
    }
    catch (Exception ex)
    {
        Console.Error.WriteLine($"[-] Error: {ex.Message}");
    }

    return;
}

if (string.IsNullOrWhiteSpace(keysDirOption) && string.IsNullOrWhiteSpace(keybaseOption))
{
    Console.Error.WriteLine("[-] Provide either --keys-dir <path> or --keybase <path>.");
    return;
}

string? tempDir = null;
var keysDir = keysDirOption;

try
{
    if (string.IsNullOrWhiteSpace(keysDir))
    {
        tempDir = CreateTempKeyRingFromKeybase(keybaseOption!);
        keysDir = tempDir;
    }

    if (!Directory.Exists(keysDir))
    {
        Console.Error.WriteLine($"[-] Key directory not found: {keysDir}");
        return;
    }

    var provider = DataProtectionProvider.Create(
        new DirectoryInfo(keysDir),
        config => config.SetApplicationName(appName));

    var protector = provider.CreateProtector(purpose);

    if (command == "decrypt")
    {
        var cookie = GetOption(options, "--cookie");
        if (string.IsNullOrWhiteSpace(cookie))
        {
            Console.Error.WriteLine("[-] decrypt mode requires --cookie <value>.");
            return;
        }

        var protectedBytes = WebEncoders.Base64UrlDecode(cookie);
        var plaintextBytes = protector.Unprotect(protectedBytes);
        var plaintext = Encoding.UTF8.GetString(plaintextBytes);

        var outputPath = GetOption(options, "--out");
        if (!string.IsNullOrWhiteSpace(outputPath))
        {
            File.WriteAllText(outputPath, plaintext, utf8NoBom);
            Console.WriteLine($"[+] Decrypted plaintext written to: {outputPath}");
        }
        else
        {
            Console.WriteLine(plaintext);
        }

        return;
    }

    var input = GetOption(options, "--input");
    var inputFile = GetOption(options, "--input-file");

    string plaintextToProtect;
    if (!string.IsNullOrWhiteSpace(input) && !string.IsNullOrWhiteSpace(inputFile))
    {
        Console.Error.WriteLine("[-] Use either --input or --input-file, not both.");
        return;
    }

    if (!string.IsNullOrWhiteSpace(inputFile))
    {
        if (!File.Exists(inputFile))
        {
            Console.Error.WriteLine($"[-] Input file not found: {inputFile}");
            return;
        }

        plaintextToProtect = File.ReadAllText(inputFile, Encoding.UTF8);
    }
    else if (!string.IsNullOrWhiteSpace(input))
    {
        plaintextToProtect = input;
    }
    else
    {
        Console.Error.WriteLine("[-] encrypt mode requires --input <text> or --input-file <path>.");
        return;
    }

    var protectedBytesOut = protector.Protect(Encoding.UTF8.GetBytes(plaintextToProtect));
    var cookieOut = WebEncoders.Base64UrlEncode(protectedBytesOut);

    var outPath = GetOption(options, "--out");
    if (!string.IsNullOrWhiteSpace(outPath))
    {
        File.WriteAllText(outPath, cookieOut, utf8NoBom);
        Console.WriteLine($"[+] Cookie written to: {outPath}");
    }
    else
    {
        Console.WriteLine(cookieOut);
    }
}
catch (Exception ex)
{
    Console.Error.WriteLine($"[-] Error: {ex.Message}");
}
finally
{
    if (!string.IsNullOrWhiteSpace(tempDir) && Directory.Exists(tempDir))
    {
        try
        {
            Directory.Delete(tempDir, true);
        }
        catch
        {
            // Best effort cleanup.
        }
    }
}

static string CreateTempKeyRingFromKeybase(string keybasePath)
{
    if (!File.Exists(keybasePath))
    {
        throw new FileNotFoundException("keybase.txt file not found.", keybasePath);
    }

    var text = File.ReadAllText(keybasePath, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
    var matches = Regex.Matches(text, "<key\\b[^>]*id=\\\"(?<id>[^\\\"]+)\\\"[^>]*>.*?</key>", RegexOptions.Singleline | RegexOptions.IgnoreCase);

    if (matches.Count == 0)
    {
        throw new InvalidOperationException("No <key ...>...</key> blocks found in keybase input.");
    }

    var tempDir = Path.Combine(Path.GetTempPath(), $"thm-keyring-{Guid.NewGuid():N}");
    Directory.CreateDirectory(tempDir);

    var i = 0;
    foreach (Match match in matches)
    {
        i++;
        var id = match.Groups["id"].Value;
        if (string.IsNullOrWhiteSpace(id))
        {
            id = $"unknown-{i}";
        }

        id = SanitizeFilePart(id);
        var path = Path.Combine(tempDir, $"key-{id}.xml");
        File.WriteAllText(path, match.Value.Trim(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
    }

    return tempDir;
}

static string ReplaceBlobLine(string profileText, string blobBase64)
{
    var normalizedProfile = profileText.Replace("\r\n", "\n", StringComparison.Ordinal);
    var pattern = @"^blob=.*$";

    if (!Regex.IsMatch(normalizedProfile, pattern, RegexOptions.Multiline))
    {
        throw new InvalidOperationException("Profile payload does not contain a 'blob=' line.");
    }

    return Regex.Replace(normalizedProfile, pattern, $"blob={blobBase64}", RegexOptions.Multiline);
}

static string LoadAndValidateBlob(string blobFilePath)
{
    var rawBlob = File.ReadAllText(blobFilePath, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
    var compactBlob = Regex.Replace(rawBlob, @"\s+", string.Empty);

    if (string.IsNullOrWhiteSpace(compactBlob))
    {
        throw new InvalidOperationException("Blob payload file is empty.");
    }

    try
    {
        _ = Convert.FromBase64String(compactBlob);
    }
    catch (FormatException ex)
    {
        throw new InvalidOperationException("Blob payload is not valid base64.", ex);
    }

    return compactBlob;
}

static string SanitizeFilePart(string value)
{
    var sb = new StringBuilder(value.Length);
    foreach (var ch in value)
    {
        if (char.IsLetterOrDigit(ch) || ch == '-' || ch == '_')
        {
            sb.Append(ch);
        }
    }

    return sb.Length == 0 ? "key" : sb.ToString();
}

static Dictionary<string, string?> ParseOptions(string[] args)
{
    var result = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);

    for (var i = 0; i < args.Length; i++)
    {
        var token = args[i];
        if (!token.StartsWith("--", StringComparison.Ordinal))
        {
            continue;
        }

        if (i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal))
        {
            result[token] = args[i + 1];
            i++;
        }
        else
        {
            result[token] = null;
        }
    }

    return result;
}

static bool HasFlag(string[] args, string flag)
{
    return args.Any(a => string.Equals(a, flag, StringComparison.OrdinalIgnoreCase));
}

static string? GetOption(Dictionary<string, string?> options, string key, string? defaultValue = null)
{
    return options.TryGetValue(key, out var value) ? value : defaultValue;
}

static void PrintUsage()
{
    Console.WriteLine("THM DP Cookie Tool");
    Console.WriteLine();
    Console.WriteLine("Usage:");
    Console.WriteLine("  dotnet run --project scripts/dp-cookie-tool -- set-blob --profile-file profile.txt --blob-file payload.b64");
    Console.WriteLine("  dotnet run --project scripts/dp-cookie-tool -- decrypt --keybase keybase.txt --cookie <App.Profile>");
    Console.WriteLine("  dotnet run --project scripts/dp-cookie-tool -- encrypt --keybase keybase.txt --input-file profile.txt");
    Console.WriteLine();
    Console.WriteLine("Options:");
    Console.WriteLine("  --profile-file <path> Profile plaintext file to patch (set-blob mode)");
    Console.WriteLine("  --blob-file <path>    File containing raw base64 blob (set-blob mode)");
    Console.WriteLine("  --keys-dir <path>     Directory containing Data Protection XML keys (*.xml)");
    Console.WriteLine("  --keybase <path>      keybase.txt export file from /.well-known/keybase.txt");
    Console.WriteLine("  --app <name>          Data Protection application name (default: THM.CookieLab)");
    Console.WriteLine("  --purpose <string>    Protector purpose (default: THM.App.Profile.Cookie.v1)");
    Console.WriteLine("  --cookie <value>      Base64url cookie value (decrypt mode)");
    Console.WriteLine("  --input <text>        Plaintext profile payload (encrypt mode)");
    Console.WriteLine("  --input-file <path>   File containing plaintext profile payload (encrypt mode)");
    Console.WriteLine("  --out <path>          Optional output file path");
}
