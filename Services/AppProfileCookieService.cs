using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using DataProtectionCTF.Models;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.WebUtilities;

namespace DataProtectionCTF.Services;

public sealed class AppProfileCookieService
{
    private readonly IDataProtector _protector;
    private readonly ILogger<AppProfileCookieService> _logger;
    private readonly ChallengeRuntimeOptions _runtimeOptions;
    private readonly UnsafeBinaryStateService _unsafeBinaryStateService;

    public AppProfileCookieService(
        IDataProtectionProvider provider,
        ILogger<AppProfileCookieService> logger,
        ChallengeRuntimeOptions runtimeOptions,
        UnsafeBinaryStateService unsafeBinaryStateService)
    {
        _logger = logger;
        _runtimeOptions = runtimeOptions;
        _unsafeBinaryStateService = unsafeBinaryStateService;
        _protector = provider.CreateProtector(ChallengeConstants.ProfileCookiePurpose);
    }

    public ProfileCookieEnvelope CreateDefaultEnvelope(
        string userId,
        string displayName,
        string theme = "crt",
        string layout = "compact")
    {
        return new ProfileCookieEnvelope
        {
            UserId = userId,
            DisplayName = displayName,
            Theme = theme,
            BlobBase64 = _unsafeBinaryStateService.CreateBenignBlobBase64(userId, displayName, theme, layout),
            BlobFormat = "BinaryFormatter",
            Ver = 2,
            Kid = ResolveKid()
        };
    }

    public ProfileCookieReadResult TryRead(HttpRequest request)
    {
        if (!request.Cookies.TryGetValue(ChallengeConstants.ProfileCookieName, out var cookieValue) ||
            string.IsNullOrWhiteSpace(cookieValue))
        {
            return ProfileCookieReadResult.Missing();
        }

        try
        {
            var cipherBytes = WebEncoders.Base64UrlDecode(cookieValue);
            var plainBytes = _protector.Unprotect(cipherBytes);
            var plaintext = Encoding.UTF8.GetString(plainBytes);
            var envelope = ParseEnvelope(plaintext);
            return ProfileCookieReadResult.Success(envelope);
        }
        catch (FormatException ex)
        {
            _logger.LogWarning(ex, "Failed to decode App.Profile cookie value.");
            return ProfileCookieReadResult.Corrupt(ex.ToString());
        }
        catch (CryptographicException ex)
        {
            _logger.LogWarning(ex, "Failed to unprotect App.Profile cookie value.");
            return ProfileCookieReadResult.Corrupt(ex.ToString());
        }
        catch (InvalidOperationException ex)
        {
            _logger.LogWarning(ex, "Failed to parse App.Profile plaintext payload.");
            return ProfileCookieReadResult.Corrupt(ex.ToString());
        }
    }

    public void Write(HttpResponse response, ProfileCookieEnvelope envelope)
    {
        var plaintext = BuildEnvelope(envelope);
        var plainBytes = Encoding.UTF8.GetBytes(plaintext);
        var protectedBytes = _protector.Protect(plainBytes);
        var cookieValue = WebEncoders.Base64UrlEncode(protectedBytes);

        response.Cookies.Append(ChallengeConstants.ProfileCookieName, cookieValue, new CookieOptions
        {
            HttpOnly = true,
            IsEssential = true,
            SameSite = SameSiteMode.Lax,
            Secure = false,
            Expires = DateTimeOffset.UtcNow.AddDays(30)
        });
    }

    private static string BuildEnvelope(ProfileCookieEnvelope envelope)
    {
        return string.Join('\n', new[]
        {
            "PROFILEv2",
            $"userId={envelope.UserId}",
            $"displayName={envelope.DisplayName}",
            $"theme={envelope.Theme}",
            $"blobFmt={envelope.BlobFormat}",
            $"blob={envelope.BlobBase64}",
            $"ver={envelope.Ver.ToString(CultureInfo.InvariantCulture)}",
            $"kid={envelope.Kid}"
        });
    }

    private static ProfileCookieEnvelope ParseEnvelope(string plaintext)
    {
        var lines = plaintext.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        if (lines.Length < 6 || !string.Equals(lines[0], "PROFILEv2", StringComparison.Ordinal))
        {
            throw new InvalidOperationException("App.Profile plaintext schema mismatch.");
        }

        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in lines.Skip(1))
        {
            var separator = line.IndexOf('=');
            if (separator <= 0)
            {
                continue;
            }

            var key = line[..separator];
            var value = line[(separator + 1)..];
            values[key] = value;
        }

        if (!values.TryGetValue("userId", out var userId) ||
            !values.TryGetValue("displayName", out var displayName) ||
            !values.TryGetValue("theme", out var theme) ||
            !values.TryGetValue("blob", out var blobBase64))
        {
            throw new InvalidOperationException("App.Profile payload is missing required keys.");
        }

        values.TryGetValue("blobFmt", out var blobFmt);

        var ver = 2;
        if (values.TryGetValue("ver", out var verRaw))
        {
            _ = int.TryParse(verRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out ver);
            if (ver <= 0)
            {
                ver = 2;
            }
        }

        values.TryGetValue("kid", out var kid);

        return new ProfileCookieEnvelope
        {
            Version = "PROFILEv2",
            UserId = userId,
            DisplayName = displayName,
            Theme = theme,
            BlobBase64 = blobBase64,
            BlobFormat = string.IsNullOrWhiteSpace(blobFmt) ? "BinaryFormatter" : blobFmt,
            Ver = ver,
            Kid = kid ?? "unknown"
        };
    }

    private string ResolveKid()
    {
        try
        {
            if (!Directory.Exists(_runtimeOptions.KeyRingPath))
            {
                return "devconvenience";
            }

            var latestKeyFile = Directory.GetFiles(_runtimeOptions.KeyRingPath, "*.xml", SearchOption.TopDirectoryOnly)
                .OrderBy(path => path, StringComparer.Ordinal)
                .LastOrDefault();

            if (latestKeyFile is null)
            {
                return "devconvenience";
            }

            var fileName = Path.GetFileNameWithoutExtension(latestKeyFile);
            if (fileName.StartsWith("key-", StringComparison.OrdinalIgnoreCase))
            {
                return fileName[4..];
            }

            var xml = File.ReadAllText(latestKeyFile);
            var match = Regex.Match(xml, "<key id=\"([^\"]+)\"", RegexOptions.CultureInvariant);
            return match.Success ? match.Groups[1].Value : "devconvenience";
        }
        catch
        {
            return "devconvenience";
        }
    }
}
