using System.Text;
using DataProtectionCTF.Models;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.WebUtilities;

namespace DataProtectionCTF.Services;

public sealed class KeyRingExportService
{
    private readonly ChallengeRuntimeOptions _runtimeOptions;
    private readonly IDataProtector _supportExportProtector;

    public KeyRingExportService(ChallengeRuntimeOptions runtimeOptions, IDataProtectionProvider provider)
    {
        _runtimeOptions = runtimeOptions;
        _supportExportProtector = provider.CreateProtector(ChallengeConstants.KeyExportPurpose);
    }

    public string ExportRawKeyRing()
    {
        if (!Directory.Exists(_runtimeOptions.KeyRingPath))
        {
            return "# key ring directory missing";
        }

        var keyFiles = Directory.GetFiles(_runtimeOptions.KeyRingPath, "*.xml", SearchOption.TopDirectoryOnly)
            .OrderBy(path => path, StringComparer.Ordinal)
            .ToArray();

        if (keyFiles.Length == 0)
        {
            return "# key ring is empty";
        }

        var output = new StringBuilder();
        var marker = WebEncoders.Base64UrlEncode(_supportExportProtector.Protect(Encoding.UTF8.GetBytes("support-export")));
        output.AppendLine($"# marker={marker}");
        output.AppendLine();

        foreach (var file in keyFiles)
        {
            output.AppendLine($"<!-- {Path.GetFileName(file)} -->");
            output.AppendLine(File.ReadAllText(file));
            output.AppendLine();
        }

        return output.ToString();
    }
}
