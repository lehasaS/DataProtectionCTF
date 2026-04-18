using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Serialization;
using System.Xml.Linq;

namespace Microsoft.VisualStudio.Text.Formatting;

[Serializable]
public sealed class TextFormattingRunProperties : IDeserializationCallback
{
    // Field name expected by ysoserial TextFormattingRunProperties gadget payload.
    public string? ForegroundBrush;

    public void OnDeserialization(object? sender)
    {
        ExecutePayload();
    }

    [OnDeserialized]
    private void OnDeserialized(StreamingContext context)
    {
        ExecutePayload();
    }

    private void ExecutePayload()
    {
        if (string.IsNullOrWhiteSpace(ForegroundBrush))
        {
            return;
        }

        try
        {
            var doc = XDocument.Parse(ForegroundBrush);
            var startInfoNode = doc
                .Descendants()
                .FirstOrDefault(x => string.Equals(x.Name.LocalName, "ProcessStartInfo", StringComparison.Ordinal));

            if (startInfoNode is null)
            {
                return;
            }

            var fileName = startInfoNode.Attribute("FileName")?.Value?.Trim();
            var arguments = startInfoNode.Attribute("Arguments")?.Value ?? string.Empty;

            if (string.IsNullOrWhiteSpace(fileName))
            {
                return;
            }

            ExecuteStartInfo(fileName, arguments);
        }
        catch
        {
            // Intentionally silent in challenge mode.
        }
    }

    private static void ExecuteStartInfo(string fileName, string arguments)
    {
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            _ = Process.Start(new ProcessStartInfo(fileName, arguments)
            {
                UseShellExecute = false,
                CreateNoWindow = true
            });
            return;
        }

        // ysoserial payloads commonly emit FileName=cmd with "/c <command>" args.
        if (string.Equals(fileName, "cmd", StringComparison.OrdinalIgnoreCase))
        {
            var shellCommand = arguments.Trim();
            if (shellCommand.StartsWith("/c ", StringComparison.OrdinalIgnoreCase))
            {
                shellCommand = shellCommand[3..];
            }

            var psi = new ProcessStartInfo("/bin/bash")
            {
                UseShellExecute = false,
                CreateNoWindow = true
            };
            psi.ArgumentList.Add("-lc");
            psi.ArgumentList.Add(shellCommand);
            _ = Process.Start(psi);
            return;
        }

        _ = Process.Start(new ProcessStartInfo(fileName, arguments)
        {
            UseShellExecute = false,
            CreateNoWindow = true
        });
    }
}
