using System.Runtime.Serialization.Formatters.Binary;
using DataProtectionCTF.Models;

namespace DataProtectionCTF.Services;

public sealed class UnsafeBinaryStateService
{
    private readonly ILogger<UnsafeBinaryStateService> _logger;

    public UnsafeBinaryStateService(ILogger<UnsafeBinaryStateService> logger)
    {
        _logger = logger;
    }

    public string CreateBenignBlobBase64(string userId, string displayName, string theme, string layout)
    {
        var state = new SerializedProfileState
        {
            UserId = userId,
            DisplayName = displayName,
            Theme = theme,
            Layout = layout,
            TimeZone = "Africa/Johannesburg"
        };

        using var ms = new MemoryStream();
#pragma warning disable SYSLIB0011
        var formatter = new BinaryFormatter();
        formatter.Serialize(ms, state);
#pragma warning restore SYSLIB0011
        return Convert.ToBase64String(ms.ToArray());
    }

    public UnsafeStateExecutionResult EvaluateBlob(string blobBase64)
    {
        byte[] blob;
        try
        {
            blob = Convert.FromBase64String(blobBase64);
        }
        catch (FormatException ex)
        {
            _logger.LogWarning(ex, "Failed to base64-decode serialized profile blob.");
            return new UnsafeStateExecutionResult
            {
                Message = BuildFailureMessage("Serialized state payload is not valid Base64.", ex),
                DeserializedType = "(decode-failed)"
            };
        }

        try
        {
            object? deserialized;
            using (var ms = new MemoryStream(blob))
            {
#pragma warning disable SYSLIB0011
                var formatter = new BinaryFormatter();
                formatter.Binder = new UnsafeLabSerializationBinder();
                // Intentionally unsafe sink for CTF training.
                deserialized = formatter.Deserialize(ms);
#pragma warning restore SYSLIB0011
            }

            var result = new UnsafeStateExecutionResult
            {
                DeserializeAttempted = true,
                DeserializedType = deserialized?.GetType().AssemblyQualifiedName ?? "(null)",
                Message = "Serialized state payload was deserialized."
            };

            if (deserialized is SerializedProfileState state)
            {
                result.Layout = string.IsNullOrWhiteSpace(state.Layout) ? "compact" : state.Layout;
                result.TimeZone = string.IsNullOrWhiteSpace(state.TimeZone) ? "Africa/Johannesburg" : state.TimeZone;
                result.Message = "Profile state record was deserialized successfully.";
            }
            else
            {
                result.Message = "A non-standard serialized object type was loaded.";
            }

            return result;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Unsafe BinaryFormatter deserialization failed.");
            return new UnsafeStateExecutionResult
            {
                DeserializeAttempted = true,
                Message = BuildFailureMessage("Deserialization failed for the supplied state payload.", ex),
                DeserializedType = "(deserialize-failed)"
            };
        }
    }

    private static string BuildFailureMessage(string header, Exception ex)
    {
        return $"{header}{Environment.NewLine}{Environment.NewLine}{ex}";
    }
}
