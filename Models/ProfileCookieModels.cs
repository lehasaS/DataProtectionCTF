namespace DataProtectionCTF.Models;

public enum ProfileCookieReadStatus
{
    Missing,
    Corrupt,
    Success
}

public sealed class ProfileCookieReadResult
{
    public ProfileCookieReadStatus Status { get; init; }

    public ProfileCookieEnvelope? Envelope { get; init; }

    public string? ErrorDetail { get; init; }

    public static ProfileCookieReadResult Missing() => new() { Status = ProfileCookieReadStatus.Missing };

    public static ProfileCookieReadResult Corrupt(string? errorDetail = null) =>
        new() { Status = ProfileCookieReadStatus.Corrupt, ErrorDetail = errorDetail };

    public static ProfileCookieReadResult Success(ProfileCookieEnvelope envelope) =>
        new() { Status = ProfileCookieReadStatus.Success, Envelope = envelope };
}

public sealed class ProfileCookieEnvelope
{
    public string Version { get; set; } = "PROFILEv2";

    public string UserId { get; set; } = string.Empty;

    public string DisplayName { get; set; } = string.Empty;

    public string Theme { get; set; } = "crt";

    public string BlobBase64 { get; set; } = string.Empty;

    public string BlobFormat { get; set; } = "BinaryFormatter";

    public int Ver { get; set; } = 2;

    public string Kid { get; set; } = "devconvenience";
}

[Serializable]
public sealed class SerializedProfileState
{
    public string Type { get; set; } = "ProfileState";

    public int Ver { get; set; } = 1;

    public string UserId { get; set; } = string.Empty;

    public string DisplayName { get; set; } = string.Empty;

    public string Theme { get; set; } = "crt";

    public string Layout { get; set; } = "compact";

    public string TimeZone { get; set; } = "Africa/Johannesburg";
}

public sealed class UnsafeStateExecutionResult
{
    public string Layout { get; set; } = "compact";

    public string TimeZone { get; set; } = "Africa/Johannesburg";

    public string DeserializedType { get; set; } = "(none)";

    public string Message { get; set; } = "Serialized state payload was not processed.";

    public bool DeserializeAttempted { get; set; }
}
