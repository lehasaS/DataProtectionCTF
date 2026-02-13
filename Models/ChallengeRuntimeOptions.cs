namespace DataProtectionCTF.Models;

public sealed class ChallengeRuntimeOptions
{
    public string KeyRingPath { get; init; } = string.Empty;

    public string FlagPath { get; init; } = "/app/flag.txt";
}
