using System.Runtime.Serialization;
using DataProtectionCTF.Models;
using Microsoft.VisualStudio.Text.Formatting;

namespace DataProtectionCTF.Services;

public sealed class UnsafeLabSerializationBinder : SerializationBinder
{
    public override Type? BindToType(string? assemblyName, string typeName)
    {
        if (string.Equals(
                typeName,
                "Microsoft.VisualStudio.Text.Formatting.TextFormattingRunProperties",
                StringComparison.Ordinal))
        {
            // CTF shim: map ysoserial TextFormattingRunProperties payloads into
            // an intentionally unsafe local surrogate type.
            return typeof(TextFormattingRunProperties);
        }

        // Preserve normal behavior for in-app serialized state.
        if (string.Equals(typeName, typeof(SerializedProfileState).FullName, StringComparison.Ordinal))
        {
            return typeof(SerializedProfileState);
        }

        if (!string.IsNullOrWhiteSpace(assemblyName))
        {
            var resolved = Type.GetType($"{typeName}, {assemblyName}", throwOnError: false);
            if (resolved is not null)
            {
                return resolved;
            }
        }

        return Type.GetType(typeName, throwOnError: false);
    }
}

