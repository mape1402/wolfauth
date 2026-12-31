using System.Security.Cryptography;
using System.Text.Json;

namespace WolfAuth;

/// <summary>Creates canonical state identifiers without treating a checksum as a permission or signature.</summary>
public sealed class WolfAuthPolicyStateSerializer
{
    /// <summary>Computes a package checksum independently of its supplied checksum and collection order.</summary>
    public string GetStamp(WolfAuthPolicyMigrationPackage package) => GetValueStamp(package with { StateStamp = string.Empty });

    /// <summary>Computes a canonical catalog identifier for target compatibility checks.</summary>
    public string GetCatalogStamp(WolfAuthRemoteCatalogSnapshot catalog) => GetValueStamp(catalog);

    private string GetValueStamp<T>(T value) => Convert.ToHexString(SHA256.HashData(Canonical(JsonSerializer.SerializeToElement(value)))).ToLowerInvariant();

    private byte[] Canonical(JsonElement element)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream))
        {
            if (element.ValueKind == JsonValueKind.Object)
            {
                writer.WriteStartObject();
                foreach (var property in element.EnumerateObject().OrderBy(item => item.Name, StringComparer.Ordinal))
                {
                    writer.WritePropertyName(property.Name);
                    writer.WriteRawValue(Canonical(property.Value));
                }
                writer.WriteEndObject();
            }
            else if (element.ValueKind == JsonValueKind.Array)
            {
                writer.WriteStartArray();
                foreach (var item in element.EnumerateArray().Select(Canonical).OrderBy(Convert.ToHexString, StringComparer.Ordinal))
                    writer.WriteRawValue(item);
                writer.WriteEndArray();
            }
            else element.WriteTo(writer);
        }
        return stream.ToArray();
    }
}
