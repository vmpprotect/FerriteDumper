using System.Text.Json;
using FerriteDumper.Core;
using FerriteDumper.Metadata;

namespace FerriteDumper.Output;

internal static class PropertyOffsetMapWriter
{
    public static void Write(string path, IReadOnlyList<TypeRecord> types)
    {
        using var stream = File.Create(path);
        using var writer = new Utf8JsonWriter(stream);
        writer.WriteStartObject();
        foreach (var type in types)
        {
            foreach (var property in type.Properties)
            {
                if (!property.Offset.HasValue) continue;
                string key = $"{type.Assembly}|{type.FullName}|{property.Name}";
                writer.WriteStartObject(key);
                writer.WriteNumber("offset", property.Offset.Value);
                writer.WriteString("source", property.OffsetSource ?? "unknown");
                writer.WriteString("type", type.FullName);
                writer.WriteEndObject();
            }
        }
        writer.WriteEndObject();
    }
}

internal static class SummaryWriter
{
    public static void Write(string path, BlobLayout layout, IReadOnlyList<TypeRecord> types, string sourceSha256)
    {
        var kinds = types.GroupBy(t => t.Kind).ToDictionary(g => g.Key, g => g.Count());
        int fields = types.Sum(t => t.Fields.Count);
        int fieldsNative = types.Sum(t => t.Fields.Count(f => f.HasNativeOffset));
        int fieldsStatic = types.Sum(t => t.Fields.Count(f => f.IsStatic));
        int fieldsLiteral = types.Sum(t => t.Fields.Count(f => f.IsLiteral));
        int methods = types.Sum(t => t.Methods.Count);
        int methodsRva = types.Sum(t => t.Methods.Count(m => m.HasRva));
        int methodsThunk = types.Sum(t => t.Methods.Count(m => m.HasRva && m.EntryRva != m.Rva));
        int properties = types.Sum(t => t.Properties.Count);
        int propertiesOffset = types.Sum(t => t.Properties.Count(p => p.Offset.HasValue));
        int propertiesBacking = types.Sum(t => t.Properties.Count(p => (p.OffsetSource ?? "").StartsWith("backing-field")));
        int propertiesUnverified = types.Sum(t => t.Properties.Count(p => (p.OffsetSource ?? "").EndsWith("-unverified")));
        int propertiesVerified = types.Sum(t => t.Properties.Count(p => (p.OffsetSource ?? "").EndsWith("-verified")));

        using var stream = File.Create(path);
        using var writer = new Utf8JsonWriter(stream, new JsonWriterOptions { Indented = true });
        writer.WriteStartObject();
        writer.WriteString("schema", "ferrite-sdk/1");
        writer.WriteString("source", "RustClient.exe");
        writer.WriteString("sourceSha256", sourceSha256);
        writer.WriteString("metadataOffset", $"0x{layout.MetadataOffset:x}");
        writer.WriteNumber("metadataSize", layout.MetadataSize);
        writer.WriteString("generatedUtc", DateTime.UtcNow.ToString("O"));
        writer.WriteNumber("assemblies", types.Select(t => t.Assembly).Distinct().Count());
        writer.WriteNumber("types", types.Count);
        writer.WriteStartObject("typesByKind");
        foreach (var kind in new[] { "class", "struct", "enum", "interface", "delegate" })
            writer.WriteNumber(kind, kinds.TryGetValue(kind, out int count) ? count : 0);
        writer.WriteEndObject();
        writer.WriteNumber("fieldsTotal", fields);
        writer.WriteNumber("fieldsWithNativeOffset", fieldsNative);
        writer.WriteNumber("fieldsStatic", fieldsStatic);
        writer.WriteNumber("fieldsLiteral", fieldsLiteral);
        writer.WriteNumber("methodsTotal", methods);
        writer.WriteNumber("methodsWithRva", methodsRva);
        writer.WriteNumber("methodsWithEntryThunk", methodsThunk);
        writer.WriteNumber("propertiesTotal", properties);
        writer.WriteNumber("propertiesWithOffset", propertiesOffset);
        writer.WriteNumber("propertiesOffsetBackingField", propertiesBacking);
        writer.WriteNumber("propertiesOffsetGetterSetterVerified", propertiesVerified);
        writer.WriteNumber("propertiesOffsetGetterSetterUnverified", propertiesUnverified);
        writer.WriteStartArray("files");
        foreach (string file in new[] { "dump.cs", "sdk.json", "script.json", "sdk_offsets.hpp", "property_offsets.json", "summary.json" })
            writer.WriteStringValue(file);
        writer.WriteEndArray();
        writer.WriteEndObject();
    }
}
