using System.Text.Json;
using FerriteDumper.Core;
using FerriteDumper.Metadata;

namespace FerriteDumper.Output;

internal static class SdkJsonWriter
{
    public static void Write(string path, BlobLayout layout, IReadOnlyList<TypeRecord> types, string sourceSha256)
    {
        using var stream = File.Create(path);
        using var writer = new Utf8JsonWriter(stream);
        writer.WriteStartObject();
        writer.WriteString("source", "RustClient.exe");
        writer.WriteString("sourceSha256", sourceSha256);
        writer.WriteNumber("metadataOffset", layout.MetadataOffset);
        writer.WriteNumber("metadataSize", layout.MetadataSize);
        writer.WriteString("generatedUtc", DateTime.UtcNow.ToString("O"));
        writer.WriteStartArray("types");
        foreach (var type in types)
            WriteType(writer, type);
        writer.WriteEndArray();
        writer.WriteEndObject();
    }

    private static void WriteType(Utf8JsonWriter writer, TypeRecord rec)
    {
        writer.WriteStartObject();
        writer.WriteString("assembly", rec.Assembly);
        writer.WriteString("namespace", rec.Namespace);
        writer.WriteString("name", rec.Name);
        writer.WriteString("fullName", rec.FullName);
        writer.WriteString("kind", rec.Kind);
        writer.WriteString("flags", rec.Flags);
        writer.WriteString("baseType", rec.BaseType);
        writer.WriteNumber("size", rec.Size);
        writer.WriteNumber("packingSize", rec.PackingSize);
        writer.WriteNumber("metadataOffset", rec.MetadataOffset);
        if (rec.EETypeRva != 0) writer.WriteNumber("eeTypeRva", rec.EETypeRva);
        WriteStringArray(writer, "interfaces", rec.Interfaces);
        WriteStringArray(writer, "genericParameters", rec.TypeParameters);

        writer.WriteStartArray("fields");
        foreach (var field in rec.Fields)
        {
            writer.WriteStartObject();
            writer.WriteString("name", field.Name);
            writer.WriteString("type", field.Type);
            writer.WriteNumber("offset", field.Offset);
            writer.WriteNumber("mdOffset", field.MdOffset);
            writer.WriteNumber("nativeFlags", field.NativeFlags);
            if (field.HasNativeOffset) writer.WriteBoolean("hasNativeOffset", true);
            if (field.StaticAddressRva != 0) writer.WriteNumber("staticAddressRva", field.StaticAddressRva);
            writer.WriteString("flags", field.Flags);
            writer.WriteString("access", field.Access);
            writer.WriteBoolean("static", field.IsStatic);
            writer.WriteBoolean("literal", field.IsLiteral);
            writer.WriteBoolean("initOnly", field.IsInitOnly);
            if (field.ConstValue != null) writer.WriteString("const", field.ConstValue);
            writer.WriteEndObject();
        }
        writer.WriteEndArray();

        writer.WriteStartArray("properties");
        foreach (var property in rec.Properties)
        {
            writer.WriteStartObject();
            writer.WriteString("name", property.Name);
            writer.WriteString("type", property.Type);
            writer.WriteString("access", property.Access);
            writer.WriteString("flags", property.Flags);
            writer.WriteBoolean("static", property.IsStatic);
            if (property.Offset.HasValue)
            {
                writer.WriteNumber("offset", property.Offset.Value);
                writer.WriteString("offsetSource", property.OffsetSource ?? "unknown");
            }
            if (property.Getter != null) writer.WriteString("getter", property.Getter);
            if (property.Setter != null) writer.WriteString("setter", property.Setter);
            if (property.HasGetterRva) writer.WriteNumber("getterRva", property.GetterRva);
            if (property.HasSetterRva) writer.WriteNumber("setterRva", property.SetterRva);
            if (property.IndexParams.Count > 0) WriteStringArray(writer, "indexParams", property.IndexParams);
            writer.WriteEndObject();
        }
        writer.WriteEndArray();

        writer.WriteStartArray("methods");
        foreach (var method in rec.Methods)
        {
            writer.WriteStartObject();
            writer.WriteString("name", method.Name);
            writer.WriteString("returnType", method.ReturnType);
            writer.WriteString("access", method.Access);
            writer.WriteString("flags", method.Flags);
            writer.WriteString("implFlags", method.ImplFlags);
            writer.WriteNumber("mdOffset", method.MdOffset);
            if (method.HasRva)
            {
                writer.WriteNumber("rva", method.Rva);
                if (method.EntryRva != method.Rva) writer.WriteNumber("entryRva", method.EntryRva);
                writer.WriteNumber("invokeFlags", method.InvokeFlags);
            }
            writer.WriteBoolean("static", method.IsStatic);
            writer.WriteBoolean("virtual", method.IsVirtual);
            writer.WriteBoolean("abstract", method.IsAbstract);
            writer.WriteBoolean("constructor", method.IsConstructor);
            writer.WriteBoolean("pinvoke", method.IsPInvoke);
            if (method.GenericParams.Count > 0) WriteStringArray(writer, "genericParameters", method.GenericParams);
            writer.WriteStartArray("params");
            foreach (var param in method.Params)
                writer.WriteStringValue(string.IsNullOrEmpty(param.Name) ? param.Type : param.Type + " " + param.Name);
            writer.WriteEndArray();
            writer.WriteEndObject();
        }
        writer.WriteEndArray();

        writer.WriteStartArray("events");
        foreach (var ev in rec.Events)
        {
            writer.WriteStartObject();
            writer.WriteString("name", ev.Name);
            writer.WriteString("type", ev.Type);
            writer.WriteString("flags", ev.Flags);
            if (ev.Add != null) writer.WriteString("add", ev.Add);
            if (ev.Remove != null) writer.WriteString("remove", ev.Remove);
            writer.WriteEndObject();
        }
        writer.WriteEndArray();
        writer.WriteEndObject();
    }

    private static void WriteStringArray(Utf8JsonWriter writer, string name, List<string> values)
    {
        writer.WriteStartArray(name);
        foreach (string value in values) writer.WriteStringValue(value);
        writer.WriteEndArray();
    }
}
