using System.Text;
using FerriteDumper.Core;
using FerriteDumper.Metadata;

namespace FerriteDumper.Output;

internal static class DumpCsWriter
{
    public static void Write(string path, BlobLayout layout, IReadOnlyList<TypeRecord> types)
    {
        using var writer = new StreamWriter(path, false, new UTF8Encoding(false));
        writer.WriteLine("// Ferrite NativeAOT SDK dump (client metadata + reflection maps)");
        writer.WriteLine($"// source: RustClient.exe metadata @ 0x{layout.MetadataOffset:X}, {DateTime.UtcNow:O}");
        writer.WriteLine();
        string currentAssembly = null;
        foreach (var type in types)
        {
            if (type.Assembly != currentAssembly)
            {
                if (currentAssembly != null)
                {
                    writer.WriteLine("}");
                    writer.WriteLine();
                }
                writer.WriteLine($"namespace Assembly_{SanitizeIdent(type.Assembly)} {{");
                writer.WriteLine($"// ===== Assembly: {type.Assembly} =====");
                currentAssembly = type.Assembly;
            }
            WriteType(writer, type, 1);
        }
        if (currentAssembly != null)
            writer.WriteLine("}");
    }

    private static void WriteType(StreamWriter writer, TypeRecord rec, int indent)
    {
        string ind = new string(' ', indent * 4);
        string keyword = rec.Kind switch
        {
            "struct" => "struct",
            "enum" => "enum",
            "interface" => "interface",
            "delegate" => "delegate",
            _ => "class",
        };
        var mods = new List<string>();
        if (rec.Kind == "class")
        {
            if (rec.Flags.Contains("Abstract") && rec.Flags.Contains("Sealed")) mods.Add("static");
            else
            {
                if (rec.Flags.Contains("Abstract")) mods.Add("abstract");
                if (rec.Flags.Contains("Sealed")) mods.Add("sealed");
            }
        }
        mods.Insert(0, rec.Flags.Contains("Public") || rec.Flags.Contains("NestedPublic") ? "public" : "internal");
        string generics = rec.TypeParameters.Count > 0 ? "<" + string.Join(", ", rec.TypeParameters) + ">" : "";
        string bases = "";
        if (rec.Kind == "class" && !string.IsNullOrEmpty(rec.BaseType) && rec.BaseType is not "System.Object" and not "object")
            bases = " : " + rec.BaseType;
        else if ((rec.Kind == "struct" || rec.Kind == "interface") && rec.Interfaces.Count > 0)
            bases = " : " + string.Join(", ", rec.Interfaces);

        writer.WriteLine($"{ind}// assembly: {rec.Assembly}");
        writer.WriteLine($"{ind}[{rec.Flags}]");
        writer.WriteLine($"{ind}{string.Join(" ", mods)} {keyword} {rec.FullName.Replace('+', '.')}{generics}{bases}");
        writer.WriteLine($"{ind}{{");
        string inner = new string(' ', (indent + 1) * 4);

        if (rec.Kind == "enum")
        {
            foreach (var field in rec.Fields.Where(f => f.IsLiteral))
                writer.WriteLine($"{inner}{field.Name} = {field.ConstValue},");
            writer.WriteLine($"{ind}}}");
            return;
        }

        writer.WriteLine($"{inner}// size: 0x{rec.Size:X} ({rec.Size}), packing: {rec.PackingSize}, metadata: 0x{rec.MetadataOffset:X}");
        foreach (var field in rec.Fields)
        {
            string storage = field.IsStatic ? "static " : field.IsLiteral ? "const " : "";
            string init = field.ConstValue != null ? " = " + field.ConstValue : "";
            string location = field.IsStatic
                ? field.StaticAddressRva != 0 ? $"static +0x{field.Offset:X} @rva 0x{field.StaticAddressRva:X}" : $"static +0x{field.Offset:X}"
                : field.HasNativeOffset ? $"+0x{field.Offset:X}" : "offset=?";
            writer.WriteLine($"{inner}{field.Access} {storage}{field.Type} {field.Name}; // {location}{init}");
        }
        if (rec.Fields.Count > 0 && (rec.Properties.Count > 0 || rec.Methods.Count > 0 || rec.Events.Count > 0))
            writer.WriteLine();
        foreach (var property in rec.Properties)
        {
            var accessors = new List<string>();
            if (property.Getter != null) accessors.Add("get;");
            if (property.Setter != null) accessors.Add("set;");
            string index = property.IndexParams.Count > 0 ? "[" + string.Join(", ", property.IndexParams) + "]" : "";
            string location = property.Offset.HasValue ? $" // +0x{property.Offset.Value:X}" : "";
            writer.WriteLine($"{inner}{property.Access} {(property.IsStatic ? "static " : "")}{property.Type} {property.Name}{index} {{ {string.Join(" ", accessors)} }}{location}");
        }
        foreach (var ev in rec.Events)
            writer.WriteLine($"{inner}event {ev.Type} {ev.Name};");
        foreach (var method in rec.Methods)
        {
            string storage = method.IsStatic ? "static " : "";
            string virtuality = method.IsVirtual ? (method.IsAbstract ? "abstract " : "virtual ") : "";
            string generics2 = method.GenericParams.Count > 0 ? "<" + string.Join(", ", method.GenericParams) + ">" : "";
            string rva = method.HasRva ? $"0x{method.Rva:X8}" : "--------";
            string entry = method.HasRva && method.EntryRva != method.Rva ? $" (entry 0x{method.EntryRva:X8})" : "";
            writer.WriteLine($"{inner}{method.Access} {storage}{virtuality}{method.ReturnType} {method.Name}{generics2}({FormatParams(method.Params)}); // rva {rva}{entry} | md 0x{method.MdOffset:X}");
        }
        writer.WriteLine($"{ind}}}");
    }

    private static string FormatParams(IEnumerable<MethodParam> parameters) =>
        string.Join(", ", parameters.Select(p => string.IsNullOrEmpty(p.Name) ? p.Type : p.Type + " " + p.Name));

    private static string SanitizeIdent(string value) =>
        new(value.Select(c => char.IsLetterOrDigit(c) || c == '_' ? c : '_').ToArray());
}
