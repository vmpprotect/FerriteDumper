using System.Text;
using FerriteDumper.Metadata;

namespace FerriteDumper.Output;

internal static class OffsetsHeaderWriter
{
    public static void Write(string path, IReadOnlyList<TypeRecord> types)
    {
        using var writer = new StreamWriter(path, false, new UTF8Encoding(false));
        writer.WriteLine("// Ferrite NativeAOT client SDK offsets (generated from RustClient.exe metadata + reflection maps)");
        writer.WriteLine("#pragma once");
        writer.WriteLine("#include <cstdint>");
        writer.WriteLine("#include <cstddef>");
        writer.WriteLine();
        writer.WriteLine("namespace ferrite::sdk {");

        string currentAssembly = null;
        string currentNamespace = null;
        foreach (var type in types)
        {
            if (!IsHeaderAssembly(type.Assembly)) continue;
            if (type.Assembly != currentAssembly)
            {
                if (currentAssembly != null)
                {
                    if (currentNamespace != null) writer.WriteLine("    }");
                    writer.WriteLine("}");
                    writer.WriteLine();
                }
                writer.WriteLine($"namespace {CppIdent(type.Assembly)} {{");
                currentAssembly = type.Assembly;
                currentNamespace = null;
            }
            string ns = string.IsNullOrEmpty(type.Namespace) ? "(global)" : type.Namespace;
            if (ns != currentNamespace)
            {
                if (currentNamespace != null) writer.WriteLine("    }");
                writer.WriteLine($"    namespace {CppIdent(ns)} {{");
                currentNamespace = ns;
            }
            WriteType(writer, type);
        }
        if (currentAssembly != null)
        {
            if (currentNamespace != null) writer.WriteLine("    }");
            writer.WriteLine("}");
        }
        writer.WriteLine("} // namespace ferrite::sdk");
    }

    private static void WriteType(StreamWriter writer, TypeRecord rec)
    {
        string typeName = CppIdent(rec.Name) + "_" + rec.MetadataOffset.ToString("X");
        writer.WriteLine($"        // {rec.FullName} [{rec.Kind}] size=0x{rec.Size:X} base={rec.BaseType}");
        writer.WriteLine($"        struct {typeName} {{");
        if (rec.Kind == "enum")
        {
            foreach (var field in rec.Fields.Where(f => f.IsLiteral))
                writer.WriteLine($"            static constexpr int64_t {CppIdent(field.Name)} = {field.ConstValue};");
            writer.WriteLine("        };");
            return;
        }

        if (rec.Size != 0)
            writer.WriteLine($"            static constexpr size_t kSize = 0x{rec.Size:X};");

        var usedFields = new HashSet<string>();
        foreach (var field in rec.Fields)
        {
            string name = "f_" + CppIdent(field.Name);
            while (!usedFields.Add(name)) name += "_";
            if (field.IsLiteral)
            {
                writer.WriteLine($"            // const {field.Name} = {field.ConstValue}");
            }
            else if (field.IsStatic)
            {
                if (field.StaticAddressRva != 0)
                    writer.WriteLine($"            static constexpr uintptr_t {name}_addr = 0x{field.StaticAddressRva:X}; // static @ 0x{field.StaticAddressRva:X} + 0x{field.Offset:X} | {field.Type} {field.Name}");
                else if (field.HasNativeOffset)
                    writer.WriteLine($"            static constexpr size_t {name} = 0x{field.Offset:X}; // static off 0x{field.Offset:X} | {field.Type} {field.Name}");
                else
                    writer.WriteLine($"            // static {field.Type} {field.Name}");
            }
            else
            {
                writer.WriteLine($"            static constexpr size_t {name} = 0x{field.Offset:X}; // {field.Type} {field.Name}");
            }
        }

        var usedProperties = new HashSet<string>();
        foreach (var property in rec.Properties.Where(p => p.Offset.HasValue))
        {
            string name = "p_" + CppIdent(property.Name);
            while (!usedProperties.Add(name)) name += "_";
            writer.WriteLine($"            static constexpr size_t {name} = 0x{property.Offset.Value:X}; // prop {property.Type} {property.Name}");
        }

        var usedMethods = new HashSet<string>();
        foreach (var method in rec.Methods.Where(m => m.HasRva))
        {
            string name = "m_" + CppIdent(method.Name);
            while (!usedMethods.Add(name)) name += "_";
            string parameters = string.Join(", ", method.Params.Select(p => string.IsNullOrEmpty(p.Name) ? p.Type : p.Type + " " + p.Name));
            writer.WriteLine($"            static constexpr uintptr_t {name} = 0x{method.Rva:X}; // {method.ReturnType} {method.Name}({parameters})");
        }
        writer.WriteLine("        };");
    }

    private static bool IsHeaderAssembly(string assembly) =>
        assembly.StartsWith("Ferrite") || assembly.StartsWith("Rust") || assembly.StartsWith("Facepunch")
        || assembly.StartsWith("Assembly-CSharp") || assembly is "ferrite-client" or "NewAssembly";

    private static string CppIdent(string value)
    {
        if (string.IsNullOrEmpty(value)) return "_";
        var sb = new StringBuilder(value.Length + 2);
        foreach (char c in value)
        {
            if (char.IsLetterOrDigit(c) || c == '_') sb.Append(c);
            else if (c == '%') sb.Append("h_");
            else sb.Append('_');
        }
        string result = sb.Length == 0 ? "_" : sb.ToString();
        if (char.IsDigit(result[0])) result = "_" + result;
        if (Keywords.Contains(result)) result = "_" + result;
        return result;
    }

    private static readonly HashSet<string> Keywords = new()
    {
        "class", "struct", "delete", "template", "typename", "operator", "new", "default", "public", "private",
        "protected", "switch", "case", "if", "else", "for", "while", "return", "int", "void", "char", "float",
        "double", "bool", "long", "short", "const", "static", "namespace", "using", "true", "false", "nullptr",
    };
}
