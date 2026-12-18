using System.Text;
using System.Text.Json;
using FerriteDumper.Metadata;

namespace FerriteDumper.Output;

internal static class ScriptJsonWriter
{
    private static readonly Dictionary<string, string> PrimitiveC = new()
    {
        ["void"] = "void", ["bool"] = "bool", ["byte"] = "uint8_t", ["sbyte"] = "int8_t",
        ["short"] = "int16_t", ["ushort"] = "uint16_t", ["int"] = "int32_t", ["uint"] = "uint32_t",
        ["long"] = "int64_t", ["ulong"] = "uint64_t", ["float"] = "float", ["double"] = "double",
        ["char"] = "uint16_t", ["string"] = "System_String_o*", ["object"] = "System_Object_o*",
        ["nint"] = "intptr_t", ["nuint"] = "uintptr_t", ["decimal"] = "System_Decimal_o",
    };

    private static readonly Dictionary<string, string> PrimitiveSystemNames = new()
    {
        ["bool"] = "System_Boolean", ["byte"] = "System_Byte", ["sbyte"] = "System_SByte",
        ["short"] = "System_Int16", ["ushort"] = "System_UInt16", ["int"] = "System_Int32",
        ["uint"] = "System_UInt32", ["long"] = "System_Int64", ["ulong"] = "System_UInt64",
        ["float"] = "System_Single", ["double"] = "System_Double", ["char"] = "System_Char",
        ["string"] = "System_String", ["object"] = "System_Object", ["nint"] = "System_IntPtr",
        ["nuint"] = "System_UIntPtr", ["decimal"] = "System_Decimal",
    };

    public static void Write(string path, IReadOnlyList<TypeRecord> types)
    {
        var kindByName = new Dictionary<string, string>();
        foreach (var type in types)
        {
            kindByName.TryAdd(type.FullName, type.Kind);
            kindByName.TryAdd(type.FullName.Replace('+', '.'), type.Kind);
        }

        var addresses = new SortedSet<uint>();
        foreach (var type in types)
        {
            foreach (var method in type.Methods)
            {
                if (!method.HasRva) continue;
                addresses.Add(method.Rva);
                if (method.EntryRva != 0 && method.EntryRva != method.Rva) addresses.Add(method.EntryRva);
            }
        }

        using var stream = File.Create(path);
        using var writer = new Utf8JsonWriter(stream, new JsonWriterOptions { Indented = true });
        writer.WriteStartObject();

        writer.WriteStartArray("ScriptMethod");
        foreach (var type in types)
        {
            foreach (var method in type.Methods)
            {
                if (!method.HasRva) continue;
                writer.WriteStartObject();
                writer.WriteNumber("Address", method.Rva);
                writer.WriteString("Name", ScriptName(type, method));
                writer.WriteString("Signature", BuildSignature(type, method, kindByName));
                writer.WriteString("TypeSignature", BuildTypeSignature(method));
                writer.WriteEndObject();
            }
        }
        writer.WriteEndArray();

        writer.WriteStartArray("ScriptString");
        writer.WriteEndArray();

        writer.WriteStartArray("ScriptMetadata");
        foreach (var type in types)
        {
            if (type.EETypeRva == 0) continue;
            writer.WriteStartObject();
            writer.WriteNumber("Address", type.EETypeRva);
            writer.WriteString("Name", type.FullName.Replace('+', '.') + "_TypeInfo");
            writer.WriteString("Signature", "void*");
            writer.WriteEndObject();
        }
        writer.WriteEndArray();

        writer.WriteStartArray("ScriptMetadataMethod");
        foreach (var type in types)
        {
            foreach (var method in type.Methods)
            {
                if (!method.HasRva || method.EntryRva == 0 || method.EntryRva == method.Rva) continue;
                writer.WriteStartObject();
                writer.WriteNumber("Address", method.EntryRva);
                writer.WriteString("Name", $"Method${type.FullName.Replace('+', '.')}.{method.Name}({string.Join(", ", method.Params.Select(p => p.Type))})");
                writer.WriteNumber("MethodAddress", method.Rva);
                writer.WriteEndObject();
            }
        }
        writer.WriteEndArray();

        writer.WriteStartArray("Addresses");
        foreach (uint address in addresses)
            writer.WriteNumberValue(address);
        writer.WriteEndArray();

        writer.WriteEndObject();
    }

    private static string ScriptName(TypeRecord type, MethodRecord method) =>
        type.FullName.Replace('+', '.') + "$$" + method.Name;

    private static string BuildSignature(TypeRecord type, MethodRecord method, Dictionary<string, string> kindByName)
    {
        string mangledType = Mangle(type.FullName.Replace('+', '.'));
        string mangledMethod = Mangle(method.Name);
        var parameters = new List<string>();
        if (!method.IsStatic)
        {
            string thisType = mangledType + (type.Kind == "struct" ? "_o" : "_o*");
            parameters.Add(thisType + " __this");
        }
        foreach (var param in method.Params)
        {
            string cType = ToCType(param.Type, kindByName);
            string name = FormatParamName(param.Name);
            parameters.Add(string.IsNullOrEmpty(name) ? cType : cType + " " + name);
        }
        return $"{ToCType(method.ReturnType, kindByName)} {mangledType}__{mangledMethod} ({string.Join(", ", parameters)});";
    }

    private static string BuildTypeSignature(MethodRecord method)
    {
        var sb = new StringBuilder();
        sb.Append(TypeCode(method.ReturnType));
        if (!method.IsStatic) sb.Append('i');
        foreach (var param in method.Params)
            sb.Append(TypeCode(param.Type));
        return sb.ToString();
    }

    private static char TypeCode(string type) => type switch
    {
        "void" => 'v',
        "float" => 'f',
        "double" => 'd',
        "long" => 'j',
        "ulong" => 'j',
        _ => 'i',
    };

    private static string FormatParamName(string name)
    {
        if (string.IsNullOrEmpty(name)) return "";
        if (IsIdentifier(name)) return name;
        return Mangle(name);
    }

    private static bool IsIdentifier(string value)
    {
        if (string.IsNullOrEmpty(value)) return false;
        if (!char.IsLetter(value[0]) && value[0] != '_') return false;
        foreach (char c in value)
            if (!char.IsLetterOrDigit(c) && c != '_') return false;
        return true;
    }

    private static string Mangle(string value)
    {
        if (string.IsNullOrEmpty(value)) return "_";
        var sb = new StringBuilder(value.Length);
        foreach (char c in value)
            sb.Append(char.IsLetterOrDigit(c) || c == '_' ? c : '_');
        if (char.IsDigit(sb[0])) sb.Insert(0, '_');
        return sb.ToString();
    }

    private static string ToCType(string display, Dictionary<string, string> kindByName)
    {
        display = display.Trim();
        if (display.StartsWith("ref ", StringComparison.Ordinal))
            return ToCType(display.Substring(4), kindByName) + "*";
        if (display.EndsWith("[]", StringComparison.Ordinal))
            return ArrayTypeName(display.Substring(0, display.Length - 2));
        if (display.EndsWith("]", StringComparison.Ordinal))
        {
            int open = display.LastIndexOf('[');
            if (open > 0) return ArrayTypeName(display.Substring(0, open));
        }
        if (display.EndsWith("*", StringComparison.Ordinal))
            return ToCType(display.Substring(0, display.Length - 1), kindByName) + "*";
        if (display.StartsWith("delegate*", StringComparison.Ordinal))
            return "void*";
        if (PrimitiveC.TryGetValue(display, out string primitive))
            return primitive;
        if (display.StartsWith("!") || display.StartsWith("!!"))
            return "void*";

        int genericStart = display.IndexOf('<');
        if (genericStart > 0 && display.EndsWith(">", StringComparison.Ordinal))
        {
            string baseName = display.Substring(0, genericStart);
            var args = SplitGenericArgs(display.Substring(genericStart + 1, display.Length - genericStart - 2));
            string argPart = string.Join("_", args.Select(a => GenericArgName(a, kindByName)));
            return Mangle(baseName) + "_" + argPart + "_o*";
        }

        if (kindByName.TryGetValue(display, out string kind))
            return Mangle(display) + (kind is "struct" or "enum" ? "_o" : "_o*");
        if (!display.Contains('.') && !display.Contains('`'))
            return "void*";
        return Mangle(display) + "_o*";
    }

    private static string ArrayTypeName(string element)
    {
        string name = PrimitiveSystemNames.TryGetValue(element, out string mapped) ? mapped : Mangle(element);
        return name + "_array*";
    }

    private static string GenericArgName(string arg, Dictionary<string, string> kindByName)
    {
        arg = arg.Trim();
        if (PrimitiveSystemNames.TryGetValue(arg, out string mapped)) return mapped;
        if (arg.EndsWith("[]", StringComparison.Ordinal))
            return ArrayTypeName(arg.Substring(0, arg.Length - 2)).TrimEnd('*');
        if (kindByName.TryGetValue(arg, out string kind))
            return Mangle(arg) + (kind is "struct" or "enum" ? "_o" : "_o*");
        return Mangle(arg);
    }

    private static List<string> SplitGenericArgs(string text)
    {
        var result = new List<string>();
        int depth = 0;
        int start = 0;
        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (c == '<') depth++;
            else if (c == '>') depth--;
            else if (c == ',' && depth == 0)
            {
                result.Add(text.Substring(start, i - start));
                start = i + 1;
            }
        }
        result.Add(text.Substring(start));
        return result;
    }
}
