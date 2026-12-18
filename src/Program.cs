using System.Security.Cryptography;
using FerriteDumper.Analysis;
using FerriteDumper.Core;
using FerriteDumper.Metadata;
using FerriteDumper.Output;

namespace FerriteDumper;

internal static class Program
{
    private const string DefaultExe = @"E:\SteamLibrary\steamapps\common\RustStaging\RustClient.exe";
    private const string DefaultOut = @"D:\ferrite-dl\sdk";

    public static int Main(string[] args)
    {
        if (args.Length == 0)
        {
            Console.Error.WriteLine("usage: FerriteDump <dump|stats|find> [RustClient.exe] [out-dir|query]");
            return 2;
        }

        string mode = args[0];
        string exePath = args.Length > 1 ? args[1] : DefaultExe;
        var image = PeImage.Load(exePath);
        var layout = BlobLayout.Parse(image);
        Console.WriteLine($"ReadyToRun header 0x{layout.HeaderRva:X}, metadata 0x{layout.MetadataOffset:X} size 0x{layout.MetadataSize:X}");
        var maps = ReflectionMaps.Load(image, layout);
        var types = MetadataLoader.Load(image, layout, maps);
        Console.WriteLine($"TypeMap={maps.TypeCount}, InvokeMap={maps.InvokeEntryCount}, FieldMap={maps.FieldEntryCount}, types={types.Count}");

        if (mode == "stats")
        {
            PrintStats(maps, types);
            return 0;
        }
        if (mode == "find")
        {
            string query = args.Length > 2 ? args[2] : "BaseNetworkable";
            int resolved = PropertyOffsetResolver.Resolve(image, types);
            Console.WriteLine($"Resolved {resolved} property offsets");
            FindTypes(types, query);
            return 0;
        }
        if (mode != "dump")
        {
            Console.Error.WriteLine($"unknown mode: {mode}");
            return 2;
        }

        int propertyCount = PropertyOffsetResolver.Resolve(image, types);
        Console.WriteLine($"Resolved {propertyCount} property offsets");

        string outDir = args.Length > 2 ? args[2] : DefaultOut;
        Directory.CreateDirectory(outDir);
        string sha256 = Convert.ToHexString(SHA256.HashData(image.Data)).ToLowerInvariant();

        DumpCsWriter.Write(Path.Combine(outDir, "dump.cs"), layout, types);
        SdkJsonWriter.Write(Path.Combine(outDir, "sdk.json"), layout, types, sha256);
        ScriptJsonWriter.Write(Path.Combine(outDir, "script.json"), types);
        OffsetsHeaderWriter.Write(Path.Combine(outDir, "sdk_offsets.hpp"), types);
        PropertyOffsetMapWriter.Write(Path.Combine(outDir, "property_offsets.json"), types);
        SummaryWriter.Write(Path.Combine(outDir, "summary.json"), layout, types, sha256);
        Console.WriteLine("Wrote dump.cs, sdk.json, script.json, sdk_offsets.hpp, property_offsets.json, summary.json to " + outDir);
        return 0;
    }

    private static void PrintStats(ReflectionMaps maps, IReadOnlyList<TypeRecord> types)
    {
        int fields = types.Sum(t => t.Fields.Count);
        int fieldsNative = types.Sum(t => t.Fields.Count(f => f.HasNativeOffset));
        int methods = types.Sum(t => t.Methods.Count);
        int methodsRva = types.Sum(t => t.Methods.Count(m => m.HasRva));
        int properties = types.Sum(t => t.Properties.Count);
        int propertiesOffset = types.Sum(t => t.Properties.Count(p => p.Offset.HasValue));
        Console.WriteLine($"methods={methods} withRva={methodsRva} strict={maps.MethodStrictMatches} fallback={maps.MethodFallbackMatches} unmatched={maps.MethodUnmatched}");
        Console.WriteLine($"fields={fields} withNativeOffset={fieldsNative} strict={maps.FieldStrictMatches} fallback={maps.FieldFallbackMatches} unmatched={maps.FieldUnmatched}");
        Console.WriteLine($"properties={properties} withOffset={propertiesOffset}");
        foreach (var group in types.GroupBy(t => t.Kind).OrderBy(g => g.Key))
            Console.WriteLine($"{group.Key}={group.Count()}");
    }

    private static void FindTypes(IReadOnlyList<TypeRecord> types, string query)
    {
        foreach (var type in types)
        {
            if (!type.FullName.Contains(query, StringComparison.OrdinalIgnoreCase)
                && !type.Name.Equals(query, StringComparison.OrdinalIgnoreCase)) continue;
            Console.WriteLine($"=== {type.FullName} [{type.Kind}] asm={type.Assembly} size=0x{type.Size:X} pack={type.PackingSize} flags={type.Flags} base={type.BaseType} mdOff=0x{type.MetadataOffset:X} eeType=0x{type.EETypeRva:X}");
            foreach (var field in type.Fields)
            {
                string extra = field.ConstValue != null ? " = " + field.ConstValue : "";
                string address = field.StaticAddressRva != 0 ? $" @rva 0x{field.StaticAddressRva:X}" : "";
                Console.WriteLine($"  field +0x{field.Offset:X3} md=0x{field.MdOffset:X6} flags=0x{field.NativeFlags:X} {field.Access}{(field.IsStatic ? " static" : "")} {field.Type} {field.Name}{extra}{address}");
            }
            foreach (var property in type.Properties)
            {
                string offset = property.Offset.HasValue ? "+0x" + property.Offset.Value.ToString("X3") : "offset=?";
                string getterRva = property.HasGetterRva ? "0x" + property.GetterRva.ToString("X") : "-";
                string setterRva = property.HasSetterRva ? "0x" + property.SetterRva.ToString("X") : "-";
                Console.WriteLine($"  prop {offset} {property.Access}{(property.IsStatic ? " static" : "")} {property.Type} {property.Name} {{ get={property.Getter}({getterRva}); set={property.Setter}({setterRva}) }}");
            }
            foreach (var method in type.Methods)
            {
                string rva = method.HasRva ? "0x" + method.Rva.ToString("X8") : "-------- ";
                string entry = method.HasRva && method.EntryRva != method.Rva ? " (entry 0x" + method.EntryRva.ToString("X8") + ")" : "";
                string parameters = string.Join(", ", method.Params.Select(p => string.IsNullOrEmpty(p.Name) ? p.Type : p.Type + " " + p.Name));
                Console.WriteLine($"  method {rva}{entry} md=0x{method.MdOffset:X6} {method.Access}{(method.IsStatic ? " static" : "")} {method.ReturnType} {method.Name}({parameters})");
            }
            Console.WriteLine();
        }
    }
}
