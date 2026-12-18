namespace FerriteDumper.Metadata;

internal sealed record MethodParam(string Type, string Name);

internal sealed class TypeRecord
{
    public string Assembly;
    public string Namespace;
    public string Name;
    public string FullName;
    public string Kind;
    public string Flags;
    public string BaseType;
    public uint Size;
    public ushort PackingSize;
    public uint MetadataOffset;
    public uint EETypeRva;
    public List<string> Interfaces = new();
    public List<string> TypeParameters = new();
    public List<FieldRecord> Fields = new();
    public List<PropertyRecord> Properties = new();
    public List<MethodRecord> Methods = new();
    public List<EventRecord> Events = new();
}

internal sealed class FieldRecord
{
    public string Name;
    public string Type;
    public string Flags;
    public string Access;
    public string ConstValue;
    public uint Offset;
    public uint MdOffset;
    public uint NativeFlags;
    public uint StaticAddressRva;
    public bool IsStatic;
    public bool IsLiteral;
    public bool IsInitOnly;
    public bool HasNativeOffset;
}

internal sealed class PropertyRecord
{
    public string Name;
    public string Type;
    public string Flags;
    public string Getter;
    public string Setter;
    public string Access;
    public string OffsetSource;
    public bool IsStatic;
    public uint GetterRva;
    public uint SetterRva;
    public bool HasGetterRva;
    public bool HasSetterRva;
    public int? Offset;
    public List<string> IndexParams = new();
}

internal sealed class MethodRecord
{
    public string Name;
    public string ReturnType;
    public string Flags;
    public string ImplFlags;
    public string Access;
    public List<MethodParam> Params = new();
    public List<string> GenericParams = new();
    public uint MdOffset;
    public uint Rva;
    public uint EntryRva;
    public uint InvokeFlags;
    public bool HasRva;
    public bool IsStatic;
    public bool IsVirtual;
    public bool IsAbstract;
    public bool IsSpecialName;
    public bool IsConstructor;
    public bool IsPInvoke;
}

internal sealed class EventRecord
{
    public string Name;
    public string Type;
    public string Flags;
    public string Add;
    public string Remove;
}
