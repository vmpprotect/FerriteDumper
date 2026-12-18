using FerriteDumper.Core;
using Internal.Metadata.NativeFormat;

namespace FerriteDumper.Analysis;

internal sealed class MethodMapEntry
{
    public uint Rva;
    public uint EntryRva;
    public uint Flags;
    public uint DeclaringTypeRva;
    public uint MdOffset;
}

internal sealed class FieldMapEntry
{
    public uint Offset;
    public uint Flags;
    public uint Rva;
    public uint DeclaringTypeRva;
    public uint MdOffset;
    public bool HasDirectOffset;
}

internal sealed class ReflectionMaps
{
    private readonly PeImage _image;
    private readonly int _commonOffset;
    private readonly uint _commonRva;
    private readonly uint _commonCount;
    private readonly Dictionary<uint, uint> _typeMdToRva = new();
    private readonly Dictionary<(uint typeRva, uint mdOffset), MethodMapEntry> _methodByType = new();
    private readonly Dictionary<uint, List<MethodMapEntry>> _methodByOffset = new();
    private readonly Dictionary<(uint typeRva, uint mdOffset), FieldMapEntry> _fieldByType = new();
    private readonly Dictionary<uint, List<FieldMapEntry>> _fieldByOffset = new();

    public int TypeCount => _typeMdToRva.Count;
    public int InvokeEntryCount { get; private set; }
    public int InvokeNoEntryCount { get; private set; }
    public int FieldEntryCount { get; private set; }
    public int MethodStrictMatches { get; private set; }
    public int MethodFallbackMatches { get; private set; }
    public int MethodUnmatched { get; private set; }
    public int FieldStrictMatches { get; private set; }
    public int FieldFallbackMatches { get; private set; }
    public int FieldUnmatched { get; private set; }

    private ReflectionMaps(PeImage image, BlobInfo commonFixups)
    {
        _image = image;
        _commonOffset = commonFixups.Offset;
        _commonRva = commonFixups.Rva;
        _commonCount = (uint)(commonFixups.Size / 4);
    }

    public static ReflectionMaps Load(PeImage image, BlobLayout layout)
    {
        var maps = new ReflectionMaps(image, layout.Get(ReflectionMapBlob.CommonFixupsTable));
        maps.LoadTypeMap(layout.Get(ReflectionMapBlob.TypeMap));
        maps.LoadInvokeMap(layout.Get(ReflectionMapBlob.InvokeMap));
        maps.LoadFieldMap(layout.Get(ReflectionMapBlob.FieldAccessMap));
        return maps;
    }

    public uint GetTypeRva(uint typeMdOffset) =>
        _typeMdToRva.TryGetValue(typeMdOffset, out uint rva) ? rva : 0;

    public MethodMapEntry FindMethod(uint typeMdOffset, uint methodMdOffset)
    {
        uint typeRva = GetTypeRva(typeMdOffset);
        if (typeRva != 0 && _methodByType.TryGetValue((typeRva, methodMdOffset), out var strict))
        {
            MethodStrictMatches++;
            return strict;
        }
        if (_methodByOffset.TryGetValue(methodMdOffset, out var list) && list.Count == 1)
        {
            MethodFallbackMatches++;
            return list[0];
        }
        MethodUnmatched++;
        return null;
    }

    public FieldMapEntry FindField(uint typeMdOffset, uint fieldMdOffset)
    {
        uint typeRva = GetTypeRva(typeMdOffset);
        if (typeRva != 0 && _fieldByType.TryGetValue((typeRva, fieldMdOffset), out var strict))
        {
            FieldStrictMatches++;
            return strict;
        }
        if (_fieldByOffset.TryGetValue(fieldMdOffset, out var list) && list.Count == 1)
        {
            FieldFallbackMatches++;
            return list[0];
        }
        FieldUnmatched++;
        return null;
    }

    private void LoadTypeMap(BlobInfo blob)
    {
        foreach (int entryOffset in NativeFormatCodec.EnumerateHashtable(_image, blob.Offset, blob.Size))
        {
            try
            {
                int p = entryOffset;
                uint typeIndex = NativeFormatCodec.ReadUnsigned(_image, ref p);
                uint mdHandle = NativeFormatCodec.ReadUnsigned(_image, ref p);
                if (mdHandle == 0 || ((mdHandle >> 25) & 0x7F) != (uint)HandleType.TypeDefinition) continue;
                _typeMdToRva[mdHandle & 0x01FFFFFF] = ResolveFixup(typeIndex);
            }
            catch (InvalidDataException) { }
        }
    }

    private void LoadInvokeMap(BlobInfo blob)
    {
        foreach (int entryOffset in NativeFormatCodec.EnumerateHashtable(_image, blob.Offset, blob.Size))
        {
            try
            {
                InvokeEntryCount++;
                int p = entryOffset;
                uint flags = NativeFormatCodec.ReadUnsigned(_image, ref p);
                uint mdOffset = NativeFormatCodec.ReadUnsigned(_image, ref p);
                uint declaringTypeIndex = NativeFormatCodec.ReadUnsigned(_image, ref p);
                if ((flags & 0x20) == 0)
                {
                    InvokeNoEntryCount++;
                    continue;
                }
                uint entryIndex = NativeFormatCodec.ReadUnsigned(_image, ref p);
                uint entryRva = ResolveFixup(entryIndex);
                var entry = new MethodMapEntry
                {
                    Rva = EntryPointThunks.Follow(_image, entryRva),
                    EntryRva = entryRva,
                    Flags = flags,
                    DeclaringTypeRva = ResolveFixup(declaringTypeIndex),
                    MdOffset = mdOffset,
                };
                _methodByType[(entry.DeclaringTypeRva, mdOffset)] = entry;
                if (!_methodByOffset.TryGetValue(mdOffset, out var list))
                    _methodByOffset[mdOffset] = list = new List<MethodMapEntry>();
                list.Add(entry);
            }
            catch (InvalidDataException) { }
        }
    }

    private void LoadFieldMap(BlobInfo blob)
    {
        foreach (int entryOffset in NativeFormatCodec.EnumerateHashtable(_image, blob.Offset, blob.Size))
        {
            try
            {
                FieldEntryCount++;
                int p = entryOffset;
                uint flags = NativeFormatCodec.ReadUnsigned(_image, ref p);
                uint declaringTypeIndex = NativeFormatCodec.ReadUnsigned(_image, ref p);
                uint mdOffset = NativeFormatCodec.ReadUnsigned(_image, ref p);
                uint offset = 0;
                uint rva = 0;
                bool direct = false;
                if ((flags & 0x20) != 0)
                {
                    offset = NativeFormatCodec.ReadUnsigned(_image, ref p);
                    direct = true;
                }
                else
                {
                    uint cookieIndex = NativeFormatCodec.ReadUnsigned(_image, ref p);
                    rva = ResolveFixup(cookieIndex);
                    uint storage = flags & 3;
                    if (storage == 2 || storage == 3)
                        offset = NativeFormatCodec.ReadUnsigned(_image, ref p);
                }
                var entry = new FieldMapEntry
                {
                    Offset = offset,
                    Flags = flags,
                    Rva = rva,
                    DeclaringTypeRva = ResolveFixup(declaringTypeIndex),
                    MdOffset = mdOffset,
                    HasDirectOffset = direct,
                };
                _fieldByType[(entry.DeclaringTypeRva, mdOffset)] = entry;
                if (!_fieldByOffset.TryGetValue(mdOffset, out var list))
                    _fieldByOffset[mdOffset] = list = new List<FieldMapEntry>();
                list.Add(entry);
            }
            catch (InvalidDataException) { }
        }
    }

    private uint ResolveFixup(uint index)
    {
        if (index >= _commonCount)
            throw new InvalidDataException("CommonFixups index out of range");
        int rel = _image.I32(_commonOffset + (int)index * 4);
        return unchecked(_commonRva + index * 4 + (uint)rel);
    }
}
