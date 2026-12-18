using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Text.Json;
using Internal.Metadata.NativeFormat;

class Program
{
    static byte[] _data;
    static int _mdStart;
    static int _mdSize;
    static MetadataReader _reader;

    static ulong _imageBase;
    static List<(string name, uint va, uint vsize, uint raw, uint rawsize)> _sections = new();
    static readonly Dictionary<int, (int off, int size, uint rva)> _blobs = new();
    static int _commonOff; static uint _commonRva; static uint _commonCount;

    class MethodMap { public uint Rva; public uint EntryRva; public uint Flags; public uint DeclaringTypeRva; public uint MdOffset; }
    class FieldMap { public uint Offset; public uint Flags; public uint Rva; public bool HasDirectOffset; public uint DeclaringTypeRva; public uint MdOffset; }
    static Dictionary<(uint typeRva, uint mdOff), MethodMap> _methodByType = new();
    static Dictionary<uint, List<MethodMap>> _methodByOff = new();
    static Dictionary<(uint typeRva, uint mdOff), FieldMap> _fieldByType = new();
    static Dictionary<uint, List<FieldMap>> _fieldByOff = new();
    static Dictionary<uint, uint> _typeMdToRva = new();
    static Dictionary<uint, uint> _typeRvaToMd = new();
    static int _invokeEntries, _fieldEntries, _invokeNoEp, _invokeDup, _thunkResolved;

    static readonly Dictionary<string, string> PrimitiveAliases = new()
    {
        ["System.Void"] = "void", ["System.Boolean"] = "bool", ["System.Byte"] = "byte",
        ["System.SByte"] = "sbyte", ["System.Int16"] = "short", ["System.UInt16"] = "ushort",
        ["System.Int32"] = "int", ["System.UInt32"] = "uint", ["System.Int64"] = "long",
        ["System.UInt64"] = "ulong", ["System.Single"] = "float", ["System.Double"] = "double",
        ["System.Char"] = "char", ["System.String"] = "string", ["System.Object"] = "object",
        ["System.Decimal"] = "decimal", ["System.IntPtr"] = "nint", ["System.UIntPtr"] = "nuint",
    };

    class GenCtx
    {
        public List<string> TypeParams = new();
        public List<string> MethodParams = new();
    }

    class TypeRec
    {
        public string Assembly, Namespace, Name, FullName, Kind, Flags, BaseType;
        public uint Size; public ushort PackingSize;
        public List<string> Interfaces = new(), TypeParameters = new();
        public List<FieldRec> Fields = new();
        public List<PropRec> Properties = new();
        public List<MethodRec> Methods = new();
        public List<EventRec> Events = new();
        public uint MetadataTokenOffset;
    }

    class FieldRec
    {
        public string Name, Type, Flags, Access, ConstValue;
        public uint Offset, MdOffset, NativeFlags, StaticAddressRva;
        public bool IsStatic, IsLiteral, IsInitOnly, HasNativeOffset;
    }
    class PropRec
    {
        public string Name, Type, Flags, Getter, Setter, Access, OffsetSource;
        public bool IsStatic;
        public uint GetterRva, SetterRva;
        public bool HasGetterRva, HasSetterRva;
        public int? Offset;
        public List<string> IndexParams = new();
    }
    class MethodRec
    {
        public string Name, ReturnType, Flags, ImplFlags, Access;
        public List<string> Params = new(), GenericParams = new();
        public uint MdOffset, Rva, EntryRva, InvokeFlags;
        public bool HasRva;
        public bool IsStatic, IsVirtual, IsAbstract, IsSpecialName, IsConstructor, IsPInvoke;
        public uint DeclaringTypeOffset;
    }
    class EventRec { public string Name, Type, Flags, Add, Remove; }

    static void Main(string[] args)
    {
        string mode = args.Length > 0 ? args[0] : "stats";
        string exePath = args.Length > 1 ? args[1] : @"E:\SteamLibrary\steamapps\common\RustStaging\RustClient.exe";
        string outDir = args.Length > 2 ? args[2] : @"D:\ferrite-dl\sdk";

        _data = File.ReadAllBytes(exePath);
        ParsePe();
        ParseReadyToRun();
        LoadReflectionMaps();

        if (mode == "stats") { Stats(); return; }
        if (mode == "find") { FindType(args.Length > 2 ? args[2] : "BaseNetworkable"); return; }
        Directory.CreateDirectory(outDir);
        LoadPropertyOffsets(outDir);
        DumpAll(outDir);
    }

    static void ParsePe()
    {
        int peOff = BitConverter.ToInt32(_data, 0x3c);
        _imageBase = BitConverter.ToUInt64(_data, peOff + 24 + 24);
        int numSec = BitConverter.ToUInt16(_data, peOff + 6);
        int optSize = BitConverter.ToUInt16(_data, peOff + 20);
        int secOff = peOff + 24 + optSize;
        for (int i = 0; i < numSec; i++)
        {
            int o = secOff + i * 40;
            string name = Encoding.ASCII.GetString(_data, o, 8).TrimEnd('\0');
            uint vsize = BitConverter.ToUInt32(_data, o + 8);
            uint va = BitConverter.ToUInt32(_data, o + 12);
            uint rawSize = BitConverter.ToUInt32(_data, o + 16);
            uint raw = BitConverter.ToUInt32(_data, o + 20);
            _sections.Add((name, va, vsize, raw, rawSize));
        }
    }

    static int RvaToOff(uint rva)
    {
        foreach (var s in _sections)
            if (rva >= s.va && rva < s.va + Math.Max(s.vsize, s.rawsize))
                return (int)(rva - s.va + s.raw);
        return -1;
    }

    static uint OffToRva(int off)
    {
        foreach (var s in _sections)
            if (off >= s.raw && off < s.raw + s.rawsize)
                return (uint)(off - s.raw + s.va);
        return 0;
    }

    static void ParseReadyToRun()
    {
        // Find ReadyToRunHeader: signature 'RTR\0', major 26, minor 1, entry size 16, entry type 1
        int found = -1;
        for (int i = 0; i + 16 <= _data.Length; i += 4)
        {
            if (BitConverter.ToUInt32(_data, i) != 0x00525452) continue;
            ushort maj = BitConverter.ToUInt16(_data, i + 4);
            ushort min = BitConverter.ToUInt16(_data, i + 6);
            ushort nsec = BitConverter.ToUInt16(_data, i + 12);
            byte esz = _data[i + 14], etype = _data[i + 15];
            if (maj < 20 || maj > 40 || min > 10 || nsec == 0 || nsec > 128 || esz != 16 || etype > 2) continue;
            found = i; break;
        }
        if (found < 0) throw new Exception("ReadyToRun header not found");
        Console.WriteLine($"ReadyToRun header at file 0x{found:X} rva 0x{OffToRva(found):X}");
        ushort nsections = BitConverter.ToUInt16(_data, found + 12);
        int p = found + 16;
        for (int i = 0; i < nsections; i++, p += 16)
        {
            uint type = BitConverter.ToUInt32(_data, p);
            uint size = BitConverter.ToUInt32(_data, p + 4);
            ulong ptr = BitConverter.ToUInt64(_data, p + 8);
            if (ptr == 0) continue;
            uint rva = (uint)(ptr - _imageBase);
            if (rva >= _imageBase) rva = (uint)(ptr);
            int off = RvaToOff(rva);
            if (off < 0 || off >= _data.Length) continue;
            _blobs[(int)type] = (off, (int)size, rva);
            if (type == 313)
            {
                _mdStart = off;
                _mdSize = (int)size;
            }
        }
        if (_mdStart == 0) throw new Exception("EmbeddedMetadata blob not found");
        unsafe
        {
            fixed (byte* p2 = &_data[_mdStart])
                _reader = new MetadataReader((IntPtr)p2, _mdSize);
        }
        Console.WriteLine($"EmbeddedMetadata: file 0x{_mdStart:X} size 0x{_mdSize:X}");
    }

    static void LoadReflectionMaps()
    {
        if (!_blobs.TryGetValue(308, out var common)) throw new Exception("CommonFixupsTable missing");
        _commonOff = common.off; _commonRva = common.rva; _commonCount = (uint)(common.size / 4);

        // TypeMap: [type fixup index, TypeDefinition metadata handle (full token)]
        if (_blobs.TryGetValue(301, out var tmap))
        {
            foreach (int eo in HashEntries(tmap.off, tmap.size))
            {
                try
                {
                    int p = eo;
                    uint typeIdx = DecU(ref p);
                    uint mdHandle = DecU(ref p);
                    uint rva = ResolveFixup(typeIdx);
                    uint mdOff = mdHandle & 0x01FFFFFF;
                    if (mdHandle == 0 || ((mdHandle >> 25) & 0x7F) != (uint)HandleType.TypeDefinition) continue;
                    _typeMdToRva[mdOff] = rva;
                    _typeRvaToMd[rva] = mdOff;
                }
                catch { }
            }
        }
        Console.WriteLine($"TypeMap: typesWithRva={_typeMdToRva.Count} rvaToType={_typeRvaToMd.Count}");

        if (!_blobs.TryGetValue(306, out var inv)) throw new Exception("InvokeMap missing");
        foreach (int eo in HashEntries(inv.off, inv.size))
        {
            try
            {
                _invokeEntries++;
                int p = eo;
                uint flags = DecU(ref p);
                uint mdOff = DecU(ref p);
                uint declType = DecU(ref p);
                if ((flags & 0x20) == 0) { _invokeNoEp++; continue; }
                uint epIdx = DecU(ref p);
                uint epRva = ResolveFixup(epIdx);
                uint bodyRva = ResolveEntryThunk(epRva);
                if (bodyRva != epRva) _thunkResolved++;
                uint declRva = ResolveFixup(declType);
                var mm = new MethodMap { Rva = bodyRva, EntryRva = epRva, Flags = flags, DeclaringTypeRva = declRva, MdOffset = mdOff };
                var key = (declRva, mdOff);
                if (_methodByType.ContainsKey(key)) _invokeDup++;
                _methodByType[key] = mm;
                if (!_methodByOff.TryGetValue(mdOff, out var lst)) { lst = new List<MethodMap>(); _methodByOff[mdOff] = lst; }
                lst.Add(mm);
            }
            catch { }
        }
        if (!_blobs.TryGetValue(309, out var fld)) throw new Exception("FieldAccessMap missing");
        foreach (int eo in HashEntries(fld.off, fld.size))
        {
            try
            {
                _fieldEntries++;
                int p = eo;
                uint flags = DecU(ref p);
                uint declType = DecU(ref p);
                uint fieldMdOff = DecU(ref p);
                uint offset = 0; uint rva = 0; bool direct = false;
                if ((flags & 0x20) != 0) { offset = DecU(ref p); direct = true; }
                else
                {
                    uint cookieIdx = DecU(ref p);
                    rva = ResolveFixup(cookieIdx);
                    uint storage = flags & 3;
                    if (storage == 2 || storage == 3) offset = DecU(ref p);
                }
                uint declRva = ResolveFixup(declType);
                var fm = new FieldMap { Offset = offset, Flags = flags, Rva = rva, HasDirectOffset = direct, DeclaringTypeRva = declRva, MdOffset = fieldMdOff };
                _fieldByType[(declRva, fieldMdOff)] = fm;
                if (!_fieldByOff.TryGetValue(fieldMdOff, out var lst)) { lst = new List<FieldMap>(); _fieldByOff[fieldMdOff] = lst; }
                lst.Add(fm);
            }
            catch { }
        }
        Console.WriteLine($"InvokeMap: entries={_invokeEntries} typedKeys={_methodByType.Count} distinctMd={_methodByOff.Count} noEntry={_invokeNoEp} dupTypeKey={_invokeDup} thunkResolved={_thunkResolved}; FieldMap: entries={_fieldEntries} typedKeys={_fieldByType.Count} distinctMd={_fieldByOff.Count}");
    }

    static uint ResolveFixup(uint index)
    {
        if (index >= _commonCount) throw new Exception("fixup index out of range");
        int rel = BitConverter.ToInt32(_data, _commonOff + (int)index * 4);
        uint entryRva = _commonRva + index * 4;
        return unchecked((uint)(entryRva + rel));
    }

    static uint ResolveEntryThunk(uint rva)
    {
        uint cur = rva;
        for (int i = 0; i < 6; i++)
        {
            int off = RvaToOff(cur);
            if (off < 0 || off + 8 > _data.Length) break;
            if (_data[off] == 0xE9)
            {
                int rel = BitConverter.ToInt32(_data, off + 1);
                uint next = unchecked((uint)(cur + 5 + rel));
                if (next == cur || RvaToOff(next) < 0) break;
                cur = next; continue;
            }
            if (_data[off] == 0x39 && _data[off + 1] == 0x09 && _data[off + 2] == 0xE9)
            {
                int rel = BitConverter.ToInt32(_data, off + 3);
                uint next = unchecked((uint)(cur + 7 + rel));
                if (next == cur || RvaToOff(next) < 0) break;
                cur = next; continue;
            }
            break;
        }
        return cur;
    }

    // NativeFormat variable-length integer decoding over absolute file offsets.
    static uint DecU(ref int p)
    {
        byte v = _data[p];
        if ((v & 1) == 0) { p += 1; return (uint)(v >> 1); }
        if ((v & 2) == 0) { uint x = (uint)((v >> 2) | (_data[p + 1] << 6)); p += 2; return x; }
        if ((v & 4) == 0) { uint x = (uint)((v >> 3) | (_data[p + 1] << 5) | (_data[p + 2] << 13)); p += 3; return x; }
        if ((v & 8) == 0) { uint x = (uint)((v >> 4) | (_data[p + 1] << 4) | (_data[p + 2] << 12) | (_data[p + 3] << 20)); p += 4; return x; }
        if ((v & 16) == 0) { uint x = BitConverter.ToUInt32(_data, p + 1); p += 5; return x; }
        throw new Exception("bad unsigned");
    }

    static int DecS(ref int p)
    {
        byte v = _data[p];
        if ((v & 1) == 0) { p += 1; return ((sbyte)v) >> 1; }
        if ((v & 2) == 0) { int x = (v >> 2) | ((sbyte)_data[p + 1] << 6); p += 2; return x; }
        if ((v & 4) == 0) { int x = (v >> 3) | (_data[p + 1] << 5) | ((sbyte)_data[p + 2] << 13); p += 3; return x; }
        if ((v & 8) == 0) { int x = (v >> 4) | (_data[p + 1] << 4) | (_data[p + 2] << 12) | ((sbyte)_data[p + 3] << 20); p += 4; return x; }
        if ((v & 16) == 0) { int x = BitConverter.ToInt32(_data, p + 1); p += 5; return x; }
        throw new Exception("bad signed");
    }

    static IEnumerable<int> HashEntries(int blobOff, int blobSize)
    {
        byte header = _data[blobOff];
        int shift = header >> 2;
        int es = header & 3;
        uint bucketMask = (uint)((1 << shift) - 1);
        int baseOff = blobOff + 1;
        uint ReadIdx(uint idx)
        {
            int o = baseOff + (int)idx * (1 << es);
            if (es == 0) return _data[o];
            if (es == 1) return BitConverter.ToUInt16(_data, o);
            return BitConverter.ToUInt32(_data, o);
        }
        for (uint bucket = 0; bucket <= bucketMask; bucket++)
        {
            uint s = ReadIdx(bucket);
            uint e = ReadIdx(bucket + 1);
            int p = baseOff + (int)s;
            int pend = baseOff + (int)e;
            if (pend > blobOff + blobSize || p > pend) continue;
            while (p < pend)
            {
                p++; // low hash byte
                int pos = p;
                int delta = DecS(ref p);
                yield return pos + delta;
            }
        }
    }

    static string H(ConstantStringValueHandle h) => h.IsNil ? "" : _reader.GetString(h);
    static uint HOff(int handleValue) => (uint)(handleValue & 0x01FFFFFF);

    static string ResolveNamespaceRef(Handle parent, string name)
    {
        if (parent.IsNil) return name;
        switch (parent.HandleType)
        {
            case HandleType.NamespaceReference:
                {
                    var nr = new NamespaceReferenceHandle(parent._value & 0x01FFFFFF).GetNamespaceReference(_reader);
                    string pn = ResolveNamespaceRef(nr.ParentScopeOrNamespace, H(nr.Name));
                    return string.IsNullOrEmpty(pn) ? name : pn + "." + name;
                }
            case HandleType.NamespaceDefinition:
                {
                    var nd = new NamespaceDefinitionHandle(parent._value & 0x01FFFFFF).GetNamespaceDefinition(_reader);
                    string pn = ResolveNamespaceDef(nd);
                    return string.IsNullOrEmpty(pn) ? name : pn + "." + name;
                }
            default: return name;
        }
    }

    static string ResolveNamespaceDef(NamespaceDefinition nd)
    {
        if (nd.Handle.IsNil) return "";
        string pn = "";
        var parent = nd.ParentScopeOrNamespace;
        if (!parent.IsNil)
        {
            if (parent.HandleType == HandleType.NamespaceDefinition)
                pn = ResolveNamespaceDef(new NamespaceDefinitionHandle(parent._value & 0x01FFFFFF).GetNamespaceDefinition(_reader));
            else if (parent.HandleType == HandleType.NamespaceReference)
                pn = ResolveNamespaceRef(parent, "");
        }
        string n = H(nd.Name);
        if (string.IsNullOrEmpty(pn)) return n;
        if (string.IsNullOrEmpty(n)) return pn;
        return pn + "." + n;
    }

    static string TypeDefFullName(TypeDefinition td, TypeDefinitionHandle handle)
    {
        string name = H(td.Name);
        if (!td.EnclosingType.IsNil)
        {
            var enc = td.EnclosingType.GetTypeDefinition(_reader);
            return TypeDefFullName(enc, td.EnclosingType) + "+" + name;
        }
        var ns = td.NamespaceDefinition;
        string nsName = "";
        if (!ns.IsNil) nsName = ResolveNamespaceDef(ns.GetNamespaceDefinition(_reader));
        return string.IsNullOrEmpty(nsName) ? name : nsName + "." + name;
    }

    static string ResolveType(Handle h, GenCtx ctx = null, bool shortNames = false)
    {
        if (h.IsNil) return "void";
        switch (h.HandleType)
        {
            case HandleType.Null: return "void";
            case HandleType.TypeDefinition:
                {
                    var th = new TypeDefinitionHandle(h._value & 0x01FFFFFF);
                    var td = th.GetTypeDefinition(_reader);
                    string full = TypeDefFullName(td, th).Replace('+', '.');
                    return Alias(full, shortNames);
                }
            case HandleType.TypeReference:
                return Alias(ResolveTypeRef(new TypeReferenceHandle(h._value & 0x01FFFFFF)), shortNames);
            case HandleType.TypeSpecification:
                {
                    var ts = new TypeSpecificationHandle(h._value & 0x01FFFFFF).GetTypeSpecification(_reader);
                    return ResolveType(ts.Signature, ctx, shortNames);
                }
            case HandleType.TypeInstantiationSignature:
                {
                    var inst = new TypeInstantiationSignatureHandle(h._value & 0x01FFFFFF).GetTypeInstantiationSignature(_reader);
                    string baseName = ResolveType(inst.GenericType, ctx, shortNames);
                    var args = new List<string>();
                    foreach (var a in inst.GenericTypeArguments) args.Add(ResolveType(a, ctx, shortNames));
                    int bt = baseName.IndexOf('`');
                    if (bt >= 0) baseName = baseName.Substring(0, bt);
                    return baseName + "<" + string.Join(", ", args) + ">";
                }
            case HandleType.SZArraySignature:
                return ResolveType(new SZArraySignatureHandle(h._value & 0x01FFFFFF).GetSZArraySignature(_reader).ElementType, ctx, shortNames) + "[]";
            case HandleType.ArraySignature:
                {
                    var ar = new ArraySignatureHandle(h._value & 0x01FFFFFF).GetArraySignature(_reader);
                    return ResolveType(ar.ElementType, ctx, shortNames) + "[" + (ar.Rank > 1 ? new string(',', ar.Rank - 1) : "") + "]";
                }
            case HandleType.PointerSignature:
                return ResolveType(new PointerSignatureHandle(h._value & 0x01FFFFFF).GetPointerSignature(_reader).Type, ctx, shortNames) + "*";
            case HandleType.ByReferenceSignature:
                return "ref " + ResolveType(new ByReferenceSignatureHandle(h._value & 0x01FFFFFF).GetByReferenceSignature(_reader).Type, ctx, shortNames);
            case HandleType.ModifiedType:
                return ResolveType(new ModifiedTypeHandle(h._value & 0x01FFFFFF).GetModifiedType(_reader).Type, ctx, shortNames);
            case HandleType.FunctionPointerSignature:
                {
                    var fp = new FunctionPointerSignatureHandle(h._value & 0x01FFFFFF).GetFunctionPointerSignature(_reader);
                    if (fp.Signature.IsNil) return "delegate*";
                    var ms = fp.Signature.GetMethodSignature(_reader);
                    var ps = new List<string>();
                    foreach (var ph in ms.Parameters) ps.Add(ResolveType(ph, ctx, shortNames));
                    string ret = ResolveType(ms.ReturnType, ctx, shortNames);
                    return "delegate*<" + string.Join(", ", ps.Append(ret)) + ">";
                }
            case HandleType.TypeVariableSignature:
                {
                    int idx = new TypeVariableSignatureHandle(h._value & 0x01FFFFFF).GetTypeVariableSignature(_reader).Number;
                    if (ctx != null && idx >= 0 && idx < ctx.TypeParams.Count) return ctx.TypeParams[idx];
                    return "!" + idx;
                }
            case HandleType.MethodTypeVariableSignature:
                {
                    int idx = new MethodTypeVariableSignatureHandle(h._value & 0x01FFFFFF).GetMethodTypeVariableSignature(_reader).Number;
                    if (ctx != null && idx >= 0 && idx < ctx.MethodParams.Count) return ctx.MethodParams[idx];
                    return "!!" + idx;
                }
            default: return "handle:" + h.HandleType;
        }
    }

    static string Alias(string full, bool shortNames)
    {
        if (PrimitiveAliases.TryGetValue(full, out var a)) return a;
        if (shortNames) { int i = full.LastIndexOf('.'); if (i >= 0) return full.Substring(i + 1); }
        return full;
    }

    static string ResolveTypeRef(TypeReferenceHandle trh)
    {
        var tr = trh.GetTypeReference(_reader);
        string name = H(tr.TypeName);
        var parent = tr.ParentNamespaceOrType;
        if (parent.IsNil) return name;
        switch (parent.HandleType)
        {
            case HandleType.NamespaceReference:
                {
                    string ns = ResolveNamespaceRef(parent, "");
                    return string.IsNullOrEmpty(ns) ? name : ns + "." + name;
                }
            case HandleType.NamespaceDefinition:
                {
                    var nd = new NamespaceDefinitionHandle(parent._value & 0x01FFFFFF).GetNamespaceDefinition(_reader);
                    string ns = ResolveNamespaceDef(nd);
                    return string.IsNullOrEmpty(ns) ? name : ns + "." + name;
                }
            case HandleType.TypeReference:
                return ResolveTypeRef(new TypeReferenceHandle(parent._value & 0x01FFFFFF)) + "+" + name;
            case HandleType.TypeDefinition:
                {
                    var th = new TypeDefinitionHandle(parent._value & 0x01FFFFFF);
                    return TypeDefFullName(th.GetTypeDefinition(_reader), th) + "+" + name;
                }
            case HandleType.ScopeReference:
            case HandleType.ScopeDefinition:
                return name;
            default:
                return ResolveType(parent) + "+" + name;
        }
    }

    static string FormatConstant(Handle h)
    {
        if (h.IsNil) return null;
        try
        {
            switch (h.HandleType)
            {
                case HandleType.ConstantStringValue: return JsonSerializer.Serialize(H(new ConstantStringValueHandle(h._value & 0x01FFFFFF)));
                case HandleType.ConstantBooleanValue: return new ConstantBooleanValueHandle(h._value & 0x01FFFFFF).GetConstantBooleanValue(_reader).Value.ToString().ToLowerInvariant();
                case HandleType.ConstantByteValue: return new ConstantByteValueHandle(h._value & 0x01FFFFFF).GetConstantByteValue(_reader).Value.ToString();
                case HandleType.ConstantSByteValue: return new ConstantSByteValueHandle(h._value & 0x01FFFFFF).GetConstantSByteValue(_reader).Value.ToString();
                case HandleType.ConstantInt16Value: return new ConstantInt16ValueHandle(h._value & 0x01FFFFFF).GetConstantInt16Value(_reader).Value.ToString();
                case HandleType.ConstantUInt16Value: return new ConstantUInt16ValueHandle(h._value & 0x01FFFFFF).GetConstantUInt16Value(_reader).Value.ToString();
                case HandleType.ConstantInt32Value: return new ConstantInt32ValueHandle(h._value & 0x01FFFFFF).GetConstantInt32Value(_reader).Value.ToString();
                case HandleType.ConstantUInt32Value: return new ConstantUInt32ValueHandle(h._value & 0x01FFFFFF).GetConstantUInt32Value(_reader).Value.ToString() + "u";
                case HandleType.ConstantInt64Value: return new ConstantInt64ValueHandle(h._value & 0x01FFFFFF).GetConstantInt64Value(_reader).Value.ToString() + "L";
                case HandleType.ConstantUInt64Value: return new ConstantUInt64ValueHandle(h._value & 0x01FFFFFF).GetConstantUInt64Value(_reader).Value.ToString() + "UL";
                case HandleType.ConstantSingleValue: return new ConstantSingleValueHandle(h._value & 0x01FFFFFF).GetConstantSingleValue(_reader).Value.ToString("R") + "f";
                case HandleType.ConstantDoubleValue: return new ConstantDoubleValueHandle(h._value & 0x01FFFFFF).GetConstantDoubleValue(_reader).Value.ToString("R");
                case HandleType.ConstantCharValue: return "'" + new ConstantCharValueHandle(h._value & 0x01FFFFFF).GetConstantCharValue(_reader).Value + "'";
                case HandleType.ConstantReferenceValue: return "null";
                case HandleType.ConstantEnumValue:
                    return FormatConstant(new ConstantEnumValueHandle(h._value & 0x01FFFFFF).GetConstantEnumValue(_reader).Value);
                default: return "<const:" + h.HandleType + ">";
            }
        }
        catch { return "<const-error>"; }
    }

    static List<(string asm, TypeRec rec, TypeDefinition td, GenCtx ctx)> CollectAll()
    {
        var result = new List<(string, TypeRec, TypeDefinition, GenCtx)>();
        foreach (var sh in _reader.ScopeDefinitions)
        {
            var sd = sh.GetScopeDefinition(_reader);
            string asmName = H(sd.Name);
            if (!sd.RootNamespaceDefinition.IsNil) WalkNamespace(sd.RootNamespaceDefinition, asmName, result);
            if (!sd.GlobalModuleType.IsNil)
                EmitType(asmName, "", sd.GlobalModuleType.GetTypeDefinition(_reader), result);
        }
        return result;
    }

    static void WalkNamespace(NamespaceDefinitionHandle nh, string asmName, List<(string, TypeRec, TypeDefinition, GenCtx)> result)
    {
        var nd = nh.GetNamespaceDefinition(_reader);
        string ns = ResolveNamespaceDef(nd);
        foreach (var th in nd.TypeDefinitions) EmitType(asmName, ns, th.GetTypeDefinition(_reader), result);
        foreach (var ch in nd.NamespaceDefinitions) WalkNamespace(ch, asmName, result);
    }

    static void EmitType(string asmName, string ns, TypeDefinition td, List<(string, TypeRec, TypeDefinition, GenCtx)> result)
    {
        result.Add((asmName, BuildTypeRec(asmName, ns, td), td, null));
        foreach (var nth in td.NestedTypes) EmitType(asmName, "", nth.GetTypeDefinition(_reader), result);
    }

    static string FieldAccess(FieldAttributes f)
    {
        var a = f & FieldAttributes.FieldAccessMask;
        return a switch
        {
            FieldAttributes.Public => "public", FieldAttributes.Private => "private",
            FieldAttributes.Family => "protected", FieldAttributes.Assembly => "internal",
            FieldAttributes.FamORAssem => "protected internal", FieldAttributes.FamANDAssem => "private protected",
            _ => "private"
        };
    }

    static string MethodAccess(MethodAttributes m)
    {
        var a = m & MethodAttributes.MemberAccessMask;
        return a switch
        {
            MethodAttributes.Public => "public", MethodAttributes.Private => "private",
            MethodAttributes.Family => "protected", MethodAttributes.Assembly => "internal",
            MethodAttributes.FamORAssem => "protected internal", MethodAttributes.FamANDAssem => "private protected",
            _ => "private"
        };
    }

    static TypeRec BuildTypeRec(string asmName, string ns, TypeDefinition td)
    {
        var rec = new TypeRec
        {
            Assembly = asmName,
            MetadataTokenOffset = HOff(td.Handle._value),
            Name = H(td.Name),
            Size = td.Size,
            PackingSize = td.PackingSize,
            Flags = td.Flags.ToString(),
        };
        rec.FullName = TypeDefFullName(td, td.Handle);
        rec.Namespace = ns;

        var ctx = new GenCtx();
        foreach (var gph in td.GenericParameters)
        {
            var gp = gph.GetGenericParameter(_reader);
            ctx.TypeParams.Add(H(gp.Name));
            rec.TypeParameters.Add(H(gp.Name));
        }

        rec.BaseType = ResolveType(td.BaseType, ctx);
        bool isInterface = (td.Flags & TypeAttributes.Interface) != 0;
        bool isEnum = rec.BaseType == "System.Enum";
        bool isValueType = rec.BaseType == "System.ValueType";
        bool isDelegate = rec.BaseType == "System.MulticastDelegate" || rec.BaseType == "System.Delegate";
        if (isInterface) rec.Kind = "interface";
        else if (isEnum) rec.Kind = "enum";
        else if (isValueType) rec.Kind = "struct";
        else if (isDelegate) rec.Kind = "delegate";
        else rec.Kind = "class";

        foreach (var ih in td.Interfaces) rec.Interfaces.Add(ResolveType(ih, ctx));

        foreach (var fh in td.Fields)
        {
            var f = fh.GetField(_reader);
            uint mdOff = HOff(fh._value);
            var fr = new FieldRec
            {
                Name = H(f.Name),
                Type = ResolveType(f.Signature.GetFieldSignature(_reader).Type, ctx),
                Flags = f.Flags.ToString(),
                MdOffset = mdOff,
                IsStatic = (f.Flags & FieldAttributes.Static) != 0,
                IsLiteral = (f.Flags & FieldAttributes.Literal) != 0,
                IsInitOnly = (f.Flags & FieldAttributes.InitOnly) != 0,
                Access = FieldAccess(f.Flags),
            };
            if (!f.DefaultValue.IsNil) fr.ConstValue = FormatConstant(f.DefaultValue);
            FieldMap fm = ResolveFieldMap(rec.MetadataTokenOffset, mdOff);
            if (fm != null)
            {
                fr.Offset = fm.Offset;
                fr.NativeFlags = fm.Flags;
                fr.StaticAddressRva = fm.Rva;
                fr.HasNativeOffset = true;
            }
            rec.Fields.Add(fr);
        }

        var methodByName = new Dictionary<string, MethodRec>();
        foreach (var mh in td.Methods)
        {
            var m = mh.GetMethod(_reader);
            string mname = H(m.Name);
            var mctx = new GenCtx { TypeParams = ctx.TypeParams };
            if (m.Signature.IsNil) continue;
            var ms = m.Signature.GetMethodSignature(_reader);
            foreach (var gph in m.GenericParameters)
                mctx.MethodParams.Add(H(gph.GetGenericParameter(_reader).Name));
            var paramNames = new Dictionary<int, string>();
            foreach (var ph in m.Parameters)
            {
                var p = ph.GetParameter(_reader);
                paramNames[p.Sequence] = H(p.Name);
            }
            uint mdOff = HOff(mh._value);
            var mr = new MethodRec
            {
                Name = mname,
                ReturnType = ResolveType(ms.ReturnType, mctx),
                Flags = m.Flags.ToString(),
                ImplFlags = m.ImplFlags.ToString(),
                Access = MethodAccess(m.Flags),
                IsStatic = (m.Flags & MethodAttributes.Static) != 0,
                IsVirtual = (m.Flags & MethodAttributes.Virtual) != 0,
                IsAbstract = (m.Flags & MethodAttributes.Abstract) != 0,
                IsSpecialName = (m.Flags & MethodAttributes.SpecialName) != 0,
                IsPInvoke = (m.Flags & MethodAttributes.PinvokeImpl) != 0,
                IsConstructor = mname == ".ctor" || mname == ".cctor",
                MdOffset = mdOff,
                DeclaringTypeOffset = rec.MetadataTokenOffset,
            };
            MethodMap mm = ResolveMethodMap(rec.MetadataTokenOffset, mdOff);
            if (mm != null) { mr.Rva = mm.Rva; mr.EntryRva = mm.EntryRva; mr.InvokeFlags = mm.Flags; mr.HasRva = true; }
            int seq = 1;
            foreach (var ph in ms.Parameters)
            {
                string pn = paramNames.TryGetValue(seq, out var n) && !string.IsNullOrEmpty(n) ? " " + n : "";
                mr.Params.Add(ResolveType(ph, mctx) + pn);
                seq++;
            }
            if (ms.GenericParameterCount > 0)
            {
                for (int i = 0; i < mctx.MethodParams.Count; i++) mr.GenericParams.Add(mctx.MethodParams[i]);
                if (mr.GenericParams.Count == 0)
                    for (int i = 0; i < ms.GenericParameterCount; i++) mr.GenericParams.Add("T" + i);
            }
            rec.Methods.Add(mr);
            if (!methodByName.ContainsKey(mname)) methodByName[mname] = mr;
        }

        foreach (var ph in td.Properties)
        {
            var p = ph.GetProperty(_reader);
            var pr = new PropRec { Name = H(p.Name), Flags = p.Flags.ToString(), Access = "public" };
            if (!p.Signature.IsNil)
            {
                var ps = p.Signature.GetPropertySignature(_reader);
                pr.Type = ResolveType(ps.Type, ctx);
                foreach (var ip in ps.Parameters) pr.IndexParams.Add(ResolveType(ip, ctx));
            }
            foreach (var msh in p.MethodSemantics)
            {
                var ms = msh.GetMethodSemantics(_reader);
                string mn = ms.Method.IsNil ? "" : (methodByName.TryGetValue(ms.Method.IsNil ? "" : H(ms.Method.GetMethod(_reader).Name), out var mr) ? H(ms.Method.GetMethod(_reader).Name) : "?");
                if ((ms.Attributes & Internal.Metadata.NativeFormat.MethodSemanticsAttributes.Getter) != 0) pr.Getter = mn;
                if ((ms.Attributes & Internal.Metadata.NativeFormat.MethodSemanticsAttributes.Setter) != 0) pr.Setter = mn;
            }
            if (pr.Getter != null && methodByName.TryGetValue(pr.Getter, out var gm))
            {
                pr.Access = gm.Access; pr.IsStatic = gm.IsStatic;
                if (gm.HasRva) { pr.GetterRva = gm.Rva; pr.HasGetterRva = true; }
            }
            if (pr.Setter != null && methodByName.TryGetValue(pr.Setter, out var sm))
            {
                if (!pr.IsStatic) pr.IsStatic = sm.IsStatic;
                if (sm.HasRva) { pr.SetterRva = sm.Rva; pr.HasSetterRva = true; }
                if (pr.Getter == null) pr.Access = sm.Access;
            }
            rec.Properties.Add(pr);
        }

        // Auto-property backing field match (name based)
        foreach (var pr in rec.Properties)
        {
            if (!pr.IsStatic)
            {
                foreach (var f in rec.Fields)
                {
                    if (f.IsStatic || !f.HasNativeOffset) continue;
                    if (f.Name == "<" + pr.Name + ">k__BackingField")
                    {
                        pr.Offset = (int)f.Offset;
                        pr.OffsetSource = "backing-field";
                        break;
                    }
                }
            }
            if (!pr.Offset.HasValue && _propExt.TryGetValue(asmName + "|" + rec.FullName + "|" + pr.Name, out var ext))
            {
                pr.Offset = ext.offset;
                pr.OffsetSource = ext.source;
            }
        }

        foreach (var eh in td.Events)
        {
            var e = eh.GetEvent(_reader);
            var er = new EventRec { Name = H(e.Name), Flags = e.Flags.ToString(), Type = ResolveType(e.Type, ctx) };
            foreach (var msh in e.MethodSemantics)
            {
                var ms = msh.GetMethodSemantics(_reader);
                string mn = ms.Method.IsNil ? "" : H(ms.Method.GetMethod(_reader).Name);
                if ((ms.Attributes & Internal.Metadata.NativeFormat.MethodSemanticsAttributes.AddOn) != 0) er.Add = mn;
                if ((ms.Attributes & Internal.Metadata.NativeFormat.MethodSemanticsAttributes.RemoveOn) != 0) er.Remove = mn;
            }
            rec.Events.Add(er);
        }
        return rec;
    }

    static void LoadPropertyOffsets(string outDir)
    {
        string path = Path.Combine(outDir, "property_offsets.json");
        if (!File.Exists(path)) return;
        using var doc = JsonDocument.Parse(File.ReadAllBytes(path));
        foreach (var kv in doc.RootElement.EnumerateObject())
        {
            int off = kv.Value.GetProperty("offset").GetInt32();
            string src = kv.Value.TryGetProperty("source", out var sv) ? sv.GetString() : "disasm";
            _propExt[kv.Name] = (off, src);
        }
        Console.WriteLine($"Loaded {_propExt.Count} external property offsets");
    }

    static int _mStrict, _mFallback, _mUnmatched, _fStrict, _fFallback, _fUnmatched;
    static Dictionary<string, (int offset, string source)> _propExt = new();
    static uint TypeEETypeRva(uint typeMdOff) => _typeMdToRva.TryGetValue(typeMdOff, out var r) ? r : 0;

    static MethodMap ResolveMethodMap(uint typeMdOff, uint methodMdOff)
    {
        uint typeRva = TypeEETypeRva(typeMdOff);
        if (typeRva != 0 && _methodByType.TryGetValue((typeRva, methodMdOff), out var mm)) { _mStrict++; return mm; }
        if (_methodByOff.TryGetValue(methodMdOff, out var list) && list.Count == 1) { _mFallback++; return list[0]; }
        _mUnmatched++;
        return null;
    }

    static FieldMap ResolveFieldMap(uint typeMdOff, uint fieldMdOff)
    {
        uint typeRva = TypeEETypeRva(typeMdOff);
        if (typeRva != 0 && _fieldByType.TryGetValue((typeRva, fieldMdOff), out var fm)) { _fStrict++; return fm; }
        if (_fieldByOff.TryGetValue(fieldMdOff, out var list) && list.Count == 1) { _fFallback++; return list[0]; }
        _fUnmatched++;
        return null;
    }

    static void Stats()
    {
        int scopes = 0, types = 0, classes = 0, structs = 0, enums = 0, interfaces = 0, delegates = 0, methods = 0, fields = 0, props = 0, events = 0, methodsWithRva = 0, fieldsWithOffset = 0, propsWithOffset = 0;
        var seenMethodMd = new HashSet<uint>(); int dupMethodMd = 0; var seenTypeMd = new HashSet<uint>(); int dupTypeMd = 0;
        foreach (var sh in _reader.ScopeDefinitions)
        {
            scopes++;
            var arr = new List<(string, TypeRec, TypeDefinition, GenCtx)>();
            var sd = sh.GetScopeDefinition(_reader);
            string asm = H(sd.Name);
            if (!sd.RootNamespaceDefinition.IsNil) WalkNamespace(sd.RootNamespaceDefinition, asm, arr);
            foreach (var (_, rec, _, _) in arr)
            {
                types++;
                switch (rec.Kind) { case "class": classes++; break; case "struct": structs++; break; case "enum": enums++; break; case "interface": interfaces++; break; case "delegate": delegates++; break; }
                if (!seenTypeMd.Add(rec.MetadataTokenOffset)) dupTypeMd++;
                foreach (var mm in rec.Methods) { if (!seenMethodMd.Add(mm.MdOffset)) { if (dupMethodMd < 8) Console.WriteLine($"DUP md=0x{mm.MdOffset:X} {rec.FullName}::{mm.Name}"); dupMethodMd++; } }
                methods += rec.Methods.Count; methodsWithRva += rec.Methods.Count(m => m.HasRva);
                fields += rec.Fields.Count; fieldsWithOffset += rec.Fields.Count(f => f.HasNativeOffset);
                props += rec.Properties.Count; propsWithOffset += rec.Properties.Count(p => p.Offset.HasValue);
                events += rec.Events.Count;
            }
        }
        Console.WriteLine($"TOTAL scopes={scopes} types={types} (class={classes} struct={structs} enum={enums} interface={interfaces} delegate={delegates})");
        Console.WriteLine($"methods={methods} distinctMd={seenMethodMd.Count} dupMethodMd={dupMethodMd} mapCount={_methodByType.Count} withRva={methodsWithRva} ({100.0 * methodsWithRva / Math.Max(1, methods):F1}%) dupTypeMd={dupTypeMd} distinctTypes={seenTypeMd.Count}");
        Console.WriteLine($"fields={fields} withNativeOffset={fieldsWithOffset} strict={_fStrict} fallback={_fFallback} unmatched={_fUnmatched} props={props} propsWithOffset={propsWithOffset} events={events}");
        Console.WriteLine($"methods strict={_mStrict} fallback={_mFallback} unmatched={_mUnmatched}");
    }

    static void FindType(string query)
    {
        foreach (var (asm, rec, td, _) in CollectAll())
        {
            if (!rec.FullName.Contains(query, StringComparison.OrdinalIgnoreCase) && !rec.Name.Equals(query, StringComparison.OrdinalIgnoreCase)) continue;
            Console.WriteLine($"=== {rec.FullName} [{rec.Kind}] asm={rec.Assembly} size=0x{rec.Size:X} pack={rec.PackingSize} flags={rec.Flags} base={rec.BaseType} mdOff=0x{rec.MetadataTokenOffset:X}");
            foreach (var f in rec.Fields) Console.WriteLine($"  field +0x{f.Offset:X3} md=0x{f.MdOffset:X6} flags=0x{f.NativeFlags:X} {f.Access}{(f.IsStatic ? " static" : "")} {f.Type} {f.Name}" + (f.ConstValue != null ? " = " + f.ConstValue : "") + (f.StaticAddressRva != 0 ? $" @rva 0x{f.StaticAddressRva:X}" : ""));
            foreach (var p in rec.Properties) Console.WriteLine($"  prop {(p.Offset.HasValue ? "+0x" + p.Offset.Value.ToString("X3") : "offset=?")} {p.Access}{(p.IsStatic ? " static" : "")} {p.Type} {p.Name} {{ get={p.Getter}({(p.HasGetterRva ? "0x" + p.GetterRva.ToString("X") : "-")}); set={p.Setter}({(p.HasSetterRva ? "0x" + p.SetterRva.ToString("X") : "-")}) }}");
            foreach (var m in rec.Methods) Console.WriteLine($"  method {(m.HasRva ? "0x" + m.Rva.ToString("X8") : "-------- ")}{(m.HasRva && m.EntryRva != m.Rva ? " (entry 0x" + m.EntryRva.ToString("X8") + ")" : "")} md=0x{m.MdOffset:X6} {m.Access}{(m.IsStatic ? " static" : "")} {m.ReturnType} {m.Name}({string.Join(", ", m.Params)})");
            Console.WriteLine();
        }
    }

    static void DumpAll(string outDir)
    {
        var all = CollectAll();
        Console.WriteLine($"Collected {all.Count} types");

        using (var w = new StreamWriter(Path.Combine(outDir, "dump.cs"), false, new UTF8Encoding(false)))
        {
            w.WriteLine("// Ferrite NativeAOT SDK dump (client metadata + reflection maps)");
            w.WriteLine($"// source: RustClient.exe metadata @ 0x{_mdStart:X}, {DateTime.UtcNow:O}");
            w.WriteLine();
            string curAsm = null;
            foreach (var (asm, rec, td, _) in all)
            {
                if (asm != curAsm)
                {
                    if (curAsm != null) { w.WriteLine("}"); w.WriteLine(); }
                    w.WriteLine($"namespace Assembly_{SanitizeIdent(asm)} {{");
                    w.WriteLine($"// ===== Assembly: {asm} =====");
                    curAsm = asm;
                }
                WriteTypeCs(w, rec, 1);
            }
            if (curAsm != null) w.WriteLine("}");
        }

        using (var fs = File.Create(Path.Combine(outDir, "sdk.json")))
        using (var jw = new Utf8JsonWriter(fs, new JsonWriterOptions { Indented = false }))
        {
            jw.WriteStartObject();
            jw.WriteString("source", "RustClient.exe");
            jw.WriteString("sourceSha256", Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(_data)).ToLowerInvariant());
            jw.WriteNumber("metadataOffset", _mdStart);
            jw.WriteNumber("metadataSize", _mdSize);
            jw.WriteString("generatedUtc", DateTime.UtcNow.ToString("O"));
            jw.WriteStartArray("types");
            foreach (var (asm, rec, _, _) in all)
            {
                jw.WriteStartObject();
                jw.WriteString("assembly", rec.Assembly);
                jw.WriteString("namespace", rec.Namespace);
                jw.WriteString("name", rec.Name);
                jw.WriteString("fullName", rec.FullName);
                jw.WriteString("kind", rec.Kind);
                jw.WriteString("flags", rec.Flags);
                jw.WriteString("baseType", rec.BaseType);
                jw.WriteNumber("size", rec.Size);
                jw.WriteNumber("packingSize", rec.PackingSize);
                jw.WriteNumber("metadataOffset", rec.MetadataTokenOffset);
                jw.WriteStartArray("interfaces"); foreach (var i in rec.Interfaces) jw.WriteStringValue(i); jw.WriteEndArray();
                jw.WriteStartArray("genericParameters"); foreach (var i in rec.TypeParameters) jw.WriteStringValue(i); jw.WriteEndArray();
                jw.WriteStartArray("fields");
                foreach (var f in rec.Fields)
                {
                    jw.WriteStartObject();
                    jw.WriteString("name", f.Name); jw.WriteString("type", f.Type); jw.WriteNumber("offset", f.Offset);
                    jw.WriteNumber("mdOffset", f.MdOffset); jw.WriteNumber("nativeFlags", f.NativeFlags);
                    if (f.HasNativeOffset) jw.WriteBoolean("hasNativeOffset", true);
                    if (f.StaticAddressRva != 0) jw.WriteNumber("staticAddressRva", f.StaticAddressRva);
                    jw.WriteString("flags", f.Flags); jw.WriteString("access", f.Access);
                    jw.WriteBoolean("static", f.IsStatic); jw.WriteBoolean("literal", f.IsLiteral); jw.WriteBoolean("initOnly", f.IsInitOnly);
                    if (f.ConstValue != null) jw.WriteString("const", f.ConstValue);
                    jw.WriteEndObject();
                }
                jw.WriteEndArray();
                jw.WriteStartArray("properties");
                foreach (var p in rec.Properties)
                {
                    jw.WriteStartObject();
                    jw.WriteString("name", p.Name); jw.WriteString("type", p.Type); jw.WriteString("access", p.Access);
                    jw.WriteString("flags", p.Flags); jw.WriteBoolean("static", p.IsStatic);
                    if (p.Offset.HasValue) { jw.WriteNumber("offset", p.Offset.Value); jw.WriteString("offsetSource", p.OffsetSource ?? "unknown"); }
                    if (p.Getter != null) jw.WriteString("getter", p.Getter);
                    if (p.Setter != null) jw.WriteString("setter", p.Setter);
                    if (p.HasGetterRva) jw.WriteNumber("getterRva", p.GetterRva);
                    if (p.HasSetterRva) jw.WriteNumber("setterRva", p.SetterRva);
                    if (p.IndexParams.Count > 0) { jw.WriteStartArray("indexParams"); foreach (var ip in p.IndexParams) jw.WriteStringValue(ip); jw.WriteEndArray(); }
                    jw.WriteEndObject();
                }
                jw.WriteEndArray();
                jw.WriteStartArray("methods");
                foreach (var m in rec.Methods)
                {
                    jw.WriteStartObject();
                    jw.WriteString("name", m.Name); jw.WriteString("returnType", m.ReturnType); jw.WriteString("access", m.Access);
                    jw.WriteString("flags", m.Flags); jw.WriteString("implFlags", m.ImplFlags);
                    jw.WriteNumber("mdOffset", m.MdOffset);
                    if (m.HasRva) { jw.WriteNumber("rva", m.Rva); if (m.EntryRva != m.Rva) jw.WriteNumber("entryRva", m.EntryRva); jw.WriteNumber("invokeFlags", m.InvokeFlags); }
                    jw.WriteBoolean("static", m.IsStatic); jw.WriteBoolean("virtual", m.IsVirtual); jw.WriteBoolean("abstract", m.IsAbstract);
                    jw.WriteBoolean("constructor", m.IsConstructor); jw.WriteBoolean("pinvoke", m.IsPInvoke);
                    if (m.GenericParams.Count > 0) { jw.WriteStartArray("genericParameters"); foreach (var gp in m.GenericParams) jw.WriteStringValue(gp); jw.WriteEndArray(); }
                    jw.WriteStartArray("params"); foreach (var p in m.Params) jw.WriteStringValue(p); jw.WriteEndArray();
                    jw.WriteEndObject();
                }
                jw.WriteEndArray();
                jw.WriteStartArray("events");
                foreach (var e in rec.Events)
                {
                    jw.WriteStartObject();
                    jw.WriteString("name", e.Name); jw.WriteString("type", e.Type); jw.WriteString("flags", e.Flags);
                    if (e.Add != null) jw.WriteString("add", e.Add);
                    if (e.Remove != null) jw.WriteString("remove", e.Remove);
                    jw.WriteEndObject();
                }
                jw.WriteEndArray();
                jw.WriteEndObject();
            }
            jw.WriteEndArray();
            jw.WriteEndObject();
        }
        WriteOffsetsHpp(Path.Combine(outDir, "sdk_offsets.hpp"), all);
        Console.WriteLine("Wrote dump.cs, sdk.json and sdk_offsets.hpp to " + outDir);
    }

    static bool IsHeaderAssembly(string asm)
    {
        return asm.StartsWith("Ferrite") || asm.StartsWith("Rust") || asm.StartsWith("Facepunch")
            || asm.StartsWith("Assembly-CSharp") || asm == "ferrite-client" || asm == "NewAssembly";
    }

    static string CppIdent(string s)
    {
        if (string.IsNullOrEmpty(s)) return "_";
        var sb = new StringBuilder();
        foreach (char c in s)
        {
            if (char.IsLetterOrDigit(c) || c == '_') sb.Append(c);
            else if (c == '%') sb.Append("h_");
            else if (c == '.') sb.Append('_');
            else if (c == '+') sb.Append('_');
            else if (c == '<' || c == '>' || c == '>' || c == '`') sb.Append('_');
            else sb.Append('_');
        }
        var r = sb.ToString();
        if (r.Length == 0) r = "_";
        if (char.IsDigit(r[0])) r = "_" + r;
        if (r == "class" || r == "struct" || r == "delete" || r == "template" || r == "typename" || r == "operator" || r == "new" || r == "default" || r == "public" || r == "private" || r == "protected" || r == "switch" || r == "case" || r == "if" || r == "else" || r == "for" || r == "while" || r == "return" || r == "int" || r == "void" || r == "char" || r == "float" || r == "double" || r == "bool" || r == "long" || r == "short" || r == "const" || r == "static" || r == "namespace" || r == "using" || r == "true" || r == "false" || r == "nullptr") r = "_" + r;
        return r;
    }

    static void WriteOffsetsHpp(string path, List<(string asm, TypeRec rec, TypeDefinition td, GenCtx ctx)> all)
    {
        using var w = new StreamWriter(path, false, new UTF8Encoding(false));
        w.WriteLine("// Ferrite NativeAOT client SDK offsets (generated from RustClient.exe metadata + reflection maps)");
        w.WriteLine("#pragma once");
        w.WriteLine("#include <cstdint>");
        w.WriteLine("#include <cstddef>");
        w.WriteLine();
        w.WriteLine("namespace ferrite::sdk {");
        string curAsm = null, curNs = null;
        foreach (var (asm, rec, _, _) in all)
        {
            if (!IsHeaderAssembly(asm)) continue;
            if (asm != curAsm)
            {
                if (curAsm != null) { if (curNs != null) { w.WriteLine("    }"); curNs = null; } w.WriteLine("}"); w.WriteLine(); }
                w.WriteLine($"namespace {CppIdent(asm)} {{");
                curAsm = asm;
            }
            string ns = string.IsNullOrEmpty(rec.Namespace) ? "(global)" : rec.Namespace;
            if (ns != curNs)
            {
                if (curNs != null) w.WriteLine("    }");
                w.WriteLine($"    namespace {CppIdent(ns)} {{");
                curNs = ns;
            }
            string typeName = CppIdent(rec.Name) + "_" + rec.MetadataTokenOffset.ToString("X");
            w.WriteLine($"        // {rec.FullName} [{rec.Kind}] size=0x{rec.Size:X} base={rec.BaseType}");
            w.WriteLine($"        struct {typeName} {{");
            if (rec.Kind == "enum")
            {
                foreach (var f in rec.Fields.Where(f => f.IsLiteral))
                    w.WriteLine($"            static constexpr int64_t {CppIdent(f.Name)} = {f.ConstValue};");
            }
            else
            {
                if (rec.Size != 0) w.WriteLine($"            static constexpr size_t kSize = 0x{rec.Size:X};");
                var usedF = new HashSet<string>();
                foreach (var f in rec.Fields)
                {
                    string n = "f_" + CppIdent(f.Name);
                    while (!usedF.Add(n)) n += "_";
                    if (f.IsLiteral)
                    {
                        w.WriteLine($"            // const {f.Name} = {f.ConstValue}");
                    }
                    else if (f.IsStatic)
                    {
                        if (f.StaticAddressRva != 0)
                            w.WriteLine($"            static constexpr uintptr_t {n}_addr = 0x{f.StaticAddressRva:X}; // static @ 0x{f.StaticAddressRva:X} + 0x{f.Offset:X} | {f.Type} {f.Name}");
                        else if (f.HasNativeOffset)
                            w.WriteLine($"            static constexpr size_t {n} = 0x{f.Offset:X}; // static off 0x{f.Offset:X} | {f.Type} {f.Name}");
                        else
                            w.WriteLine($"            // static {f.Type} {f.Name}");
                    }
                    else
                    {
                        w.WriteLine($"            static constexpr size_t {n} = 0x{f.Offset:X}; // {f.Type} {f.Name}");
                    }
                }
                var usedP = new HashSet<string>();
                foreach (var p in rec.Properties.Where(p => p.Offset.HasValue))
                {
                    string n = "p_" + CppIdent(p.Name);
                    while (!usedP.Add(n)) n += "_";
                    w.WriteLine($"            static constexpr size_t {n} = 0x{p.Offset.Value:X}; // prop {p.Type} {p.Name}");
                }
                var usedM = new HashSet<string>();
                foreach (var m in rec.Methods.Where(m => m.HasRva))
                {
                    string n = "m_" + CppIdent(m.Name);
                    while (!usedM.Add(n)) n += "_";
                    w.WriteLine($"            static constexpr uintptr_t {n} = 0x{m.Rva:X}; // {m.ReturnType} {m.Name}({string.Join(", ", m.Params)})");
                }
            }
            w.WriteLine("        };");
        }
        if (curAsm != null) { if (curNs != null) w.WriteLine("    }"); w.WriteLine("}"); }
        w.WriteLine("} // namespace ferrite::sdk");
    }

    static string SanitizeIdent(string s) => new string(s.Select(c => char.IsLetterOrDigit(c) || c == '_' ? c : '_').ToArray());

    static void WriteTypeCs(StreamWriter w, TypeRec rec, int indent)
    {
        string ind = new string(' ', indent * 4);
        string keyword = rec.Kind switch { "struct" => "struct", "enum" => "enum", "interface" => "interface", "delegate" => "delegate", _ => "class" };
        var mods = new List<string>();
        if (rec.Kind == "class")
        {
            if (rec.Flags.Contains("Abstract") && rec.Flags.Contains("Sealed")) mods.Add("static");
            else { if (rec.Flags.Contains("Abstract")) mods.Add("abstract"); if (rec.Flags.Contains("Sealed")) mods.Add("sealed"); }
        }
        mods.Insert(0, (rec.Flags.Contains("Public") || rec.Flags.Contains("NestedPublic")) ? "public" : "internal");
        string gen = rec.TypeParameters.Count > 0 ? "<" + string.Join(", ", rec.TypeParameters) + ">" : "";
        string bases = "";
        if (rec.Kind == "class" && !string.IsNullOrEmpty(rec.BaseType) && rec.BaseType != "System.Object" && rec.BaseType != "object")
            bases += " : " + rec.BaseType;
        else if ((rec.Kind == "struct" || rec.Kind == "interface") && rec.Interfaces.Count > 0)
            bases += " : " + string.Join(", ", rec.Interfaces);
        w.WriteLine($"{ind}// assembly: {rec.Assembly}");
        w.WriteLine($"{ind}[{rec.Flags}]");
        w.WriteLine($"{ind}{string.Join(" ", mods)} {keyword} {rec.FullName.Replace('+', '.')}{gen}{bases}");
        w.WriteLine($"{ind}{{");
        string inner = new string(' ', (indent + 1) * 4);
        if (rec.Kind == "enum")
        {
            foreach (var f in rec.Fields.Where(f => f.IsLiteral)) w.WriteLine($"{inner}{f.Name} = {f.ConstValue},");
            w.WriteLine($"{ind}}}");
            return;
        }
        w.WriteLine($"{inner}// size: 0x{rec.Size:X} ({rec.Size}), packing: {rec.PackingSize}, metadata: 0x{rec.MetadataTokenOffset:X}");
        foreach (var f in rec.Fields)
        {
            string st = f.IsStatic ? "static " : f.IsLiteral ? "const " : "";
            string init = f.ConstValue != null ? " = " + f.ConstValue : "";
            string loc = f.IsStatic
                ? (f.StaticAddressRva != 0 ? $"static +0x{f.Offset:X} @rva 0x{f.StaticAddressRva:X}" : $"static +0x{f.Offset:X}")
                : (f.HasNativeOffset ? $"+0x{f.Offset:X}" : "offset=?");
            w.WriteLine($"{inner}{f.Access} {st}{f.Type} {f.Name}; // {loc}{init}");
        }
        if (rec.Fields.Count > 0 && (rec.Properties.Count > 0 || rec.Methods.Count > 0 || rec.Events.Count > 0)) w.WriteLine();
        foreach (var p in rec.Properties)
        {
            var acc = new List<string>();
            if (p.Getter != null) acc.Add("get;");
            if (p.Setter != null) acc.Add("set;");
            string idx = p.IndexParams.Count > 0 ? "[" + string.Join(", ", p.IndexParams) + "]" : "";
            string loc = p.Offset.HasValue ? $" // +0x{p.Offset.Value:X}" : "";
            w.WriteLine($"{inner}{p.Access} {(p.IsStatic ? "static " : "")}{p.Type} {p.Name}{idx} {{ {string.Join(" ", acc)} }}{loc}");
        }
        foreach (var e in rec.Events) w.WriteLine($"{inner}event {e.Type} {e.Name};");
        foreach (var m in rec.Methods)
        {
            string st = m.IsStatic ? "static " : "";
            string virt = m.IsVirtual ? (m.IsAbstract ? "abstract " : "virtual ") : "";
            string genp = m.GenericParams.Count > 0 ? "<" + string.Join(", ", m.GenericParams) + ">" : "";
            string rva = m.HasRva ? $"0x{m.Rva:X8}" : "--------";
            string entry = m.HasRva && m.EntryRva != m.Rva ? $" (entry 0x{m.EntryRva:X8})" : "";
            w.WriteLine($"{inner}{m.Access} {st}{virt}{m.ReturnType} {m.Name}{genp}({string.Join(", ", m.Params)}); // rva {rva}{entry} | md 0x{m.MdOffset:X}");
        }
        w.WriteLine($"{ind}}}");
    }
}
