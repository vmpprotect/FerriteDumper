using System.Reflection;
using System.Text.Json;
using FerriteDumper.Analysis;
using FerriteDumper.Core;
using Internal.Metadata.NativeFormat;

namespace FerriteDumper.Metadata;

internal sealed class MetadataLoader
{
    private static readonly Dictionary<string, string> PrimitiveAliases = new()
    {
        ["System.Void"] = "void", ["System.Boolean"] = "bool", ["System.Byte"] = "byte",
        ["System.SByte"] = "sbyte", ["System.Int16"] = "short", ["System.UInt16"] = "ushort",
        ["System.Int32"] = "int", ["System.UInt32"] = "uint", ["System.Int64"] = "long",
        ["System.UInt64"] = "ulong", ["System.Single"] = "float", ["System.Double"] = "double",
        ["System.Char"] = "char", ["System.String"] = "string", ["System.Object"] = "object",
        ["System.Decimal"] = "decimal", ["System.IntPtr"] = "nint", ["System.UIntPtr"] = "nuint",
    };

    private readonly MetadataReader _reader;
    private readonly ReflectionMaps _maps;

    private sealed class GenericContext
    {
        public List<string> TypeParams = new();
        public List<string> MethodParams = new();
    }

    private MetadataLoader(MetadataReader reader, ReflectionMaps maps)
    {
        _reader = reader;
        _maps = maps;
    }

    public static List<TypeRecord> Load(PeImage image, BlobLayout layout, ReflectionMaps maps)
    {
        using var pin = new PinnedBlob(image.Data, layout.MetadataOffset);
        var reader = new MetadataReader(pin.Pointer, layout.MetadataSize);
        return new MetadataLoader(reader, maps).LoadAll();
    }

    private List<TypeRecord> LoadAll()
    {
        var result = new List<TypeRecord>();
        foreach (var scopeHandle in _reader.ScopeDefinitions)
        {
            var scope = scopeHandle.GetScopeDefinition(_reader);
            string assemblyName = GetString(scope.Name);
            if (!scope.RootNamespaceDefinition.IsNil)
                WalkNamespace(scope.RootNamespaceDefinition, assemblyName, result);
            if (!scope.GlobalModuleType.IsNil)
                EmitType(assemblyName, "", scope.GlobalModuleType.GetTypeDefinition(_reader), result);
        }
        return result;
    }

    private void WalkNamespace(NamespaceDefinitionHandle handle, string assemblyName, List<TypeRecord> result)
    {
        var ns = handle.GetNamespaceDefinition(_reader);
        string name = ResolveNamespaceDef(ns);
        foreach (var typeHandle in ns.TypeDefinitions)
            EmitType(assemblyName, name, typeHandle.GetTypeDefinition(_reader), result);
        foreach (var child in ns.NamespaceDefinitions)
            WalkNamespace(child, assemblyName, result);
    }

    private void EmitType(string assemblyName, string ns, TypeDefinition td, List<TypeRecord> result)
    {
        result.Add(BuildType(assemblyName, ns, td));
        foreach (var nested in td.NestedTypes)
            EmitType(assemblyName, "", nested.GetTypeDefinition(_reader), result);
    }

    private TypeRecord BuildType(string assemblyName, string ns, TypeDefinition td)
    {
        var rec = new TypeRecord
        {
            Assembly = assemblyName,
            MetadataOffset = (uint)td.Handle.Offset,
            Name = GetString(td.Name),
            Size = td.Size,
            PackingSize = td.PackingSize,
            Flags = td.Flags.ToString(),
        };
        rec.FullName = TypeDefFullName(td, td.Handle);
        rec.Namespace = ns;
        rec.EETypeRva = _maps.GetTypeRva(rec.MetadataOffset);

        var ctx = new GenericContext();
        foreach (var gpHandle in td.GenericParameters)
        {
            string name = GetString(gpHandle.GetGenericParameter(_reader).Name);
            ctx.TypeParams.Add(name);
            rec.TypeParameters.Add(name);
        }

        rec.BaseType = ResolveType(td.BaseType, ctx);
        bool isInterface = (td.Flags & TypeAttributes.Interface) != 0;
        bool isEnum = rec.BaseType == "System.Enum";
        bool isValueType = rec.BaseType == "System.ValueType";
        bool isDelegate = rec.BaseType == "System.MulticastDelegate" || rec.BaseType == "System.Delegate";
        rec.Kind = isInterface ? "interface"
            : isEnum ? "enum"
            : isValueType ? "struct"
            : isDelegate ? "delegate"
            : "class";

        foreach (var interfaceHandle in td.Interfaces)
            rec.Interfaces.Add(ResolveType(interfaceHandle, ctx));

        foreach (var fieldHandle in td.Fields)
        {
            var field = fieldHandle.GetField(_reader);
            uint mdOffset = (uint)fieldHandle.Offset;
            var fr = new FieldRecord
            {
                Name = GetString(field.Name),
                Type = ResolveType(field.Signature.GetFieldSignature(_reader).Type, ctx),
                Flags = field.Flags.ToString(),
                MdOffset = mdOffset,
                IsStatic = (field.Flags & FieldAttributes.Static) != 0,
                IsLiteral = (field.Flags & FieldAttributes.Literal) != 0,
                IsInitOnly = (field.Flags & FieldAttributes.InitOnly) != 0,
                Access = FieldAccess(field.Flags),
            };
            if (!field.DefaultValue.IsNil)
                fr.ConstValue = FormatConstant(field.DefaultValue);
            var map = _maps.FindField(rec.MetadataOffset, mdOffset);
            if (map != null)
            {
                fr.Offset = map.Offset;
                fr.NativeFlags = map.Flags;
                fr.StaticAddressRva = map.Rva;
                fr.HasNativeOffset = true;
            }
            rec.Fields.Add(fr);
        }

        var methodsByName = new Dictionary<string, MethodRecord>();
        foreach (var methodHandle in td.Methods)
        {
            var method = methodHandle.GetMethod(_reader);
            if (method.Signature.IsNil) continue;
            string name = GetString(method.Name);
            var mctx = new GenericContext { TypeParams = ctx.TypeParams };
            foreach (var gpHandle in method.GenericParameters)
                mctx.MethodParams.Add(GetString(gpHandle.GetGenericParameter(_reader).Name));

            var paramNames = new Dictionary<int, string>();
            foreach (var paramHandle in method.Parameters)
            {
                var param = paramHandle.GetParameter(_reader);
                paramNames[param.Sequence] = GetString(param.Name);
            }

            var sig = method.Signature.GetMethodSignature(_reader);
            uint mdOffset = (uint)methodHandle.Offset;
            var mr = new MethodRecord
            {
                Name = name,
                ReturnType = ResolveType(sig.ReturnType, mctx),
                Flags = method.Flags.ToString(),
                ImplFlags = method.ImplFlags.ToString(),
                Access = MethodAccess(method.Flags),
                IsStatic = (method.Flags & MethodAttributes.Static) != 0,
                IsVirtual = (method.Flags & MethodAttributes.Virtual) != 0,
                IsAbstract = (method.Flags & MethodAttributes.Abstract) != 0,
                IsSpecialName = (method.Flags & MethodAttributes.SpecialName) != 0,
                IsPInvoke = (method.Flags & MethodAttributes.PinvokeImpl) != 0,
                IsConstructor = name is ".ctor" or ".cctor",
                MdOffset = mdOffset,
            };

            var map = _maps.FindMethod(rec.MetadataOffset, mdOffset);
            if (map != null)
            {
                mr.Rva = map.Rva;
                mr.EntryRva = map.EntryRva;
                mr.InvokeFlags = map.Flags;
                mr.HasRva = true;
            }

            int sequence = 1;
            foreach (var paramHandle in sig.Parameters)
            {
                paramNames.TryGetValue(sequence, out string paramName);
                mr.Params.Add(new MethodParam(ResolveType(paramHandle, mctx), paramName ?? ""));
                sequence++;
            }

            if (sig.GenericParameterCount > 0)
            {
                mr.GenericParams.AddRange(mctx.MethodParams);
                for (int i = mr.GenericParams.Count; i < sig.GenericParameterCount; i++)
                    mr.GenericParams.Add("T" + i);
            }

            rec.Methods.Add(mr);
            methodsByName.TryAdd(name, mr);
        }

        foreach (var propertyHandle in td.Properties)
        {
            var property = propertyHandle.GetProperty(_reader);
            var pr = new PropertyRecord { Name = GetString(property.Name), Flags = property.Flags.ToString(), Access = "public" };
            if (!property.Signature.IsNil)
            {
                var sig = property.Signature.GetPropertySignature(_reader);
                pr.Type = ResolveType(sig.Type, ctx);
                foreach (var param in sig.Parameters)
                    pr.IndexParams.Add(ResolveType(param, ctx));
            }
            foreach (var semanticsHandle in property.MethodSemantics)
            {
                var semantics = semanticsHandle.GetMethodSemantics(_reader);
                if (semantics.Method.IsNil) continue;
                string methodName = GetString(semantics.Method.GetMethod(_reader).Name);
                if (!methodsByName.ContainsKey(methodName)) methodName = "?";
                if ((semantics.Attributes & Internal.Metadata.NativeFormat.MethodSemanticsAttributes.Getter) != 0)
                    pr.Getter = methodName;
                if ((semantics.Attributes & Internal.Metadata.NativeFormat.MethodSemanticsAttributes.Setter) != 0)
                    pr.Setter = methodName;
            }
            if (pr.Getter != null && methodsByName.TryGetValue(pr.Getter, out var getter))
            {
                pr.Access = getter.Access;
                pr.IsStatic = getter.IsStatic;
                if (getter.HasRva) { pr.GetterRva = getter.Rva; pr.HasGetterRva = true; }
            }
            if (pr.Setter != null && methodsByName.TryGetValue(pr.Setter, out var setter))
            {
                pr.IsStatic |= setter.IsStatic;
                if (setter.HasRva) { pr.SetterRva = setter.Rva; pr.HasSetterRva = true; }
                if (pr.Getter == null) pr.Access = setter.Access;
            }
            rec.Properties.Add(pr);
        }

        foreach (var property in rec.Properties)
        {
            if (property.IsStatic) continue;
            foreach (var field in rec.Fields)
            {
                if (field.IsStatic || !field.HasNativeOffset) continue;
                if (field.Name == "<" + property.Name + ">k__BackingField")
                {
                    property.Offset = (int)field.Offset;
                    property.OffsetSource = "backing-field";
                    break;
                }
            }
        }

        foreach (var eventHandle in td.Events)
        {
            var ev = eventHandle.GetEvent(_reader);
            var er = new EventRecord { Name = GetString(ev.Name), Flags = ev.Flags.ToString(), Type = ResolveType(ev.Type, ctx) };
            foreach (var semanticsHandle in ev.MethodSemantics)
            {
                var semantics = semanticsHandle.GetMethodSemantics(_reader);
                if (semantics.Method.IsNil) continue;
                string methodName = GetString(semantics.Method.GetMethod(_reader).Name);
                if ((semantics.Attributes & Internal.Metadata.NativeFormat.MethodSemanticsAttributes.AddOn) != 0) er.Add = methodName;
                if ((semantics.Attributes & Internal.Metadata.NativeFormat.MethodSemanticsAttributes.RemoveOn) != 0) er.Remove = methodName;
            }
            rec.Events.Add(er);
        }

        return rec;
    }

    private string GetString(ConstantStringValueHandle handle) =>
        handle.IsNil ? "" : _reader.GetString(handle);

    private string ResolveNamespaceRef(Handle parent, string name)
    {
        if (parent.IsNil) return name;
        switch (parent.HandleType)
        {
            case HandleType.NamespaceReference:
            {
                var nr = new NamespaceReferenceHandle(parent.Offset).GetNamespaceReference(_reader);
                string full = ResolveNamespaceRef(nr.ParentScopeOrNamespace, GetString(nr.Name));
                return string.IsNullOrEmpty(full) ? name : full + "." + name;
            }
            case HandleType.NamespaceDefinition:
            {
                var nd = new NamespaceDefinitionHandle(parent.Offset).GetNamespaceDefinition(_reader);
                string full = ResolveNamespaceDef(nd);
                return string.IsNullOrEmpty(full) ? name : full + "." + name;
            }
            default:
                return name;
        }
    }

    private string ResolveNamespaceDef(NamespaceDefinition ns)
    {
        if (ns.Handle.IsNil) return "";
        string parent = "";
        var p = ns.ParentScopeOrNamespace;
        if (!p.IsNil)
        {
            if (p.HandleType == HandleType.NamespaceDefinition)
                parent = ResolveNamespaceDef(new NamespaceDefinitionHandle(p.Offset).GetNamespaceDefinition(_reader));
            else if (p.HandleType == HandleType.NamespaceReference)
                parent = ResolveNamespaceRef(p, "");
        }
        string name = GetString(ns.Name);
        if (string.IsNullOrEmpty(parent)) return name;
        if (string.IsNullOrEmpty(name)) return parent;
        return parent + "." + name;
    }

    private string TypeDefFullName(TypeDefinition td, TypeDefinitionHandle handle)
    {
        string name = GetString(td.Name);
        if (!td.EnclosingType.IsNil)
        {
            var enclosing = td.EnclosingType.GetTypeDefinition(_reader);
            return TypeDefFullName(enclosing, td.EnclosingType) + "+" + name;
        }
        string nsName = "";
        if (!td.NamespaceDefinition.IsNil)
            nsName = ResolveNamespaceDef(td.NamespaceDefinition.GetNamespaceDefinition(_reader));
        return string.IsNullOrEmpty(nsName) ? name : nsName + "." + name;
    }

    private string ResolveType(Handle handle, GenericContext ctx = null, bool shortNames = false)
    {
        if (handle.IsNil) return "void";
        switch (handle.HandleType)
        {
            case HandleType.Null:
                return "void";
            case HandleType.TypeDefinition:
            {
                var th = new TypeDefinitionHandle(handle.Offset);
                var td = th.GetTypeDefinition(_reader);
                return Alias(TypeDefFullName(td, th).Replace('+', '.'), shortNames);
            }
            case HandleType.TypeReference:
                return Alias(ResolveTypeRef(new TypeReferenceHandle(handle.Offset)), shortNames);
            case HandleType.TypeSpecification:
            {
                var ts = new TypeSpecificationHandle(handle.Offset).GetTypeSpecification(_reader);
                return ResolveType(ts.Signature, ctx, shortNames);
            }
            case HandleType.TypeInstantiationSignature:
            {
                var inst = new TypeInstantiationSignatureHandle(handle.Offset).GetTypeInstantiationSignature(_reader);
                string baseName = ResolveType(inst.GenericType, ctx, shortNames);
                var args = new List<string>();
                foreach (var arg in inst.GenericTypeArguments)
                    args.Add(ResolveType(arg, ctx, shortNames));
                int tick = baseName.IndexOf('`');
                if (tick >= 0) baseName = baseName.Substring(0, tick);
                return baseName + "<" + string.Join(", ", args) + ">";
            }
            case HandleType.SZArraySignature:
                return ResolveType(new SZArraySignatureHandle(handle.Offset).GetSZArraySignature(_reader).ElementType, ctx, shortNames) + "[]";
            case HandleType.ArraySignature:
            {
                var ar = new ArraySignatureHandle(handle.Offset).GetArraySignature(_reader);
                return ResolveType(ar.ElementType, ctx, shortNames) + "[" + (ar.Rank > 1 ? new string(',', ar.Rank - 1) : "") + "]";
            }
            case HandleType.PointerSignature:
                return ResolveType(new PointerSignatureHandle(handle.Offset).GetPointerSignature(_reader).Type, ctx, shortNames) + "*";
            case HandleType.ByReferenceSignature:
                return "ref " + ResolveType(new ByReferenceSignatureHandle(handle.Offset).GetByReferenceSignature(_reader).Type, ctx, shortNames);
            case HandleType.ModifiedType:
                return ResolveType(new ModifiedTypeHandle(handle.Offset).GetModifiedType(_reader).Type, ctx, shortNames);
            case HandleType.FunctionPointerSignature:
            {
                var fp = new FunctionPointerSignatureHandle(handle.Offset).GetFunctionPointerSignature(_reader);
                if (fp.Signature.IsNil) return "delegate*";
                var sig = fp.Signature.GetMethodSignature(_reader);
                var args = new List<string>();
                foreach (var param in sig.Parameters) args.Add(ResolveType(param, ctx, shortNames));
                args.Add(ResolveType(sig.ReturnType, ctx, shortNames));
                return "delegate*<" + string.Join(", ", args) + ">";
            }
            case HandleType.TypeVariableSignature:
            {
                int index = new TypeVariableSignatureHandle(handle.Offset).GetTypeVariableSignature(_reader).Number;
                return ctx != null && index >= 0 && index < ctx.TypeParams.Count ? ctx.TypeParams[index] : "!" + index;
            }
            case HandleType.MethodTypeVariableSignature:
            {
                int index = new MethodTypeVariableSignatureHandle(handle.Offset).GetMethodTypeVariableSignature(_reader).Number;
                return ctx != null && index >= 0 && index < ctx.MethodParams.Count ? ctx.MethodParams[index] : "!!" + index;
            }
            default:
                return "handle:" + handle.HandleType;
        }
    }

    private static string Alias(string fullName, bool shortNames)
    {
        if (PrimitiveAliases.TryGetValue(fullName, out string alias)) return alias;
        if (shortNames)
        {
            int i = fullName.LastIndexOf('.');
            if (i >= 0) return fullName.Substring(i + 1);
        }
        return fullName;
    }

    private string ResolveTypeRef(TypeReferenceHandle handle)
    {
        var tr = handle.GetTypeReference(_reader);
        string name = GetString(tr.TypeName);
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
                string ns = ResolveNamespaceDef(new NamespaceDefinitionHandle(parent.Offset).GetNamespaceDefinition(_reader));
                return string.IsNullOrEmpty(ns) ? name : ns + "." + name;
            }
            case HandleType.TypeReference:
                return ResolveTypeRef(new TypeReferenceHandle(parent.Offset)) + "+" + name;
            case HandleType.TypeDefinition:
            {
                var th = new TypeDefinitionHandle(parent.Offset);
                return TypeDefFullName(th.GetTypeDefinition(_reader), th) + "+" + name;
            }
            case HandleType.ScopeReference:
            case HandleType.ScopeDefinition:
                return name;
            default:
                return ResolveType(parent) + "+" + name;
        }
    }

    private string FormatConstant(Handle handle)
    {
        if (handle.IsNil) return null;
        try
        {
            switch (handle.HandleType)
            {
                case HandleType.ConstantStringValue:
                    return JsonSerializer.Serialize(GetString(new ConstantStringValueHandle(handle.Offset)));
                case HandleType.ConstantBooleanValue:
                    return new ConstantBooleanValueHandle(handle.Offset).GetConstantBooleanValue(_reader).Value.ToString().ToLowerInvariant();
                case HandleType.ConstantByteValue:
                    return new ConstantByteValueHandle(handle.Offset).GetConstantByteValue(_reader).Value.ToString();
                case HandleType.ConstantSByteValue:
                    return new ConstantSByteValueHandle(handle.Offset).GetConstantSByteValue(_reader).Value.ToString();
                case HandleType.ConstantInt16Value:
                    return new ConstantInt16ValueHandle(handle.Offset).GetConstantInt16Value(_reader).Value.ToString();
                case HandleType.ConstantUInt16Value:
                    return new ConstantUInt16ValueHandle(handle.Offset).GetConstantUInt16Value(_reader).Value.ToString();
                case HandleType.ConstantInt32Value:
                    return new ConstantInt32ValueHandle(handle.Offset).GetConstantInt32Value(_reader).Value.ToString();
                case HandleType.ConstantUInt32Value:
                    return new ConstantUInt32ValueHandle(handle.Offset).GetConstantUInt32Value(_reader).Value + "u";
                case HandleType.ConstantInt64Value:
                    return new ConstantInt64ValueHandle(handle.Offset).GetConstantInt64Value(_reader).Value + "L";
                case HandleType.ConstantUInt64Value:
                    return new ConstantUInt64ValueHandle(handle.Offset).GetConstantUInt64Value(_reader).Value + "UL";
                case HandleType.ConstantSingleValue:
                    return new ConstantSingleValueHandle(handle.Offset).GetConstantSingleValue(_reader).Value.ToString("R") + "f";
                case HandleType.ConstantDoubleValue:
                    return new ConstantDoubleValueHandle(handle.Offset).GetConstantDoubleValue(_reader).Value.ToString("R");
                case HandleType.ConstantCharValue:
                    return "'" + new ConstantCharValueHandle(handle.Offset).GetConstantCharValue(_reader).Value + "'";
                case HandleType.ConstantReferenceValue:
                    return "null";
                case HandleType.ConstantEnumValue:
                    return FormatConstant(new ConstantEnumValueHandle(handle.Offset).GetConstantEnumValue(_reader).Value);
                default:
                    return "<const:" + handle.HandleType + ">";
            }
        }
        catch
        {
            return "<const-error>";
        }
    }

    private static string FieldAccess(FieldAttributes flags)
    {
        return (flags & FieldAttributes.FieldAccessMask) switch
        {
            FieldAttributes.Public => "public",
            FieldAttributes.Private => "private",
            FieldAttributes.Family => "protected",
            FieldAttributes.Assembly => "internal",
            FieldAttributes.FamORAssem => "protected internal",
            FieldAttributes.FamANDAssem => "private protected",
            _ => "private",
        };
    }

    private static string MethodAccess(MethodAttributes flags)
    {
        return (flags & MethodAttributes.MemberAccessMask) switch
        {
            MethodAttributes.Public => "public",
            MethodAttributes.Private => "private",
            MethodAttributes.Family => "protected",
            MethodAttributes.Assembly => "internal",
            MethodAttributes.FamORAssem => "protected internal",
            MethodAttributes.FamANDAssem => "private protected",
            _ => "private",
        };
    }
}
