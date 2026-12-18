using FerriteDumper.Core;
using FerriteDumper.Metadata;
using Iced.Intel;

namespace FerriteDumper.Analysis;

internal static class PropertyOffsetResolver
{
    private static readonly HashSet<Mnemonic> LoadMnemonics = new()
    {
        Mnemonic.Mov, Mnemonic.Movzx, Mnemonic.Movsx, Mnemonic.Movsxd, Mnemonic.Movups, Mnemonic.Movaps,
        Mnemonic.Movss, Mnemonic.Movsd, Mnemonic.Movq, Mnemonic.Movdqu, Mnemonic.Movdqa, Mnemonic.Movd,
        Mnemonic.Movddup, Mnemonic.Vmovups, Mnemonic.Vmovaps, Mnemonic.Vmovss, Mnemonic.Vmovsd,
        Mnemonic.Vmovq, Mnemonic.Vmovdqu, Mnemonic.Vmovdqa, Mnemonic.Vmovd, Mnemonic.Vmovddup,
        Mnemonic.Vpbroadcastd,
    };

    private static readonly HashSet<Mnemonic> StoreMnemonics = new()
    {
        Mnemonic.Mov, Mnemonic.Movups, Mnemonic.Movaps, Mnemonic.Movss, Mnemonic.Movsd, Mnemonic.Movq,
        Mnemonic.Movdqu, Mnemonic.Movdqa, Mnemonic.Vmovups, Mnemonic.Vmovaps, Mnemonic.Vmovss,
        Mnemonic.Vmovsd, Mnemonic.Vmovq, Mnemonic.Vmovdqu, Mnemonic.Vmovdqa,
    };

    private static readonly HashSet<Mnemonic> TestMnemonics = new()
    {
        Mnemonic.Test, Mnemonic.Cmp, Mnemonic.And, Mnemonic.Or, Mnemonic.Xor,
    };

    private static readonly HashSet<string> BaseStopNames = new()
    {
        "object", "System.Object", "System.ValueType", "System.Enum",
    };

    public static int Resolve(PeImage image, IReadOnlyList<TypeRecord> types)
    {
        var byName = new Dictionary<string, List<TypeRecord>>();
        foreach (var type in types)
        {
            if (!byName.TryGetValue(type.FullName, out var list))
                byName[type.FullName] = list = new List<TypeRecord>();
            list.Add(type);
        }

        var offsetCache = new Dictionary<TypeRecord, HashSet<int>>();
        int resolved = 0;
        foreach (var type in types)
        {
            foreach (var property in type.Properties)
            {
                if (property.Offset.HasValue || property.IsStatic) continue;
                var knownOffsets = GetInstanceOffsets(type, byName, offsetCache);
                int? offset = null;
                string via = null;
                if (property.HasGetterRva)
                {
                    offset = AnalyzeAccessor(image, property.GetterRva, type.Kind == "struct");
                    if (offset.HasValue) via = "getter";
                }
                if (!offset.HasValue && property.HasSetterRva)
                {
                    offset = AnalyzeAccessor(image, property.SetterRva, type.Kind == "struct");
                    if (offset.HasValue) via = "setter";
                }
                if (!offset.HasValue) continue;
                property.Offset = offset;
                property.OffsetSource = via + (knownOffsets.Contains(offset.Value) ? "-verified" : "-unverified");
                resolved++;
            }
        }
        return resolved;
    }

    private static HashSet<int> GetInstanceOffsets(
        TypeRecord type,
        Dictionary<string, List<TypeRecord>> byName,
        Dictionary<TypeRecord, HashSet<int>> cache)
    {
        if (cache.TryGetValue(type, out var cached)) return cached;
        var offsets = new HashSet<int>();
        cache[type] = offsets;
        foreach (var field in type.Fields)
        {
            if (field.HasNativeOffset && !field.IsStatic && !field.IsLiteral)
                offsets.Add((int)field.Offset);
        }
        if (!string.IsNullOrEmpty(type.BaseType) && !BaseStopNames.Contains(type.BaseType)
            && byName.TryGetValue(type.BaseType, out var bases))
        {
            foreach (var baseType in bases)
                offsets.UnionWith(GetInstanceOffsets(baseType, byName, cache));
        }
        return offsets;
    }

    private static int? AnalyzeAccessor(PeImage image, uint rva, bool allowZero)
    {
        uint targetRva = EntryPointThunks.Follow(image, rva);
        int fileOffset = image.RvaToOffset(targetRva);
        if (fileOffset < 0) return null;
        int length = Math.Min(1024, image.Data.Length - fileOffset);
        if (length <= 0) return null;

        var reader = new ByteArrayCodeReader(image.Data, fileOffset, length);
        var decoder = Decoder.Create(64, reader, targetRva);
        var thisState = new Dictionary<Register, long> { [Register.RCX] = 0 };
        var loadedRegs = new HashSet<Register>();
        int? firstOffset = null;

        for (int i = 0; i < 120; i++)
        {
            decoder.Decode(out var ins);
            if (ins.IsInvalid) break;
            var mnemonic = ins.Mnemonic;
            if (mnemonic == Mnemonic.Ret || mnemonic == Mnemonic.Jmp) break;
            if (mnemonic == Mnemonic.Call)
                return firstOffset;

            if (loadedRegs.Count > 0 && HasDereferenceOfLoaded(ins, loadedRegs))
                return null;

            if (mnemonic == Mnemonic.Mov && ins.Op0Kind == OpKind.Register && ins.Op1Kind == OpKind.Register)
            {
                var dst = ins.Op0Register;
                var src = ins.Op1Register;
                if (thisState.TryGetValue(src, out long baseOffset)) thisState[dst] = baseOffset;
                else thisState.Remove(dst);
                if (loadedRegs.Contains(src.GetFullRegister())) loadedRegs.Add(dst.GetFullRegister());
                else loadedRegs.Remove(dst.GetFullRegister());
                continue;
            }

            if (mnemonic == Mnemonic.Lea && ins.Op0Kind == OpKind.Register && ins.Op1Kind == OpKind.Memory)
            {
                var dst = ins.Op0Register;
                if (ins.MemoryIndex == Register.None && thisState.TryGetValue(ins.MemoryBase, out long baseOffset))
                    thisState[dst] = baseOffset + unchecked((long)ins.MemoryDisplacement64);
                else
                    thisState.Remove(dst);
                loadedRegs.Remove(dst.GetFullRegister());
                continue;
            }

            bool isLoad = ins.Op0Kind == OpKind.Register && ins.Op1Kind == OpKind.Memory && LoadMnemonics.Contains(mnemonic);
            bool isStore = ins.Op0Kind == OpKind.Memory && IsImmediateOrRegister(ins.Op1Kind) && StoreMnemonics.Contains(mnemonic);
            bool isTest = TestMnemonics.Contains(mnemonic) && HasMemoryOperand(ins);
            if (!isLoad && !isStore && !isTest) continue;

            if (!TryGetThisMemory(ins, thisState, out long total, out bool indexed)) continue;
            if (indexed) return null;
            if (isTest && total == 0 && !allowZero) continue;
            if (total < 0 || total > 0x100000) continue;

            if (!firstOffset.HasValue)
            {
                firstOffset = (int)total;
                if (isLoad) loadedRegs.Add(ins.Op0Register.GetFullRegister());
            }
            else if ((int)total != firstOffset.Value)
            {
                return null;
            }
        }
        return firstOffset;
    }

    private static bool TryGetThisMemory(Instruction ins, Dictionary<Register, long> thisState, out long offset, out bool indexed)
    {
        offset = 0;
        indexed = false;
        if (!HasMemoryOperand(ins)) return false;
        var baseReg = ins.MemoryBase;
        if (baseReg == Register.None || !thisState.TryGetValue(baseReg, out long baseOffset)) return false;
        offset = baseOffset + unchecked((long)ins.MemoryDisplacement64);
        indexed = ins.MemoryIndex != Register.None;
        return true;
    }

    private static bool HasDereferenceOfLoaded(Instruction ins, HashSet<Register> loadedRegs)
    {
        if (!HasMemoryOperand(ins)) return false;
        var baseReg = ins.MemoryBase;
        return baseReg != Register.None && loadedRegs.Contains(baseReg.GetFullRegister());
    }

    private static bool HasMemoryOperand(Instruction ins) =>
        ins.Op0Kind == OpKind.Memory || ins.Op1Kind == OpKind.Memory || ins.Op2Kind == OpKind.Memory;

    private static bool IsImmediateOrRegister(OpKind kind) =>
        kind == OpKind.Register || kind.ToString().StartsWith("Immediate", StringComparison.Ordinal);
}
