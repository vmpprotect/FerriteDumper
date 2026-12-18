using System.Buffers.Binary;

namespace FerriteDumper.Core;

internal static class EntryPointThunks
{
    public static uint Follow(PeImage image, uint rva)
    {
        uint current = rva;
        for (int i = 0; i < 10; i++)
        {
            int off = image.RvaToOffset(current);
            if (off < 0 || off + 13 > image.Data.Length) break;
            var d = image.Data;
            uint next;

            // cmp [rcx], ecx; jmp rel32
            if (d[off] == 0x39 && d[off + 1] == 0x09 && d[off + 2] == 0xE9)
                next = unchecked((uint)(current + 7 + BinaryPrimitives.ReadInt32LittleEndian(d.AsSpan(off + 3))));
            // add rcx, imm8; jmp rel32 (value-type unboxing stub)
            else if (d[off] == 0x48 && d[off + 1] == 0x83 && d[off + 2] == 0xC1 && d[off + 4] == 0xE9)
                next = unchecked((uint)(current + 9 + BinaryPrimitives.ReadInt32LittleEndian(d.AsSpan(off + 5))));
            // add rcx, imm32; jmp rel32
            else if (d[off] == 0x48 && d[off + 1] == 0x81 && d[off + 2] == 0xC1 && d[off + 7] == 0xE9)
                next = unchecked((uint)(current + 12 + BinaryPrimitives.ReadInt32LittleEndian(d.AsSpan(off + 8))));
            else if (d[off] == 0xE9)
                next = unchecked((uint)(current + 5 + BinaryPrimitives.ReadInt32LittleEndian(d.AsSpan(off + 1))));
            else break;

            if (next == current || image.RvaToOffset(next) < 0) break;
            current = next;
        }
        return current;
    }
}
