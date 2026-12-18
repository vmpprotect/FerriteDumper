using System.Buffers.Binary;

namespace FerriteDumper.Core;

internal sealed class PeImage
{
    private readonly record struct Section(uint VirtualAddress, uint VirtualSize, uint RawPointer, uint RawSize);

    public byte[] Data { get; }
    public ulong ImageBase { get; }
    private readonly List<Section> _sections;

    private PeImage(byte[] data)
    {
        Data = data;
        int peOffset = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(0x3C));
        if (data.Length < peOffset + 24)
            throw new InvalidDataException("Truncated PE header");

        ImageBase = BinaryPrimitives.ReadUInt64LittleEndian(data.AsSpan(peOffset + 24 + 24));
        int sectionCount = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(peOffset + 6));
        int optionalSize = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(peOffset + 20));
        int sectionOffset = peOffset + 24 + optionalSize;

        _sections = new List<Section>(sectionCount);
        for (int i = 0; i < sectionCount; i++)
        {
            int o = sectionOffset + i * 40;
            uint virtualSize = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(o + 8));
            uint virtualAddress = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(o + 12));
            uint rawSize = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(o + 16));
            uint rawPointer = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(o + 20));
            _sections.Add(new Section(virtualAddress, virtualSize, rawPointer, rawSize));
        }
    }

    public static PeImage Load(string path) => new(File.ReadAllBytes(path));

    public int RvaToOffset(uint rva)
    {
        foreach (var section in _sections)
        {
            uint size = Math.Max(section.VirtualSize, section.RawSize);
            if (rva >= section.VirtualAddress && rva < section.VirtualAddress + size)
                return (int)(rva - section.VirtualAddress + section.RawPointer);
        }
        return -1;
    }

    public uint OffsetToRva(int offset)
    {
        foreach (var section in _sections)
        {
            if (offset >= section.RawPointer && offset < section.RawPointer + section.RawSize)
                return (uint)(offset - section.RawPointer + section.VirtualAddress);
        }
        return 0;
    }

    public uint U32(int offset) => BinaryPrimitives.ReadUInt32LittleEndian(Data.AsSpan(offset));
    public int I32(int offset) => BinaryPrimitives.ReadInt32LittleEndian(Data.AsSpan(offset));
    public ushort U16(int offset) => BinaryPrimitives.ReadUInt16LittleEndian(Data.AsSpan(offset));
    public ulong U64(int offset) => BinaryPrimitives.ReadUInt64LittleEndian(Data.AsSpan(offset));
}
