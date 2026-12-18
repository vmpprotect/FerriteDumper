namespace FerriteDumper.Core;

internal enum ReflectionMapBlob
{
    TypeMap = 1,
    InvokeMap = 6,
    CommonFixupsTable = 8,
    FieldAccessMap = 9,
    EmbeddedMetadata = 13,
}

internal readonly record struct BlobInfo(int Offset, int Size, uint Rva);

internal sealed class BlobLayout
{
    private const uint ReadyToRunSignature = 0x00525452;
    private const int SectionTypeBase = 300;

    public uint HeaderRva { get; }
    public int MetadataOffset { get; }
    public int MetadataSize { get; }
    private readonly Dictionary<int, BlobInfo> _blobs;

    private BlobLayout(uint headerRva, Dictionary<int, BlobInfo> blobs, BlobInfo metadata)
    {
        HeaderRva = headerRva;
        _blobs = blobs;
        MetadataOffset = metadata.Offset;
        MetadataSize = metadata.Size;
    }

    public static BlobLayout Parse(PeImage image)
    {
        int headerOffset = FindHeader(image.Data);
        if (headerOffset < 0)
            throw new InvalidDataException("ReadyToRun header not found");

        int sectionCount = BitConverter.ToUInt16(image.Data, headerOffset + 12);
        var blobs = new Dictionary<int, BlobInfo>();
        int p = headerOffset + 16;
        for (int i = 0; i < sectionCount; i++, p += 16)
        {
            int type = image.I32(p);
            int size = image.I32(p + 4);
            ulong ptr = image.U64(p + 8);
            if (ptr == 0) continue;
            uint rva = ptr >= image.ImageBase ? (uint)(ptr - image.ImageBase) : (uint)ptr;
            int off = image.RvaToOffset(rva);
            if (off < 0 || off >= image.Data.Length) continue;
            blobs[type] = new BlobInfo(off, size, rva);
        }

        if (!blobs.TryGetValue(SectionTypeBase + (int)ReflectionMapBlob.EmbeddedMetadata, out var metadata))
            throw new InvalidDataException("EmbeddedMetadata blob not found");

        return new BlobLayout(image.OffsetToRva(headerOffset), blobs, metadata);
    }

    public BlobInfo Get(ReflectionMapBlob blob) =>
        _blobs.TryGetValue(SectionTypeBase + (int)blob, out var info)
            ? info
            : throw new InvalidDataException($"Missing blob {blob}");

    private static int FindHeader(byte[] data)
    {
        for (int i = 0; i + 16 <= data.Length; i += 4)
        {
            if (BitConverter.ToUInt32(data, i) != ReadyToRunSignature) continue;
            ushort major = BitConverter.ToUInt16(data, i + 4);
            ushort minor = BitConverter.ToUInt16(data, i + 6);
            ushort sections = BitConverter.ToUInt16(data, i + 12);
            byte entrySize = data[i + 14];
            byte entryType = data[i + 15];
            if (major < 20 || major > 40 || minor > 10) continue;
            if (sections == 0 || sections > 128 || entrySize != 16 || entryType > 2) continue;
            return i;
        }
        return -1;
    }
}
