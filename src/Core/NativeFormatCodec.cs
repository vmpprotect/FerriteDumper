using System.Buffers.Binary;

namespace FerriteDumper.Core;

internal static class NativeFormatCodec
{
    public static uint ReadUnsigned(PeImage image, ref int p)
    {
        var d = image.Data;
        byte v = d[p];
        if ((v & 1) == 0) { p += 1; return (uint)(v >> 1); }
        if ((v & 2) == 0) { uint x = (uint)((v >> 2) | (d[p + 1] << 6)); p += 2; return x; }
        if ((v & 4) == 0) { uint x = (uint)((v >> 3) | (d[p + 1] << 5) | (d[p + 2] << 13)); p += 3; return x; }
        if ((v & 8) == 0) { uint x = (uint)((v >> 4) | (d[p + 1] << 4) | (d[p + 2] << 12) | (d[p + 3] << 20)); p += 4; return x; }
        if ((v & 16) == 0) { uint x = BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan(p + 1)); p += 5; return x; }
        throw new InvalidDataException("Bad NativeFormat unsigned integer");
    }

    public static int ReadSigned(PeImage image, ref int p)
    {
        var d = image.Data;
        byte v = d[p];
        if ((v & 1) == 0) { p += 1; return ((sbyte)v) >> 1; }
        if ((v & 2) == 0) { int x = (v >> 2) | ((sbyte)d[p + 1] << 6); p += 2; return x; }
        if ((v & 4) == 0) { int x = (v >> 3) | (d[p + 1] << 5) | ((sbyte)d[p + 2] << 13); p += 3; return x; }
        if ((v & 8) == 0) { int x = (v >> 4) | (d[p + 1] << 4) | (d[p + 2] << 12) | ((sbyte)d[p + 3] << 20); p += 4; return x; }
        if ((v & 16) == 0) { int x = BinaryPrimitives.ReadInt32LittleEndian(d.AsSpan(p + 1)); p += 5; return x; }
        throw new InvalidDataException("Bad NativeFormat signed integer");
    }

    public static IEnumerable<int> EnumerateHashtable(PeImage image, int blobOffset, int blobSize)
    {
        var d = image.Data;
        byte header = d[blobOffset];
        int bucketShift = header >> 2;
        int entrySize = header & 3;
        uint bucketMask = (uint)((1 << bucketShift) - 1);
        int baseOffset = blobOffset + 1;

        uint ReadIndex(uint index)
        {
            int o = baseOffset + (int)index * (1 << entrySize);
            return entrySize switch
            {
                0 => d[o],
                1 => BinaryPrimitives.ReadUInt16LittleEndian(d.AsSpan(o)),
                _ => BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan(o)),
            };
        }

        for (uint bucket = 0; bucket <= bucketMask; bucket++)
        {
            uint start = ReadIndex(bucket);
            uint end = ReadIndex(bucket + 1);
            int p = baseOffset + (int)start;
            int endOffset = baseOffset + (int)end;
            if (endOffset > blobOffset + blobSize || p > endOffset) continue;
            while (p < endOffset)
            {
                p++;
                int pos = p;
                int delta = ReadSigned(image, ref p);
                yield return pos + delta;
            }
        }
    }
}
