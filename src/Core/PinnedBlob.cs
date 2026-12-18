using System.Runtime.InteropServices;

namespace FerriteDumper.Core;

internal sealed class PinnedBlob : IDisposable
{
    private GCHandle _handle;
    public IntPtr Pointer { get; }

    public PinnedBlob(byte[] data, int offset)
    {
        _handle = GCHandle.Alloc(data, GCHandleType.Pinned);
        Pointer = Marshal.UnsafeAddrOfPinnedArrayElement(data, offset);
    }

    public void Dispose()
    {
        if (_handle.IsAllocated)
            _handle.Free();
    }
}
