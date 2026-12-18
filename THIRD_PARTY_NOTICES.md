# Third-party code

`vendor/dotnet-runtime/` contains unmodified files from `dotnet/runtime` tag `v11.0.0`, used to read the NativeAOT NativeFormat metadata blob:

- `src/coreclr/tools/Common/Internal/NativeFormat/NativeFormat.cs`
- `src/coreclr/tools/Common/Internal/NativeFormat/NativeFormatReader.cs`
- `src/coreclr/tools/Common/Internal/NativeFormat/NativeFormatReader.Metadata.cs`
- `src/coreclr/tools/Common/Internal/NativeFormat/NativeFormatReader.Primitives.cs`
- `src/coreclr/tools/Common/Internal/NativeFormat/NativeFormatReader.String.cs`
- `src/coreclr/tools/Common/Internal/Metadata/NativeFormat/MdBinaryReader.cs`
- `src/coreclr/tools/Common/Internal/Metadata/NativeFormat/MdBinaryReaderGen.cs`
- `src/coreclr/tools/Common/Internal/Metadata/NativeFormat/NativeFormatReaderCommonGen.cs`
- `src/coreclr/tools/Common/Internal/Metadata/NativeFormat/NativeFormatReaderGen.cs`
- `src/coreclr/tools/Common/Internal/Metadata/NativeFormat/NativeMetadataReader.cs`

Those files carry the .NET Foundation MIT license header and are Copyright (c) .NET Foundation and Contributors. Source: https://github.com/dotnet/runtime/tree/v11.0.0

`MetadataTypeHashingAlgorithms.cs` from the same directory was left out; it pulls in type-system hash helpers that the dumper does not use.

The project references the `Iced` package (Iced.Intel) version 1.22.0 from NuGet for x86-64 disassembly. Iced is MIT licensed: https://github.com/icedland/iced
