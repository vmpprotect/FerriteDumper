# FerriteDumper

Dumps an SDK from the new Rust engine client (`RustClient.exe`). Ferrite is a NativeAOT .NET application: there is no `GameAssembly.dll` or IL2CPP metadata to parse. Class metadata is a NativeFormat blob embedded in the PE, and field offsets and method entrypoints live in NativeAOT ReadyToRun tables.

Tested against the staging client:

- game change `132933-eeb4ea`, Ferrite commit `f0b8491fe2fe319d36fed4439e63b0f353131924`
- `RustClient.exe` sha256 `7429fa97afcf2fb89ae6d7441ec4bb9be91823ebb342a722cd89699cd6835893`
- metadata blob at file offset `0x6ABE3C0`, size `0x1C40471` (29,623,409 bytes)

Offsets and RVAs are build-specific. Re-run the dumper after a game update.

This was made with AI assistance. An LLM coding agent wrote the dumper, worked out the NativeAOT blob layouts, and ran the analysis. The output was checked against the live client binary, but it has not been hand-audited by a person.

## Output

| File | What's in it |
|---|---|
| `script.json` | Il2CppDumper-format script: `ScriptMethod` (RVA, `Type$$Method` name, C-style signature, type signature), `ScriptMetadata` (EEType RVA + `<Type>_TypeInfo`), `ScriptMetadataMethod` (entry thunk RVA -> body RVA), `ScriptString`, `Addresses` (sorted function RVAs) |
| `dump.cs` | C#-style text dump with field/property offsets and method RVAs in comments |
| `sdk.json` | Full structured dump: types, flags, bases, interfaces, generics, fields + offsets, methods + RVAs, properties + offsets, events, enum constants |
| `sdk_offsets.hpp` | C++ `constexpr` offsets header for Ferrite/Rust/Facepunch/Assembly-CSharp types |
| `property_offsets.json` | Property offset values and source (`backing-field`, `getter-*-verified`, etc.) |
| `summary.json` | Counts and target hash |

`dump.cs`, `sdk.json` and `script.json` include all 192 client assemblies. `sdk_offsets.hpp` is filtered to game/engine assemblies.

`script.json` follows the Il2CppDumper schema and works with the usual IDA/Ghidra label scripts (`ScriptMethod.Address` = body RVA, `ScriptMetadata.Address` = NativeAOT EEType RVA, `ScriptMetadataMethod.Address` = entry thunk RVA with `MethodAddress` = body RVA). It is adapted to NativeAOT: signatures use the declared metadata parameters and AOT type names, with no synthetic IL2CPP `MethodInfo*` parameter, and `ScriptString` is empty because there is no IL2CPP string-literal table.

## Requirements

- .NET 11 SDK (NuGet restores the `Iced` x86-64 disassembler)

The NativeFormat metadata reader is vendored from `dotnet/runtime` v11.0.0 under `vendor/dotnet-runtime/` because those internal types are not published as a package. See `THIRD_PARTY_NOTICES.md`.

## Usage

```sh
dotnet build FerriteDumper.sln -c Release

dotnet src/bin/Release/net11.0/FerriteDumper.dll dump <RustClient.exe> <out-dir>

# optional checks
dotnet src/bin/Release/net11.0/FerriteDumper.dll stats <RustClient.exe>
dotnet src/bin/Release/net11.0/FerriteDumper.dll find <RustClient.exe> BaseNetworkable
```

`dump` runs the full pipeline in one pass: metadata, reflection maps, property offset recovery, then all output files.

## How it works

- Reads the PE sections and locates the ReadyToRun header (signature `0x00525452`, version 26.1). NativeAOT stores reflection map blobs in ReadyToRun sections with type `300 + ReflectionMapBlob id`.
- Decodes `EmbeddedMetadata` (blob 13) using the vendored `Internal.Metadata.NativeFormat` reader: types, fields, methods, properties, events, signatures, generics and constants.
- Reads `TypeMap` (blob 1) for `TypeDefinition handle -> EEType RVA`, then joins `InvokeMap` (blob 6) and `FieldAccessMap` (blob 9) by declaring type EEType + member metadata offset.
  - The type join is required: the NativeAOT writer deduplicates identical metadata records. Many constructors share the same `Method` record offset and many same-named fields share a `Field` record, so looking up the maps by metadata offset alone returns the wrong member.
- Resolves fixup indices through `CommonFixupsTable` (blob 8). Each entry is a 32-bit self-relative pointer: `target_rva = entry_rva + int32`.
- Unwraps method entry thunks before reporting `rva`: `jmp rel32`, `cmp [rcx], ecx; jmp rel32`, and value-type unboxing stubs `add rcx, 8; jmp rel32` (imm8/imm32). The original InvokeMap target is kept as `entryRva`.
- Property offsets come from `<Name>k__BackingField` when present. The rest are found by disassembling getters/setters with Iced, following thunks and accepting only a single fixed `[this + disp]` field access. Multi-field math, indexed access, nested dereferences, constants and static properties are skipped. Offsets that exist in the declaring type or a base type's field list are marked `*-verified`; otherwise `*-unverified`.

Blob ids used: `1 = TypeMap`, `6 = InvokeMap`, `8 = CommonFixupsTable`, `9 = FieldAccessMap`, `13 = EmbeddedMetadata`.

## Current results

On the build listed above:

- 44,354 types (33,459 class, 7,318 struct, 1,833 enum, 918 interface, 826 delegate)
- 222,784 / 261,564 fields have a native offset; 30,722 are literals
- 347,923 / 363,852 methods have an RVA; 98,117 go through an entry thunk
- 13,859 / 27,579 properties have an offset: 4,463 backing-field, 8,922 verified accessor disassembly, 474 unverified
- 43,708 types have an EEType RVA in `TypeMap`; `script.json` has 347,923 method entries, 98,117 thunk entries and 355,506 unique function addresses

## Layout

- `src/Program.cs` — CLI
- `src/Core/` — PE parsing, ReadyToRun blob layout, NativeFormat varint/hashtable decoding, thunk unwrapping
- `src/Metadata/` — metadata graph loading into the record model
- `src/Analysis/` — reflection map loading and property offset resolution
- `src/Output/` — `dump.cs`, `sdk.json`, `script.json`, offsets header, summary writers
- `vendor/dotnet-runtime/` — vendored NativeFormat reader sources

## Known limits

- Many client names stay obfuscated as `%<sha1>` because that is what the metadata contains.
- Some engine structs have no field records in client metadata (`Ferrite.Vector2`, `Ferrite.Vector3`, `Ferrite.Rect`, etc.). Their layout only appears in accessor code, so named fields cannot be emitted.
- Computed, constant, static and abstract/interface properties do not get an instance offset.
- 474 property offsets are marked unverified. Most are inline runtime types (`System.DateTime`, `System.String`, etc.) without field records in reflection metadata.
- Abstract, P/Invoke and trimmed methods have no InvokeMap entry, so no RVA.
- Signatures in `script.json` follow metadata types only; NativeAOT hidden generic context arguments and custom calling conventions are not represented.
- `sdk_offsets.hpp` is a constants header, not a compilable class-layout reconstruction.

## Credits

- NativeFormat reader sources: `dotnet/runtime` v11.0.0, MIT.
- Disassembly: Iced (MIT).
