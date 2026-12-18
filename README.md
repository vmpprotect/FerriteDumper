# FerriteDumper

Dumps an SDK from the new Rust engine client (`RustClient.exe`). Ferrite is a NativeAOT .NET application: there is no `GameAssembly.dll` or IL2CPP metadata to parse. The class/struct/enum metadata is a NativeFormat blob embedded in the PE, and field offsets and method entrypoints live in NativeAOT ReadyToRun tables.

Tested against the staging client:

- game change `132933-eeb4ea`, Ferrite commit `f0b8491fe2fe319d36fed4439e63b0f353131924`
- `RustClient.exe` sha256 `7429fa97afcf2fb89ae6d7441ec4bb9be91823ebb342a722cd89699cd6835893`
- metadata blob at file offset `0x6ABE3C0`, size `0x1C40471` (29,623,409 bytes)

All offsets and RVAs are build-specific. Re-run the dumper after a game update.

This was made with AI assistance. An LLM coding agent wrote the dumper, figured out the NativeAOT blob layouts, and ran the analysis. The output was checked against the live client binary, but it has not been hand-audited by a person.

## Output

| File | What's in it |
|---|---|
| `sdk.json` | Every type and member in the metadata: assembly, namespace, kind, flags, base type, interfaces, generic parameters, fields + native offsets, methods + RVAs, properties + offsets, events, enum constants |
| `dump.cs` | C#-style text dump of the same data with offsets/RVAs in comments |
| `sdk_offsets.hpp` | C++ `constexpr` header for Ferrite/Rust/Facepunch/Assembly-CSharp types: field offsets, static field addresses, property offsets, method RVAs |
| `property_offsets.json` | Property offset map written by `tools/resolve_props.py` |

`dump.cs` and `sdk.json` contain all 192 assemblies in the client (including framework code) and are around 90 MB and 218 MB respectively. `sdk_offsets.hpp` is filtered to game/engine assemblies and is around 100 MB.

## Requirements

- .NET 11 SDK
- Python 3 with `capstone` and `pefile` (`pip install capstone pefile`)

The NativeFormat metadata reader is vendored from `dotnet/runtime` v11.0.0 under `vendor/dotnet-runtime/` because those types are not published as a NuGet package. See `THIRD_PARTY_NOTICES.md`.

## Usage

```sh
dotnet build -c Release

# 1. metadata + native maps + auto-property backing fields
dotnet bin/Release/net11.0/FerriteDump.dll dump <RustClient.exe> <out>

# 2. recover the rest of the property offsets from getter/setter machine code
python tools/resolve_props.py <RustClient.exe> <out>/sdk.json <out>/property_offsets.json

# 3. merge property offsets and rewrite dump.cs / sdk.json / sdk_offsets.hpp
dotnet bin/Release/net11.0/FerriteDump.dll dump <RustClient.exe> <out>
```

`resolve_props.py` is meant to run on the first-pass `sdk.json` (only backing-field offsets present). Running it again on an already-merged file is harmless; it skips properties that already have an offset.

Two extra modes help while checking a new build:

```sh
dotnet bin/Release/net11.0/FerriteDump.dll stats <RustClient.exe>
dotnet bin/Release/net11.0/FerriteDump.dll find <RustClient.exe> BaseNetworkable
```

`stats` prints match rates per map. `find` prints fields with offsets, properties with offsets/source, and methods with RVA + metadata offset for matching types.

## How it works

- Reads the PE sections and finds the ReadyToRun header (signature `0x00525452`, version 26.1). NativeAOT stores reflection map blobs in ReadyToRun sections with type `300 + ReflectionMapBlob id`.
- Uses `EmbeddedMetadata` (blob 13) for the full type/member graph. The schema is the standard `Internal.Metadata.NativeFormat` one, so the vendored reader decodes signatures, constants, properties, events, generics and custom attributes directly.
- Builds a `TypeDefinition handle -> EEType RVA` table from `TypeMap` (blob 1). `InvokeMap` (blob 6) and `FieldAccessMap` (blob 9) entries are indexed by declaring type + member metadata offset.
  - This type join matters: the NativeAOT writer deduplicates identical metadata records. `.ctor()` on a dozen classes can be the same `Method` record offset, and fields with the same name/type/flags can share an offset. Looking up maps by metadata offset alone gives the wrong method/field for a large chunk of the binary.
- Resolves fixup indices through `CommonFixupsTable` (blob 8). Entries are 32-bit self-relative pointers: `target_rva = entry_rva + int32`.
- Unwraps method entry thunks before reporting `rva`: `jmp rel32`, `cmp [rcx], ecx; jmp rel32`, and value-type unboxing stubs `add rcx, 8; jmp rel32`. The original InvokeMap target is kept as `entryRva` when it differs.
- Property offsets come from `<Name>k__BackingField` when the metadata has one. Everything else is found by disassembling the getter or setter with Capstone and following transparent thunks. Only a single fixed `[this + disp]` field access counts; multi-field math, indexed access, nested dereferences, constants and static properties are left without an offset. If the found offset exists in the declaring type or a base type's field list it is marked `*-verified`, otherwise `*-unverified`.

Map codes used, in case you are checking a newer runtime: `1 = TypeMap`, `6 = InvokeMap`, `8 = CommonFixupsTable`, `9 = FieldAccessMap`, `13 = EmbeddedMetadata`.

## Current results

On the build listed above:

- 44,354 types (33,459 class, 7,318 struct, 1,833 enum, 918 interface, 826 delegate)
- 222,784 / 261,564 fields have a native offset (`FieldAccessMap`); 30,722 are literals
- 347,923 / 363,852 methods have an RVA (95.6%); 81,997 of those go through an entry thunk
- 13,838 / 27,579 properties have an offset: 4,463 backing-field, 9,375 verified getter/setter disassembly, 465 unverified

## Known limits

- Many client names stay obfuscated as `%<sha1>` because that is what the metadata contains.
- Some engine structs have no field records in the client metadata at all (`Ferrite.Vector2`, `Ferrite.Vector3`, `Ferrite.Rect` and similar math structs are examples). Their layout only shows up in accessor assembly, so the dumper cannot emit named fields for them.
- Properties that are computed, constant, static, or abstract/interface declarations do not get an instance offset.
- 465 resolved property offsets are marked unverified. Most are inline runtime types (`System.DateTime`, `System.String`, etc.) that do not have field records in reflection metadata, but treat them with the same suspicion as any guessed offset.
- Methods with no InvokeMap entry (abstract, P/Invoke, trimmed) have no RVA.
- `sdk_offsets.hpp` struct constant names are prefixed and include the metadata offset on the struct name (`BaseNetworkable_27C5C`) so duplicate/similar names do not collide. It is a constants header, not a compilable class-layout reconstruction.

## Credits

- NativeFormat reader sources: `dotnet/runtime` v11.0.0 (`src/coreclr/tools/Common/Internal/NativeFormat` and `Internal/Metadata/NativeFormat`), MIT.
- Disassembly: Capstone. PE parsing in Python: pefile.
