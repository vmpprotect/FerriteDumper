import json, sys, time
import capstone, pefile

EXE = sys.argv[1] if len(sys.argv) > 1 else r"E:\SteamLibrary\steamapps\common\RustStaging\RustClient.exe"
SDK = sys.argv[2] if len(sys.argv) > 2 else r"D:\ferrite-dl\sdk_raw\sdk.json"
OUT = sys.argv[3] if len(sys.argv) > 3 else r"D:\ferrite-dl\sdk\property_offsets.json"

t0 = time.time()
data = open(EXE, 'rb').read()
pe = pefile.PE(data=data, fast_load=True)
sections = [(s.VirtualAddress, max(s.Misc_VirtualSize, s.SizeOfRawData), s.PointerToRawData) for s in pe.sections]

def rva2off(rva):
    for va, sz, raw in sections:
        if va <= rva < va + sz:
            return rva - va + raw
    return None

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True

sdk = json.load(open(SDK, 'r', encoding='utf-8'))
types = sdk['types']
print(f"loaded {len(types)} types in {time.time()-t0:.1f}s")

by_name = {}
for t in types:
    by_name.setdefault(t['fullName'], []).append(t)

offset_cache = {}
def instance_field_offsets(t, depth=0):
    key = (t['assembly'], t['fullName'])
    if key in offset_cache:
        return offset_cache[key]
    offs = set()
    for f in t['fields']:
        if f.get('hasNativeOffset') and not f.get('static') and not f.get('literal'):
            offs.add(f['offset'])
    bt = t.get('baseType')
    if bt and bt not in ('System.Object', 'object', 'System.ValueType', 'System.Enum') and depth < 24:
        for b in by_name.get(bt, []):
            offs |= instance_field_offsets(b, depth + 1)
    offset_cache[key] = offs
    return offs

def follow_thunk(rva, maxdepth=10):
    """Follow transparent thunks (jmp, cmp [rcx],ecx; jmp, add rcx,8; jmp unboxing stub)."""
    for _ in range(maxdepth):
        off = rva2off(rva)
        if off is None:
            return None
        insns = list(md.disasm(data[off:off+20], rva, count=3))
        if not insns:
            return None
        i0 = insns[0]
        nxt = None
        if i0.mnemonic == 'jmp' and i0.operands and i0.operands[0].type == capstone.x86.X86_OP_IMM:
            nxt = i0.operands[0].imm
        elif i0.mnemonic == 'cmp' and len(insns) > 1 and insns[1].mnemonic == 'jmp' and insns[1].operands and insns[1].operands[0].type == capstone.x86.X86_OP_IMM:
            nxt = insns[1].operands[0].imm
        elif i0.mnemonic == 'add' and len(insns) > 1 and insns[1].mnemonic == 'jmp' and insns[1].operands and insns[1].operands[0].type == capstone.x86.X86_OP_IMM:
            ops0 = i0.operands
            if len(ops0) == 2 and ops0[0].type == capstone.x86.X86_OP_REG and insns[0].reg_name(ops0[0].reg) == 'rcx':
                nxt = insns[1].operands[0].imm
        if nxt is None or nxt == rva:
            return rva
        rva = nxt
    return rva

LOAD_PREFIX = ('mov', 'movzx', 'movsx', 'movsxd', 'movups', 'movaps', 'movss', 'movsd', 'movq', 'movdqu', 'movdqa',
               'vmovups', 'vmovaps', 'vmovss', 'vmovsd', 'vmovq', 'vmovdqu', 'vmovdqa', 'vmovd', 'vmovddup', 'vpbroadcastd')
STORE_PREFIX = ('mov', 'movups', 'movaps', 'movss', 'movsd', 'movq', 'movdqu', 'movdqa', 'vmovups', 'vmovaps', 'vmovss', 'vmovsd', 'vmovq', 'vmovdqu', 'vmovdqa')

def mem_access_from_this(ins, ops, this_state):
    """Return (offset) if instruction's memory operand is a fixed access [this + disp], or 'multi' style sentinel.
    Returns (offset, indexed) or None."""
    for idx, op in enumerate(ops):
        if op.type == capstone.x86.X86_OP_MEM and op.mem.base:
            b = ins.reg_name(op.mem.base)
            if b in this_state:
                if op.mem.index:
                    return (None, True)
                return (this_state[b] + op.mem.disp, False)
    return None

def analyze_accessor(rva, allow_zero=False):
    """Disassemble a property getter/setter and recover the single fixed instance field offset it uses.
    Returns int offset or None."""
    target = follow_thunk(rva)
    if target is None:
        return None
    off = rva2off(target)
    if off is None:
        return None
    code = data[off:off+1024]
    insns = list(md.disasm(code, target))
    this_state = {'rcx': 0}   # reg -> base offset from this pointer
    loaded_regs = {}          # reg -> offset of value loaded from a field
    first_offset = None
    for idx, ins in enumerate(insns[:120]):
        m = ins.mnemonic
        ops = ins.operands
        # stop markers
        if m == 'ret' or m == 'jmp':
            break
        if m == 'call':
            if first_offset is not None:
                return first_offset
            break
        # if a value loaded from a field is dereferenced or indexed -> property is computed from it
        if loaded_regs:
            for op in ops:
                if op.type == capstone.x86.X86_OP_MEM and op.mem.base:
                    if ins.reg_name(op.mem.base) in loaded_regs:
                        return None
        # register copy provenance for this
        if m == 'mov' and len(ops) == 2 and ops[0].type == capstone.x86.X86_OP_REG and ops[1].type == capstone.x86.X86_OP_REG:
            dst = ins.reg_name(ops[0].reg); src = ins.reg_name(ops[1].reg)
            if src in this_state: this_state[dst] = this_state[src]
            else: this_state.pop(dst, None)
            if loaded_regs:
                if src in loaded_regs: loaded_regs[dst] = loaded_regs[src]
                else: loaded_regs.pop(dst, None)
            continue
        if m == 'lea' and len(ops) == 2 and ops[0].type == capstone.x86.X86_OP_REG and ops[1].type == capstone.x86.X86_OP_MEM:
            mem = ops[1].mem
            base = ins.reg_name(mem.base) if mem.base else None
            if base in this_state and not mem.index:
                this_state[ins.reg_name(ops[0].reg)] = this_state[base] + mem.disp
            else:
                this_state.pop(ins.reg_name(ops[0].reg), None)
            continue

        is_load = len(ops) == 2 and ops[0].type == capstone.x86.X86_OP_REG and ops[1].type == capstone.x86.X86_OP_MEM and m in LOAD_PREFIX
        is_store = len(ops) == 2 and ops[0].type == capstone.x86.X86_OP_MEM and ops[1].type in (capstone.x86.X86_OP_REG, capstone.x86.X86_OP_IMM) and m in STORE_PREFIX
        is_test = m in ('test', 'cmp') and len(ops) >= 1 and any(o.type == capstone.x86.X86_OP_MEM for o in ops)
        if is_load or is_store or is_test:
            r = mem_access_from_this(ins, ops, this_state)
            if r is not None:
                total, indexed = r
                if indexed:
                    return None
                if is_test and total == 0 and not allow_zero:
                    continue
                if total < 0 or total > 0x100000:
                    continue
                if first_offset is None:
                    first_offset = total
                    if is_load:
                        dst = ins.reg_name(ops[0].reg)
                        loaded_regs = {dst: total}
                elif total != first_offset:
                    # reads multiple distinct fields => computed property, no single offset
                    return None
                continue
        # track pending loaded regs on other register ops? not needed
    return first_offset

resolved = {}
stats = {'total': 0, 'backing': 0, 'getter': 0, 'setter': 0, 'verified': 0, 'unverified': 0, 'none': 0, 'static': 0, 'no_getter': 0}
t1 = time.time()
for t in types:
    for p in t['properties']:
        stats['total'] += 1
        if p.get('offset') is not None:
            if (p.get('offsetSource') or '').startswith('backing-field'):
                stats['backing'] += 1
            continue
        if p.get('static'):
            stats['static'] += 1
            continue
        key = f"{t['assembly']}|{t['fullName']}|{p['name']}"
        known = instance_field_offsets(t)
        found = None
        via = None
        if p.get('getterRva') is not None:
            off = analyze_accessor(p['getterRva'], allow_zero=(t['kind'] == 'struct'))
            if off is not None:
                found = off; via = 'getter'
        if found is None and p.get('setterRva') is not None:
            off = analyze_accessor(p['setterRva'], allow_zero=(t['kind'] == 'struct'))
            if off is not None:
                found = off; via = 'setter'
        if found is None:
            stats['none'] += 1
            continue
        verified = found in known
        stats['verified' if verified else 'unverified'] += 1
        stats[via] += 1
        resolved[key] = {
            'offset': found,
            'source': f'{via}-' + ('verified' if verified else 'unverified'),
            'type': t['fullName']
        }

json.dump(resolved, open(OUT, 'w', encoding='utf-8'))
print('stats', stats, f"resolved={len(resolved)} total_with_offset={len(resolved)+stats['backing']} in {time.time()-t1:.1f}s")
