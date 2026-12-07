"""Own offline SCE ARM relocation reader/writer. No runtime relocation decoder."""
import struct


class RelocationError(ValueError):
    pass


def word(data, offset):
    if offset < 0 or offset+4 > len(data):
        raise RelocationError(f'relocation word outside input: {offset:#x}')
    return struct.unpack_from('<I', data, offset)[0]


def records(table, segments):
    """Return canonical (target segment, offset, ARM code, symbol, addend) rows.

    Layout reference: psp2rela a60bd210c4df984d5e1d9be36af1d1de6f14476f;
    this reader uses checked arithmetic and rejects malformed state transitions.
    """
    rows=[]; cursor=0; target=symbol=addend=offset=0; pair=None
    def emit(code, at, sym, value):
        if target not in segments or at<0 or at+4>segments[target]['size']:
            raise RelocationError('relocation target outside LOAD memory')
        if sym not in segments:
            raise RelocationError(f'unknown relocation symbol segment {sym}')
        rows.append((target,at,code,sym,value))
    def existing(at):
        if target not in segments:raise RelocationError('compressed relocation has no target segment')
        value=word(segments[target]['data'],at)
        found=[(i,value-s['address']) for i,s in segments.items() if s['address']<=value<s['address']+s['size']]
        if len(found)!=1:raise RelocationError('compressed pointer has no unique original segment')
        return found[0]
    while cursor<len(table):
        head=word(table,cursor); kind=head&15
        if cursor==0 and kind not in (0,1):raise RelocationError('compressed relocation without base record')
        if kind==0:
            symbol=(head>>4)&15;target=(head>>16)&15
            code=(head>>8)&255;other=(head>>20)&127
            addend=word(table,cursor+4);offset=word(table,cursor+8);cursor+=12
            emit(code,offset,symbol,addend)
            pair=(code,other) if other else None
            if other:emit(other,offset+(head>>27),symbol,addend)
        elif kind==1:
            tail=word(table,cursor+4);cursor+=8
            symbol=(head>>4)&15;target=(head>>16)&15
            offset=(head>>20)|((tail&1023)<<12);addend=tail>>10;pair=None
            emit((head>>8)&255,offset,symbol,addend)
        elif kind==2:
            symbol=(head>>4)&15;offset+=head>>16
            addend=word(table,cursor+4);cursor+=8;pair=None
            emit((head>>8)&255,offset,symbol,addend)
        elif kind==3:
            symbol=(head>>4)&15;offset+=(head>>9)&0x3ffff
            addend=word(table,cursor+4);cursor+=8
            pair=(47,48) if head&256 else (43,44)
            emit(pair[0],offset,symbol,addend);emit(pair[1],offset+(head>>27),symbol,addend)
        elif kind in (4,5):
            if pair not in ((43,44),(47,48)):raise RelocationError('MOV pair continuation without matching base')
            deltas=[((head>>4)&0x7fffff,head>>27)] if kind==4 else [((head>>4)&511,(head>>13)&31),((head>>18)&511,head>>27)]
            for delta,following in deltas:
                offset+=delta;emit(pair[0],offset,symbol,addend);emit(pair[1],offset+following,symbol,addend)
            cursor+=4
        elif kind in (6,7,8,9):
            packed=head>>4
            if not packed:raise RelocationError('empty compressed pointer offsets')
            width={6:28,7:7,8:4,9:2}[kind]
            while packed:
                step=packed&((1<<width)-1)
                if not step:raise RelocationError('zero compressed pointer delta')
                offset+=step*(1 if kind==6 else 4)
                sym,value=existing(offset);emit(2,offset,sym,value)
                packed>>=width
            pair=None;cursor+=4
        else:raise RelocationError(f'unknown SCE relocation format {kind}')
    return rows


def patch_instruction(original, code, value, place):
    value &= 0xffffffff
    if code in (0,40):return original
    if code in (2,38):return value
    relative=(value-place)&0xffffffff
    if code in (3,41):return relative
    if code==42:return (original&0x80000000)|(relative&0x7fffffff)
    if code in (43,44):
        if original&0x0ff00000 != (0x03000000 if code==43 else 0x03400000):
            raise RelocationError('ARM MOV relocation does not target MOVW/MOVT')
        immediate=(value>>(16 if code==44 else 0))&65535
        return (original&~0x000f0fff)|((immediate&0xf000)<<4)|(immediate&4095)
    if code in (47,48):
        first,second=original&65535,original>>16
        if first&0xfbf0 != (0xf240 if code==47 else 0xf2c0):
            raise RelocationError('Thumb MOV relocation does not target MOVW/MOVT')
        immediate=(value>>(16 if code==48 else 0))&65535
        first=(first&~0x040f)|((immediate>>12)&15)|(((immediate>>11)&1)<<10)
        second=(second&~0x70ff)|(((immediate>>8)&7)<<12)|(immediate&255)
        return first|(second<<16)
    if code in (28,29):
        if original&0x0e000000 != 0x0a000000:raise RelocationError('ARM branch relocation opcode mismatch')
        relative &= ~1
        signed=relative if relative<0x80000000 else relative-0x100000000
        exchange=original>>28==15
        if signed<-(1<<25) or signed>=(1<<25) or signed%(2 if exchange else 4):raise RelocationError('ARM branch relocation range/alignment')
        if exchange:return (original&0xfe000000)|((relative&2)<<23)|((relative>>2)&0xffffff)
        return (original&0xff000000)|((relative>>2)&0xffffff)
    if code==10:
        first,second=original&65535,original>>16
        if first&0xf800!=0xf000 or second&0xd000 not in (0x9000,0xc000,0xd000):raise RelocationError('Thumb branch relocation opcode mismatch')
        relative &= ~1
        signed=relative if relative<0x80000000 else relative-0x100000000
        if signed<-(1<<24) or signed>=(1<<24):raise RelocationError('Thumb branch relocation range')
        sign=(relative>>24)&1;j1=1^((relative>>23)&1)^sign;j2=1^((relative>>22)&1)^sign
        low=(relative>>1)&2047
        if second&0xd000==0xc000:low &= ~1
        return ((first&0xf800)|(sign<<10)|((relative>>12)&1023))|(((second&0xd000)|(j1<<13)|(j2<<11)|low)<<16)
    raise RelocationError(f'unsupported ARM relocation code {code}')


def relocate(elf, info, new_base):
    old_base=min(s['address'] for s in info['segments']);delta=new_base-old_base
    if delta%4096:raise RelocationError('module slide must be page aligned')
    phoff=word(elf,28)
    if any((align:=word(elf,phoff+s['program_header']*32+28)) and delta%align for s in info['segments']):
        raise RelocationError('module slide violates LOAD alignment')
    if not 0<=new_base<=0xffffffff:raise RelocationError('module base outside address space')
    segments={s['program_header']:dict(s,data=bytes(elf[s['offset']:s['offset']+s['filesz']])+bytes(s['size']-s['filesz'])) for s in info['segments']}
    if any(not 0<=s['address']+delta or s['address']+delta+s['size']>0x100000000 for s in segments.values()):
        raise RelocationError('relocated LOAD address overflow')
    out=bytearray(elf);count=0
    for section in info['relocations']:
        if section['flags']:raise RelocationError(f'unsupported relocation section flags {section["flags"]:#x}')
        table=bytes(elf[section['offset']:section['offset']+section['size']])
        for target,offset,code,symbol,addend in records(table,segments):
            s=segments[target]
            if offset+4>s['filesz']:raise RelocationError('relocation to zero-fill data requires load-image support')
            at=s['offset']+offset;value=segments[symbol]['address']+delta+addend
            changed=patch_instruction(word(out,at),code,value,s['address']+delta+offset)
            struct.pack_into('<I',out,at,changed);count+=1
    for i,s in segments.items():struct.pack_into('<I',out,phoff+i*32+8,s['address']+delta)
    return bytes(out),count
