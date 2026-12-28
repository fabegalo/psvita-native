"""Own offline SCE ARM relocation reader/writer. No runtime relocation decoder."""
import struct


class RelocationError(ValueError):
    pass


def word(data, offset):
    if offset < 0 or offset+4 > len(data):
        raise RelocationError(f'relocation word outside input: {offset:#x}')
    return struct.unpack_from('<I', data, offset)[0]


def backed_offset(segments, address, size):
    for segment in segments.values():
        if address>=segment['address'] and address+size<=segment['address']+segment['filesz']:
            return segment['offset']+address-segment['address']
    raise RelocationError(f'unbacked relocation table {address:#x}+{size:#x}')


def variable_records(elf, info, entry):
    """Checked variable-reference layouts from pinned MIT vita-toolchain, not code reuse."""
    segments={s['program_header']:s for s in info['segments']}
    header=word(elf,backed_offset(segments,entry,4));size=header>>4
    if header&15 or size<4 or size>16*1024*1024 or size%4:
        raise RelocationError('invalid variable relocation table size/flags')
    start=backed_offset(segments,entry,size);cursor=start+4;end=start+size;rows=[]
    while cursor<end:
        head=word(elf,cursor);kind=head&15;target=(head>>4)&15;code=(head>>8)&255
        length={1:8,2:12}.get(kind)
        if length is None or cursor+length>end:raise RelocationError('invalid variable relocation record')
        offset=word(elf,cursor+4)
        if kind==1:
            addend=head>>16
            if addend&0x8000:addend-=0x10000
        else:
            if head>>16:raise RelocationError('unknown long variable relocation flags')
            addend=word(elf,cursor+8)
            if addend&0x80000000:addend-=0x100000000
        if target not in segments or offset+4>segments[target]['size']:
            raise RelocationError('variable relocation target outside LOAD memory')
        rows.append((target,offset,code,addend));cursor+=length
    return rows


def bind_function_references(elf, info):
    """Apply function-stub reference tables (stub word 3) like 3.74 ModuleMgr 0x81009514.

    RBASE rows are no-ops; every other row receives the stub address plus its addend.
    """
    segments={s['program_header']:s for s in info['segments']}
    out=bytearray(elf);entries=[]
    for stub in sorted({i['address'] for i in info['imports']}):
        table=word(elf,backed_offset(segments,stub+12,4))
        if not table:continue
        for target,offset,code,addend in variable_records(elf,info,table):
            if code==255:continue
            segment=segments[target]
            if offset+4>segment['filesz']:raise RelocationError('function reference outside file-backed memory')
            at=segment['offset']+offset;place=segment['address']+offset;value=(stub+addend)&0xffffffff
            struct.pack_into('<I',out,at,patch_instruction(word(out,at),code,value,place))
            if code in (2,38,43,44,47,48):
                entries.append((place|(code in (47,48)),value,'data' if code in (2,38) else 'code'))
    return bytes(out),entries


def materialize(elf, info, targets):
    """Create file backing only where a real relocation needs zero-fill memory."""
    out=bytearray(elf);segments={s['program_header']:dict(s) for s in info['segments']};phoff=word(elf,28)
    if sum(s['size'] for s in segments.values())>512*1024*1024:
        raise RelocationError('load image exceeds PCH-1000 memory budget')
    for index in sorted(targets):
        segment=segments[index]
        if segment['filesz']==segment['size']:continue
        header=phoff+index*32;align=max(4,word(elf,header+28))
        offset=((len(out)+align-1)//align)*align+segment['address']%align
        if offset+segment['size']>512*1024*1024:raise RelocationError('materialized ELF exceeds preparation budget')
        data=bytes(elf[segment['offset']:segment['offset']+segment['filesz']])
        out.extend(bytes(offset-len(out)));out.extend(data);out.extend(bytes(segment['size']-len(data)))
        struct.pack_into('<I',out,header+4,offset);struct.pack_into('<I',out,header+16,segment['size'])
        segment.update(offset=offset,filesz=segment['size'])
    return out,segments


def bind_variable(elf, info, entry, symbol):
    rows=variable_records(elf,info,entry)
    original={s['program_header']:s for s in info['segments']}
    targets={target for target,offset,_,_ in rows if offset+4>original[target]['filesz']}
    out,segments=materialize(elf,info,targets)
    for target,offset,code,addend in rows:
        segment=segments[target];at=segment['offset']+offset
        patched=patch_instruction(word(out,at),code,symbol+addend,segment['address']+offset)
        struct.pack_into('<I',out,at,patched)
    return bytes(out),len(rows)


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
        segment=segments[target]
        if at<0 or at+4>segment['size']:raise RelocationError('compressed pointer outside LOAD memory')
        value=sum((segment['data'][at+i] if at+i<len(segment['data']) else 0)<<(8*i) for i in range(4))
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


def unplaced_reservation(segment):
    # ModuleMgr accepts empty LOADs at 0 (0x81000186) with or without
    # extra pages. Such a record does not anchor the executable image.
    return not segment['address'] and not segment['size']


def image_base(info):
    anchors=[s['address'] for s in info['segments'] if not unplaced_reservation(s)]
    if not anchors:raise RelocationError('module has no anchored LOAD')
    return min(anchors)


def reservation_end(segment):
    end=segment['address']+segment['size']
    pages=(segment['flags']>>20)&127
    return ((end+4095)&~4095)+pages*4096 if pages else end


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


def placement(elf,segments,new_base):
    """The address of each LOAD segment of a module based at new_base, and the end of the last one."""
    phoff=word(elf,28);delta=new_base-image_base(dict(segments=list(segments.values())))
    # Modulemgr 3.74 0x8100018e..196, 0x81000350..36c: allocate extra
    # pages after the rounded LOAD, retaining its in-page offset.
    addresses={}
    end=new_base
    for i,s in sorted(segments.items(),key=lambda item:(unplaced_reservation(item[1]),item[1]['address'])):
        align=max(4096,word(elf,phoff+i*32+28))
        if unplaced_reservation(s):
            if not reservation_end(s):
                addresses[i]=0
                continue
            address=(end+align-1)&~(align-1)
        else:address=s['address']+delta
        if address<end:
            address+=((end-address+align-1)//align)*align
        if (address-s['address'])%align:raise RelocationError('module slide violates LOAD alignment')
        addresses[i]=address
        end=address+reservation_end(s)-s['address']
        if end>0x100000000:raise RelocationError('relocated LOAD address overflow')
    return addresses,end


def relocate(elf, info, new_base):
    old_base=image_base(info);delta=new_base-old_base
    if delta%4096:raise RelocationError('module slide must be page aligned')
    phoff=word(elf,28)
    if not 0<=new_base<=0xffffffff:raise RelocationError('module base outside address space')
    if sum(reservation_end(s)-s['address'] for s in info['segments'])>512*1024*1024:
        raise RelocationError('module exceeds PCH-1000 memory budget')
    segments={s['program_header']:dict(s,data=bytes(elf[s['offset']:s['offset']+s['filesz']])) for s in info['segments']}
    addresses,_=placement(elf,segments,new_base)
    rows=[]
    for section in info['relocations']:
        if section['flags'] not in (0,0x10000):raise RelocationError(f'unsupported relocation section flags {section["flags"]:#x}')
        if section['flags']==0x10000 and 1 not in segments:raise RelocationError('data relocation table has no LOAD segment 1')
        table=bytes(elf[section['offset']:section['offset']+section['size']])
        rows.extend(records(table,segments))
    needs={target for target,offset,_,_,_ in rows if offset+4>segments[target]['filesz']}
    out,layout=materialize(elf,info,needs)
    entries=set()
    for target,offset,code,symbol,addend in rows:
        at=layout[target]['offset']+offset
        if unplaced_reservation(segments[symbol]):raise RelocationError('reference to an unplaced reservation')
        value=addresses[symbol]+addend
        place=addresses[target]+offset
        changed=patch_instruction(word(out,at),code,value,place)
        struct.pack_into('<I',out,at,changed)
        if code in (2,38,43,44,47,48):
            pointer=value&0xffffffff
            if any(base<=(pointer&~1)<base+segments[i]['size'] for i,base in addresses.items()):
                entries.add((place|int(code in (47,48)),pointer,'data' if code in (2,38) else 'code'))
    for i,address in addresses.items():struct.pack_into('<I',out,phoff+i*32+8,address)
    return bytes(out),len(rows),sorted(entries)
