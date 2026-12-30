"""Prepare invariant integer settings from user firmware; keys/content stay local."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

import psvn


def defaults(data,key):
    if len(key)!=16 or len(data)>1024*1024:raise psvn.ContentError('registry input/key outside budget')
    cursor=0
    while data[cursor:cursor+2]==b';#':
        end=data.find(b'\n',cursor)
        if end<0:raise psvn.ContentError('unterminated registry header')
        cursor=end+1
    try:text=bytes(value^key[index%16] for index,value in enumerate(data[cursor:])).decode('utf-8')
    except UnicodeError as exc:raise psvn.ContentError('registry decode is not UTF-8') from exc
    names={};settings={};section=None;seen=set()
    for line in text.splitlines():
        if not line:continue
        if line.startswith('['):
            section=line[1:]
            if section in seen or not re.fullmatch(r'BASE|REG-[A-Z0-9_]+',section):raise psvn.ContentError('registry section is duplicate or unsupported')
            seen.add(section);continue
        if section=='BASE':
            match=re.fullmatch(r'([1-9][0-9]*)=([^=\x00]+)',line)
            if not match or match[1] in names:raise psvn.ContentError('invalid registry name dictionary')
            names[match[1]]=match[2]
        elif section and section.startswith('REG-'):
            match=re.fullmatch(r'(/(?:[1-9][0-9]*/)*[1-9][0-9]*)=(.*)',line)
            if not match:raise psvn.ContentError('invalid registry setting record')
            try:path='/'+''.join(names[part] for part in match[1].split('/')[1:])
            except KeyError as exc:raise psvn.ContentError('registry path references an unknown name') from exc
            fields=match[2].split(':')
            if len(fields)!=17 or fields[-1]!='':raise psvn.ContentError('unsupported registry value layout')
            rows=settings.setdefault(path,{})
            if section in rows:raise psvn.ContentError('duplicate registry setting in a section')
            rows[section]=fields
        else:raise psvn.ContentError('registry data appears before a section')
    if 'BASE' not in seen or 'REG-BAS' not in seen:raise psvn.ContentError('registry base sections missing')
    return settings


# RegMgr 3.74 maps retail (CEX) product codes to region_no; TEST/TOOL/DEX units select it from development state.
RETAIL_REGIONS={0x103:'J1',0x104:'UC2',0x105:'CEL',0x106:'KR2',0x107:'CEK',0x108:'MX2',0x109:'AU3',0x10a:'E12',0x10b:'TW1',0x10c:'RU3',0x10d:'CN9'}


def dolce_settings(settings):
    """The settings of a PS TV: RegMgr 3.74 0x810021f0 also applies a REG-BAS_D section there, which replaces a record."""
    applied={}
    for path,rows in settings.items():
        if 'REG-BAS_D' in rows:
            # The file order against a region section decides nothing today: no key has both.
            if any(section[4:] in RETAIL_REGIONS.values() for section in rows):raise psvn.ContentError('registry key has both a Dolce and a region default')
            rows={**rows,'REG-BAS':rows['REG-BAS_D']}
        applied[path]=rows
    return applied


def invariant_keys(settings,product_code=None):
    """D10 initial console store: integer keys whose default agrees in every overlay,
    or, for a retail non-Dolce product code, RegMgr's REG-BAS section followed by its region section."""
    if product_code is not None and product_code not in RETAIL_REGIONS:raise psvn.ContentError('product code is not a retail RegMgr region')
    section=product_code and 'REG-'+RETAIL_REGIONS[product_code]
    keys=[]
    for path,rows in sorted(settings.items()):
        if 'REG-BAS' not in rows:continue
        applied=[rows['REG-BAS']]+([rows[section]] if section in rows else []) if section else list(rows.values())
        # Templates are considered separately, only on creation of a new store.
        if '-' in path or any(fields[0]!='0' or fields[1]!='4' for fields in applied):continue
        values={applied[-1][15]} if section else {fields[15] for fields in applied}
        if len(values)!=1:continue
        value=values.pop()
        if not re.fullmatch(r'-?[0-9]+',value) or not -0x80000000<=int(value)<=0xffffffff:raise psvn.ContentError('integer registry key has unsupported value syntax')
        if not re.fullmatch(r'/[A-Za-z0-9_/]+',path) or len(path)>282:raise psvn.ContentError('unsupported registry key path')
        keys.append((path,int(value)&0xffffffff))
    return keys


def string_keys(settings,product_code=None,*,include_generated=False):
    """D38 string keys (record type 1) and the bytes RegMgr 3.74 stores for them on first boot (reset writer 0x81003544).
    A region section replaces the whole record (0x81001ffe). Field 14 selects the default source (0x81000220): 1 is the
    text plus NUL (strlen+1 bytes), 0 with text "0" is the key size of zero bytes (0x810001cc); 0x80 generates a user
    name (0x8100bf38). For ID binding only, include_generated keeps its verified path with a None marker. No
    generated value is supplied to the store. Ranged template paths stay unresolved."""
    if product_code is not None and product_code not in RETAIL_REGIONS:raise psvn.ContentError('product code is not a retail RegMgr region')
    section=product_code and 'REG-'+RETAIL_REGIONS[product_code]
    keys=[]
    for path,rows in sorted(settings.items()):
        if 'REG-BAS' not in rows or '-' in path:continue
        applied=[rows.get(section,rows['REG-BAS'])] if section else list(rows.values())
        if any(fields[0]!='1' for fields in applied):continue
        values=set()
        for fields in applied:
            size,source,text=int(fields[1]),fields[14],fields[15]
            if not 0<size<=0x7c0:raise psvn.ContentError('string registry key size outside the RegMgr record limits')
            if source=='128':values.add(None);continue
            if source=='1':value=text.encode('utf-8')+b'\0'
            elif source=='0' and text=='0':value=bytes(size)
            else:raise psvn.ContentError('string registry default source is not audited')
            if len(value)>size:raise psvn.ContentError('string registry default does not fit its key')
            values.add(value)
        if len(values)!=1 or (None in values and not include_generated):continue
        if not re.fullmatch(r'/[A-Za-z0-9_/]+',path) or len(path)>282:raise psvn.ContentError('unsupported registry key path')
        keys.append((path,values.pop()))
    return keys


def first_boot_layout(elf,info,settings,strings,attributes,product_code):
    """D38: only 3.74's audited source 0x80 and complete, non-ranged cache layout enable a new store."""
    generated=[path for path,value in strings if value is None]
    if not generated or product_code is None:return None
    if len(generated)!=1:return None
    # Switch entry 0x80, format and prefix used by RegMgr 3.74 at 0x8100bf38.
    try:
        if psvn.image_word(elf,info,0x81015378)!=0x8100bf39:return None
        for address,literal in ((0x81014804,b'%s%03d\0'),(0x81015380,b'user\0')):
            raw=b''.join(psvn.image_word(elf,info,address+i).to_bytes(4,'little') for i in (0,4))
            if not raw.startswith(literal):return None
    except psvn.ContentError:return None
    generator=generated[0]
    rows={row[0]:row for row in attributes+key_records(settings,[generator],product_code)}
    if rows[generator][1:3]!=(1,17) or not rows[generator][-1]:return None
    # 0x8100192e allocates the declared sizes consecutively as REG-BAS is parsed.
    # An overlay on a cached byte record can allocate another slot. Its layout is not audited.
    total=0
    for path,sections in settings.items():
        if any(row[0]!='0' and row[2]=='1' for row in sections.values()):
            if list(sections)!=['REG-BAS'] or path not in rows:return None
            total+=rows[path][2]
    if total>=0x800:return None
    return generator,[rows[path] for path in settings if path in rows]


def binary_keys(settings,product_code=None):
    """Binary keys (record type 2) and the bytes RegMgr 3.74 stores for them on first boot. The default source is the same
    for every type (0x81000164 accepts types 0..2): source 0 fills the key size with the record value (memset 0x8102ba00,
    value <= 0xff). Other sources (e.g. 129, a generated serial) are not reproduced and stay unresolved, as do ranged paths."""
    if product_code is not None and product_code not in RETAIL_REGIONS:raise psvn.ContentError('product code is not a retail RegMgr region')
    section=product_code and 'REG-'+RETAIL_REGIONS[product_code]
    keys=[]
    for path,rows in sorted(settings.items()):
        if 'REG-BAS' not in rows or '-' in path:continue
        applied=[rows.get(section,rows['REG-BAS'])] if section else list(rows.values())
        if any(fields[0]!='2' for fields in applied):continue
        values=set()
        for fields in applied:
            size,source,text=int(fields[1]),fields[14],fields[15]
            if not 0<size<=0x7c0:raise psvn.ContentError('binary registry key size outside the RegMgr record limits')
            if source!='0':values.add(None);continue
            if not re.fullmatch(r'[0-9]+',text) or int(text)>0xff:raise psvn.ContentError('binary registry default value is not a byte')
            values.add(bytes([int(text)])*size)
        if len(values)!=1 or None in values:continue
        if not re.fullmatch(r'/[A-Za-z0-9_/]+',path) or len(path)>282:raise psvn.ContentError('unsupported registry key path')
        keys.append((path,values.pop()))
    return keys


def key_records(settings,paths,product_code=None):
    """D38 attribute records: type, size, access class, console-mode mask and RAM-cache flag (fields 0, 1, 3, 4, 2)."""
    section=product_code and 'REG-'+RETAIL_REGIONS[product_code]
    records=[]
    for path in paths:
        rows=settings[path]
        applied={(int(fields[0]),int(fields[1]),int(fields[3]),int(fields[4]),int(fields[2])) for fields in ([rows.get(section,rows['REG-BAS'])] if section else rows.values())}
        if len(applied)!=1:raise psvn.ContentError('registry key attributes differ between overlays')
        kind,size,access,modes,cached=applied.pop()
        if kind not in (0,1,2) or not 0<size<=0x7c0 or not 0<=access<=0xffff or not 0<=modes<=0xff or cached not in (0,1):raise psvn.ContentError('registry key attributes out of range')
        records.append((path,kind,size,access,modes,cached))
    return records


REGMGR_374='b6a7959e7d96b0a031fa773b828c45bc2ca37b4dc9c32aa9fcd4d34d4cf00fa5'


def ranged_defaults(settings,product_code,budget,*,nested=False):
    """RegMgr 3.74 reset parses bounds at 0x810037e4. Its third and fourth
    category loops emit two decimal digits (0x81003952, 0x8100398c) and
    include the upper bound (0x81003af8, 0x81003ae8). Integer caches are inline."""
    instances={}
    pattern=(r'((?:/[A-Za-z0-9_]+){2})/([0-9]{2})-([0-9]{2})/([A-Za-z0-9_]+/[A-Za-z0-9_]+)' if nested else
             r'((?:/[A-Za-z0-9_]+){3})/([0-9]{2})-([0-9]{2})/([A-Za-z0-9_]+)')
    for template,sections in settings.items():
        if '-' not in template or list(sections)!=['REG-BAS']:continue
        match=re.fullmatch(pattern,template)
        if not match:continue
        parent,first,last,name=match.groups()
        fields=sections['REG-BAS']
        if nested:
            if fields[3:5]!=['32','0'] or (fields[2]!='0' and fields[:3]!=['0','4','1']):continue
        elif fields[2:5]!=['0','16416','0']:continue
        if fields[0]=='0':
            if fields[1]!='4' or fields[14]!='1':continue
        elif fields[0] not in ('1','2') or fields[14:16]!=['0','0']:continue
        if first>last:raise psvn.ContentError('reversed registry category range')
        for number in range(int(first),int(last)+1):
            key=f'{parent}/{number:02d}/{name}'
            if key in settings or key in instances:raise psvn.ContentError('registry category range collides with another key')
            if len(instances)>=budget:raise psvn.ContentError('registry range exceeds store budget')
            instances[key]=sections
    values=invariant_keys(instances,product_code)+string_keys(instances,product_code)+binary_keys(instances,product_code)
    attributes=key_records(instances,[path for path,_ in values],product_code)
    if len(values)!=len(instances):raise psvn.ContentError('unresolved registry range default')
    return values,attributes


def key_attributes(settings,keys,product_code=None):
    """RegMgr 3.74 record field 3 (access class) and field 4 (console-mode mask) of each store key, as applied last."""
    section=product_code and 'REG-'+RETAIL_REGIONS[product_code]
    attributes=[]
    for path,_ in keys:
        rows=settings[path]
        applied={(int(fields[3]),int(fields[4])) for fields in ([rows.get(section,rows['REG-BAS'])] if section else rows.values())}
        if len(applied)!=1:raise psvn.ContentError('registry key attributes differ between overlays')
        access,modes=applied.pop()
        if not 0<=access<=0xffff or not 0<=modes<=0xff:raise psvn.ContentError('registry key attributes out of range')
        attributes.append((path,access,modes))
    return attributes


def parameter_paths(elf,info,ids,records,categories,names,count):
    """Enabled RegMgr utility IDs and paths, independent of value type (3.74 0x8100c4b4)."""
    if not 0<count<=256:raise psvn.ContentError('registry parameter count outside budget')
    def span(address,size):
        for segment in info['segments']:
            if segment['flags']&4 and segment['address']<=address and address+size<=segment['address']+segment['filesz']:
                return psvn.span(elf,segment['offset']+address-segment['address'],size)
        raise psvn.ContentError('registry table outside file-backed memory')
    def string(address,size):
        raw=span(address,size);end=raw.find(b'\0')
        if end<0:raise psvn.ContentError('unterminated registry table name')
        try:return raw[:end].decode('ascii')
        except UnicodeError as exc:raise psvn.ContentError('invalid registry table name') from exc
    seen=set();table=span(ids,count*4);metadata=span(records,count*4)
    for index in range(count):
        identifier=psvn.u32(table,index*4);record=metadata[index*4:index*4+4]
        if not identifier or identifier in seen:raise psvn.ContentError('invalid or duplicate registry parameter ID')
        seen.add(identifier)
        if record[1]!=1:continue
        if record[2]>=128 or record[3]>=128:raise psvn.ContentError('negative registry category/name table index')
        category=string(categories+record[2]*256,256);name=string(names+record[3]*28,28)
        if not re.fullmatch(r'/[A-Z0-9_/]+',category) or not re.fullmatch(r'[A-Za-z0-9_]+',name):raise psvn.ContentError('unsupported registry category/name')
        yield identifier,category,name


def integer_parameters(elf,info,settings,ids,records,categories,names,count,product_code=None):
    return integer_defaults(parameter_paths(elf,info,ids,records,categories,names,count),settings,product_code)


def integer_defaults(paths,settings,product_code=None):
    if product_code is not None and product_code not in RETAIL_REGIONS:raise psvn.ContentError('product code is not a retail RegMgr region')
    section=product_code and 'REG-'+RETAIL_REGIONS[product_code]
    result=[];unresolved=[]
    for identifier,category,name in paths:
        rows=settings.get(category+'/'+name,{})
        if 'REG-BAS' not in rows:
            unresolved.append(dict(id=identifier,reason='original base default missing'));continue
        applied=[rows.get(section,rows['REG-BAS'])] if section else rows.values()
        if any(fields[0]!='0' or fields[1]!='4' for fields in applied):
            unresolved.append(dict(id=identifier,reason='original default is not an invariant 32-bit integer'));continue
        values=set()
        for fields in applied:
            if not re.fullmatch(r'-?[0-9]+',fields[15]):raise psvn.ContentError('integer registry parameter has unsupported value syntax')
            value=int(fields[15])
            if not -0x80000000<=value<=0xffffffff:raise psvn.ContentError('registry integer outside 32-bit range')
            values.add(value&0xffffffff)
        if len(values)!=1:
            unresolved.append(dict(id=identifier,reason='default depends on region/model/debug context'));continue
        result.append(dict(id=identifier,value=values.pop(),category=category,name=name))
    return result,unresolved


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source',type=Path);parser.add_argument('--key',type=Path,required=True)
    parser.add_argument('--module',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
    for name in ('ids','records','categories','names','count'):parser.add_argument('--'+name,type=lambda value:int(value,0),required=True)
    args=parser.parse_args();inputs=[]
    for path in (args.source,args.key,args.module):
        if not path.is_file() or path.stat().st_size>16*1024*1024:raise psvn.ContentError('registry preparation input outside budget')
        inputs.append(dict(path=str(path.resolve()),sha256=hashlib.sha256(path.read_bytes()).hexdigest()))
    key=args.key.read_bytes();module=args.module.read_bytes()
    if len(key)!=16 or module.count(key)!=1:raise psvn.ContentError('registry decoder key is not corroborated in the supplied module')
    elf,info=psvn.inspect(module,inventory=True)
    values,unresolved=integer_parameters(elf,info,defaults(args.source.read_bytes(),key),args.ids,args.records,args.categories,args.names,args.count)
    target=args.output.resolve()
    if not target.is_relative_to(psvn.LOCAL.resolve()):raise psvn.ContentError('registry derivative must remain inside ignored local storage')
    record=dict(schema_version=1,inputs=inputs,tables={name:getattr(args,name) for name in ('ids','records','categories','names','count')},values=values,unresolved=unresolved)
    target.parent.mkdir(parents=True,exist_ok=True);target.write_text(json.dumps(record,indent=2)+'\n',encoding='utf-8')
    print(f'Prepared {len(values)} invariant integer defaults; {len(unresolved)} require explicit context: {target}')


if __name__=='__main__':
    try:main()
    except (ValueError,OSError) as exc:print(f'PSVN_BLOCKED: {exc}',file=sys.stderr);sys.exit(3)
