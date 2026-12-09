"""Read the public PKG metadata directory and its declared PARAM.SFO."""
import hashlib
import re
import struct


class PackageError(ValueError):
    pass


def sfo_fields(data):
    if len(data) < 20:
        raise PackageError('truncated PARAM.SFO header')
    magic, version, keys, values, count = struct.unpack_from('<4s4I', data)
    if magic != b'\0PSF' or version != 0x101 or not 20 + count * 16 <= keys <= values <= len(data):
        raise PackageError('invalid PARAM.SFO header or table bounds')
    fields = {}
    for index in range(count):
        key, fmt, size, capacity, offset = struct.unpack_from('<HHIII', data, 20 + index * 16)
        end = data.find(b'\0', keys + key, values)
        if end <= keys + key or size > capacity or values + offset + capacity > len(data):
            raise PackageError('invalid PARAM.SFO key or value bounds')
        name = data[keys + key:end].decode('ascii', 'strict')
        if name in fields:
            raise PackageError('duplicate PARAM.SFO key')
        value = data[values + offset:values + offset + size]
        if fmt == 0x204 and value.endswith(b'\0') and b'\0' not in value[:-1]:
            fields[name] = value[:-1].decode('utf-8', 'strict')
        elif fmt == 0x404 and size == 4:
            fields[name] = int.from_bytes(value, 'little')
        elif fmt == 0x004:
            fields[name] = None
        else:
            raise PackageError('unsupported PARAM.SFO value format or length')
    return fields


def inspect_package(file, head, size):
    if len(head) < 0xc0 or head[:4] != b'\x7fPKG':
        raise PackageError('truncated or invalid PKG header')
    revision, kind, directory, count, length, items, total, payload, payload_size = struct.unpack_from('>HHIIIIQQQ', head, 4)
    if total != size or not 0xc0 <= directory <= directory + length <= payload <= size or payload_size > size - payload:
        raise PackageError('invalid PKG metadata or payload bounds')
    if length > 1 << 20 or count > length // 8:
        raise PackageError('invalid PKG metadata directory size')
    content_id = head[0x30:0x60].split(b'\0', 1)[0].decode('ascii', 'strict')
    if not re.fullmatch(r'[A-Z0-9_-]+', content_id):
        raise PackageError('invalid PKG content ID')
    info = dict(format='PKG', content_id=content_id, revision=revision, package_type=kind,
                declared_items=items, payload_offset=payload, payload_size=payload_size)
    file.seek(directory)
    table = file.read(length)
    offset = 0
    for _ in range(count):
        if offset + 8 > len(table):
            raise PackageError('truncated PKG metadata record')
        tag, record_size = struct.unpack_from('>II', table, offset)
        offset += 8
        if record_size > len(table) - offset:
            raise PackageError('PKG metadata record outside directory')
        if kind == 2 and tag == 14:
            if record_size != 56 or 'param_sfo' in info:
                raise PackageError('invalid or duplicate PKG PARAM.SFO descriptor')
            start, nbytes = struct.unpack_from('>II', table, offset)
            if start < directory + length or nbytes > 1 << 20 or start + nbytes > payload:
                raise PackageError('PKG PARAM.SFO outside public metadata')
            file.seek(start)
            raw = file.read(nbytes)
            digest = hashlib.sha256(raw).digest()
            if len(raw) != nbytes or digest != table[offset + 24:offset + 56]:
                raise PackageError('PKG PARAM.SFO digest mismatch')
            fields = sfo_fields(raw)
            if 'CONTENT_ID' in fields and fields['CONTENT_ID'] != content_id:
                raise PackageError('PKG and PARAM.SFO content IDs disagree')
            info['param_sfo'] = {k: fields[k] for k in
                                 ('TITLE_ID', 'TITLE', 'CONTENT_ID', 'CATEGORY', 'APP_VER', 'PSP2_SYSTEM_VER')
                                 if k in fields}
            info['param_sfo_sha256'] = digest.hex()
        offset += record_size
    return info
