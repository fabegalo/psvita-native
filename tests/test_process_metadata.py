import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import psvn
import firmware_inventory


def container():
    data=bytearray(256);data[:4]=b'SCE\0';struct.pack_into('<I',data,4,3)
    struct.pack_into('<Q',data,0x10,0xa0);struct.pack_into('<Q',data,0x38,0x80)
    struct.pack_into('<Q',data,0x80,0x210abcde12345678)
    return data


class ProcessMetadataChecks(unittest.TestCase):
    def test_optional_auth_info_chain(self):
        capability=bytes(range(32))
        record=struct.pack('<IIQ',1,48,1)+capability+struct.pack('<IIQ',3,48,0)+capability[::-1]
        self.assertEqual(firmware_inventory.optional_auth_info(record),dict(capability=capability,attribute=capability[::-1]))
        for bad in (record[:-1],record+record,struct.pack('<IIQ',1,48,1)+capability,
                    struct.pack('<IIQ',1,32,0)+capability[:16],struct.pack('<IIQ',2,16,0)):
            with self.assertRaises(ValueError):firmware_inventory.optional_auth_info(bad)

    def test_self_application_info_bounds(self):
        data=container();self.assertEqual(psvn.self_auth_id(data),0x210abcde12345678)
        struct.pack_into('<Q',data,0x38,0x98)
        with self.assertRaisesRegex(ValueError,'outside header'):psvn.self_auth_id(data)
        data[0]=0
        with self.assertRaisesRegex(ValueError,'SELF version'):psvn.self_auth_id(data)

    def test_inventory_binds_exact_elf_and_original_self(self):
        firmware=psvn.ROOT/'firmware';firmware.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=firmware) as directory:
            root=Path(directory);original=root/'original';converted=root/'converted';original.mkdir();converted.mkdir()
            source=original/'app.self';source.write_bytes(container());elf=converted/'app.self.elf';elf.write_bytes(b'owned converted fixture')
            metadata=dict(source=str(elf),sha256=hashlib.sha256(elf.read_bytes()).hexdigest())
            record=dict(source=str(original),modules=[dict(path='app.self',elf_sha256=metadata['sha256'],original_sha256=hashlib.sha256(source.read_bytes()).hexdigest())])
            inventory=converted/'inventory.json';inventory.write_text(json.dumps(record))
            with patch.object(firmware_inventory,'process_auth_info',return_value=dict(capability=bytes(range(32)),attribute=bytes(reversed(range(32))))) as prepared:
                process=psvn.firmware_process(inventory,metadata)
                self.assertEqual(process['auth_id'],0x210abcde12345678)
                self.assertEqual(process['capability'],list(range(32)))
                self.assertEqual(process['attribute'],list(reversed(range(32))))
                prepared.assert_called_once_with(bytes(container()),psvn.LOCAL/'tools'/'sceutils')
            with self.assertRaisesRegex(ValueError,'exact root'):psvn.firmware_process(inventory,dict(metadata,sha256='0'*64))
            source.write_bytes(container()+b'changed')
            with self.assertRaisesRegex(ValueError,'identity mismatch'):psvn.firmware_process(inventory,metadata)
