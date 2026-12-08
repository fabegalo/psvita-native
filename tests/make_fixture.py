"""Owned ARM contract bytes, or two Thumb movs/bx entries across a unit boundary."""
from pathlib import Path
import sys
data=bytes.fromhex(
    '45f27864c1f234244cf6ef55c8f6ab156de9024500240025fde80245002001218842'
    'b4bf07220922032302fb03f6c0ef100047f98d0740f2ff00cff6ff704ff60171c0f20001'
    '80fa41f8a4fa85f912fb03fa0120012190ea010f0cbf4ff00b0b4ff0000b'
    'a520e0ee100ba0eeb04b83ee105b51ec130b45ec3f4b53ec3fcb1dee70cfaff30080'
    '0fb5384650e8001f013140e80012ba60d0e87f12c0e87312fb6007f11800d0e84f1f'
    'aa21c0e8421f3a62d0e85f1f45f2aa51c0e8521f7a6250e8001fbff32f8f40e80012'
    'ba62bff35b8fbff34f8fbff36f8fbde80f40fee730bf70cf1dee9f0f97e1901f87e1'
    '1ff07ff55ff07ff50120dfe810f002000400112100e01d21fee700bf012000287ff7fcaf2522fee7'
    'f12f60e6c0fa51f2fee700bf'
    '113588f252459ff23f75bff2f005fff21eff2fe1e0efb0358fef5425d0ef13f5ffef7005704700bf52559ff2'
    '044bc1ec04ebd2ec030ac3ec03ead4ecc1ec044bd2ec04ebc3ec030ad4ec03eae1ec040b72ed042bc1ed014b41ec3f0bc1ec054b9fec040bc1ec02fa'
    '044bc10ca1ed040b'
    '113088f252409ff33f70a1f2f000c0f31eff2fe1e0ffb1008fef5420d0ff13f0e0ef7000704700bf52509ff3')
if len(sys.argv)>2:
    data=bytes.fromhex('0b217047')+bytes(262140)+bytes.fromhex('2a207047')
Path(sys.argv[1]).write_bytes(data)
