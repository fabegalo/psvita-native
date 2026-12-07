"""Bytes assembled from arm_contract.S with GNU arm-vita-eabi-as 2.45."""
from pathlib import Path
import sys
Path(sys.argv[1]).write_bytes(bytes.fromhex(
    '45f27864c1f234244cf6ef55c8f6ab156de9024500240025fde80245002001218842'
    'b4bf07220922032302fb03f6c0ef100047f98d0740f2ff00cff6ff704ff60171c0f20001'
    '80fa41f8a4fa85f912fb03fa0120012190ea010f0cbf4ff00b0b4ff0000bfee730bf'))
