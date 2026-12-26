#!/usr/bin/python3
"""Private audit recipe. Verify supplied upstream OTFs and reproduce current WOFF2 in memory.

No network, no package writes, no generated fonts retained. Source acquisition and
redistribution are deliberately outside this verifier.
"""
import argparse
import hashlib
import io
from pathlib import Path
import brotli
import fontTools
from fontTools.ttLib import TTFont

INPUTS = [
    ('URWGothic-Book.otf', '04318316cee29950805110c9c8949eea189ef5575132881f4d4d7e03e5299903',
     'dashboard-sans-normal.woff2', '43a9849d3ae4e9e76d48a3f183293bb61c4fdcee4cb3adcd2244a310df469dc8'),
    ('URWGothic-Demi.otf', '5b009410cf5231dcb1e45b155c1afedcfc63d82042fd8c414d0dd7705c9fbbae',
     'dashboard-sans-semibold.woff2', 'd54c21d9b4e267f10998803d5707e47232e61fef55a1778d47d445df4e759345'),
]

def sha(data):
    return hashlib.sha256(data).hexdigest()

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source_otf_dir', type=Path)
    parser.add_argument('existing_woff2_dir', type=Path)
    args = parser.parse_args()
    if (fontTools.__version__, brotli.__version__) != ('4.57.0', '1.1.0'):
        raise SystemExit('Exact tested versions required: FontTools 4.57.0, Brotli 1.1.0')
    for otf, otf_hash, woff, woff_hash in INPUTS:
        source = (args.source_otf_dir / otf).read_bytes()
        original = (args.existing_woff2_dir / woff).read_bytes()
        if sha(source) != otf_hash or sha(original) != woff_hash:
            raise SystemExit(f'Pin mismatch for {otf} or {woff}')
        output = io.BytesIO()
        with TTFont(io.BytesIO(source), recalcTimestamp=False) as font:
            font.flavor = 'woff2'
            font['head'].modified = 3873776629
            font.save(output)
        if output.getvalue() != original:
            raise SystemExit(f'WOFF2 bytes differ for {woff}')
        print(f'PASS {otf} -> {woff} SHA256={woff_hash}')

if __name__ == '__main__':
    main()
