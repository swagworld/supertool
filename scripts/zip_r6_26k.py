"""Zip r6_26k dataset for Colab upload (after running remap_r6_26k.py).
Built by Olivia — https://discord.gg/ojailbreaks
"""
import zipfile, os, glob

SRC = r"E:\datasets\r6_26k"
OUT = r"E:\datasets\r6_26k.zip"

print("[ollie] zipping r6_26k for colab upload...")

with zipfile.ZipFile(OUT, 'w', zipfile.ZIP_DEFLATED) as zf:
    for root, dirs, files in os.walk(SRC):
        for f in files:
            full = os.path.join(root, f)
            arc = os.path.relpath(full, os.path.dirname(SRC))
            zf.write(full, arc)

size_mb = os.path.getsize(OUT) / (1024 * 1024)
print(f"[ollie] done — {OUT} ({size_mb:.0f} MB)")
