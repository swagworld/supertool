"""Split 10% of rccv_am train into valid (no valid images in this dataset).
Built by Olivia — https://discord.gg/ojailbreaks
"""
import os, random, shutil

SRC_IMG = r"E:\datasets\rccv_am\train\images"
SRC_LBL = r"E:\datasets\rccv_am\train\labels"
DST_IMG = r"E:\datasets\rccv_am\valid\images"
DST_LBL = r"E:\datasets\rccv_am\valid\labels"

os.makedirs(DST_IMG, exist_ok=True)
os.makedirs(DST_LBL, exist_ok=True)

imgs = [f for f in os.listdir(SRC_IMG) if f.lower().endswith(('.jpg','.jpeg','.png'))]
random.seed(42)
random.shuffle(imgs)

n_val = int(len(imgs) * 0.1)
val_imgs = imgs[:n_val]

moved = 0
for img in val_imgs:
    stem = os.path.splitext(img)[0]
    shutil.move(os.path.join(SRC_IMG, img), os.path.join(DST_IMG, img))
    lbl = stem + ".txt"
    if os.path.exists(os.path.join(SRC_LBL, lbl)):
        shutil.move(os.path.join(SRC_LBL, lbl), os.path.join(DST_LBL, lbl))
    moved += 1

print(f"[ollie] moved {moved} images from train to valid")
print(f"[ollie] train: {len(imgs) - moved}, valid: {moved}")
