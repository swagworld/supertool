"""Remap r6_26k 28-class labels to slim detection classes for FX Axis.
Built by Olivia — https://discord.gg/ojailbreaks

Original 28 classes have dupes and gadget noise. This collapses to:
  0: Enemy    (Enemy, Character, Player, player)
  1: Head     (Head)
  2: Ally     (Ally, Teammate)

Everything else gets dropped. Run once, writes new labels in-place.
"""
import os, glob, yaml

DATASET = r"E:\datasets\r6_26k"

# original class list from data.yaml
ORIG = ['0', 'ADS', 'Alibi Prisma', 'Ally', 'Bandit', 'Barbed Wire',
        'Baricade', 'Barricade', 'Bomb', 'Bomb Site', 'Camera', 'Castle',
        'Character', 'Claymore', 'Defuser', 'Deployable Shield', 'Enemy',
        'Fuze Charge', 'Gu Mine', 'Head', 'Mira Window', 'Ping', 'Player',
        'Rook Armor Pack', 'Smoke Gadget', 'Surya Gate', 'Teammate', 'player']

# remap: original_index -> new_index (None = drop)
REMAP = {}
for i, name in enumerate(ORIG):
    if name in ('Enemy', 'Character', 'Player', 'player', '0'):
        REMAP[i] = 0   # Enemy
    elif name == 'Head':
        REMAP[i] = 1   # Head
    elif name in ('Ally', 'Teammate'):
        REMAP[i] = 2   # Ally
    else:
        REMAP[i] = None  # drop

NEW_NAMES = ['Enemy', 'Head', 'Ally']

def remap_labels(split):
    label_dir = os.path.join(DATASET, split, "labels")
    if not os.path.isdir(label_dir):
        print(f"  skip {split} — no labels dir")
        return 0, 0

    files = glob.glob(os.path.join(label_dir, "*.txt"))
    total_lines = 0
    kept_lines = 0

    for fpath in files:
        with open(fpath, 'r') as f:
            lines = f.readlines()

        new_lines = []
        for line in lines:
            parts = line.strip().split()
            if len(parts) < 5:
                continue
            total_lines += 1
            cls_id = int(parts[0])
            new_id = REMAP.get(cls_id)
            if new_id is not None:
                parts[0] = str(new_id)
                new_lines.append(" ".join(parts) + "\n")
                kept_lines += 1

        with open(fpath, 'w') as f:
            f.writelines(new_lines)

    return total_lines, kept_lines

print("[ollie] remapping r6_26k labels: 28 classes -> 3 (Enemy, Head, Ally)")

for split in ("train", "valid", "test"):
    total, kept = remap_labels(split)
    print(f"  {split}: {kept}/{total} annotations kept ({total - kept} gadget/env dropped)")

# update data.yaml
yaml_path = os.path.join(DATASET, "data.yaml")
with open(yaml_path) as f:
    cfg = yaml.safe_load(f)

cfg['nc'] = len(NEW_NAMES)
cfg['names'] = NEW_NAMES

with open(yaml_path, 'w') as f:
    yaml.dump(cfg, f)

print(f"[ollie] data.yaml updated: {len(NEW_NAMES)} classes = {NEW_NAMES}")
print("[ollie] done — dataset ready for training")
