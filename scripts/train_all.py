"""Train YOLOv8m on all game datasets sequentially — CPU mode.
Built by Olivia — https://discord.gg/ojailbreaks

Smallest first so results come fast. Big sets get fewer epochs.
"""
from ultralytics import YOLO
import time, os

DATASETS = [
    # (name, data.yaml path, epochs, batch)
    # r6_26k first — the one olivia needs most
    ("r6_26k",   r"E:\datasets\r6_26k\data.yaml",    50, 2),
    # then the rest smallest to largest
    ("fn",       r"E:\datasets\fn\data.yaml",       60, 4),
    ("marvel",   r"E:\datasets\marvel\data.yaml",    60, 4),
    ("mw4",      r"E:\datasets\mw4\data.yaml",       60, 4),
    ("r6vision", r"E:\datasets\r6vision\data.yaml",  50, 4),
    ("apex",     r"E:\datasets\apex\data.yaml",       50, 2),
    ("weights_v13", r"E:\datasets\weights_v13\data.yaml", 50, 2),
    ("rccv_am",  r"E:\datasets\rccv_am\data.yaml",   50, 2),
]

OUT = r"E:\datasets\runs"
os.makedirs(OUT, exist_ok=True)

for name, data, epochs, batch in DATASETS:
    print(f"\n{'='*60}")
    print(f"[ollie] STARTING: {name} — {epochs} epochs, batch {batch}")
    print(f"{'='*60}")

    t0 = time.time()

    try:
        model = YOLO("yolov8m.pt")
        model.train(
            data=data,
            epochs=epochs,
            imgsz=640,
            batch=batch,
            device="cpu",
            workers=2,
            project=OUT,
            name=name,
            exist_ok=True,
            pretrained=True,
            patience=15,
            verbose=True,
        )

        elapsed = (time.time() - t0) / 3600
        print(f"[ollie] {name} DONE — {elapsed:.1f} hours")

        best_pt = os.path.join(OUT, name, "weights", "best.pt")
        if os.path.exists(best_pt):
            best = YOLO(best_pt)
            best.export(format="onnx", imgsz=640, simplify=True)
            print(f"[ollie] ONNX exported: {OUT}/{name}/weights/best.onnx")

    except Exception as e:
        print(f"[ollie] {name} FAILED: {e}")
        continue

print(f"\n{'='*60}")
print("[ollie] ALL TRAINING COMPLETE")
print(f"{'='*60}")
print(f"ONNX models at: {OUT}/<name>/weights/best.onnx")
