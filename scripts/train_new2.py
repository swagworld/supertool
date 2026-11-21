"""Train the 2 new datasets — weights_v13 + rccv_am.
Built by Olivia — https://discord.gg/ojailbreaks
Runs after the main train_all.py queue finishes.
"""
from ultralytics import YOLO
import time, os

DATASETS = [
    ("weights_v13", r"E:\datasets\weights_v13\data.yaml", 50, 2),
    ("rccv_am",     r"E:\datasets\rccv_am\data.yaml",     50, 2),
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
print("[ollie] NEW 2 TRAINING COMPLETE")
print(f"{'='*60}")
