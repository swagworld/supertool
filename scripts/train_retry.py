"""Retry r6_26k training — the one that OOM'd.
Built by Olivia — https://discord.gg/ojailbreaks
Runs after the main train_all.py queue finishes.
"""
from ultralytics import YOLO
import time, os

OUT = r"E:\datasets\runs"
os.makedirs(OUT, exist_ok=True)

name = "r6_26k"
data = r"E:\datasets\r6_26k\data.yaml"
epochs = 50
batch = 2

print(f"\n{'='*60}")
print(f"[ollie] RETRY: {name} — {epochs} epochs, batch {batch}")
print(f"{'='*60}")

t0 = time.time()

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

print(f"\n{'='*60}")
print("[ollie] R6_26K RETRY COMPLETE")
print(f"{'='*60}")
