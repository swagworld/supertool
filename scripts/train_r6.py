"""Train YOLOv8m on R6 Vision dataset — CPU mode (AMD, no CUDA)."""
from ultralytics import YOLO
import time

DATA = r"E:\datasets\r6vision\data.yaml"
OUT = r"E:\datasets\r6vision\runs"

model = YOLO("yolov8m.pt")

print("[ollie] starting R6 training — CPU mode, this will take a while")
print("[ollie] 8564 images, 14 classes, 640px, 50 epochs")
t0 = time.time()

results = model.train(
    data=DATA,
    epochs=50,
    imgsz=640,
    batch=4,
    device="cpu",
    workers=2,
    project=OUT,
    name="r6_yolov8m",
    exist_ok=True,
    pretrained=True,
    patience=10,
    verbose=True,
)

elapsed = time.time() - t0
print(f"[ollie] DONE — {elapsed/3600:.1f} hours")
print(f"[ollie] best weights: {OUT}/r6_yolov8m/weights/best.pt")

model_best = YOLO(f"{OUT}/r6_yolov8m/weights/best.pt")
model_best.export(format="onnx", imgsz=640)
print(f"[ollie] ONNX exported: {OUT}/r6_yolov8m/weights/best.onnx")
