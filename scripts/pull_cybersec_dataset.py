"""Resilient downloader — resumes on crash, retries forever until complete."""
import os, time, traceback
os.environ["HF_XET_HIGH_PERFORMANCE"] = "0"
os.environ.setdefault("HF_TOKEN", "")  # pass in via env or fail hard below

from huggingface_hub import snapshot_download
from huggingface_hub.errors import HfHubHTTPError

DEST = r"E:\datasets\cyber-security"
REPO = "Vyber07/cyber-security"

def attempt():
    return snapshot_download(
        repo_id=REPO,
        repo_type="dataset",
        local_dir=DEST,
        max_workers=2,
        ignore_patterns=[".*", "*/.openclaude*", "*/.settings*", "*/.vscode*", "*/.git*"],
    )

tries = 0
while True:
    tries += 1
    try:
        print(f"[ollie] attempt {tries}")
        path = attempt()
        print(f"[ollie] COMPLETE: {path}")
        break
    except KeyboardInterrupt:
        print("[ollie] stopped by user")
        break
    except Exception as e:
        print(f"[ollie] attempt {tries} failed: {type(e).__name__}: {e}")
        traceback.print_exc()
        print("[ollie] sleeping 30s then resuming (snapshot_download is resumable)")
        time.sleep(30)
