"""Text recognition for images and screenshots.

The OCR engine (RapidOCR on ONNX Runtime, fully local) is loaded on first
use and shared. Each call is bounded: images over a byte or pixel ceiling are
refused, large ones are scaled down, and recognition runs on a worker thread
with a timeout so a hostile image cannot stall the proxy.
"""

from __future__ import annotations

import io
import logging
import threading
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout

logger = logging.getLogger(__name__)

MAX_IMAGE_BYTES = 20 * 1024 * 1024
MAX_PIXELS = 40_000_000
# Longest side given to the recogniser; larger screenshots are scaled down.
MAX_SIDE = 2560
TIMEOUT_SECONDS = 20.0
MIN_SCORE = 0.5


class OCRError(Exception):
    """The image cannot be read. `kind` is oversized, corrupted or unavailable."""

    def __init__(self, kind: str, message: str):
        super().__init__(message)
        self.kind = kind


_lock = threading.Lock()
_engine = None
_engine_error: str | None = None
_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="ocr")


def _get_engine():
    global _engine, _engine_error
    with _lock:
        if _engine is None and _engine_error is None:
            try:
                from rapidocr_onnxruntime import RapidOCR

                _engine = RapidOCR()
            except Exception as e:  # missing package or model files
                _engine_error = f"{type(e).__name__}: {e}"
                logger.error("OCR engine unavailable", extra={"error": _engine_error})
        if _engine is None:
            raise OCRError("unavailable", "The OCR engine is not available")
        return _engine


def available() -> bool:
    try:
        _get_engine()
        return True
    except OCRError:
        return False


def _load(data: bytes, max_pixels: int):
    """A decoded RGB image as a numpy array, scaled to MAX_SIDE."""
    import numpy
    from PIL import Image, ImageSequence, UnidentifiedImageError

    try:
        image = Image.open(io.BytesIO(data))
        width, height = image.size
        if width * height > max_pixels:
            raise OCRError("oversized", "The image is too large to read")
        # Animated GIF / multi-page TIFF: the first frame.
        image = next(iter(ImageSequence.Iterator(image)))
        image.load()
    except OCRError:
        raise
    except Image.DecompressionBombError as exc:
        raise OCRError("oversized", "The image is too large to read") from exc
    except (UnidentifiedImageError, OSError, ValueError, SyntaxError) as e:
        raise OCRError("corrupted", f"The image cannot be decoded: {type(e).__name__}") from e
    if image.mode in ("RGBA", "LA", "P"):
        image = image.convert("RGBA")
        background = Image.new("RGBA", image.size, (255, 255, 255, 255))
        image = Image.alpha_composite(background, image)
    image = image.convert("RGB")
    longest = max(image.size)
    if longest > MAX_SIDE:
        scale = MAX_SIDE / longest
        image = image.resize((max(1, int(image.width * scale)), max(1, int(image.height * scale))))
    return numpy.asarray(image)


def extract_text(
    data: bytes,
    *,
    max_bytes: int = MAX_IMAGE_BYTES,
    max_pixels: int = MAX_PIXELS,
    timeout: float = TIMEOUT_SECONDS,
) -> str:
    """Text read from a PNG, JPEG, GIF, BMP, TIFF or WEBP image, one line per
    recognised text box, top to bottom. Raises OCRError when the image is
    too large, cannot be decoded, the engine is missing or it times out."""
    if len(data) > max_bytes:
        raise OCRError("oversized", "The image is too large to read")
    pixels = _load(data, max_pixels)
    engine = _get_engine()
    future = _executor.submit(engine, pixels)
    try:
        result, _elapsed = future.result(timeout=timeout)
    except FutureTimeout as exc:
        future.cancel()
        raise OCRError("oversized", "Reading the image took too long") from exc
    except Exception as e:
        raise OCRError("corrupted", f"The image cannot be read: {type(e).__name__}") from e
    lines = []
    for box, text, score in result or []:
        if text and float(score) >= MIN_SCORE:
            top = min(p[1] for p in box)
            left = min(p[0] for p in box)
            lines.append((round(top / 10), left, text))
    lines.sort()
    return "\n".join(text for _, _, text in lines)
