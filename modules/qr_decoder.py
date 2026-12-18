"""QR code validation and OpenCV-based decoding module."""

from __future__ import annotations

import io
from pathlib import Path
from typing import Any

import cv2
import numpy as np
from PIL import Image, UnidentifiedImageError

ALLOWED_EXTENSIONS = {".png", ".jpg", ".jpeg"}
ALLOWED_PIL_FORMATS = {"PNG", "JPEG"}
MAX_FILE_SIZE_BYTES = 5 * 1024 * 1024  # 5 MB
MAX_IMAGE_DIMENSION = 8000


def validate_image_upload(filename: str | None, file_bytes: bytes) -> tuple[bool, str]:
    """Validate uploaded filename extension, size, and actual image payload."""
    if not filename or not filename.strip():
        return False, "No file selected. Please choose a PNG, JPG, or JPEG image."

    ext = Path(filename).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        return (
            False,
            f"Unsupported file extension '{ext or 'none'}'. Only PNG, JPG, and JPEG images are allowed.",
        )

    if not file_bytes:
        return False, "Uploaded file is empty."

    if len(file_bytes) > MAX_FILE_SIZE_BYTES:
        return False, "File exceeds the 5 MB upload size limit."

    # Verify actual image signature and structure using Pillow
    try:
        with Image.open(io.BytesIO(file_bytes)) as img:
            img_format = (img.format or "").upper()
            if img_format not in ALLOWED_PIL_FORMATS:
                return (
                    False,
                    "File content does not match a valid PNG or JPEG image.",
                )
            width, height = img.size
            if width <= 0 or height <= 0:
                return False, "Image has invalid dimensions."
            if width > MAX_IMAGE_DIMENSION or height > MAX_IMAGE_DIMENSION:
                return (
                    False,
                    f"Image dimensions ({width}x{height}) exceed the maximum allowed size ({MAX_IMAGE_DIMENSION}x{MAX_IMAGE_DIMENSION}).",
                )
            img.verify()
    except (UnidentifiedImageError, OSError, SyntaxError, ValueError):
        return (
            False,
            "Invalid or corrupted image file. Please upload a valid PNG, JPG, or JPEG QR code image.",
        )

    return True, "Valid image."


def _add_quiet_zone(image: np.ndarray, pad: int = 40) -> np.ndarray:
    """Add a white quiet-zone border around an image to help QR detection."""
    if len(image.shape) == 2:
        return cv2.copyMakeBorder(
            image, pad, pad, pad, pad, cv2.BORDER_CONSTANT, value=255
        )
    return cv2.copyMakeBorder(
        image, pad, pad, pad, pad, cv2.BORDER_CONSTANT, value=[255, 255, 255]
    )


def _try_decode(detector: cv2.QRCodeDetector, img: np.ndarray) -> str | None:
    """Attempt single and multi QR decoding on an OpenCV image matrix."""
    try:
        data, _, _ = detector.detectAndDecode(img)
        if data and data.strip():
            return data.strip()
    except cv2.error:
        pass

    try:
        ok, decoded_info, _, _ = detector.detectAndDecodeMulti(img)
        if ok and decoded_info:
            for item in decoded_info:
                if item and item.strip():
                    return item.strip()
    except cv2.error:
        pass

    return None


def decode_qr_from_bytes(file_bytes: bytes) -> dict[str, Any]:
    """Decode a QR code from raw image bytes in memory using OpenCV.

    Returns a dictionary containing:
        - success (bool)
        - data (str | None): extracted QR payload
        - error (str | None): error message when decoding fails
        - method (str | None): decoding strategy that succeeded
    """
    np_buffer = np.frombuffer(file_bytes, dtype=np.uint8)
    image = cv2.imdecode(np_buffer, cv2.IMREAD_COLOR)

    if image is None or image.size == 0:
        return {
            "success": False,
            "data": None,
            "error": "Unable to decode image buffer. The file may be corrupted or unsupported.",
            "method": None,
        }

    detector = cv2.QRCodeDetector()
    gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)

    # Upscale small QR images so OpenCV's detector can locate finder patterns reliably
    height, width = gray.shape[:2]
    upscaled_gray = gray
    if min(height, width) < 320:
        scale = max(2, int(np.ceil(320 / max(1, min(height, width)))))
        upscaled_gray = cv2.resize(
            gray,
            (width * scale, height * scale),
            interpolation=cv2.INTER_NEAREST,
        )

    _, otsu = cv2.threshold(
        upscaled_gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU
    )
    inverted = cv2.bitwise_not(upscaled_gray)

    candidates: list[tuple[str, np.ndarray]] = [
        ("opencv_direct", image),
        ("opencv_padded", _add_quiet_zone(image)),
        ("opencv_grayscale_padded", _add_quiet_zone(upscaled_gray)),
        ("opencv_otsu_padded", _add_quiet_zone(otsu)),
        ("opencv_inverted_padded", _add_quiet_zone(inverted)),
    ]

    for method_name, candidate in candidates:
        decoded = _try_decode(detector, candidate)
        if decoded:
            return {
                "success": True,
                "data": decoded,
                "error": None,
                "method": method_name,
            }

    return {
        "success": False,
        "data": None,
        "error": "No readable QR code was detected in the uploaded image. Ensure the QR code is clear, well-lit, and not cropped.",
        "method": None,
    }
