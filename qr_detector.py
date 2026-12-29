
import cv2
import numpy as np
import re
from urllib.parse import urlparse


def is_url(text):
    """
    Check whether extracted QR content looks like a web URL.
    This function does not open or visit the URL.
    """
    text = text.strip()

    if text.lower().startswith(("http://", "https://")):
        parsed = urlparse(text)
        return bool(parsed.netloc and "." in parsed.netloc)

    return False


def analyze_qr_image(image_bytes):
    """
    Detect and decode QR codes from uploaded image bytes.

    Returns a list of dictionaries containing:
    - Extracted content
    - Content type
    - URL status
    """

    image_array = np.frombuffer(image_bytes, np.uint8)
    image = cv2.imdecode(image_array, cv2.IMREAD_COLOR)

    if image is None:
        return {
            "success": False,
            "message": "Unable to read the uploaded image.",
            "results": []
        }

    detector = cv2.QRCodeDetector()

    results = []

    # First, try detecting multiple QR codes.
    try:
        success, decoded_info, points, _ = (
            detector.detectAndDecodeMulti(image)
        )

        if success:
            for content in decoded_info:
                if content and content.strip():
                    content = content.strip()

                    results.append({
                        "content": content,
                        "type": (
                            "URL" if is_url(content) else "Text"
                        ),
                        "is_url": is_url(content)
                    })

    except cv2.error:
        pass

    # If multiple detection did not find anything,
    # try detecting a single QR code.
    if not results:
        content, points, _ = detector.detectAndDecode(image)

        if content and content.strip():
            content = content.strip()

            results.append({
                "content": content,
                "type": "URL" if is_url(content) else "Text",
                "is_url": is_url(content)
            })

    if not results:
        return {
            "success": False,
            "message": "No QR code detected in this image.",
            "results": []
        }

    return {
        "success": True,
        "message": f"{len(results)} QR code(s) detected.",
        "results": results
    }
