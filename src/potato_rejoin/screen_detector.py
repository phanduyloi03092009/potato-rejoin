"""Pure-stdlib PNG RGBA/RGB codec and Roblox disconnect/freeze screen analyzer."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
import hashlib
import io
import struct
import zlib
from typing import Optional, Union

try:
    from PIL import Image as _PIL_IMAGE  # type: ignore[import-not-found]
except ImportError:
    _PIL_IMAGE = None

PNG_SIGNATURE: bytes = b"\x89PNG\r\n\x1a\n"
_MAX_PNG_DIMENSION: int = 16384
_MAX_PNG_PIXELS: int = 32_000_000
FrameDigest = tuple[int, int, bytes]


@dataclass(slots=True)
class ScreenAnalysisResult:
    """Result of analyzing a Roblox Mobile screenshot PNG frame."""

    width: int
    height: int
    modal_detected: bool
    black_or_blank: bool
    frozen_frame: bool
    confidence: float
    center_modal_ratio: float
    button_ratio: float
    suggested_tap_xy: Optional[tuple[int, int]] = None
    reason: str = ""


def _paeth_predictor(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(data, zlib.crc32(chunk_type)) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def _decode_png_rgb_pure(
    width: int,
    height: int,
    color_type: int,
    idat_parts: Sequence[Union[bytes, memoryview]],
) -> tuple[int, int, bytearray]:
    """Pure-stdlib bounded zlib inflate + scanline unfilter with reused row buffers."""
    bpp = 3 if color_type == 2 else 4
    row_bytes = width * bpp
    expected_len = height * (1 + row_bytes)
    limit = expected_len + 1
    try:
        decomp = zlib.decompressobj()
        chunks: list[bytes] = []
        total = 0
        for part in idat_parts:
            remaining = limit - total
            if remaining <= 0:
                raise ValueError(
                    f"PNG decompressed byte length exceeds expected {expected_len}"
                )
            out = decomp.decompress(part, remaining)
            if out:
                chunks.append(out)
                total += len(out)
            if total > expected_len or decomp.unconsumed_tail:
                raise ValueError(
                    f"PNG decompressed byte length exceeds expected {expected_len}"
                )
        if not decomp.eof:
            tail = decomp.flush()
            if tail:
                chunks.append(tail)
                total += len(tail)
        if not decomp.eof:
            raise ValueError("Truncated PNG zlib stream")
        raw = chunks[0] if len(chunks) == 1 else b"".join(chunks)
    except zlib.error as exc:
        raise ValueError(f"Corrupted PNG zlib stream: {exc}") from exc

    if len(raw) != expected_len:
        raise ValueError(
            f"PNG decompressed byte length mismatch: expected {expected_len}, got {len(raw)}"
        )

    prev = bytearray(row_bytes)
    curr = bytearray(row_bytes)
    rgb_stride = width * 3
    rgb_buf = bytearray(height * rgb_stride)
    step_row = 1 + row_bytes

    for y in range(height):
        row_start = y * step_row
        ftype = raw[row_start]
        data_start = row_start + 1
        scanline = raw[data_start : data_start + row_bytes]

        if ftype == 0:
            curr[:] = scanline
        elif ftype == 1:
            curr[:bpp] = scanline[:bpp]
            for i in range(bpp, row_bytes):
                curr[i] = (scanline[i] + curr[i - bpp]) & 0xFF
        elif ftype == 2:
            for i in range(row_bytes):
                curr[i] = (scanline[i] + prev[i]) & 0xFF
        elif ftype == 3:
            for i in range(bpp):
                curr[i] = (scanline[i] + (prev[i] >> 1)) & 0xFF
            for i in range(bpp, row_bytes):
                curr[i] = (scanline[i] + ((curr[i - bpp] + prev[i]) >> 1)) & 0xFF
        elif ftype == 4:
            for i in range(bpp):
                curr[i] = (scanline[i] + prev[i]) & 0xFF
            for i in range(bpp, row_bytes):
                a = curr[i - bpp]
                b = prev[i]
                c = prev[i - bpp]
                p = a + b - c
                pa = p - a
                if pa < 0:
                    pa = -pa
                pb = p - b
                if pb < 0:
                    pb = -pb
                pc = p - c
                if pc < 0:
                    pc = -pc
                if pa <= pb and pa <= pc:
                    pred = a
                elif pb <= pc:
                    pred = b
                else:
                    pred = c
                curr[i] = (scanline[i] + pred) & 0xFF
        else:
            raise ValueError(f"Unsupported PNG filter type: {ftype}")

        out_start = y * rgb_stride
        out_end = out_start + rgb_stride
        if bpp == 3:
            rgb_buf[out_start:out_end] = curr
        else:
            rgb_buf[out_start:out_end:3] = curr[0::4]
            rgb_buf[out_start + 1 : out_end : 3] = curr[1::4]
            rgb_buf[out_start + 2 : out_end : 3] = curr[2::4]

        prev, curr = curr, prev

    return width, height, rgb_buf


def _validate_png_idat_zlib(
    width: int,
    height: int,
    color_type: int,
    idat_parts: Sequence[Union[bytes, memoryview]],
) -> None:
    """Bounded streaming zlib validation ensuring exact scanline length and clean EOF."""
    bpp = 3 if color_type == 2 else 4
    expected_len = height * (1 + width * bpp)
    limit = expected_len + 1
    try:
        decomp = zlib.decompressobj()
        total = 0
        for part in idat_parts:
            buf: Union[bytes, memoryview] = part
            while buf:
                remaining = limit - total
                if remaining <= 0:
                    raise ValueError(
                        f"PNG decompressed byte length exceeds expected {expected_len}"
                    )
                step = remaining if remaining < 262144 else 262144
                out = decomp.decompress(buf, step)
                total += len(out)
                if total > expected_len:
                    raise ValueError(
                        f"PNG decompressed byte length exceeds expected {expected_len}"
                    )
                buf = decomp.unconsumed_tail
        if not decomp.eof:
            tail = decomp.flush()
            total += len(tail)
            if total > expected_len:
                raise ValueError(
                    f"PNG decompressed byte length exceeds expected {expected_len}"
                )
        if not decomp.eof:
            raise ValueError("Truncated PNG zlib stream")
    except zlib.error as exc:
        raise ValueError(f"Corrupted PNG zlib stream: {exc}") from exc

    if total != expected_len:
        raise ValueError(
            f"PNG decompressed byte length mismatch: expected {expected_len}, got {total}"
        )


def _decode_png_rgb_bytearray(
    png_bytes: Union[bytes, bytearray, memoryview],
    *,
    _use_pil: bool = True,
) -> tuple[int, int, bytearray]:
    """Decode an 8-bit PNG (color type 2 RGB or 6 RGBA, filters 0..4) into packed RGB bytes."""
    if not isinstance(png_bytes, (bytes, bytearray, memoryview)):
        raise ValueError("png_bytes must be bytes-like")
    data = memoryview(png_bytes)
    if len(data) < 33 or bytes(data[:8]) != PNG_SIGNATURE:
        raise ValueError("Invalid PNG signature or truncated header")

    offset = 8
    seen_ihdr = False
    seen_idat = False
    idat_closed = False
    seen_iend = False
    width = 0
    height = 0
    color_type = 0
    idat_parts: list[memoryview] = []

    while offset < len(data):
        if offset + 12 > len(data):
            raise ValueError("Truncated PNG chunk header")
        (length,) = struct.unpack_from(">I", data, offset)
        chunk_type = bytes(data[offset + 4 : offset + 8])
        data_start = offset + 8
        data_end = data_start + length
        crc_end = data_end + 4
        if crc_end > len(data):
            raise ValueError(f"Truncated PNG chunk {chunk_type!r}")

        chunk_mv = data[data_start:data_end]
        (expected_crc,) = struct.unpack_from(">I", data, data_end)
        actual_crc = zlib.crc32(chunk_mv, zlib.crc32(chunk_type)) & 0xFFFFFFFF
        if actual_crc != expected_crc:
            raise ValueError(f"PNG CRC mismatch in chunk {chunk_type!r}")

        if not seen_ihdr:
            if chunk_type != b"IHDR" or length != 13:
                raise ValueError("PNG must start with valid 13-byte IHDR chunk")
            width, height, bit_depth, color_type, compression, filter_method, interlace = (
                struct.unpack_from(">IIBBBBB", chunk_mv, 0)
            )
            if width <= 0 or height <= 0:
                raise ValueError(f"Invalid PNG dimensions: {width}x{height}")
            if (
                width > _MAX_PNG_DIMENSION
                or height > _MAX_PNG_DIMENSION
                or (width * height) > _MAX_PNG_PIXELS
            ):
                raise ValueError(f"PNG dimensions exceed safety limits: {width}x{height}")
            if bit_depth != 8:
                raise ValueError(f"Unsupported PNG bit depth {bit_depth}; only 8-bit is supported")
            if color_type not in (2, 6):
                raise ValueError(
                    f"Unsupported PNG color type {color_type}; only RGB (2) and RGBA (6) are supported"
                )
            if compression != 0 or filter_method != 0 or interlace != 0:
                raise ValueError(
                    f"Unsupported PNG encoding flags (comp={compression}, filt={filter_method}, interlace={interlace})"
                )
            seen_ihdr = True
        else:
            if seen_iend:
                raise ValueError("Unexpected PNG chunk after IEND")
            if chunk_type == b"IHDR":
                raise ValueError("Duplicate IHDR chunk")
            if chunk_type == b"IDAT":
                if idat_closed:
                    raise ValueError("Non-contiguous IDAT chunks in PNG stream")
                seen_idat = True
                idat_parts.append(chunk_mv)
            elif chunk_type == b"IEND":
                if length != 0:
                    raise ValueError("Non-empty IEND chunk")
                if seen_idat:
                    idat_closed = True
                seen_iend = True
            else:
                if seen_idat:
                    idat_closed = True

        offset = crc_end

    if not seen_ihdr or not seen_iend or not idat_parts:
        raise ValueError("Missing required PNG IHDR, IDAT, or IEND chunk")

    if _use_pil and _PIL_IMAGE is not None:
        _validate_png_idat_zlib(width, height, color_type, idat_parts)
        bomb_err = getattr(_PIL_IMAGE, "DecompressionBombError", ())
        try:
            with _PIL_IMAGE.open(io.BytesIO(png_bytes)) as img:
                img.load()
                if img.size != (width, height):
                    raise ValueError(
                        f"PNG decoded size mismatch: expected {width}x{height}, got {img.size[0]}x{img.size[1]}"
                    )
                if img.mode != "RGB":
                    img = img.convert("RGB")
                raw_rgb = img.tobytes()
            if len(raw_rgb) != width * height * 3:
                raise ValueError("PNG decoded RGB byte length mismatch")
            return width, height, bytearray(raw_rgb)
        except bomb_err:
            pass
        except (OSError, SyntaxError, ValueError, zlib.error, EOFError) as exc:
            raise ValueError(f"Corrupted PNG image stream: {exc}") from exc

    return _decode_png_rgb_pure(width, height, color_type, idat_parts)


def decode_png_rgba(
    png_bytes: Union[bytes, bytearray, memoryview],
) -> tuple[int, int, list[tuple[int, int, int]]]:
    """Decode an 8-bit PNG (RGB or RGBA, filters 0..4) into `(width, height, [(r, g, b), ...])`."""
    width, height, rgb_buf = _decode_png_rgb_bytearray(png_bytes)
    pixels = list(zip(rgb_buf[0::3], rgb_buf[1::3], rgb_buf[2::3]))
    return width, height, pixels


def encode_png_rgba(
    width: int,
    height: int,
    rgb_or_rgba_bytes: Union[bytes, bytearray, memoryview, Sequence[tuple[int, ...]]],
    *,
    filter_type: int = 0,
) -> bytes:
    """Encode packed RGB/RGBA bytes or pixel tuples into a valid 8-bit PNG image."""
    if isinstance(width, bool) or not isinstance(width, int) or width <= 0:
        raise ValueError(f"width must be a positive integer, got {width!r}")
    if isinstance(height, bool) or not isinstance(height, int) or height <= 0:
        raise ValueError(f"height must be a positive integer, got {height!r}")
    if width > _MAX_PNG_DIMENSION or height > _MAX_PNG_DIMENSION or (width * height) > _MAX_PNG_PIXELS:
        raise ValueError(f"PNG dimensions exceed safety limits: {width}x{height}")
    if isinstance(filter_type, bool) or not isinstance(filter_type, int) or not (0 <= filter_type <= 4):
        raise ValueError(f"filter_type must be 0..4, got {filter_type!r}")

    pixel_count = width * height
    if isinstance(rgb_or_rgba_bytes, (bytes, bytearray, memoryview)):
        raw_bytes = bytes(rgb_or_rgba_bytes)
        if len(raw_bytes) == pixel_count * 4:
            bpp = 4
            color_type = 6
        elif len(raw_bytes) == pixel_count * 3:
            bpp = 3
            color_type = 2
        else:
            raise ValueError(
                f"Expected {pixel_count * 3} (RGB) or {pixel_count * 4} (RGBA) bytes, got {len(raw_bytes)}"
            )
    elif isinstance(rgb_or_rgba_bytes, Sequence) and not isinstance(rgb_or_rgba_bytes, str):
        if len(rgb_or_rgba_bytes) != pixel_count:
            raise ValueError(
                f"Expected {pixel_count} pixel tuples, got {len(rgb_or_rgba_bytes)}"
            )
        if pixel_count == 0:
            raise ValueError("Empty pixel sequence")
        first_len = len(rgb_or_rgba_bytes[0])
        if first_len not in (3, 4):
            raise ValueError(f"Pixel tuples must have length 3 or 4, got {first_len}")
        bpp = first_len
        color_type = 2 if bpp == 3 else 6
        buf = bytearray(pixel_count * bpp)
        idx = 0
        for px in rgb_or_rgba_bytes:
            if len(px) != bpp:
                raise ValueError("Inconsistent tuple length in pixel sequence")
            for ch in px:
                buf[idx] = int(ch) & 0xFF
                idx += 1
        raw_bytes = bytes(buf)
    else:
        raise TypeError("rgb_or_rgba_bytes must be bytes-like or a sequence of RGB/RGBA tuples")

    row_bytes = width * bpp
    raw_mv = memoryview(raw_bytes)
    prev = bytearray(row_bytes)
    filtered = bytearray(height * (1 + row_bytes))

    for y in range(height):
        src_start = y * row_bytes
        curr = raw_mv[src_start : src_start + row_bytes]
        dst_start = y * (1 + row_bytes)
        filtered[dst_start] = filter_type

        if filter_type == 0:
            filtered[dst_start + 1 : dst_start + 1 + row_bytes] = curr
        elif filter_type == 1:
            for i in range(row_bytes):
                left = curr[i - bpp] if i >= bpp else 0
                filtered[dst_start + 1 + i] = (curr[i] - left) & 0xFF
        elif filter_type == 2:
            for i in range(row_bytes):
                filtered[dst_start + 1 + i] = (curr[i] - prev[i]) & 0xFF
        elif filter_type == 3:
            for i in range(row_bytes):
                left = curr[i - bpp] if i >= bpp else 0
                filtered[dst_start + 1 + i] = (curr[i] - ((left + prev[i]) >> 1)) & 0xFF
        else:  # filter_type == 4
            for i in range(row_bytes):
                a = curr[i - bpp] if i >= bpp else 0
                b = prev[i]
                c = prev[i - bpp] if i >= bpp else 0
                filtered[dst_start + 1 + i] = (curr[i] - _paeth_predictor(a, b, c)) & 0xFF

        prev = curr

    ihdr = struct.pack(">IIBBBBB", width, height, 8, color_type, 0, 0, 0)
    idat = zlib.compress(bytes(filtered), level=6)
    return b"".join(
        (
            PNG_SIGNATURE,
            _png_chunk(b"IHDR", ihdr),
            _png_chunk(b"IDAT", idat),
            _png_chunk(b"IEND", b""),
        )
    )


def _is_modal_card_pixel(r: int, g: int, b: int) -> bool:
    hi = max(r, g, b)
    lo = min(r, g, b)
    if (hi - lo) > 20:
        return False
    avg = (r + g + b) / 3.0
    return 22.0 <= avg <= 82.0


def _is_tight_modal_card_pixel(r: int, g: int, b: int) -> bool:
    hi = max(r, g, b)
    lo = min(r, g, b)
    if (hi - lo) > 12:
        return False
    avg = (r + g + b) / 3.0
    return 25.0 <= avg <= 75.0


def _is_bright_white_pixel(r: int, g: int, b: int) -> bool:
    hi = max(r, g, b)
    lo = min(r, g, b)
    return r >= 195 and g >= 195 and b >= 195 and (hi - lo) <= 35


def _is_roblox_blue_button_pixel(r: int, g: int, b: int) -> bool:
    return b >= 185 and (b - r) >= 100 and r <= 90 and g >= 70


def _compute_rgb_digest(
    width: int,
    height: int,
    rgb: Union[bytes, bytearray, memoryview],
) -> FrameDigest:
    """Compute a compact `(width, height, blake2b_16)` digest of packed RGB pixels."""
    return (width, height, hashlib.blake2b(rgb, digest_size=16).digest())


def _analyze_rgb_buffer(
    width: int,
    height: int,
    rgb: Union[bytes, bytearray],
    *,
    frozen_frame: bool,
) -> ScreenAnalysisResult:
    """Analyze a decoded packed RGB buffer for disconnect modals and blank screens."""
    step_x = max(1, width // 320)
    step_y = max(1, height // 320)
    stride = width * 3
    step_x3 = step_x * 3

    # 1. Global screen blank / black-screen check
    global_count = 0
    dark_black_count = 0
    first_r, first_g, first_b = rgb[0], rgb[1], rgb[2]
    uniform_count = 0

    for y in range(0, height, step_y):
        row_off = y * stride
        row_end = row_off + stride
        for idx in range(row_off, row_end, step_x3):
            r = rgb[idx]
            g = rgb[idx + 1]
            b = rgb[idx + 2]
            global_count += 1
            if r <= 20 and g <= 20 and b <= 20:
                dark_black_count += 1
            dr = r - first_r
            dg = g - first_g
            db = b - first_b
            if -4 <= dr <= 4 and -4 <= dg <= 4 and -4 <= db <= 4:
                uniform_count += 1

    black_or_blank = (
        global_count > 0
        and (
            (dark_black_count / global_count) >= 0.96
            or (uniform_count / global_count) >= 0.985
        )
    )

    # 2. Center ROI (25%..75% X, 30%..72% Y) modal + button + text analysis
    roi_x0 = max(0, int(width * 0.25))
    roi_x1 = min(width, max(roi_x0 + 1, int(width * 0.75)))
    roi_y0 = max(0, int(height * 0.30))
    roi_y1 = min(height, max(roi_y0 + 1, int(height * 0.72)))

    text_y1 = min(roi_y1, max(roi_y0 + 1, int(height * 0.56)))

    roi_step_x = 1 if width <= 400 else max(1, (roi_x1 - roi_x0) // 200)
    roi_step_y = 1 if height <= 400 else max(1, (roi_y1 - roi_y0) // 200)

    xs_grid = list(range(roi_x0, roi_x1, roi_step_x))
    ys_grid = list(range(roi_y0, roi_y1, roi_step_y))
    n_cols = max(1, len(xs_grid))
    n_rows = max(1, len(ys_grid))
    roi_step_x3 = roi_step_x * 3
    roi_x0_3 = roi_x0 * 3
    roi_len_cols = len(xs_grid)

    roi_total = roi_len_cols * len(ys_grid)
    modal_card_hits = 0
    tight_card_hits = 0
    text_hits = 0
    row_modal_counts: list[int] = [0] * len(ys_grid)
    col_modal_counts: list[int] = [0] * roi_len_cols

    for row_i, y in enumerate(ys_grid):
        idx = y * stride + roi_x0_3
        row_hits = 0
        check_text = y < text_y1
        for col_i in range(roi_len_cols):
            r = rgb[idx]
            g = rgb[idx + 1]
            b = rgb[idx + 2]
            idx += roi_step_x3
            hi = r if r >= g else g
            if b > hi:
                hi = b
            lo = r if r <= g else g
            if b < lo:
                lo = b
            spread = hi - lo
            if spread <= 20:
                s = r + g + b
                if 66 <= s <= 246:
                    modal_card_hits += 1
                    row_hits += 1
                    col_modal_counts[col_i] += 1
                    if spread <= 12 and 75 <= s <= 225:
                        tight_card_hits += 1
                    continue
            if check_text and r >= 195 and g >= 195 and b >= 195 and spread <= 35:
                text_hits += 1
        row_modal_counts[row_i] = row_hits

    card_ys = [ys_grid[i] for i, cnt in enumerate(row_modal_counts) if (cnt / n_cols) >= 0.15]
    card_xs = [xs_grid[i] for i, cnt in enumerate(col_modal_counts) if (cnt / n_rows) >= 0.15]

    card_x0 = card_xs[0] if card_xs else roi_x0
    card_x1 = (card_xs[-1] + roi_step_x) if card_xs else roi_x1
    card_y0 = card_ys[0] if card_ys else roi_y0
    card_y1 = (card_ys[-1] + roi_step_y) if card_ys else roi_y1

    btn_x0 = max(roi_x0, card_x0)
    btn_x1 = min(roi_x1, max(btn_x0 + 1, card_x1))
    btn_y0 = max(card_y0, int(height * 0.45))
    btn_y1 = min(max(btn_y0 + 1, card_y1), int(height * 0.75))

    button_hits = 0
    row_btn_coords: list[tuple[int, list[int]]] = []
    all_btn_points: list[tuple[int, int]] = []

    btn_xs_grid = list(range(btn_x0, btn_x1, roi_step_x))
    btn_cols_per_row = max(1, len(btn_xs_grid))
    btn_x0_3 = btn_x0 * 3
    for y in range(btn_y0, btn_y1, roi_step_y):
        idx = y * stride + btn_x0_3
        row_xs: list[int] = []
        for x in btn_xs_grid:
            r = rgb[idx]
            g = rgb[idx + 1]
            b = rgb[idx + 2]
            idx += roi_step_x3
            is_white = False
            if r >= 195 and g >= 195 and b >= 195:
                hi = r if r >= g else g
                if b > hi:
                    hi = b
                lo = r if r <= g else g
                if b < lo:
                    lo = b
                is_white = (hi - lo) <= 35
            if is_white or (b >= 185 and (b - r) >= 100 and r <= 90 and g >= 70):
                row_xs.append(x)
                all_btn_points.append((x, y))
        if row_xs:
            button_hits += len(row_xs)
            if (len(row_xs) / btn_cols_per_row) >= 0.14:
                row_btn_coords.append((y, row_xs))

    center_modal_ratio = (modal_card_hits / roi_total) if roi_total > 0 else 0.0
    tight_modal_ratio = (tight_card_hits / roi_total) if roi_total > 0 else 0.0
    button_ratio = (button_hits / roi_total) if roi_total > 0 else 0.0
    text_ratio = (text_hits / roi_total) if roi_total > 0 else 0.0

    # Primary signal: dark modal card + bright white/blue Reconnect button strip
    has_button_strip = button_ratio >= 0.025 and len(row_btn_coords) >= 1
    # Secondary signal: strong tight uniform dark card + high-contrast white modal text
    has_modal_text = tight_modal_ratio >= 0.55 and text_ratio >= 0.015

    modal_detected = (
        not black_or_blank
        and center_modal_ratio >= 0.35
        and (has_button_strip or has_modal_text)
    )

    suggested_tap_xy: Optional[tuple[int, int]] = None
    if modal_detected:
        if row_btn_coords:
            sum_x = 0
            sum_y = 0
            cnt = 0
            for y, xs in row_btn_coords:
                sum_x += sum(xs)
                sum_y += y * len(xs)
                cnt += len(xs)
            suggested_tap_xy = (round(sum_x / cnt), round(sum_y / cnt))
        elif all_btn_points:
            sum_x = sum(pt[0] for pt in all_btn_points)
            sum_y = sum(pt[1] for pt in all_btn_points)
            cnt = len(all_btn_points)
            suggested_tap_xy = (round(sum_x / cnt), round(sum_y / cnt))
        else:
            suggested_tap_xy = (width // 2, round(height * 0.60))

    if modal_detected:
        card_score = min(1.0, center_modal_ratio / 0.65)
        accent_score = min(1.0, max(button_ratio / 0.08, text_ratio / 0.05))
        confidence = round(0.5 * card_score + 0.5 * accent_score, 4)
    elif black_or_blank or frozen_frame:
        confidence = 1.0 if black_or_blank else 0.85
    else:
        confidence = round(min(0.45, center_modal_ratio * 0.4 + button_ratio * 0.4), 4)

    reasons: list[str] = []
    if modal_detected:
        if has_button_strip:
            reasons.append("dark disconnect modal card with Reconnect button strip detected")
        else:
            reasons.append("dark disconnect modal card with high-contrast white text detected")
    if black_or_blank:
        reasons.append("screen is black or blank uniform color")
    if frozen_frame:
        reasons.append("frame identical to previous capture (frozen)")
    if not reasons:
        reasons.append("normal frame")

    return ScreenAnalysisResult(
        width=width,
        height=height,
        modal_detected=modal_detected,
        black_or_blank=black_or_blank,
        frozen_frame=frozen_frame,
        confidence=confidence,
        center_modal_ratio=round(center_modal_ratio, 4),
        button_ratio=round(button_ratio, 4),
        suggested_tap_xy=suggested_tap_xy,
        reason="; ".join(reasons),
    )


def _analyze_roblox_screen_with_digest(
    png_bytes: Union[bytes, bytearray, memoryview],
    *,
    prev_digest: Optional[FrameDigest] = None,
    out_digest: Optional[list[FrameDigest]] = None,
) -> tuple[ScreenAnalysisResult, FrameDigest]:
    """Internal helper returning `(analysis, (width, height, blake2b_16))` without double-decoding."""
    width, height, rgb = _decode_png_rgb_bytearray(png_bytes)
    curr_digest = _compute_rgb_digest(width, height, rgb)
    if out_digest is not None:
        out_digest.clear()
        out_digest.append(curr_digest)
    frozen_frame = prev_digest is not None and curr_digest == prev_digest
    return _analyze_rgb_buffer(width, height, rgb, frozen_frame=frozen_frame), curr_digest


def analyze_roblox_screen(
    png_bytes: Union[bytes, bytearray, memoryview],
    prev_png_bytes: Optional[Union[bytes, bytearray, memoryview]] = None,
) -> ScreenAnalysisResult:
    """Detect Roblox disconnect modals, black/blank screens, and frozen frames."""
    width, height, rgb = _decode_png_rgb_bytearray(png_bytes)

    frozen_frame = False
    if prev_png_bytes is not None:
        if not isinstance(prev_png_bytes, (bytes, bytearray, memoryview)):
            raise ValueError("prev_png_bytes must be bytes-like")
        if memoryview(png_bytes) == memoryview(prev_png_bytes):
            frozen_frame = True
        else:
            pw, ph, prev_rgb = _decode_png_rgb_bytearray(prev_png_bytes)
            frozen_frame = pw == width and ph == height and prev_rgb == rgb

    return _analyze_rgb_buffer(width, height, rgb, frozen_frame=frozen_frame)


__all__ = [
    "PNG_SIGNATURE",
    "ScreenAnalysisResult",
    "analyze_roblox_screen",
    "decode_png_rgba",
    "encode_png_rgba",
]
