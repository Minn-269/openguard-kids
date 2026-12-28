"""
FILE: ogk-agent/tray_ui/views/theme.py
MỤC TIÊU: Hệ thống thiết kế "Quiet Clarity · Calm Teal" đồng bộ 1:1 với Web Dashboard Máy Cha:
          - Nạp riêng phông chữ Inter (Regular/Medium/SemiBold/Bold, hỗ trợ tiếng Việt đầy đủ)
            từ `tray_ui/assets/fonts/` vào Windows GDI (FR_PRIVATE) & Pillow FreeType.
          - Render các thành phần bo góc chống răng cưa 2x (RoundedCard, RoundedButton,
            PillBadge, SegmentedTabs, RadioCardGroup, RoundedProgressBar, RoundedActionCard,
            CrispText, vector icon) sắc nét ở mọi mức phóng đại DPI Windows (100%–200%).
"""

from __future__ import annotations

import os
import sys
import tkinter as tk
from collections.abc import Callable
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont, ImageTk

# =============================================================================
# 1. BẢNG MÀU QUIET CLARITY · CALM TEAL (ĐỒNG BỘ 1:1 VỚI mobile.css MÁY CHA)
# =============================================================================
BG = "#F7F9F9"
SURFACE = "#FFFFFF"
SUBTLE = "#EEF2F3"
SUBTLE_HOVER = "#E4EBEB"
BORDER = "#E2E8EA"
BORDER_STRONG = "#CBD5D8"
SHADOW_TINT = "#E6ECEE"

TEXT = "#0F172A"
TEXT_SEC = "#47555B"
MUTED = "#64747A"

BRAND = "#0F766E"
BRAND_HOVER = "#115E59"
BRAND_SOFT = "#F0FDFA"
BRAND_TINT = "#EAF4F2"
BRAND_BORDER = "#99F6E4"
BRAND_TEXT = "#0F766E"

SAFE = "#059669"
SAFE_HOVER = "#047857"
SAFE_SOFT = "#ECFDF5"
SAFE_BORDER = "#A7F3D0"
SAFE_TEXT = "#065F46"

WARN = "#B45309"
WARN_SOFT = "#FFFBEB"
WARN_BORDER = "#FDE68A"
WARN_TEXT = "#92400E"

DANGER = "#E11D48"
DANGER_HOVER = "#BE123C"
DANGER_SOFT = "#FFF1F2"
DANGER_BORDER = "#FECDD3"
DANGER_TEXT = "#9F1239"

_ASSETS_FONTS_DIR = Path(__file__).resolve().parent.parent / "assets" / "fonts"
_FONT_FILES = {
    "regular": _ASSETS_FONTS_DIR / "Inter-Regular.ttf",
    "medium": _ASSETS_FONTS_DIR / "Inter-Medium.ttf",
    "semibold": _ASSETS_FONTS_DIR / "Inter-SemiBold.ttf",
    "bold": _ASSETS_FONTS_DIR / "Inter-Bold.ttf",
}
_WINDOWS_FALLBACK_FONTS = {
    "regular": "segoeui.ttf",
    "medium": "seguisb.ttf",
    "semibold": "seguisb.ttf",
    "bold": "segoeuib.ttf",
}
_FONTS_REGISTERED = False
FONT_FAMILY = "Segoe UI"
MONO_FAMILY = "Consolas"


def enable_dpi_awareness() -> None:
    """Bật Per-Monitor DPI Awareness trên Windows để toàn bộ giao diện sắc nét, không bị mờ."""
    if sys.platform != "win32":
        return
    try:
        import ctypes

        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    except Exception:
        try:
            import ctypes

            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def register_bundled_fonts() -> str:
    """Nạp riêng 4 trọng lượng font Inter (.ttf) vào tiến trình Windows (FR_PRIVATE = 0x10)."""
    global _FONTS_REGISTERED, FONT_FAMILY
    if _FONTS_REGISTERED:
        return FONT_FAMILY

    loaded_any = False
    if sys.platform == "win32":
        try:
            import ctypes

            FR_PRIVATE = 0x10
            for path in _FONT_FILES.values():
                if path.exists():
                    added = ctypes.windll.gdi32.AddFontResourceExW(str(path), FR_PRIVATE, 0)
                    if added > 0:
                        loaded_any = True
        except Exception:
            loaded_any = False

    if loaded_any:
        FONT_FAMILY = "Inter"
    _FONTS_REGISTERED = True
    return FONT_FAMILY


def get_dpi_scale(win: tk.Misc | None = None) -> float:
    """Trả về hệ số phóng đại DPI thực tế của màn hình (1.0 ở 96 DPI, 1.5 ở 144 DPI)."""
    if win is not None:
        try:
            dpi = float(win.winfo_fpixels("1i"))
            return max(1.0, min(2.25, dpi / 96.0))
        except Exception:
            pass
    return 1.0


def px(value: float, scale: float) -> int:
    """Quy đổi CSS pixel sang pixel vật lý theo DPI."""
    return max(1, int(round(value * scale)))


def load_pil_font(size_px: int, weight: str = "regular", mono: bool = False) -> ImageFont.FreeTypeFont:
    """Nạp font FreeType chuẩn `Inter` (hoặc Consolas cho tên miền/mã) cho Pillow."""
    size_px = max(8, int(round(size_px)))
    if mono:
        for cand in ("consolab.ttf" if weight in ("semibold", "bold") else "consola.ttf", "cour.ttf"):
            try:
                return ImageFont.truetype(cand, size_px)
            except Exception:
                continue

    path = _FONT_FILES.get(weight, _FONT_FILES["regular"])
    if path.exists():
        try:
            return ImageFont.truetype(str(path), size_px)
        except Exception:
            pass

    fallback = _WINDOWS_FALLBACK_FONTS.get(weight, "segoeui.ttf")
    try:
        return ImageFont.truetype(fallback, size_px)
    except Exception:
        return ImageFont.load_default()


def hex_to_rgba(color: str, alpha: int = 255) -> tuple[int, int, int, int]:
    c = (color or "#FFFFFF").lstrip("#")
    if len(c) == 3:
        c = "".join(ch * 2 for ch in c)
    return (int(c[0:2], 16), int(c[2:4], 16), int(c[4:6], 16), alpha)


def _wrap_pil_lines(text: str, font: ImageFont.FreeTypeFont, max_width: int) -> list[str]:
    """Tự động ngắt dòng văn bản theo độ rộng thực tế của font FreeType."""
    lines: list[str] = []
    for raw_para in (text or "").splitlines() or [""]:
        if not raw_para.strip():
            lines.append("")
            continue
        words = raw_para.split(" ")
        current = ""
        for word in words:
            trial = word if not current else f"{current} {word}"
            bbox = font.getbbox(trial)
            if (bbox[2] - bbox[0]) <= max_width or not current:
                current = trial
            else:
                lines.append(current)
                current = word
        if current:
            lines.append(current)
    return lines or [""]


# =============================================================================
# 2. CỬA SỔ & BIỂU TƯỢNG KHIÊN CALM TEAL
# =============================================================================
def acquire_window(parent: tk.Misc | None, title: str) -> tuple[tk.Toplevel, tk.Tk | None]:
    """Tạo `Toplevel` đồng bộ Calm Teal, tự nạp DPI awareness và font Inter."""
    enable_dpi_awareness()
    register_bundled_fonts()

    master = parent if parent is not None else getattr(tk, "_default_root", None)
    owned_root: tk.Tk | None = None
    if master is None:
        owned_root = tk.Tk()
        owned_root.withdraw()
        master = owned_root

    win = tk.Toplevel(master)
    win.title(title)
    win.configure(bg=BG)
    apply_ogk_window_icon(win)
    return win, owned_root


def draw_shield_pil(size: int = 64, fill: str = BRAND, has_badge: bool = False) -> Image.Image:
    """Vẽ biểu tượng khiên OpenGuard Kids chống răng cưa 2x (đồng bộ mark.svg Máy Cha)."""
    ss = 2
    s = size * ss
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    # Nền tròn bo góc nhẹ hoặc khiên mềm hiện đại giống mark.svg
    shield = [
        (s * 0.50, s * 0.08),
        (s * 0.86, s * 0.21),
        (s * 0.84, s * 0.56),
        (s * 0.50, s * 0.92),
        (s * 0.16, s * 0.56),
        (s * 0.14, s * 0.21),
    ]
    draw.polygon(shield, fill=hex_to_rgba(fill))

    # Dấu tích trắng sạch sẽ bên trong
    draw.line(
        [(s * 0.32, s * 0.50), (s * 0.45, s * 0.63), (s * 0.69, s * 0.37)],
        fill=(255, 255, 255, 255),
        width=max(4, int(s * 0.085)),
        joint="curve",
    )

    if has_badge:
        r = int(s * 0.21)
        cx, cy = int(s * 0.78), int(s * 0.24)
        ring = max(3, int(s * 0.045))
        draw.ellipse([(cx - r - ring, cy - r - ring), (cx + r + ring, cy + r + ring)], fill=(255, 255, 255, 255))
        draw.ellipse([(cx - r, cy - r), (cx + r, cy + r)], fill=hex_to_rgba(DANGER))

    return img.resize((size, size), Image.Resampling.LANCZOS)


def apply_ogk_window_icon(win: tk.Misc) -> None:
    """Thay thế biểu tượng lông chim mặc định của Tkinter bằng khiên Calm Teal OpenGuard Kids."""
    try:
        img = draw_shield_pil(size=40, fill=BRAND, has_badge=False)
        photo = ImageTk.PhotoImage(img, master=win)
        win.iconphoto(False, photo)
        win._ogk_icon_ref = photo  # type: ignore[attr-defined]
    except Exception:
        pass


def make_icon_photo(
    master: tk.Misc,
    kind: str,
    size_css: int = 36,
    fg: str = BRAND,
    bg_circle: str | None = BRAND_SOFT,
    canvas_bg: str = SURFACE,
    border_color: str | None = None,
) -> ImageTk.PhotoImage:
    """Vẽ icon vector 2x chống răng cưa phong cách Lucide Icons đặt trong vòng tròn mềm."""
    scale = get_dpi_scale(master)
    size = px(size_css, scale)
    ss = 2
    s = size * ss
    img = Image.new("RGBA", (s, s), hex_to_rgba(canvas_bg))
    draw = ImageDraw.Draw(img)

    if bg_circle:
        pad = 2
        draw.ellipse(
            [(pad, pad), (s - pad - 1, s - pad - 1)],
            fill=hex_to_rgba(bg_circle),
            outline=hex_to_rgba(border_color) if border_color else None,
            width=max(2, int(round(scale * ss))) if border_color else 0,
        )

    stroke = max(3, int(round(s * 0.068)))
    col = hex_to_rgba(fg)

    if kind == "brand_shield":
        shield_img = draw_shield_pil(size=size, fill=fg)
        base = Image.new("RGBA", (size, size), hex_to_rgba(canvas_bg))
        base.alpha_composite(shield_img)
        return ImageTk.PhotoImage(base.convert("RGB"), master=master)

    if kind == "shield_block":
        # Khiên viền nét mảnh + dấu gạch chéo / chấm than
        pts = [
            (s * 0.50, s * 0.22),
            (s * 0.74, s * 0.31),
            (s * 0.72, s * 0.56),
            (s * 0.50, s * 0.78),
            (s * 0.28, s * 0.56),
            (s * 0.26, s * 0.31),
        ]
        draw.polygon(pts, outline=col, width=stroke)
        draw.line([(s * 0.50, s * 0.39), (s * 0.50, s * 0.54)], fill=col, width=stroke)
        r = max(2, stroke // 2 + 1)
        draw.ellipse([(s * 0.50 - r, s * 0.62 - r), (s * 0.50 + r, s * 0.62 + r)], fill=col)

    elif kind == "message":
        # Bong bóng tin nhắn / thư đối thoại NT3
        draw.rounded_rectangle(
            [(s * 0.24, s * 0.28), (s * 0.76, s * 0.66)],
            radius=int(s * 0.10),
            outline=col,
            width=stroke,
        )
        draw.line([(s * 0.36, s * 0.43), (s * 0.64, s * 0.43)], fill=col, width=max(2, stroke - 1))
        draw.line([(s * 0.36, s * 0.53), (s * 0.56, s * 0.53)], fill=col, width=max(2, stroke - 1))

    elif kind == "check":
        draw.line(
            [(s * 0.30, s * 0.51), (s * 0.44, s * 0.65), (s * 0.71, s * 0.36)],
            fill=col,
            width=max(4, int(s * 0.08)),
            joint="curve",
        )

    elif kind == "info":
        r = max(2, stroke // 2 + 1)
        draw.ellipse([(s * 0.50 - r, s * 0.33 - r), (s * 0.50 + r, s * 0.33 + r)], fill=col)
        draw.line([(s * 0.50, s * 0.45), (s * 0.50, s * 0.68)], fill=col, width=stroke)

    elif kind == "shield_check":
        pts = [
            (s * 0.50, s * 0.22),
            (s * 0.74, s * 0.31),
            (s * 0.72, s * 0.56),
            (s * 0.50, s * 0.78),
            (s * 0.28, s * 0.56),
            (s * 0.26, s * 0.31),
        ]
        draw.polygon(pts, outline=col, width=stroke)
        draw.line(
            [(s * 0.39, s * 0.50), (s * 0.47, s * 0.58), (s * 0.62, s * 0.42)],
            fill=col,
            width=max(2, stroke - 1),
            joint="curve",
        )

    elif kind == "clock":
        draw.ellipse([(s * 0.24, s * 0.24), (s * 0.76, s * 0.76)], outline=col, width=stroke)
        draw.line([(s * 0.50, s * 0.35), (s * 0.50, s * 0.51), (s * 0.62, s * 0.57)], fill=col, width=stroke)

    elif kind == "eye_off":
        draw.rounded_rectangle(
            [(s * 0.25, s * 0.33), (s * 0.75, s * 0.67)],
            radius=int(s * 0.16),
            outline=col,
            width=stroke,
        )
        draw.line([(s * 0.30, s * 0.70), (s * 0.70, s * 0.30)], fill=col, width=stroke)

    out = img.resize((size, size), Image.Resampling.LANCZOS).convert("RGB")
    return ImageTk.PhotoImage(out, master=master)


# =============================================================================
# 3. THÀNH PHẦN FREETYPE INTER CHỐNG RĂNG CƯA (CRISP TEXT, PILL, BUTTON, CARD)
# =============================================================================
class CrispText(tk.Label):
    """Nhãn văn bản render trực tiếp bằng FreeType `Inter` 2x supersampling — mượt như Chrome."""

    def __init__(
        self,
        parent: tk.Misc,
        text: str,
        size: int = 13,
        weight: str = "regular",
        color: str = TEXT,
        bg: str = SURFACE,
        max_width_css: int | None = None,
        align: str = "left",
        line_spacing: float = 1.38,
        mono: bool = False,
    ):
        super().__init__(parent, bg=bg, bd=0, highlightthickness=0, anchor="w" if align == "left" else "center")
        self._bg = bg
        self._size = size
        self._weight = weight
        self._color = color
        self._max_width_css = max_width_css
        self._align = align
        self._line_spacing = line_spacing
        self._mono = mono
        self._photo: ImageTk.PhotoImage | None = None
        self.set_text(text)

    def set_text(self, text: str, color: str | None = None) -> None:
        if color is not None:
            self._color = color
        scale = get_dpi_scale(self)
        ss = 2
        font_px = int(round(self._size * scale * ss))
        font = load_pil_font(font_px, weight=self._weight, mono=self._mono)

        if self._max_width_css:
            max_w_ss = int(round(self._max_width_css * scale * ss))
            lines = _wrap_pil_lines(text, font, max_w_ss)
        else:
            lines = (text or "").splitlines() or [""]

        ascent, descent = font.getmetrics()
        line_h = int(round((ascent + descent) * self._line_spacing))
        line_widths = [max(1, font.getbbox(ln)[2] - font.getbbox(ln)[0]) if ln else 1 for ln in lines]
        w_ss = max(line_widths) + 8
        if self._max_width_css and self._align == "center":
            w_ss = max(w_ss, int(round(self._max_width_css * scale * ss)))
        h_ss = max(line_h, line_h * len(lines) + 4)

        img = Image.new("RGBA", (w_ss, h_ss), hex_to_rgba(self._bg))
        draw = ImageDraw.Draw(img)
        col = hex_to_rgba(self._color)
        for idx, ln in enumerate(lines):
            y = idx * line_h + 2
            if self._align == "center":
                lw = line_widths[idx]
                x = max(0, (w_ss - lw) // 2)
            else:
                x = 2
            draw.text((x, y), ln, fill=col, font=font)

        final = img.resize((max(1, w_ss // ss), max(1, h_ss // ss)), Image.Resampling.LANCZOS).convert("RGB")
        self._photo = ImageTk.PhotoImage(final, master=self)
        self.configure(image=self._photo, bg=self._bg)


class PillBadge(tk.Label):
    """Nhãn viên thuốc bo tròn chuẩn Quiet Clarity (có thể kèm chấm trạng thái xanh/đỏ)."""

    def __init__(
        self,
        parent: tk.Misc,
        text: str,
        bg_pill: str = BRAND_SOFT,
        fg: str = BRAND_TEXT,
        border: str | None = BRAND_BORDER,
        canvas_bg: str = SURFACE,
        dot_color: str | None = None,
        size: int = 11,
        weight: str = "semibold",
        mono: bool = False,
        pad_x: int = 10,
        pad_y: int = 4,
    ):
        super().__init__(parent, bg=canvas_bg, bd=0, highlightthickness=0)
        self._cfg = dict(
            bg_pill=bg_pill,
            fg=fg,
            border=border,
            canvas_bg=canvas_bg,
            dot_color=dot_color,
            size=size,
            weight=weight,
            mono=mono,
            pad_x=pad_x,
            pad_y=pad_y,
        )
        self._photo: ImageTk.PhotoImage | None = None
        self.set_badge(text)

    def set_badge(
        self,
        text: str,
        bg_pill: str | None = None,
        fg: str | None = None,
        border: str | None = None,
        dot_color: str | None = None,
    ) -> None:
        if bg_pill is not None:
            self._cfg["bg_pill"] = bg_pill
        if fg is not None:
            self._cfg["fg"] = fg
        if border is not None:
            self._cfg["border"] = border
        if dot_color is not None:
            self._cfg["dot_color"] = dot_color

        scale = get_dpi_scale(self)
        ss = 2
        f = load_pil_font(int(round(self._cfg["size"] * scale * ss)), weight=self._cfg["weight"], mono=self._cfg["mono"])
        bbox = f.getbbox(text or " ")
        tw = bbox[2] - bbox[0]
        ascent, descent = f.getmetrics()
        th = ascent + descent

        px_ss = int(round(self._cfg["pad_x"] * scale * ss))
        py_ss = int(round(self._cfg["pad_y"] * scale * ss))
        dot_space = int(round(13 * scale * ss)) if self._cfg["dot_color"] else 0

        w_ss = tw + px_ss * 2 + dot_space + 4
        h_ss = th + py_ss * 2 + 4
        radius = h_ss // 2

        img = Image.new("RGBA", (w_ss, h_ss), hex_to_rgba(self._cfg["canvas_bg"]))
        draw = ImageDraw.Draw(img)
        bw = max(2, int(round(scale * ss))) if self._cfg["border"] else 0
        draw.rounded_rectangle(
            [(2, 2), (w_ss - 3, h_ss - 3)],
            radius=radius,
            fill=hex_to_rgba(self._cfg["bg_pill"]),
            outline=hex_to_rgba(self._cfg["border"]) if self._cfg["border"] else None,
            width=bw,
        )

        tx = px_ss + 2
        if self._cfg["dot_color"]:
            dr = int(round(3.5 * scale * ss))
            dcx = tx + dr
            dcy = h_ss // 2
            draw.ellipse([(dcx - dr, dcy - dr), (dcx + dr, dcy + dr)], fill=hex_to_rgba(self._cfg["dot_color"]))
            tx += dot_space

        ty = (h_ss - th) // 2 - int(round(0.5 * scale * ss))
        draw.text((tx, ty), text, fill=hex_to_rgba(self._cfg["fg"]), font=f)

        final = img.resize((max(1, w_ss // ss), max(1, h_ss // ss)), Image.Resampling.LANCZOS).convert("RGB")
        self._photo = ImageTk.PhotoImage(final, master=self)
        self.configure(image=self._photo, bg=self._cfg["canvas_bg"])


class RoundedButton(tk.Label):
    """Nút bấm bo góc 10px chống răng cưa 2x dùng font Inter — đồng bộ 100% nút trên Web Máy Cha."""

    VARIANTS = {
        "primary": (BRAND, "#FFFFFF", BRAND_HOVER, "#FFFFFF", None, None),
        "safe": (SAFE, "#FFFFFF", SAFE_HOVER, "#FFFFFF", None, None),
        "danger": (DANGER, "#FFFFFF", DANGER_HOVER, "#FFFFFF", None, None),
        "outline": (SURFACE, TEXT, "#F1F5F6", TEXT, BORDER_STRONG, "#94A3B8"),
        "secondary": (SURFACE, TEXT, "#F1F5F6", TEXT, BORDER_STRONG, "#94A3B8"),
        "subtle": (BRAND_SOFT, BRAND_TEXT, "#CCFBF1", BRAND_TEXT, BRAND_BORDER, BRAND),
        "chip": (SURFACE, TEXT_SEC, BRAND_SOFT, BRAND_TEXT, BORDER_STRONG, BRAND_BORDER),
    }

    def __init__(
        self,
        parent: tk.Misc,
        text: str,
        command: Callable | None = None,
        variant: str = "primary",
        canvas_bg: str = SURFACE,
        size: int = 12,
        pad_x: int = 16,
        pad_y: int = 9,
        radius_css: int | None = None,
        min_width_css: int = 0,
    ):
        super().__init__(parent, bg=canvas_bg, bd=0, highlightthickness=0, cursor="hand2")
        self._text = text
        self._command = command
        self._variant = variant
        self._canvas_bg = canvas_bg
        self._size = size
        self._pad_x = pad_x
        self._pad_y = pad_y
        self._radius_css = radius_css if radius_css is not None else (999 if variant == "chip" else 10)
        self._min_width_css = min_width_css
        self._disabled = False
        self._hovered = False

        self._photo_normal: ImageTk.PhotoImage | None = None
        self._photo_hover: ImageTk.PhotoImage | None = None
        self._photo_disabled: ImageTk.PhotoImage | None = None
        self._rebuild_images()

        self.bind("<Enter>", self._on_enter)
        self.bind("<Leave>", self._on_leave)
        self.bind("<ButtonRelease-1>", self._on_click)

    def _render_state(self, bg_col: str, fg_col: str, border_col: str | None) -> ImageTk.PhotoImage:
        scale = get_dpi_scale(self)
        ss = 2
        weight = "medium" if self._variant == "chip" else "semibold"
        f = load_pil_font(int(round(self._size * scale * ss)), weight=weight)
        bbox = f.getbbox(self._text or " ")
        tw = bbox[2] - bbox[0]
        ascent, descent = f.getmetrics()
        th = ascent + descent

        px_ss = int(round(self._pad_x * scale * ss))
        py_ss = int(round(self._pad_y * scale * ss))
        w_ss = max(tw + px_ss * 2 + 4, int(round(self._min_width_css * scale * ss)))
        h_ss = th + py_ss * 2 + 4
        rad = h_ss // 2 if self._radius_css >= 900 else int(round(self._radius_css * scale * ss))

        img = Image.new("RGBA", (w_ss, h_ss), hex_to_rgba(self._canvas_bg))
        draw = ImageDraw.Draw(img)
        bw = max(2, int(round(scale * ss))) if border_col else 0
        draw.rounded_rectangle(
            [(2, 2), (w_ss - 3, h_ss - 3)],
            radius=rad,
            fill=hex_to_rgba(bg_col),
            outline=hex_to_rgba(border_col) if border_col else None,
            width=bw,
        )
        tx = (w_ss - tw) // 2
        ty = (h_ss - th) // 2 - int(round(0.5 * scale * ss))
        draw.text((tx, ty), self._text, fill=hex_to_rgba(fg_col), font=f)

        out = img.resize((max(1, w_ss // ss), max(1, h_ss // ss)), Image.Resampling.LANCZOS).convert("RGB")
        return ImageTk.PhotoImage(out, master=self)

    def _rebuild_images(self) -> None:
        bg, fg, h_bg, h_fg, b_col, h_bcol = self.VARIANTS.get(self._variant, self.VARIANTS["primary"])
        self._photo_normal = self._render_state(bg, fg, b_col)
        self._photo_hover = self._render_state(h_bg, h_fg, h_bcol)
        self._photo_disabled = self._render_state(SUBTLE, MUTED, BORDER)
        self._sync_visual()

    def _sync_visual(self) -> None:
        if self._disabled:
            super().configure(image=self._photo_disabled, cursor="arrow")
        elif self._hovered:
            super().configure(image=self._photo_hover, cursor="hand2")
        else:
            super().configure(image=self._photo_normal, cursor="hand2")

    def configure(self, cnf=None, **kw):  # type: ignore[override]
        # Tương thích ngược với `btn.configure(state="disabled", text="...")`
        need_rebuild = False
        if "state" in kw:
            st = kw.pop("state")
            self._disabled = str(st) == "disabled"
        if "text" in kw:
            self._text = str(kw.pop("text"))
            need_rebuild = True
        if cnf or kw:
            super().configure(cnf, **kw)
        if need_rebuild:
            self._rebuild_images()
        else:
            self._sync_visual()

    def _on_enter(self, _e=None) -> None:
        self._hovered = True
        self._sync_visual()

    def _on_leave(self, _e=None) -> None:
        self._hovered = False
        self._sync_visual()

    def _on_click(self, _e=None) -> None:
        if not self._disabled and self._command is not None:
            self._command()


class RoundedCard(tk.Canvas):
    """Thẻ trắng bo góc 14px chống răng cưa 2x kèm viền hairline `#E2E8EA` và tự ôm sát nội dung."""

    def __init__(
        self,
        parent: tk.Misc,
        bg_card: str = SURFACE,
        border_color: str = BORDER,
        canvas_bg: str = BG,
        radius_css: int = 14,
        pad_x_css: int = 18,
        pad_y_css: int = 16,
        left_accent: str | None = None,
    ):
        super().__init__(parent, bg=canvas_bg, bd=0, highlightthickness=0)
        self._bg_card = bg_card
        self._border_color = border_color
        self._canvas_bg = canvas_bg
        self._radius_css = radius_css
        self._pad_x_css = pad_x_css
        self._pad_y_css = pad_y_css
        self._left_accent = left_accent

        self._scale = get_dpi_scale(self)
        self._pad_x = px(pad_x_css, self._scale)
        self._pad_y = px(pad_y_css, self._scale)
        self._left_extra = px(6, self._scale) if left_accent else 0

        self.body = tk.Frame(self, bg=bg_card)
        self._win_id = self.create_window(
            (self._pad_x + self._left_extra, self._pad_y),
            window=self.body,
            anchor="nw",
        )
        self._bg_item: int | None = None
        self._bg_photo: ImageTk.PhotoImage | None = None
        self._last_size: tuple[int, int] = (0, 0)

        self.body.bind("<Configure>", self._on_body_configure)
        self.bind("<Configure>", self._on_canvas_configure)

    def _on_body_configure(self, _e=None) -> None:
        req_h = self.body.winfo_reqheight()
        target_h = req_h + self._pad_y * 2 + 2
        if int(self.cget("height") or 0) != target_h:
            self.configure(height=target_h)
        if self.winfo_width() > 10:
            self._redraw(self.winfo_width(), max(self.winfo_height(), target_h))

    def _on_canvas_configure(self, event) -> None:
        inner_w = max(40, event.width - self._pad_x * 2 - self._left_extra)
        self.itemconfigure(self._win_id, width=inner_w)
        self._redraw(event.width, event.height)

    def _redraw(self, w: int | None = None, h: int | None = None) -> None:
        cw = w if (w is not None and w > 10) else self.winfo_width()
        ch = h if (h is not None and h > 10) else max(self.winfo_height(), int(self.cget("height") or 1))
        if cw < 10 or ch < 10 or (cw, ch) == self._last_size:
            return
        self._last_size = (cw, ch)

        ss = 2
        w_ss, h_ss = cw * ss, ch * ss
        rad = int(round(self._radius_css * self._scale * ss))
        bw = max(2, int(round(self._scale * ss)))

        img = Image.new("RGBA", (w_ss, h_ss), hex_to_rgba(self._canvas_bg))
        draw = ImageDraw.Draw(img)

        # Bóng siêu mảnh 1px bên dưới tạo chiều sâu dịu mắt
        draw.rounded_rectangle(
            [(2, 4), (w_ss - 3, h_ss - 2)],
            radius=rad,
            fill=hex_to_rgba(SHADOW_TINT),
        )
        draw.rounded_rectangle(
            [(2, 2), (w_ss - 3, h_ss - 4)],
            radius=rad,
            fill=hex_to_rgba(self._bg_card),
            outline=hex_to_rgba(self._border_color) if self._border_color else None,
            width=bw,
        )

        if self._left_accent:
            bar_w = int(round(4 * self._scale * ss))
            inset = int(round(8 * self._scale * ss))
            draw.rounded_rectangle(
                [(2 + bw, inset), (2 + bw + bar_w, h_ss - 4 - inset)],
                radius=bar_w // 2,
                fill=hex_to_rgba(self._left_accent),
            )

        out = img.resize((cw, ch), Image.Resampling.LANCZOS).convert("RGB")
        self._bg_photo = ImageTk.PhotoImage(out, master=self)
        if self._bg_item is None:
            self._bg_item = self.create_image(0, 0, image=self._bg_photo, anchor="nw")
        else:
            self.itemconfigure(self._bg_item, image=self._bg_photo)
        self.tag_lower(self._bg_item)


class SegmentedTabs(tk.Frame):
    """Thanh chuyển tab viên thuốc chuẩn Quiet Clarity (thay thế hoàn toàn ttk.Notebook cũ)."""

    def __init__(
        self,
        parent: tk.Misc,
        tabs: list[tuple[str, str]],
        on_change: Callable[[str], None],
        canvas_bg: str = BG,
        initial_key: str | None = None,
    ):
        super().__init__(parent, bg=canvas_bg)
        self._tabs = tabs
        self._on_change = on_change
        self._canvas_bg = canvas_bg
        self._active = initial_key or tabs[0][0]
        self._label = tk.Label(self, bg=canvas_bg, bd=0, highlightthickness=0, cursor="hand2")
        self._label.pack(anchor="w")
        self._photo: ImageTk.PhotoImage | None = None
        self._hitboxes: list[tuple[int, int, str]] = []
        self._label.bind("<Button-1>", self._handle_click)
        self._render()

    def set_active(self, key: str, notify: bool = True) -> None:
        if key == self._active:
            return
        self._active = key
        self._render()
        if notify:
            self._on_change(key)

    def _handle_click(self, event) -> None:
        for x1, x2, key in self._hitboxes:
            if x1 <= event.x <= x2:
                self.set_active(key, notify=True)
                return

    def _render(self) -> None:
        scale = get_dpi_scale(self)
        ss = 2
        f_active = load_pil_font(int(round(12 * scale * ss)), weight="semibold")
        f_idle = load_pil_font(int(round(12 * scale * ss)), weight="medium")

        pad_outer = int(round(4 * scale * ss))
        tab_px = int(round(14 * scale * ss))
        tab_py = int(round(8 * scale * ss))
        gap = int(round(4 * scale * ss))

        ascent, descent = f_active.getmetrics()
        th = ascent + descent
        tab_h = th + tab_py * 2

        widths: list[int] = []
        for _k, title in self._tabs:
            bb = f_active.getbbox(title)
            widths.append((bb[2] - bb[0]) + tab_px * 2)

        total_w = pad_outer * 2 + sum(widths) + gap * max(0, len(widths) - 1) + 4
        total_h = pad_outer * 2 + tab_h + 4

        img = Image.new("RGBA", (total_w, total_h), hex_to_rgba(self._canvas_bg))
        draw = ImageDraw.Draw(img)
        draw.rounded_rectangle(
            [(2, 2), (total_w - 3, total_h - 3)],
            radius=int(round(11 * scale * ss)),
            fill=hex_to_rgba(SUBTLE),
        )

        self._hitboxes = []
        x = 2 + pad_outer
        for (key, title), tw in zip(self._tabs, widths):
            is_act = key == self._active
            y1 = 2 + pad_outer
            y2 = y1 + tab_h
            if is_act:
                draw.rounded_rectangle(
                    [(x, y1), (x + tw, y2)],
                    radius=int(round(8 * scale * ss)),
                    fill=hex_to_rgba(SURFACE),
                    outline=hex_to_rgba(BORDER),
                    width=max(2, int(round(scale * ss))),
                )
            font = f_active if is_act else f_idle
            fg = TEXT if is_act else TEXT_SEC
            bb = font.getbbox(title)
            tx = x + (tw - (bb[2] - bb[0])) // 2
            ty = y1 + (tab_h - th) // 2 - int(round(0.5 * scale * ss))
            draw.text((tx, ty), title, fill=hex_to_rgba(fg), font=font)
            self._hitboxes.append((x // ss, (x + tw) // ss, key))
            x += tw + gap

        out = img.resize((max(1, total_w // ss), max(1, total_h // ss)), Image.Resampling.LANCZOS).convert("RGB")
        self._photo = ImageTk.PhotoImage(out, master=self)
        self._label.configure(image=self._photo)


class RadioCardGroup(tk.Frame):
    """Nhóm thẻ chọn bo góc chống răng cưa 2x (thay thế hoàn toàn nút Radio vuông kiểu Win95)."""

    def __init__(
        self,
        parent: tk.Misc,
        options: list[tuple[str, str, str]],
        variable: tk.StringVar,
        on_select: Callable[[str], None] | None = None,
        width_css: int = 440,
        canvas_bg: str = BG,
    ):
        super().__init__(parent, bg=canvas_bg)
        self._items = options
        self._var = variable
        self._on_select = on_select
        self._width_css = width_css
        self._canvas_bg = canvas_bg
        self._labels: dict[str, tk.Label] = {}
        self._photos: dict[str, ImageTk.PhotoImage] = {}

        for idx, (val, _title, _sub) in enumerate(options):
            lbl = tk.Label(self, bg=canvas_bg, bd=0, highlightthickness=0, cursor="hand2")
            lbl.pack(fill="x", pady=(0 if idx == 0 else 8, 0))
            lbl.bind("<Button-1>", lambda _e, v=val: self._choose(v))
            self._labels[val] = lbl

        self._render_all()

    def _choose(self, value: str) -> None:
        self._var.set(value)
        self._render_all()
        if self._on_select is not None:
            self._on_select(value)

    def _render_all(self) -> None:
        current = self._var.get()
        scale = get_dpi_scale(self)
        ss = 2
        w_ss = int(round(self._width_css * scale * ss))
        f_title = load_pil_font(int(round(13 * scale * ss)), weight="semibold")
        f_sub = load_pil_font(int(round(11 * scale * ss)), weight="regular")
        h_ss = int(round(56 * scale * ss))
        rad = int(round(12 * scale * ss))
        bw = max(2, int(round(1.5 * scale * ss)))

        for val, title, sub in self._items:
            sel = val == current
            img = Image.new("RGBA", (w_ss, h_ss), hex_to_rgba(self._canvas_bg))
            draw = ImageDraw.Draw(img)

            fill_col = BRAND_SOFT if sel else SURFACE
            border_col = BRAND if sel else BORDER
            draw.rounded_rectangle(
                [(2, 2), (w_ss - 3, h_ss - 3)],
                radius=rad,
                fill=hex_to_rgba(fill_col),
                outline=hex_to_rgba(border_col),
                width=bw if sel else max(2, int(round(scale * ss))),
            )

            # Vòng tròn radio anti-aliased
            cx = int(round(24 * scale * ss))
            cy = h_ss // 2
            r_out = int(round(8.5 * scale * ss))
            if sel:
                draw.ellipse([(cx - r_out, cy - r_out), (cx + r_out, cy + r_out)], fill=hex_to_rgba(BRAND))
                r_in = int(round(3.4 * scale * ss))
                draw.ellipse([(cx - r_in, cy - r_in), (cx + r_in, cy + r_in)], fill=(255, 255, 255, 255))
            else:
                draw.ellipse(
                    [(cx - r_out, cy - r_out), (cx + r_out, cy + r_out)],
                    fill=hex_to_rgba(SURFACE),
                    outline=hex_to_rgba(BORDER_STRONG),
                    width=max(2, int(round(1.5 * scale * ss))),
                )

            tx = int(round(44 * scale * ss))
            draw.text((tx, int(round(10 * scale * ss))), title, fill=hex_to_rgba(BRAND_TEXT if sel else TEXT), font=f_title)
            draw.text((tx, int(round(31 * scale * ss))), sub, fill=hex_to_rgba(MUTED), font=f_sub)

            out = img.resize((max(1, w_ss // ss), max(1, h_ss // ss)), Image.Resampling.LANCZOS).convert("RGB")
            photo = ImageTk.PhotoImage(out, master=self)
            self._photos[val] = photo
            self._labels[val].configure(image=photo)


class RoundedProgressBar(tk.Label):
    """Thanh tiến trình bo tròn dạng viên thuốc mượt mà (2x supersampled)."""

    def __init__(
        self,
        parent: tk.Misc,
        width_css: int = 440,
        height_css: int = 10,
        canvas_bg: str = SURFACE,
    ):
        super().__init__(parent, bg=canvas_bg, bd=0, highlightthickness=0)
        self._width_css = width_css
        self._height_css = height_css
        self._canvas_bg = canvas_bg
        self._photo: ImageTk.PhotoImage | None = None
        self.set_ratio(0.0)

    def set_ratio(self, ratio: float, fill_color: str = BRAND) -> None:
        ratio = max(0.0, min(1.0, float(ratio)))
        scale = get_dpi_scale(self)
        ss = 2
        w_ss = int(round(self._width_css * scale * ss))
        h_ss = int(round(self._height_css * scale * ss))
        rad = h_ss // 2

        img = Image.new("RGBA", (w_ss, h_ss), hex_to_rgba(self._canvas_bg))
        draw = ImageDraw.Draw(img)
        draw.rounded_rectangle([(0, 0), (w_ss - 1, h_ss - 1)], radius=rad, fill=hex_to_rgba(SUBTLE))
        if ratio > 0.01:
            fw = max(h_ss, int(round(w_ss * ratio)))
            draw.rounded_rectangle([(0, 0), (fw - 1, h_ss - 1)], radius=rad, fill=hex_to_rgba(fill_color))

        out = img.resize((max(1, w_ss // ss), max(1, h_ss // ss)), Image.Resampling.LANCZOS).convert("RGB")
        self._photo = ImageTk.PhotoImage(out, master=self)
        self.configure(image=self._photo)


class RoundedActionCard(tk.Label):
    """Thẻ hành động bo góc 14px có icon, tiêu đề, mô tả 1 dòng và chấm đỏ thông báo (nếu có)."""

    def __init__(
        self,
        parent: tk.Misc,
        title: str,
        subtitle: str,
        icon_kind: str,
        command: Callable[[], None],
        width_css: int = 236,
        height_css: int = 92,
        canvas_bg: str = BG,
        badge_count: int = 0,
    ):
        super().__init__(parent, bg=canvas_bg, bd=0, highlightthickness=0, cursor="hand2")
        self._title = title
        self._subtitle = subtitle
        self._icon_kind = icon_kind
        self._command = command
        self._width_css = width_css
        self._height_css = height_css
        self._canvas_bg = canvas_bg
        self._badge_count = badge_count
        self._hovered = False
        self._photo_normal: ImageTk.PhotoImage | None = None
        self._photo_hover: ImageTk.PhotoImage | None = None
        self._rebuild()

        self.bind("<Enter>", self._on_enter)
        self.bind("<Leave>", self._on_leave)
        self.bind("<ButtonRelease-1>", lambda _e: self._command())

    def set_badge(self, count: int) -> None:
        if count != self._badge_count:
            self._badge_count = count
            self._rebuild()

    def _render(self, hover: bool) -> ImageTk.PhotoImage:
        scale = get_dpi_scale(self)
        ss = 2
        w_ss = int(round(self._width_css * scale * ss))
        h_ss = int(round(self._height_css * scale * ss))
        rad = int(round(14 * scale * ss))
        bw = max(2, int(round(scale * ss)))

        img = Image.new("RGBA", (w_ss, h_ss), hex_to_rgba(self._canvas_bg))
        draw = ImageDraw.Draw(img)
        draw.rounded_rectangle([(2, 4), (w_ss - 3, h_ss - 2)], radius=rad, fill=hex_to_rgba(SHADOW_TINT))
        draw.rounded_rectangle(
            [(2, 2), (w_ss - 3, h_ss - 4)],
            radius=rad,
            fill=hex_to_rgba("#FAFEFD" if hover else SURFACE),
            outline=hex_to_rgba(BRAND if hover else BORDER),
            width=bw,
        )

        # Vòng tròn icon bên trái
        ic_r = int(round(19 * scale * ss))
        ic_cx = int(round(32 * scale * ss))
        ic_cy = h_ss // 2
        draw.ellipse(
            [(ic_cx - ic_r, ic_cy - ic_r), (ic_cx + ic_r, ic_cy + ic_r)],
            fill=hex_to_rgba(BRAND_TINT if hover else BRAND_SOFT),
        )
        stroke = max(3, int(round(2.2 * scale * ss)))
        col = hex_to_rgba(BRAND)
        if self._icon_kind == "message":
            draw.rounded_rectangle(
                [(ic_cx - ic_r * 0.48, ic_cy - ic_r * 0.36), (ic_cx + ic_r * 0.48, ic_cy + ic_r * 0.34)],
                radius=int(round(4 * scale * ss)),
                outline=col,
                width=stroke,
            )
            draw.line([(ic_cx - ic_r * 0.24, ic_cy - ic_r * 0.08), (ic_cx + ic_r * 0.24, ic_cy - ic_r * 0.08)], fill=col, width=max(2, stroke - 1))
            draw.line([(ic_cx - ic_r * 0.24, ic_cy + ic_r * 0.12), (ic_cx + ic_r * 0.10, ic_cy + ic_r * 0.12)], fill=col, width=max(2, stroke - 1))
        else:
            pts = [
                (ic_cx, ic_cy - ic_r * 0.48),
                (ic_cx + ic_r * 0.44, ic_cy - ic_r * 0.30),
                (ic_cx + ic_r * 0.40, ic_cy + ic_r * 0.16),
                (ic_cx, ic_cy + ic_r * 0.50),
                (ic_cx - ic_r * 0.40, ic_cy + ic_r * 0.16),
                (ic_cx - ic_r * 0.44, ic_cy - ic_r * 0.30),
            ]
            draw.polygon(pts, outline=col, width=stroke)
            draw.line(
                [(ic_cx - ic_r * 0.18, ic_cy), (ic_cx - ic_r * 0.04, ic_cy + ic_r * 0.15), (ic_cx + ic_r * 0.22, ic_cy - ic_r * 0.14)],
                fill=col,
                width=max(2, stroke - 1),
                joint="curve",
            )

        # Chấm đỏ nổi bật góc phải thẻ khi có yêu cầu / phản hồi mới
        if self._badge_count > 0:
            br = int(round(10 * scale * ss))
            bx = w_ss - int(round(20 * scale * ss))
            by = int(round(20 * scale * ss))
            draw.ellipse([(bx - br, by - br), (bx + br, by + br)], fill=hex_to_rgba(DANGER))
            fb = load_pil_font(int(round(10 * scale * ss)), weight="bold")
            txt = str(min(9, self._badge_count))
            bb = fb.getbbox(txt)
            draw.text((bx - (bb[2] - bb[0]) // 2, by - (bb[3] - bb[1]) // 2 - 2), txt, fill=(255, 255, 255, 255), font=fb)

        f_title = load_pil_font(int(round(13 * scale * ss)), weight="semibold")
        f_sub = load_pil_font(int(round(11 * scale * ss)), weight="regular")
        tx = int(round(62 * scale * ss))
        draw.text((tx, int(round(24 * scale * ss))), self._title, fill=hex_to_rgba(TEXT), font=f_title)
        draw.text((tx, int(round(47 * scale * ss))), self._subtitle, fill=hex_to_rgba(MUTED), font=f_sub)

        out = img.resize((max(1, w_ss // ss), max(1, h_ss // ss)), Image.Resampling.LANCZOS).convert("RGB")
        return ImageTk.PhotoImage(out, master=self)

    def _rebuild(self) -> None:
        self._photo_normal = self._render(False)
        self._photo_hover = self._render(True)
        self.configure(image=self._photo_hover if self._hovered else self._photo_normal)

    def _on_enter(self, _e=None) -> None:
        self._hovered = True
        self.configure(image=self._photo_hover)

    def _on_leave(self, _e=None) -> None:
        self._hovered = False
        self.configure(image=self._photo_normal)


def build_brand_bar(
    win: tk.Misc,
    status_text: str = "Trực tuyến",
    status_kind: str = "safe",
    alert_text: str | None = None,
) -> tuple[tk.Frame, PillBadge, PillBadge | None]:
    """Thanh thương hiệu đỉnh cửa sổ đồng bộ 1:1 với thanh bên Máy Cha (`[Khiên] OpenGuard Kids`)."""
    outer = tk.Frame(win, bg=SURFACE)
    outer.pack(side="top", fill="x")

    row = tk.Frame(outer, bg=SURFACE, padx=22, pady=14)
    row.pack(fill="x")

    left = tk.Frame(row, bg=SURFACE)
    left.pack(side="left")

    shield_photo = make_icon_photo(left, "brand_shield", size_css=28, fg=BRAND, bg_circle=None, canvas_bg=SURFACE)
    ic_lbl = tk.Label(left, image=shield_photo, bg=SURFACE, bd=0)
    ic_lbl._img_ref = shield_photo  # type: ignore[attr-defined]
    ic_lbl.pack(side="left", padx=(0, 8))

    CrispText(left, "OpenGuard", size=15, weight="bold", color=TEXT, bg=SURFACE).pack(side="left")
    CrispText(left, " Kids", size=15, weight="bold", color=BRAND, bg=SURFACE).pack(side="left")

    right = tk.Frame(row, bg=SURFACE)
    right.pack(side="right")

    alert_pill: PillBadge | None = None
    if alert_text:
        alert_pill = PillBadge(
            right,
            text=alert_text,
            bg_pill=DANGER,
            fg="#FFFFFF",
            border=None,
            canvas_bg=SURFACE,
            dot_color="#FFFFFF",
            size=11,
            pad_x=10,
            pad_y=4,
        )
        alert_pill.pack(side="right", padx=(8, 0))

    if status_kind == "danger":
        s_bg, s_fg, s_b, s_dot = DANGER_SOFT, DANGER_TEXT, DANGER_BORDER, DANGER
    elif status_kind == "warn":
        s_bg, s_fg, s_b, s_dot = WARN_SOFT, WARN_TEXT, WARN_BORDER, WARN
    else:
        s_bg, s_fg, s_b, s_dot = SAFE_SOFT, SAFE_TEXT, SAFE_BORDER, SAFE

    status_pill = PillBadge(
        right,
        text=status_text,
        bg_pill=s_bg,
        fg=s_fg,
        border=s_b,
        canvas_bg=SURFACE,
        dot_color=s_dot,
        size=11,
        pad_x=10,
        pad_y=4,
    )
    status_pill.pack(side="right")

    tk.Frame(outer, bg=BORDER, height=1).pack(fill="x")
    return outer, status_pill, alert_pill


def build_header_strip(
    win: tk.Misc,
    badge_text: str,
    title: str,
    subtitle: str,
    accent_color: str = BRAND,
    badge_bg: str = BRAND_SOFT,
    badge_fg: str = BRAND_TEXT,
    badge_border: str = BRAND_BORDER,
    icon_kind: str = "shield_check",
) -> tk.Frame:
    """
    Thanh đầu cửa sổ Quiet Clarity siêu gọn:
      - Không còn viền sọc cứng ở đỉnh; dùng icon tròn mềm + tiêu đề Inter sắc nét + pill gọn bên phải.
    """
    wrapper = tk.Frame(win, bg=SURFACE)
    wrapper.pack(side="top", fill="x")

    inner = tk.Frame(wrapper, bg=SURFACE, padx=22, pady=16)
    inner.pack(fill="x")

    top_row = tk.Frame(inner, bg=SURFACE)
    top_row.pack(fill="x")

    icon_photo = make_icon_photo(
        top_row,
        kind=icon_kind,
        size_css=40,
        fg=accent_color,
        bg_circle=badge_bg,
        canvas_bg=SURFACE,
        border_color=badge_border,
    )
    ic_lbl = tk.Label(top_row, image=icon_photo, bg=SURFACE, bd=0)
    ic_lbl._img_ref = icon_photo  # type: ignore[attr-defined]
    ic_lbl.pack(side="left", padx=(0, 12))

    title_col = tk.Frame(top_row, bg=SURFACE)
    title_col.pack(side="left", fill="x", expand=True)

    CrispText(title_col, title, size=16, weight="bold", color=TEXT, bg=SURFACE).pack(anchor="w")
    if subtitle:
        CrispText(
            title_col,
            subtitle,
            size=12,
            weight="regular",
            color=MUTED,
            bg=SURFACE,
            max_width_css=360,
        ).pack(anchor="w", pady=(2, 0))

    if badge_text:
        PillBadge(
            top_row,
            text=badge_text,
            bg_pill=badge_bg,
            fg=badge_fg,
            border=badge_border,
            canvas_bg=SURFACE,
            size=10,
            pad_x=10,
            pad_y=4,
        ).pack(side="right", anchor="n", padx=(10, 0), pady=(2, 0))

    tk.Frame(wrapper, bg=BORDER, height=1).pack(fill="x")
    return wrapper


def build_footer_bar(win: tk.Misc) -> tk.Frame:
    """Thanh nút đáy đóng gói `side="bottom"` TRƯỚC phần thân để tuyệt đối không bao giờ cắt nút."""
    outer = tk.Frame(win, bg=SURFACE)
    outer.pack(side="bottom", fill="x")
    tk.Frame(outer, bg=BORDER, height=1).pack(fill="x")
    bar = tk.Frame(outer, bg=SURFACE, padx=22, pady=13)
    bar.pack(fill="x")
    return bar


def make_button(
    parent: tk.Misc,
    text: str,
    command: Callable | None = None,
    variant: str = "primary",
    padx: int = 16,
    pady: int = 8,
    size: int = 12,
) -> RoundedButton:
    """Factory tạo nút bo góc chống răng cưa 2x (tương thích ngược chữ ký cũ)."""
    canvas_bg = SURFACE
    try:
        canvas_bg = str(parent.cget("bg"))
    except Exception:
        pass
    return RoundedButton(
        parent,
        text=text,
        command=command,
        variant=variant,
        canvas_bg=canvas_bg,
        size=size,
        pad_x=padx,
        pad_y=pady,
    )


def fit_and_center_window(
    win: tk.Toplevel | tk.Tk,
    min_width: int = 440,
    min_height: int = 240,
    max_width: int = 760,
    topmost: bool = True,
    resizable: bool = True,
) -> None:
    """Tự tính kích thước vừa vặn theo DPI thực tế rồi căn giữa màn hình — không bao giờ cắt nút."""
    scale = get_dpi_scale(win)
    win.update_idletasks()
    screen_w = max(640, win.winfo_screenwidth())
    screen_h = max(480, win.winfo_screenheight())

    min_w_px = px(min_width, scale)
    min_h_px = px(min_height, scale)
    max_w_px = px(max_width, scale)

    req_w = win.winfo_reqwidth()
    req_h = win.winfo_reqheight()

    final_w = min(int(screen_w * 0.92), max(min_w_px, min(max_w_px, req_w + px(8, scale))))
    final_h = min(int(screen_h * 0.88), max(min_h_px, req_h + px(10, scale)))

    pos_x = max(16, (screen_w - final_w) // 2)
    pos_y = max(16, (screen_h - final_h) // 2)

    win.geometry(f"{final_w}x{final_h}+{pos_x}+{pos_y}")
    win.minsize(min(final_w, min_w_px), min(final_h, min_h_px))
    win.resizable(resizable, resizable)
    if topmost:
        try:
            win.attributes("-topmost", True)
        except tk.TclError:
            pass
    win.lift()
    try:
        win.focus_force()
    except tk.TclError:
        pass
