"""Visual theme palettes, Windows DWM/DPI integration, and supersampled Pillow icons."""
from __future__ import annotations

import ctypes
import sys
from dataclasses import dataclass

from PIL import Image, ImageDraw, ImageTk


@dataclass(frozen=True)
class ThemePalette:
    name: str
    is_dark: bool
    bg: str
    sidebar_bg: str
    surface: str
    surface_alt: str
    surface_hover: str
    border: str
    border_strong: str
    text: str
    text_secondary: str
    text_muted: str
    accent: str
    accent_hover: str
    accent_pressed: str
    accent_soft: str
    accent_text: str
    nav_active_bg: str
    nav_active_fg: str
    input_bg: str
    input_border: str
    input_focus: str
    success: str
    success_soft: str
    success_border: str
    success_text: str
    warning: str
    warning_soft: str
    warning_border: str
    warning_text: str
    danger: str
    danger_soft: str
    danger_border: str
    danger_text: str
    neutral: str
    neutral_soft: str
    neutral_border: str
    neutral_text: str
    button_secondary_bg: str
    button_secondary_hover: str
    button_secondary_fg: str
    button_secondary_border: str
    button_disabled_bg: str
    button_disabled_fg: str
    scrollbar_trough: str
    scrollbar_thumb: str


LIGHT_THEME = ThemePalette(
    name="light",
    is_dark=False,
    bg="#F3F6FB",
    sidebar_bg="#FFFFFF",
    surface="#FFFFFF",
    surface_alt="#F8FAFC",
    surface_hover="#F1F5F9",
    border="#E2E8F0",
    border_strong="#CBD5E1",
    text="#0F172A",
    text_secondary="#475569",
    text_muted="#64748B",
    accent="#2563EB",
    accent_hover="#1D4ED8",
    accent_pressed="#1E40AF",
    accent_soft="#EFF6FF",
    accent_text="#1D4ED8",
    nav_active_bg="#EFF6FF",
    nav_active_fg="#1D4ED8",
    input_bg="#FFFFFF",
    input_border="#CBD5E1",
    input_focus="#2563EB",
    success="#10B981",
    success_soft="#ECFDF5",
    success_border="#A7F3D0",
    success_text="#065F46",
    warning="#D97706",
    warning_soft="#FFFBEB",
    warning_border="#FDE68A",
    warning_text="#92400E",
    danger="#DC2626",
    danger_soft="#FEF2F2",
    danger_border="#FECACA",
    danger_text="#991B1B",
    neutral="#64748B",
    neutral_soft="#F1F5F9",
    neutral_border="#CBD5E1",
    neutral_text="#334155",
    button_secondary_bg="#FFFFFF",
    button_secondary_hover="#F1F5F9",
    button_secondary_fg="#0F172A",
    button_secondary_border="#CBD5E1",
    button_disabled_bg="#E2E8F0",
    button_disabled_fg="#94A3B8",
    scrollbar_trough="#F3F6FB",
    scrollbar_thumb="#CBD5E1",
)


DARK_THEME = ThemePalette(
    name="dark",
    is_dark=True,
    bg="#0B1120",
    sidebar_bg="#0F172A",
    surface="#141E33",
    surface_alt="#1A263D",
    surface_hover="#23314D",
    border="#23314D",
    border_strong="#334155",
    text="#F1F5F9",
    text_secondary="#CBD5E1",
    text_muted="#94A3B8",
    accent="#3B82F6",
    accent_hover="#2563EB",
    accent_pressed="#1D4ED8",
    accent_soft="#172554",
    accent_text="#93C5FD",
    nav_active_bg="#172554",
    nav_active_fg="#93C5FD",
    input_bg="#0F172A",
    input_border="#334155",
    input_focus="#60A5FA",
    success="#34D399",
    success_soft="#064E3B",
    success_border="#047857",
    success_text="#A7F3D0",
    warning="#FBBF24",
    warning_soft="#451A03",
    warning_border="#92400E",
    warning_text="#FDE68A",
    danger="#F87171",
    danger_soft="#450A0A",
    danger_border="#991B1B",
    danger_text="#FECACA",
    neutral="#94A3B8",
    neutral_soft="#1E293B",
    neutral_border="#334155",
    neutral_text="#CBD5E1",
    button_secondary_bg="#1E293B",
    button_secondary_hover="#27354C",
    button_secondary_fg="#F1F5F9",
    button_secondary_border="#334155",
    button_disabled_bg="#1E293B",
    button_disabled_fg="#475569",
    scrollbar_trough="#0B1120",
    scrollbar_thumb="#334155",
)


THEMES = {"light": LIGHT_THEME, "dark": DARK_THEME}


def enable_dpi_awareness():
    """Enable per-monitor/system DPI awareness on Windows so Tk renders sharply."""
    if sys.platform != "win32":
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def detect_windows_dark_mode() -> bool:
    """Read Windows app theme preference; fall back to light mode on error."""
    if sys.platform != "win32":
        return False
    try:
        import winreg
        key_path = r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path) as key:
            value, _ = winreg.QueryValueEx(key, "AppsUseLightTheme")
            return value == 0
    except Exception:
        return False


def _colorref(hex_color: str) -> int:
    value = hex_color.lstrip("#")
    r, g, b = int(value[0:2], 16), int(value[2:4], 16), int(value[4:6], 16)
    return r | (g << 8) | (b << 16)


def apply_dwm_titlebar(root, palette: ThemePalette):
    """Style the native Windows 11/10 titlebar to match the active palette."""
    if sys.platform != "win32":
        return
    try:
        root.update_idletasks()
        hwnd = ctypes.windll.user32.GetParent(root.winfo_id()) or root.winfo_id()
        dwm = ctypes.windll.dwmapi
        dark = ctypes.c_int(1 if palette.is_dark else 0)
        for attr in (20, 19):  # DWMWA_USE_IMMERSIVE_DARK_MODE (Win11 / Win10 1903+)
            dwm.DwmSetWindowAttribute(hwnd, attr, ctypes.byref(dark), ctypes.sizeof(dark))
        caption = ctypes.c_int(_colorref(palette.bg))
        dwm.DwmSetWindowAttribute(hwnd, 35, ctypes.byref(caption), ctypes.sizeof(caption))  # DWMWA_CAPTION_COLOR
        text_color = ctypes.c_int(_colorref(palette.text))
        dwm.DwmSetWindowAttribute(hwnd, 36, ctypes.byref(text_color), ctypes.sizeof(text_color))  # DWMWA_TEXT_COLOR
    except Exception:
        pass


def hex_to_rgba(color: str, alpha: int = 255) -> tuple[int, int, int, int]:
    if not isinstance(color, str) or not color.startswith("#") or len(color) not in (7, 9):
        return 128, 128, 128, alpha
    value = color.lstrip("#")
    return int(value[0:2], 16), int(value[2:4], 16), int(value[4:6], 16), alpha


def rounded_rect_image(width: int, height: int, radius: int, fill: str,
                       border: str | None = None, border_width: int = 1) -> ImageTk.PhotoImage:
    """Create a crisp supersampled rounded rectangle PhotoImage."""
    scale = 3
    w, h = max(4, width) * scale, max(4, height) * scale
    r = max(2, min(radius * scale, min(w, h) // 2))
    img = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    inset = scale // 2
    outline = hex_to_rgba(border) if border else None
    bw = border_width * scale if border else 0
    draw.rounded_rectangle(
        (inset, inset, w - 1 - inset, h - 1 - inset),
        radius=r,
        fill=hex_to_rgba(fill),
        outline=outline,
        width=bw,
    )
    img = img.resize((max(4, width), max(4, height)), Image.Resampling.LANCZOS)
    return ImageTk.PhotoImage(img)


def draw_app_emblem(size: int, color: str = "#2563EB", accent: str = "#0EA5E9") -> Image.Image:
    """Render a crisp anti-aliased shield + portal link emblem as a PIL Image."""
    s = max(64, size * 4)
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    pad = int(s * 0.08)
    # Rounded square badge base
    draw.rounded_rectangle((pad, pad, s - pad, s - pad), radius=int(s * 0.24), fill=hex_to_rgba(color))
    # Subtle inner top-right highlight arc / shield silhouette
    shield = [
        (s * 0.50, s * 0.20),
        (s * 0.77, s * 0.30),
        (s * 0.75, s * 0.54),
        (s * 0.50, s * 0.80),
        (s * 0.25, s * 0.54),
        (s * 0.23, s * 0.30),
    ]
    draw.polygon(shield, fill=hex_to_rgba(accent, 70), outline=(255, 255, 255, 235), width=max(2, int(s * 0.055)))
    # Checkmark / relink pulse inside shield
    stroke = max(2, int(s * 0.07))
    draw.line(
        [(s * 0.37, s * 0.50), (s * 0.47, s * 0.60), (s * 0.65, s * 0.40)],
        fill=(255, 255, 255, 255),
        width=stroke,
        joint="curve",
    )
    return img.resize((size, size), Image.Resampling.LANCZOS)


class IconLibrary:
    """Caches supersampled crisp vector-style icons rendered via Pillow."""

    def __init__(self, scale: float = 1.0):
        self.scale = scale
        self._cache: dict[tuple[str, str, int], ImageTk.PhotoImage] = {}

    def get(self, name: str, color: str, logical_size: int = 18) -> ImageTk.PhotoImage:
        px = max(12, int(round(logical_size * self.scale)))
        key = (name, color, px)
        if key not in self._cache:
            self._cache[key] = ImageTk.PhotoImage(self._render(name, color, px))
        return self._cache[key]

    def _render(self, name: str, color: str, px: int) -> Image.Image:
        s = px * 4
        img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
        d = ImageDraw.Draw(img)
        fg = hex_to_rgba(color)
        w = max(3, int(s * 0.085))

        if name == "dashboard":
            # 2x2 rounded grid with highlighted top-left
            g = s * 0.14
            m = s * 0.54
            box = s * 0.32
            r = int(s * 0.07)
            d.rounded_rectangle((g, g, g + box, g + box), radius=r, fill=fg)
            d.rounded_rectangle((m, g, m + box, g + box), radius=r, outline=fg, width=w)
            d.rounded_rectangle((g, m, g + box, m + box), radius=r, outline=fg, width=w)
            d.rounded_rectangle((m, m, m + box, m + box), radius=r, outline=fg, width=w)
        elif name == "network":
            d.rounded_rectangle((s * .12, s * .20, s * .88, s * .75), radius=int(s * .09), outline=fg, width=w)
            d.line((s * .37, s * .74, s * .37, s * .87, s * .63, s * .87, s * .63, s * .74), fill=fg, width=w)
            for x in (.30, .43, .57, .70):
                d.line((s * x, s * .22, s * x, s * .40), fill=fg, width=w)
        elif name == "portal":
            # Globe / portal ring
            pad = s * 0.14
            d.ellipse((pad, pad, s - pad, s - pad), outline=fg, width=w)
            d.ellipse((s * 0.34, pad, s * 0.66, s - pad), outline=fg, width=max(2, int(w * 0.8)))
            d.line((pad, s * 0.5, s - pad, s * 0.5), fill=fg, width=max(2, int(w * 0.8)))
        elif name == "shield":
            pts = [
                (s * 0.50, s * 0.13),
                (s * 0.82, s * 0.25),
                (s * 0.79, s * 0.56),
                (s * 0.50, s * 0.87),
                (s * 0.21, s * 0.56),
                (s * 0.18, s * 0.25),
            ]
            d.polygon(pts, outline=fg, width=w)
            d.line((s * 0.37, s * 0.50, s * 0.47, s * 0.60, s * 0.65, s * 0.41), fill=fg, width=w, joint="curve")
        elif name == "key":
            d.ellipse((s * 0.15, s * 0.30, s * 0.52, s * 0.67), outline=fg, width=w)
            d.line((s * 0.50, s * 0.48, s * 0.85, s * 0.48), fill=fg, width=w)
            d.line((s * 0.70, s * 0.48, s * 0.70, s * 0.64), fill=fg, width=w)
            d.line((s * 0.83, s * 0.48, s * 0.83, s * 0.61), fill=fg, width=w)
        elif name == "reports":
            d.rounded_rectangle((s * 0.20, s * 0.13, s * 0.80, s * 0.87), radius=int(s * 0.09), outline=fg, width=w)
            d.line((s * 0.33, s * 0.34, s * 0.67, s * 0.34), fill=fg, width=w)
            d.line((s * 0.33, s * 0.50, s * 0.67, s * 0.50), fill=fg, width=w)
            d.line((s * 0.33, s * 0.66, s * 0.56, s * 0.66), fill=fg, width=w)
        elif name == "wifi":
            d.arc((s * 0.10, s * 0.22, s * 0.90, s * 1.02), 225, 315, fill=fg, width=w)
            d.arc((s * 0.24, s * 0.38, s * 0.76, s * 0.90), 225, 315, fill=fg, width=w)
            d.arc((s * 0.38, s * 0.54, s * 0.62, s * 0.78), 225, 315, fill=fg, width=w)
            d.ellipse((s * 0.44, s * 0.72, s * 0.56, s * 0.84), fill=fg)
        elif name == "proxy":
            d.rounded_rectangle((s * 0.14, s * 0.22, s * 0.86, s * 0.46), radius=int(s * 0.07), outline=fg, width=w)
            d.rounded_rectangle((s * 0.14, s * 0.54, s * 0.86, s * 0.78), radius=int(s * 0.07), outline=fg, width=w)
            d.ellipse((s * 0.25, s * 0.30, s * 0.33, s * 0.38), fill=fg)
            d.ellipse((s * 0.25, s * 0.62, s * 0.33, s * 0.70), fill=fg)
        elif name == "sun":
            d.ellipse((s * 0.32, s * 0.32, s * 0.68, s * 0.68), outline=fg, width=w)
            for dx, dy in ((0, -1), (0, 1), (-1, 0), (1, 0), (-0.7, -0.7), (0.7, -0.7), (-0.7, 0.7), (0.7, 0.7)):
                d.line((s * (0.5 + dx * 0.28), s * (0.5 + dy * 0.28),
                        s * (0.5 + dx * 0.39), s * (0.5 + dy * 0.39)), fill=fg, width=max(2, int(w * 0.85)))
        elif name == "moon":
            d.ellipse((s * 0.20, s * 0.18, s * 0.82, s * 0.80), fill=fg)
            d.ellipse((s * 0.40, s * 0.14, s * 0.90, s * 0.66), fill=(0, 0, 0, 0))
        elif name == "eye":
            d.arc((s * 0.12, s * 0.28, s * 0.88, s * 0.78), 195, 345, fill=fg, width=w)
            d.arc((s * 0.12, s * 0.22, s * 0.88, s * 0.72), 15, 165, fill=fg, width=w)
            d.ellipse((s * 0.39, s * 0.39, s * 0.61, s * 0.61), outline=fg, width=w)
        elif name == "eye_off":
            d.arc((s * 0.12, s * 0.28, s * 0.88, s * 0.78), 195, 345, fill=fg, width=w)
            d.arc((s * 0.12, s * 0.22, s * 0.88, s * 0.72), 15, 165, fill=fg, width=w)
            d.line((s * 0.20, s * 0.20, s * 0.80, s * 0.80), fill=fg, width=w)
        elif name == "check_circle":
            d.ellipse((s * 0.14, s * 0.14, s * 0.86, s * 0.86), fill=fg)
            d.line((s * 0.32, s * 0.51, s * 0.44, s * 0.63, s * 0.68, s * 0.38),
                   fill=(255, 255, 255, 255), width=max(3, int(w * 1.1)), joint="curve")
        elif name == "alert":
            pts = [(s * 0.50, s * 0.15), (s * 0.86, s * 0.82), (s * 0.14, s * 0.82)]
            d.polygon(pts, outline=fg, width=w)
            d.line((s * 0.50, s * 0.38, s * 0.50, s * 0.58), fill=fg, width=w)
            d.ellipse((s * 0.46, s * 0.66, s * 0.54, s * 0.74), fill=fg)
        elif name == "folder":
            d.rounded_rectangle((s * 0.14, s * 0.28, s * 0.86, s * 0.80), radius=int(s * 0.08), outline=fg, width=w)
            d.line((s * 0.14, s * 0.32, s * 0.22, s * 0.20, s * 0.44, s * 0.20, s * 0.52, s * 0.28),
                   fill=fg, width=w, joint="curve")
        elif name == "refresh":
            d.arc((s * 0.18, s * 0.18, s * 0.82, s * 0.82), 35, 315, fill=fg, width=w)
            d.polygon([(s * 0.80, s * 0.20), (s * 0.84, s * 0.42), (s * 0.62, s * 0.36)], fill=fg)

        return img.resize((px, px), Image.Resampling.LANCZOS)
