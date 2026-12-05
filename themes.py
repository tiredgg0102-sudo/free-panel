"""Theme engine for the free-panel admin UI.

Pure helpers only: built-in themes, validation, custom-theme construction and
CSS generation.  Persistence lives in app.py (SQLite) and is scoped per user,
so one administrator's appearance choices can never change another's UI.
"""

from __future__ import annotations

import json
import re

# Default (Midnight Dark) variable set.  Every built-in theme is a complete
# snapshot of these keys so the UI never falls back to half-styled elements.
DARK_BASE = {
    "bg": "#0a0e17",
    "bg-1": "#0f1520",
    "bg-2": "#151d2e",
    "bg-3": "#1c2640",
    "border": "#1f2d45",
    "border-hi": "#2e4060",
    "text": "#dce8f5",
    "text-2": "#7a90ac",
    "text-3": "#3d5270",
    "accent": "#3fb950",
    "accent-d": "#2c8c3a",
    "accent-hi": "#56d364",
    "accent-glow": "rgba(63,185,80,.18)",
    "warn": "#c9921a",
    "danger": "#e5534b",
    "danger-d": "#c23b34",
    "blue": "#4493f8",
    "blue-glow": "rgba(68,147,248,.15)",
    "purple": "#a371f7",
    "sidebar-bg": "#0c111b",
    "topbar-bg": "rgba(10,14,23,.88)",
    "card-bg": "#0f1520",
    "input-bg": "#151d2e",
    "hover-bg": "#151d2e",
    "table-head-bg": "#151d2e",
    "glass-bg": "rgba(15,21,32,.7)",
    "glass-border": "rgba(255,255,255,.06)",
    "shadow": "0 4px 24px rgba(0,0,0,.45)",
    "shadow-sm": "0 2px 8px rgba(0,0,0,.3)",
    "r": "5px",
    "r-lg": "10px",
    "r-xl": "16px",
}

LIGHT_BASE = {
    "bg": "#f5f6f8",
    "bg-1": "#ffffff",
    "bg-2": "#eef1f5",
    "bg-3": "#e3e8ef",
    "border": "#d8dee7",
    "border-hi": "#b9c3d0",
    "text": "#1a2332",
    "text-2": "#4a5568",
    "text-3": "#8a97a8",
    "accent": "#2563eb",
    "accent-d": "#1d4ed8",
    "accent-hi": "#3b82f6",
    "accent-glow": "rgba(37,99,235,.15)",
    "warn": "#b45309",
    "danger": "#dc2626",
    "danger-d": "#b91c1c",
    "blue": "#2563eb",
    "blue-glow": "rgba(37,99,235,.12)",
    "purple": "#7c3aed",
    "sidebar-bg": "#ffffff",
    "topbar-bg": "rgba(255,255,255,.92)",
    "card-bg": "#ffffff",
    "input-bg": "#eef1f5",
    "hover-bg": "#eef1f5",
    "table-head-bg": "#eef1f5",
    "glass-bg": "rgba(255,255,255,.78)",
    "glass-border": "rgba(15,23,42,.08)",
    "shadow": "0 4px 24px rgba(15,23,42,.10)",
    "shadow-sm": "0 2px 8px rgba(15,23,42,.06)",
    "r": "5px",
    "r-lg": "10px",
    "r-xl": "16px",
}

RADIUS_KEYS = ("r", "r-lg", "r-xl")
SHADOW_KEYS = ("shadow", "shadow-sm")
COLOR_KEYS = tuple(k for k in DARK_BASE if k not in RADIUS_KEYS + SHADOW_KEYS)

_SHADOW_RE = re.compile(r"^[0-9a-zA-Z .,%#()\-/]+$")

_COLOR_RE = re.compile(
    r"^(?:#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})"
    r"|(?:rgb|rgba|hsl|hsla)\(\s*[-0-9.,%\s/]+\)"
    r"|transparent)$"
)


def _t(base: dict, **overrides) -> dict:
    out = dict(base)
    out.update(overrides)
    return out


BUILTIN_THEMES = [
    {
        "id": "midnight",
        "name": "Midnight Dark",
        "description": "Deep black and charcoal with a green accent.",
        "dark": True,
        "vars": _t(DARK_BASE),
    },
    {
        "id": "obsidian",
        "name": "Obsidian",
        "description": "Premium dark grey with a cool periwinkle accent.",
        "dark": True,
        "vars": _t(
            DARK_BASE,
            bg="#121417", **{"bg-1": "#171a1f", "bg-2": "#1e2229", "bg-3": "#262b34"},
            border="#2c323c", **{"border-hi": "#3a4250"},
            text="#e6e9ef", **{"text-2": "#9aa4b2", "text-3": "#5c6675"},
            accent="#8b9cff", **{"accent-d": "#6b7be0", "accent-hi": "#aab7ff",
                                 "accent-glow": "rgba(139,156,255,.18)"},
            warn="#d4a72c", danger="#ef6b6b", blue="#6ea8fe",
            purple="#b794f6", **{"sidebar-bg": "#0f1115",
                                 "topbar-bg": "rgba(18,20,23,.9)",
                                 "card-bg": "#171a1f", "input-bg": "#1e2229",
                                 "hover-bg": "#1e2229", "table-head-bg": "#1e2229"},
        ),
    },
    {
        "id": "amoled",
        "name": "AMOLED Black",
        "description": "True black background for OLED displays.",
        "dark": True,
        "vars": _t(
            DARK_BASE,
            bg="#000000", **{"bg-1": "#050505", "bg-2": "#0a0a0a", "bg-3": "#111111"},
            border="#1a1a1a", **{"border-hi": "#2a2a2a"},
            text="#f0f0f0", **{"text-2": "#a0a0a0", "text-3": "#606060"},
            accent="#22d3ee", **{"accent-d": "#0ea5c4", "accent-hi": "#67e8f9",
                                 "accent-glow": "rgba(34,211,238,.18)"},
            warn="#eab308", danger="#f43f5e", blue="#38bdf8", purple="#a855f7",
            **{"sidebar-bg": "#000000", "topbar-bg": "rgba(0,0,0,.9)",
               "card-bg": "#050505", "input-bg": "#0a0a0a",
               "hover-bg": "#0a0a0a", "table-head-bg": "#0a0a0a",
               "glass-bg": "rgba(0,0,0,.7)", "glass-border": "rgba(255,255,255,.08)"},
        ),
    },
    {
        "id": "midnight-blue",
        "name": "Midnight Blue",
        "description": "Dark navy surfaces with a bright blue accent.",
        "dark": True,
        "vars": _t(
            DARK_BASE,
            bg="#070d1a", **{"bg-1": "#0b1426", "bg-2": "#101c33", "bg-3": "#16264a"},
            border="#1b2f52", **{"border-hi": "#2a4a7a"},
            text="#dbe7ff", **{"text-2": "#7d93b8", "text-3": "#3f5680"},
            accent="#4f8cff", **{"accent-d": "#3a6fd8", "accent-hi": "#7aa8ff",
                                 "accent-glow": "rgba(79,140,255,.2)"},
            warn="#d4a72c", danger="#ef5f5f", blue="#4f8cff", purple="#8b7cf6",
            **{"sidebar-bg": "#060b16", "topbar-bg": "rgba(7,13,26,.9)",
               "card-bg": "#0b1426", "input-bg": "#101c33",
               "hover-bg": "#101c33", "table-head-bg": "#101c33"},
        ),
    },
    {
        "id": "cyber-neon",
        "name": "Cyber Neon",
        "description": "Near-black with restrained neon mint and magenta accents.",
        "dark": True,
        "vars": _t(
            DARK_BASE,
            bg="#070b10", **{"bg-1": "#0b1118", "bg-2": "#101820", "bg-3": "#16222d"},
            border="#1c2d3a", **{"border-hi": "#2b4557"},
            text="#e2f7f3", **{"text-2": "#7fa3a0", "text-3": "#45605f"},
            accent="#22e0a1", **{"accent-d": "#14b47e", "accent-hi": "#5cf0bd",
                                 "accent-glow": "rgba(34,224,161,.2)"},
            warn="#f5c542", danger="#ff5470", blue="#22d3ee", purple="#d946ef",
            **{"sidebar-bg": "#060a0e", "topbar-bg": "rgba(7,11,16,.9)",
               "card-bg": "#0b1118", "input-bg": "#101820",
               "hover-bg": "#101820", "table-head-bg": "#101820"},
        ),
    },
    {
        "id": "light-minimal",
        "name": "Light Minimal",
        "description": "Clean white and grey surfaces with a blue accent.",
        "dark": False,
        "vars": _t(LIGHT_BASE),
    },
    {
        "id": "slate",
        "name": "Slate",
        "description": "Neutral professional grey with a sky accent.",
        "dark": True,
        "vars": _t(
            DARK_BASE,
            bg="#1a1d21", **{"bg-1": "#20242a", "bg-2": "#272c33", "bg-3": "#30363f"},
            border="#363d47", **{"border-hi": "#4a5361"},
            text="#e8ecf1", **{"text-2": "#9aa4b2", "text-3": "#5f6b7a"},
            accent="#7dd3fc", **{"accent-d": "#38bdf8", "accent-hi": "#bae6fd",
                                 "accent-glow": "rgba(125,211,252,.18)"},
            warn="#fbbf24", danger="#f87171", blue="#60a5fa", purple="#c084fc",
            **{"sidebar-bg": "#17191d", "topbar-bg": "rgba(26,29,33,.9)",
               "card-bg": "#20242a", "input-bg": "#272c33",
               "hover-bg": "#272c33", "table-head-bg": "#272c33"},
        ),
    },
    {
        "id": "forest",
        "name": "Forest",
        "description": "Deep green surfaces with a fresh green accent.",
        "dark": True,
        "vars": _t(
            DARK_BASE,
            bg="#08120d", **{"bg-1": "#0c1a13", "bg-2": "#11241a", "bg-3": "#17301f"},
            border="#1d3a28", **{"border-hi": "#2c5a3e"},
            text="#e3f5e8", **{"text-2": "#88ab94", "text-3": "#4a6b55"},
            accent="#4ade80", **{"accent-d": "#22c55e", "accent-hi": "#86efac",
                                 "accent-glow": "rgba(74,222,128,.18)"},
            warn="#eab308", danger="#ef6262", blue="#38bdf8", purple="#a78bfa",
            **{"sidebar-bg": "#06100a", "topbar-bg": "rgba(8,18,13,.9)",
               "card-bg": "#0c1a13", "input-bg": "#11241a",
               "hover-bg": "#11241a", "table-head-bg": "#11241a"},
        ),
    },
]

THEMES_BY_ID = {t["id"]: t for t in BUILTIN_THEMES}
DEFAULT_THEME_ID = "midnight"


# ── colour helpers ──────────────────────────────────────────────────────────

def _clamp(n: float, lo: float = 0, hi: float = 255) -> float:
    return max(lo, min(hi, n))


def hex_to_rgb(value: str):
    v = value.lstrip("#")
    if len(v) == 3:
        v = "".join(c * 2 for c in v)
    if len(v) == 8:
        v = v[:6]
    return tuple(int(v[i:i + 2], 16) for i in (0, 2, 4))


def rgb_to_hex(rgb) -> str:
    return "#" + "".join(f"{int(round(_clamp(c))):02x}" for c in rgb)


def mix(a: str, b: str, t: float) -> str:
    ra, rb = hex_to_rgb(a), hex_to_rgb(b)
    return rgb_to_hex(tuple(ra[i] + (rb[i] - ra[i]) * t for i in range(3)))


def lighten(color: str, amount: float) -> str:
    return mix(color, "#ffffff", amount)


def darken(color: str, amount: float) -> str:
    return mix(color, "#000000", amount)


def with_alpha(color: str, alpha: float) -> str:
    r, g, b = hex_to_rgb(color)
    return f"rgba({r},{g},{b},{alpha:g})"


def is_color(value: str) -> bool:
    return bool(isinstance(value, str) and _COLOR_RE.match(value.strip()))


# ── validation ──────────────────────────────────────────────────────────────

def validate_vars(v: dict) -> tuple[dict, list[str]]:
    """Return (clean_vars, errors).  Unknown keys are rejected, not ignored."""
    clean, errors = {}, []
    if not isinstance(v, dict):
        return {}, ["vars must be an object"]
    for key, value in v.items():
        if key in RADIUS_KEYS:
            try:
                n = int(str(value).replace("px", "").strip())
            except (TypeError, ValueError):
                errors.append(f"{key}: radius must be a number")
                continue
            if not 0 <= n <= 32:
                errors.append(f"{key}: radius must be 0–32")
                continue
            clean[key] = f"{n}px"
        elif key in COLOR_KEYS:
            if not is_color(str(value)):
                errors.append(f"{key}: invalid colour")
                continue
            clean[key] = str(value).strip()
        elif key in SHADOW_KEYS:
            shadow = str(value).strip()
            if not shadow or not _SHADOW_RE.match(shadow) or ";" in shadow or "}" in shadow:
                errors.append(f"{key}: invalid shadow")
                continue
            clean[key] = shadow
        else:
            errors.append(f"{key}: unknown setting")
    return clean, errors


def _normalise_name(name: str) -> str:
    return " ".join(str(name or "").strip().split())[:48]


def build_custom_theme(data: dict) -> tuple[dict | None, list[str]]:
    """Build a complete, consistent custom theme from editor fields.

    Accepts high-level inputs (accent, secondary, bg, sidebar, card, text,
    border, radius, base) and derives the remaining shades so custom themes
    always look coherent.
    """
    if not isinstance(data, dict):
        return None, ["theme payload must be an object"]
    name = _normalise_name(data.get("name", ""))
    if not name:
        return None, ["theme name is required"]

    base_id = str(data.get("base") or DEFAULT_THEME_ID)
    base = LIGHT_BASE if base_id == "light-minimal" else DARK_BASE
    v = dict(base)

    def take(field, key, transform=None):
        val = data.get(field)
        if val is None or str(val).strip() == "":
            return
        val = str(val).strip()
        if not is_color(val):
            raise ValueError(f"{field}: invalid colour")
        v[key] = transform(val) if transform else val

    try:
        take("accent", "accent")
        take("secondary", "blue")
        take("bg", "bg")
        take("sidebar", "sidebar-bg")
        take("card", "bg-1")
        take("text", "text")
        take("border", "border")
    except ValueError as exc:
        return None, [str(exc)]

    accent = v["accent"]
    bg = v["bg"]
    text = v["text"]
    border = v["border"]
    card = v["bg-1"]

    # Derived accent ramp.
    v["accent-d"] = darken(accent, 0.22)
    v["accent-hi"] = lighten(accent, 0.26)
    v["accent-glow"] = with_alpha(accent, 0.18)
    v["blue"] = v.get("blue", accent)
    v["blue-glow"] = with_alpha(v["blue"], 0.15)

    # Derived surface ramp.
    v["bg-2"] = mix(bg, card, 0.55)
    v["bg-3"] = mix(bg, border, 0.6)
    v["card-bg"] = card
    v["topbar-bg"] = with_alpha(bg, 0.9)
    v["input-bg"] = v["bg-2"]
    v["hover-bg"] = v["bg-2"]
    v["table-head-bg"] = v["bg-2"]
    v["glass-bg"] = with_alpha(card, 0.75)
    v["glass-border"] = with_alpha(text, 0.08)

    # Derived text ramp.
    v["text-2"] = mix(text, bg, 0.38)
    v["text-3"] = mix(text, bg, 0.62)
    v["border-hi"] = lighten(border, 0.18)

    # Radius + shadows.
    try:
        radius = int(str(data.get("radius", 5)).replace("px", "").strip())
    except (TypeError, ValueError):
        radius = 5
    radius = max(0, min(16, radius))
    v["r"] = f"{radius}px"
    v["r-lg"] = f"{max(0, radius * 2)}px"
    v["r-xl"] = f"{max(0, radius * 3)}px"
    v["shadow"] = "0 4px 24px rgba(0,0,0,.35)" if base is DARK_BASE else LIGHT_BASE["shadow"]
    v["shadow-sm"] = "0 2px 8px rgba(0,0,0,.25)" if base is DARK_BASE else LIGHT_BASE["shadow-sm"]

    # Explicit vars (import path) win over derived ones, but still validated.
    if isinstance(data.get("vars"), dict):
        extra, errors = validate_vars(data["vars"])
        if errors:
            return None, errors
        v.update(extra)

    clean, errors = validate_vars(v)
    if errors:
        return None, errors
    return {
        "name": name,
        "base": "light-minimal" if base is LIGHT_BASE else DEFAULT_THEME_ID,
        "dark": base is DARK_BASE,
        "vars": clean,
    }, []


def parse_import(raw: str) -> tuple[dict | None, list[str]]:
    if not isinstance(raw, str) or len(raw) > 20000:
        return None, ["theme file is empty or too large"]
    try:
        data = json.loads(raw)
    except (ValueError, TypeError) as exc:
        return None, [f"invalid JSON: {exc}"]
    if not isinstance(data, dict):
        return None, ["theme file must contain an object"]
    return build_custom_theme(data)


# ── rendering ───────────────────────────────────────────────────────────────

def resolve_theme(theme_id: str, custom_themes: list[dict] | None = None) -> dict:
    if theme_id in THEMES_BY_ID:
        return THEMES_BY_ID[theme_id]
    wanted = str(theme_id or "")
    if wanted.startswith("custom-"):
        wanted = wanted[len("custom-"):]
    for t in custom_themes or []:
        if str(t.get("id")) == wanted:
            try:
                cfg = json.loads(t.get("config", "{}"))
            except (ValueError, TypeError):
                break
            vars_, _ = validate_vars(cfg.get("vars", {}))
            if vars_:
                return {
                    "id": f"custom-{t['id']}",
                    "name": cfg.get("name") or t.get("name") or "Custom",
                    "description": "Custom theme",
                    "dark": bool(cfg.get("dark", True)),
                    "vars": vars_,
                }
    return THEMES_BY_ID[DEFAULT_THEME_ID]


def theme_css(theme: dict) -> str:
    """Render a theme's variables as a CSS custom-property block body."""
    vars_ = theme.get("vars") or DARK_BASE
    return "".join(f"--{k}:{v};" for k, v in vars_.items())


def builtin_payload() -> list[dict]:
    """Safe list for templates/JS (no functions)."""
    return [
        {"id": t["id"], "name": t["name"], "description": t["description"],
         "dark": t["dark"], "vars": t["vars"]}
        for t in BUILTIN_THEMES
    ]
