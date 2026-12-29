"""Validate the panel-controlled defaults shared with the Fleet QA addon."""

import math


LEGACY_QA_RESOURCES = {
    "enabled": True, "fps": 20, "scale": "minimum",
    "min_side": 200, "dpi": 72, "timeout": 180, "render_fps": None, "memory_reserve_mib": 0,
    "proxy_maintenance_timeout": 180,
}
DEFAULT_QA_RESOURCES = {
    "enabled": True, "fps": 60, "scale": None,
    "min_side": 1080, "dpi": 420, "timeout": 0, "render_fps": 15, "memory_reserve_mib": 0,
    "proxy_maintenance_timeout": 180,
}


def validate_qa_resources(value, base=None):
    """Return a new complete profile; a partial update preserves its base."""
    if not isinstance(value, dict) or set(value) - set(DEFAULT_QA_RESOURCES):
        raise ValueError("Unknown QA resource settings")
    supplied = {**(base or {}), **value}
    # Older stored rows explicitly retain their former display behavior. Only
    # an empty/new configuration gets the fresh native Bluejay defaults.
    defaults = LEGACY_QA_RESOURCES if supplied and "render_fps" not in supplied else DEFAULT_QA_RESOURCES
    result = {**defaults, **supplied}
    if type(result["enabled"]) is not bool:
        raise ValueError("enabled must be Boolean")
    fps = result["fps"]
    if fps is not None and (type(fps) is not int or not 0 <= fps <= 1_000_000_000):
        raise ValueError("fps must be null or a nonnegative integer with a nanosecond period")
    render_fps = result["render_fps"]
    if render_fps is not None and (type(render_fps) is not int or render_fps != 15
            or result["fps"] != 60 or result["scale"] is not None or result["dpi"] != 420):
        raise ValueError("Fresh native pacing requires render_fps=15, fps=60, scale=null and dpi=420")
    if "memory_reserve_mib" not in supplied:
        result["memory_reserve_mib"] = 0
    reserve = result["memory_reserve_mib"]
    if type(reserve) is not int or not 0 <= reserve <= 1024:
        raise ValueError("memory_reserve_mib must be an integer from 0 through 1024")
    if reserve and render_fps is None:
        raise ValueError("Memory reclaim reserve requires the fresh native resource contract")
    scale = result["scale"]
    if scale is not None and scale != "minimum":
        try:
            valid_scale = type(scale) in (int, float) and math.isfinite(scale) and scale > 0
        except OverflowError:
            valid_scale = False
        if not valid_scale:
            raise ValueError("scale must be null, minimum or a positive finite number")
    for key in ("min_side", "dpi"):
        if type(result[key]) is not int or result[key] <= 0:
            raise ValueError(key + " must be a positive integer")
    if type(result["timeout"]) is not int or result["timeout"] < 0:
        raise ValueError("timeout must be a nonnegative integer; zero is unlimited")
    if type(result["proxy_maintenance_timeout"]) is not int or result["proxy_maintenance_timeout"] < 0:
        raise ValueError("proxy_maintenance_timeout must be a nonnegative integer; zero is unlimited")
    return result
