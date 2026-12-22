"""Built-in interceptors and dynamic loader for custom ToolInterceptor plugins."""

from __future__ import annotations

import importlib
import importlib.util
from pathlib import Path
from typing import Any

from .passthrough import PassthroughInterceptor
from .sample_policy import ReferencePolicyInterceptor


def load_interceptor(spec: str) -> Any:
    """Load a ToolInterceptor from a 'module:Class' or 'path/to/file.py:Class' spec."""
    if ":" not in spec:
        raise ValueError(
            f"Invalid interceptor spec '{spec}'. Expected 'module:ClassName' or 'path/to/file.py:ClassName'."
        )
    target, class_name = spec.rsplit(":", 1)
    target = target.strip()
    class_name = class_name.strip()
    if not target or not class_name:
        raise ValueError(
            f"Invalid interceptor spec '{spec}'. Both module/path and class name are required."
        )

    path = Path(target)
    if target.endswith(".py") or path.exists():
        if not path.exists():
            raise FileNotFoundError(f"Interceptor file not found: {path}")
        mod_spec = importlib.util.spec_from_file_location(f"gauntlet_plugin_{path.stem}", path)
        if mod_spec is None or mod_spec.loader is None:
            raise ImportError(f"Could not load module from: {path}")
        module = importlib.util.module_from_spec(mod_spec)
        mod_spec.loader.exec_module(module)
    else:
        module = importlib.import_module(target)

    if not hasattr(module, class_name):
        raise AttributeError(f"Class '{class_name}' not found in '{target}'.")
    cls = getattr(module, class_name)
    instance = cls()
    if not hasattr(instance, "before_tool_call"):
        raise TypeError(f"'{spec}' must implement before_tool_call(event) -> ToolCallDecision.")
    return instance


__all__ = ["PassthroughInterceptor", "ReferencePolicyInterceptor", "load_interceptor"]
