"""Plugin discovery (ARCHITECTURE §7.5): attacks (builtins, entry points, ``plugins/``) and
firewall engines (builtins, entry points).

Every plugin module from outside the package passes the import guard before it is imported.
A broken plugin does not stop discovery: its problems are collected in ``PluginRegistry.errors``.
"""

import importlib.util
import inspect
import sys
from collections.abc import Sequence
from dataclasses import dataclass, field
from importlib.metadata import EntryPoint, entry_points
from pathlib import Path
from types import ModuleType

from netsim.firewall import BUILTIN_ENGINES, EngineFactory
from netsim.sdk.attack import Attack, AttackMeta
from netsim.sdk.guard import GuardError, check_file
from netsim.sdk.runner import AttackClass

ENTRY_POINT_GROUP = "netsim.attacks"
ENGINE_ENTRY_POINT_GROUP = "netsim.firewall_engines"
DEFAULT_PLUGIN_DIR = Path("plugins")
_MODULE_PREFIX = "netsim_plugin_"


@dataclass(slots=True, frozen=True)
class PluginInfo:
    name: str
    cls: AttackClass
    source: str  # "builtin", "entry point <name>" or the plugin file


@dataclass(slots=True)
class PluginRegistry:
    plugins: dict[str, PluginInfo] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    @property
    def attacks(self) -> dict[str, AttackClass]:
        """``name → class``, as :class:`~netsim.sdk.AttackRunner` expects it."""
        return {name: info.cls for name, info in self.plugins.items()}

    def add(self, cls: object, source: str) -> None:
        if not (isinstance(cls, type) and issubclass(cls, Attack)):
            self.errors.append(f"{source}: {cls!r} is not an Attack subclass")
        elif inspect.isabstract(cls):
            self.errors.append(f"{source}: {cls.__name__} is abstract (setup() missing?)")
        elif not isinstance(getattr(cls, "meta", None), AttackMeta):
            self.errors.append(f"{source}: {cls.__name__} has no 'meta = AttackMeta(...)'")
        elif cls.meta.name in self.plugins:
            other = self.plugins[cls.meta.name].source
            self.errors.append(f"{source}: plugin name {cls.meta.name!r} is already used by {other}")
        else:
            self.plugins[cls.meta.name] = PluginInfo(cls.meta.name, cls, source)


def discover_attacks(
    plugin_dirs: Sequence[Path] = (DEFAULT_PLUGIN_DIR,), *, use_entry_points: bool = True
) -> PluginRegistry:
    """Find attacks in this order (first name wins): builtins, entry points, plugin folders.

    In a folder every ``*.py`` file not starting with ``_`` is one plugin module; files starting
    with ``_`` are helpers and are not scanned.
    """
    from netsim.attacks import BUILTIN_ATTACKS  # noqa: PLC0415 - builtins import the SDK

    registry = PluginRegistry()
    for cls in BUILTIN_ATTACKS:
        registry.add(cls, "builtin")
    if use_entry_points:
        for ep in sorted(entry_points(group=ENTRY_POINT_GROUP), key=lambda ep: ep.name):
            _load_entry_point(registry, ep)
    for folder in plugin_dirs:
        if folder.is_dir():
            for path in sorted(folder.glob("*.py")):
                if not path.name.startswith("_"):
                    _load_file(registry, path)
    return registry


def _guarded_load(ep: EntryPoint, errors: list[str]) -> object | None:
    """Check the entry point's module with the import guard, then load it (None on errors)."""
    source = f"entry point {ep.name!r} ({ep.value})"
    try:
        spec = importlib.util.find_spec(ep.module)
        if spec is not None and spec.origin is not None and spec.origin.endswith(".py"):
            check_file(Path(spec.origin))
        loaded: object = ep.load()
        return loaded
    except GuardError as exc:
        errors += [f"{source}: {violation}" for violation in exc.violations]
    except Exception as exc:
        errors.append(f"{source}: import failed: {type(exc).__name__}: {exc}")
    return None


def _load_entry_point(registry: PluginRegistry, ep: EntryPoint) -> None:
    cls = _guarded_load(ep, registry.errors)
    if cls is None:
        return
    source = f"entry point {ep.name!r} ({ep.value})"
    name = getattr(getattr(cls, "meta", None), "name", None)
    if name is not None and name != ep.name:
        registry.errors.append(f"{source}: entry point name must equal meta.name {name!r}")
        return
    registry.add(cls, source)


def _load_file(registry: PluginRegistry, path: Path) -> None:
    source = str(path)
    try:
        check_file(path)
        module = _import_file(path)
    except GuardError as exc:
        registry.errors += [str(violation) for violation in exc.violations]
        return
    except Exception as exc:
        registry.errors.append(f"{source}: import failed: {type(exc).__name__}: {exc}")
        return
    classes = [
        obj
        for obj in vars(module).values()
        if isinstance(obj, type)
        and issubclass(obj, Attack)
        and obj.__module__ == module.__name__
        and not inspect.isabstract(obj)
    ]
    if not classes:
        registry.errors.append(f"{source}: no attack class found (helper modules start with '_')")
    for cls in classes:
        registry.add(cls, source)


def _import_file(path: Path) -> ModuleType:
    name = _MODULE_PREFIX + path.stem
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    # Compiled from source, not via the loader: a cached .pyc is only checked against mtime in
    # whole seconds and the size, so `run --watch` could miss a quick same-size edit.
    code = compile(path.read_bytes(), str(path), "exec")
    sys.modules[name] = module  # pydantic resolves annotations through sys.modules
    try:
        exec(code, module.__dict__)
    except BaseException:
        del sys.modules[name]
        raise
    return module


@dataclass(slots=True)
class EngineRegistry:
    """Firewall engine factories by name (``engine:`` in the scenario) and discovery problems."""

    factories: dict[str, EngineFactory] = field(default_factory=dict)
    sources: dict[str, str] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


def discover_engines(*, use_entry_points: bool = True) -> EngineRegistry:
    """Built-in engines, then entry points of group ``netsim.firewall_engines`` (first name wins).

    An entry point names a factory: a callable that takes an :class:`EngineConfig` and returns a
    :class:`RuleEngine` (a class with that ``__init__`` works too). Its module passes the
    import guard first.
    """
    registry = EngineRegistry(dict(BUILTIN_ENGINES), dict.fromkeys(BUILTIN_ENGINES, "builtin"))
    if use_entry_points:
        for ep in sorted(entry_points(group=ENGINE_ENTRY_POINT_GROUP), key=lambda ep: ep.name):
            factory = _guarded_load(ep, registry.errors)
            source = f"entry point {ep.name!r} ({ep.value})"
            if factory is None:
                continue
            if not callable(factory):
                registry.errors.append(f"{source}: {factory!r} is not callable")
            elif ep.name in registry.factories:
                registry.errors.append(
                    f"{source}: engine name {ep.name!r} is already used by {registry.sources[ep.name]}"
                )
            else:
                registry.factories[ep.name] = factory
                registry.sources[ep.name] = source
    return registry
