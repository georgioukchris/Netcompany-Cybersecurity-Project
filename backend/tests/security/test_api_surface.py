"""The HTTP surface of the app is pinned: every route (method, path, route-level dependencies),
the middleware order and the static mounts must match api_surface.json.

This guards refactors (e.g. moving endpoints between api/ routers): a route that silently loses
require_admin, a middleware that changes order or a page that is no longer mounted fails here.
Works with the offline FastAPI shim and with real FastAPI (CI)."""
import json
import os
from pathlib import Path

from security import fastapi_shim

fastapi_shim.install()
os.environ.setdefault("DATABASE_URL", "postgresql://unused")
import main  # noqa: E402

EXPECTED = json.loads((Path(__file__).with_name("api_surface.json")).read_text(encoding="utf-8"))


def _dep_names(deps):
    return sorted(d.dependency.__name__ for d in deps if getattr(d, "dependency", None))


def surface():
    app = main.app
    if not hasattr(app, "user_middleware"):          # offline shim records plain tuples
        routes = [[m, p, _dep_names(d)] for m, p, _f, d in app.routes]
        return routes, [list(m) for m in app.middlewares], [list(m) for m in app.mounts]
    from starlette.middleware.base import BaseHTTPMiddleware
    from starlette.routing import Mount
    routes, mounts, seen = [], [], set()

    def walk(items):
        for r in items:
            if id(r) in seen:
                continue
            seen.add(id(r))
            if isinstance(r, Mount):
                mounts.append([r.path or "/", r.name])
            elif getattr(r, "methods", None) and hasattr(r, "dependant"):     # FastAPI APIRoute
                routes.extend([m, r.path, _dep_names(getattr(r, "dependencies", []))] for m in r.methods)
            elif getattr(r, "original_router", None) is not None:
                # Newer FastAPI keeps each included router as one wrapper; after the app has served
                # requests it also caches copies of the routes (_effective_routes): read the original.
                walk(r.original_router.routes)
            else:   # other wrappers: look inside
                for value in getattr(r, "__dict__", {}).values():
                    if isinstance(value, (list, tuple)):
                        walk(value)
                    elif isinstance(getattr(value, "routes", None), list):
                        walk(value.routes)

    walk(app.routes)
    middlewares = []
    for m in reversed(app.user_middleware):          # user_middleware is stored outermost-first
        if m.cls is BaseHTTPMiddleware:
            middlewares.append(["http", m.kwargs["dispatch"].__name__])
        else:
            middlewares.append(["class", m.cls.__name__])
    return routes, middlewares, mounts


def test_routes_and_their_auth_dependencies_are_unchanged():
    routes, _, _ = surface()
    shape = sorted({f"{type(r).__name__}:{sorted(getattr(r, '__dict__', {}))}" for r in main.app.routes})
    assert sorted(routes) == EXPECTED["routes"], shape


def test_every_admin_route_requires_admin():
    routes, _, _ = surface()
    admin = [r for r in routes if r[1].startswith("/api/admin/")]
    assert admin and all("require_admin" in r[2] for r in admin)


def test_middleware_order_is_unchanged():
    _, middlewares, _ = surface()
    assert middlewares == EXPECTED["middlewares"]


def test_static_mounts_are_unchanged():
    _, _, mounts = surface()
    assert sorted(mounts) == EXPECTED["mounts"]
